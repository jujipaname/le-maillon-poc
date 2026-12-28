"""Factory FastAPI et instrumentation locale de la Task 18."""

from __future__ import annotations

import asyncio
import logging
import math
import threading
import time
from collections.abc import Iterable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from functools import partial
from pathlib import Path
from typing import Any, AsyncIterator

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from le_maillon.config import EconomyConfig, NetworkConfig, SimulatorConfig
from le_maillon.crypto.base import KeyPair, SignatureBackend
from le_maillon.domain.models import Block, ScenarioResult
from le_maillon.network.simulator import NetworkSimulator, ScenarioHandle
from le_maillon.scenarios.registry import register_scenarios
from le_maillon.telemetry.collector import (
    ConcurrentSnapshotError,
    TelemetryCollector,
)
from le_maillon.telemetry.hub import (
    BroadcastPartialError,
    EmissionStatus,
    TelemetryHub,
)
from le_maillon.telemetry.models import TelemetryEvent

logger = logging.getLogger(__name__)
_MAX_ATTEMPTS = 12
_RETRY_BACKOFF_SECONDS = 0.002
_DEFAULT_CORS_ORIGINS = (
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:8080",
    "http://127.0.0.1:8080",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "null",
)
_TERMINAL_EMISSION_STATUSES = frozenset(
    {
        EmissionStatus.PUBLISHED,
        EmissionStatus.ALREADY_PUBLISHED,
        EmissionStatus.OBSOLETE,
        EmissionStatus.CLOSED,
        EmissionStatus.PARTIAL_STARTED,
    }
)


def default_simulator_config() -> SimulatorConfig:
    """Retourne une configuration entièrement neuve pour chaque application."""
    return SimulatorConfig(
        economy=EconomyConfig(),
        network=NetworkConfig(),
        node_count=4,
    )


@dataclass
class _PendingEvent:
    event: TelemetryEvent
    height: int
    ready: bool = False


@dataclass(frozen=True)
class FlushResult:
    """Résultat de vidage : aucun faux succès sur échec retryable."""

    completed: bool
    retryable: bool = False


@dataclass
class _FinalizationRetry:
    run_id: str
    block: Block
    proposition_ns: int
    commit_ns: int
    events: tuple[str, ...]
    attempts: int = 1
    last_error: Exception | None = None

    @property
    def key(self) -> tuple[str, int]:
        return (self.run_id, self.block.proposal.header.height)


class _InstrumentedBackend:
    """Délégation stricte du backend ; seule ``sign`` est chronométrée."""

    def __init__(
        self,
        backend: SignatureBackend,
        run_id: str,
        instrumentation: ApiInstrumentation,
    ) -> None:
        self._backend = backend
        self._run_id = run_id
        self._instrumentation = instrumentation

    @property
    def info(self):
        return self._backend.info

    def generate_keypair(self) -> KeyPair:
        return self._backend.generate_keypair()

    def sign(self, keypair: KeyPair, message: bytes) -> bytes:
        started_ns = time.monotonic_ns()
        signature = self._backend.sign(keypair, message)
        duration_ns = time.monotonic_ns() - started_ns
        self._instrumentation.record_signature(self._run_id, duration_ns)
        return signature

    def verify(
        self, public_key: bytes, message: bytes, signature: bytes
    ) -> bool:
        return self._backend.verify(public_key, message, signature)


class ApiInstrumentation:
    """Mesures réelles, file d'événements et déduplication propres à une app."""

    def __init__(
        self, collector: TelemetryCollector, hub: TelemetryHub
    ) -> None:
        self.collector = collector
        self.hub = hub
        self.errors: list[Exception] = []
        self._lock = threading.RLock()
        self._pending: dict[tuple[str, str], _PendingEvent] = {}
        self._finalized_heights: set[tuple[str, int]] = set()
        self._archived_heights: set[tuple[str, int]] = set()
        self._finalization_inflight: set[tuple[str, int]] = set()
        self._finalization_retries: dict[
            tuple[str, int], _FinalizationRetry
        ] = {}
        self._finalization_retry_tasks: dict[
            tuple[str, int], asyncio.Task[None]
        ] = {}
        self.failed_finalizations: dict[tuple[str, int], Exception] = {}
        self._retry_tasks: set[asyncio.Task[Any]] = set()
        self._emission_inflight: dict[
            tuple[str, str], asyncio.Task[EmissionStatus]
        ] = {}
        self._emission_attempts: dict[tuple[str, str], int] = {}
        self._last_emission_errors: dict[tuple[str, str], Exception] = {}
        self._failed_emissions: dict[tuple[str, str], Exception] = {}
        self._emitted: dict[str, list[TelemetryEvent]] = {}
        self._emitted_ids: set[tuple[str, str]] = set()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._closed = False

    def bind_loop(self) -> None:
        """Attache les retries au lifespan et réveille ceux déjà en file."""
        loop = asyncio.get_running_loop()
        with self._lock:
            if self._closed:
                return
            self._loop = loop
            keys = tuple(self._finalization_retries)
        for key in keys:
            self._schedule_finalization_retry(key)

    def wrap_backend(
        self, backend: SignatureBackend, run_id: str
    ) -> SignatureBackend:
        return _InstrumentedBackend(backend, run_id, self)

    def record_signature(self, run_id: str, duration_ns: int) -> bool:
        try:
            return self.collector.record_signature(run_id, duration_ns)
        except Exception as exc:  # noqa: BLE001 - ne jamais invalider une signature
            with self._lock:
                self.errors.append(exc)
            return False

    async def crypto_backend_changed(
        self, run_id: str, backend: SignatureBackend
    ) -> EmissionStatus | None:
        """Signale une fois le fallback effectif, jamais le mode réel."""
        if backend.info.mode == "real":
            return None
        return await self._emit(
            run_id,
            f"{run_id}:CRYPTO_FALLBACK_ACTIVE",
            "CRYPTO_FALLBACK_ACTIVE",
            f"Backend crypto non réel actif : {backend.info.name}",
        )

    def finalization_started(self, run_id: str) -> int:
        return time.monotonic_ns()

    def _queue_event_locked(
        self,
        run_id: str,
        event_id: str,
        event_type: str,
        message: str,
        height: int,
        *,
        ready: bool = False,
    ) -> None:
        key = (run_id, event_id)
        if key in self._emitted_ids or key in self._pending:
            return
        self._pending[key] = _PendingEvent(
            event=TelemetryEvent(
                event_id=event_id,
                run_id=run_id,
                type=event_type,
                message=message,
            ),
            height=height,
            ready=ready,
        )

    def finalization_succeeded(
        self,
        run_id: str,
        block: Block,
        proposition_ns: int | None,
        commit_ns: int,
        events: tuple[str, ...],
    ) -> None:
        """Enregistre une finalité sans jamais modifier son résultat métier."""
        height = block.proposal.header.height
        key = (run_id, height)
        with self._lock:
            if (
                self._closed
                or key in self._finalized_heights
                or key in self._finalization_inflight
                or key in self._finalization_retries
                or key in self.failed_finalizations
            ):
                return
            if proposition_ns is None:
                error = RuntimeError(
                    "horloge de proposition absente pour la finalisation"
                )
                self.failed_finalizations[key] = error
                self.errors.append(error)
                return
            self._finalization_inflight.add(key)
        try:
            recorded = self.collector.record_finalized(
                run_id,
                block,
                proposition_ns,
                commit_ns,
                transaction_count=len(block.proposal.transactions),
            )
        except Exception as exc:  # noqa: BLE001 - telemetry après commit métier
            with self._lock:
                self._finalization_inflight.discard(key)
                if self._closed or not self.collector.is_current_run(run_id):
                    return
                self._finalization_retries[key] = _FinalizationRetry(
                    run_id=run_id,
                    block=block,
                    proposition_ns=proposition_ns,
                    commit_ns=commit_ns,
                    events=events,
                    last_error=exc,
                )
            self._schedule_finalization_retry(key)
            return

        with self._lock:
            if (
                not recorded
                or self._closed
                or not self.collector.is_current_run(run_id)
            ):
                self._finalization_inflight.discard(key)
                return
            self._mark_finalized_locked(run_id, block, events)

    def _mark_finalized_locked(
        self, run_id: str, block: Block, events: tuple[str, ...]
    ) -> None:
        """Pose atomiquement le succès, nettoie le retry et file les événements."""
        height = block.proposal.header.height
        key = (run_id, height)
        if key in self._finalized_heights:
            return
        self._finalized_heights.add(key)
        self.failed_finalizations.pop(key, None)
        self._finalization_retries.pop(key, None)
        self._finalization_inflight.discard(key)
        ready = key in self._archived_heights
        # Le bloc est réel et finalisé ; ces événements dérivés de son contenu
        # sont stables au retry et distincts pour chaque paiement.
        self._queue_event_locked(
            run_id,
            f"{run_id}:{height}:BLOCK_FINALIZED",
            "BLOCK_FINALIZED",
            f"Bloc {height} finalisé",
            height,
            ready=ready,
        )
        for transaction in block.proposal.transactions:
            self._queue_event_locked(
                run_id,
                f"{run_id}:{height}:PAYMENT_ACCEPTED:{transaction.tx_id}",
                "PAYMENT_ACCEPTED",
                f"Paiement {transaction.tx_id} accepté au bloc {height}",
                height,
                ready=ready,
            )
        if block.checkpoint is not None:
            self._queue_event_locked(
                run_id,
                f"{run_id}:{height}:CHECKPOINT_FINALIZED",
                "CHECKPOINT_FINALIZED",
                f"Checkpoint finalisé au bloc {height}",
                height,
                ready=ready,
            )
        for index, event_type in enumerate(events):
            if not event_type or event_type in {
                "BLOCK_FINALIZED",
                "PAYMENT_ACCEPTED",
                "CHECKPOINT_FINALIZED",
                "PRUNING_COMPLETED",
            }:
                continue
            self._queue_event_locked(
                run_id,
                f"{run_id}:{height}:event:{index}:{event_type}",
                event_type,
                f"{event_type} au bloc {height}",
                height,
                ready=ready,
            )

    def _schedule_finalization_retry(self, key: tuple[str, int]) -> None:
        with self._lock:
            if (
                self._closed
                or key not in self._finalization_retries
                or key in self._finalization_retry_tasks
            ):
                return
            loop = self._loop
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if loop is None:
            if running is None:
                # Un prochain flush async ou le lifespan planifiera la file.
                return
            loop = running
            with self._lock:
                self._loop = loop
        if running is loop:
            self._create_finalization_retry_task(key)
        else:
            loop.call_soon_threadsafe(
                self._create_finalization_retry_task, key
            )

    def _create_finalization_retry_task(self, key: tuple[str, int]) -> None:
        with self._lock:
            if (
                self._closed
                or key not in self._finalization_retries
                or key in self._finalization_retry_tasks
            ):
                return
            loop = self._loop
            if loop is None:
                return
            task = loop.create_task(
                self._retry_finalization(key),
                name=f"le-maillon:api-finalization-retry:{key[0]}:{key[1]}",
            )
            self._finalization_retry_tasks[key] = task
            self._retry_tasks.add(task)
        task.add_done_callback(
            lambda done: self._finalization_retry_done(key, done)
        )

    def _finalization_retry_done(
        self, key: tuple[str, int], task: asyncio.Task[None]
    ) -> None:
        with self._lock:
            self._retry_tasks.discard(task)
            if self._finalization_retry_tasks.get(key) is task:
                self._finalization_retry_tasks.pop(key, None)
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            with self._lock:
                self.errors.append(error)

    async def _retry_finalization(self, key: tuple[str, int]) -> None:
        while True:
            with self._lock:
                retry = self._finalization_retries.get(key)
                if retry is None:
                    return
                if retry.attempts >= _MAX_ATTEMPTS:
                    error = retry.last_error or RuntimeError(
                        f"finalisation {key} impossible après 12 essais"
                    )
                    self.failed_finalizations[key] = error
                    self.errors.append(error)
                    self._finalization_retries.pop(key, None)
                    self._finalization_inflight.discard(key)
                    return
                if self._closed or not self.collector.is_current_run(key[0]):
                    self._finalization_retries.pop(key, None)
                    self._finalization_inflight.discard(key)
                    return
                retry.attempts += 1
                run_id = retry.run_id
                block = retry.block
                proposition_ns = retry.proposition_ns
                commit_ns = retry.commit_ns
                events = retry.events
            await asyncio.sleep(_RETRY_BACKOFF_SECONDS)
            with self._lock:
                if (
                    self._closed
                    or self._finalization_retries.get(key) is not retry
                    or not self.collector.is_current_run(run_id)
                ):
                    self._finalization_retries.pop(key, None)
                    self._finalization_inflight.discard(key)
                    return
            try:
                recorded = self.collector.record_finalized(
                    run_id,
                    block,
                    proposition_ns,
                    commit_ns,
                    transaction_count=len(block.proposal.transactions),
                )
            except Exception as exc:  # noqa: BLE001 - retry telemetry borné
                with self._lock:
                    retry.last_error = exc
                    if retry.attempts >= _MAX_ATTEMPTS:
                        self.failed_finalizations[key] = exc
                        self.errors.append(exc)
                        self._finalization_retries.pop(key, None)
                        self._finalization_inflight.discard(key)
                        return
                continue
            with self._lock:
                if (
                    not recorded
                    or self._closed
                    or not self.collector.is_current_run(run_id)
                ):
                    self._finalization_inflight.discard(key)
                    self._finalization_retries.pop(key, None)
                    return
                self._mark_finalized_locked(run_id, block, events)
                return

    def archive_synchronized(
        self, run_id: str, blocks: tuple[Block, ...]
    ) -> None:
        heights = {block.proposal.header.height for block in blocks}
        with self._lock:
            self._archived_heights.update(
                (run_id, height) for height in heights
            )
            for pending in self._pending.values():
                if pending.event.run_id == run_id and pending.height in heights:
                    pending.ready = True

    def _remember_emitted(self, event: TelemetryEvent) -> None:
        key = (event.run_id, event.event_id)
        if key in self._emitted_ids:
            return
        self._emitted_ids.add(key)
        self._emitted.setdefault(event.run_id, []).append(event)

    async def _emit_once(
        self, event: TelemetryEvent
    ) -> EmissionStatus:
        key = (event.run_id, event.event_id)
        with self._lock:
            if key in self._emitted_ids:
                return EmissionStatus.ALREADY_PUBLISHED
            if key in self._failed_emissions:
                return EmissionStatus.RETRYABLE
        status = self.hub.event_status(event.run_id, event.event_id)
        if status is EmissionStatus.ALREADY_PUBLISHED:
            with self._lock:
                self._remember_emitted(event)
            return status
        if status in {EmissionStatus.OBSOLETE, EmissionStatus.CLOSED}:
            return status
        try:
            emitted = await self.hub.emit_event(
                event.run_id,
                event.event_id,
                event.type,
                event.message,
            )
        except BroadcastPartialError:
            # Le broadcast a commencé : conservation et déduplication, jamais
            # de retry automatique après une diffusion partielle.
            with self._lock:
                self._remember_emitted(event)
                self._last_emission_errors.pop(key, None)
            return EmissionStatus.PARTIAL_STARTED
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # noqa: BLE001 - échec avant broadcast
            with self._lock:
                self._last_emission_errors[key] = exc
            return EmissionStatus.RETRYABLE
        if emitted is not None:
            with self._lock:
                self._remember_emitted(emitted)
                self._last_emission_errors.pop(key, None)
            return EmissionStatus.PUBLISHED
        status = self.hub.event_status(event.run_id, event.event_id)
        if status is EmissionStatus.ALREADY_PUBLISHED:
            with self._lock:
                self._remember_emitted(event)
        elif status is EmissionStatus.RETRYABLE:
            with self._lock:
                self._last_emission_errors[key] = RuntimeError(
                    f"publication refusee sans statut terminal: {event.event_id}"
                )
        return status

    async def _emit_with_retry(
        self, event: TelemetryEvent
    ) -> EmissionStatus:
        key = (event.run_id, event.event_id)
        for attempt in range(1, _MAX_ATTEMPTS + 1):
            with self._lock:
                if self._closed:
                    return EmissionStatus.CLOSED
                self._emission_attempts[key] = attempt
            status = await self._emit_once(event)
            if status in _TERMINAL_EMISSION_STATUSES:
                return status
            if attempt == _MAX_ATTEMPTS:
                with self._lock:
                    error = self._last_emission_errors.get(key)
                    if error is None:
                        error = RuntimeError(
                            f"publication impossible après 12 essais: {event.event_id}"
                        )
                    self._failed_emissions[key] = error
                    self.errors.append(error)
                return EmissionStatus.RETRYABLE
            await asyncio.sleep(_RETRY_BACKOFF_SECONDS)
        return EmissionStatus.RETRYABLE  # pragma: no cover - borne explicite

    async def _emit(
        self,
        run_id: str,
        event_id: str,
        event_type: str,
        message: str,
    ) -> EmissionStatus:
        """Partage une même tâche bornée entre tous les appelants du couple."""
        key = (run_id, event_id)
        with self._lock:
            if self._closed:
                return EmissionStatus.CLOSED
            if key in self._failed_emissions:
                return EmissionStatus.RETRYABLE
            task = self._emission_inflight.get(key)
            if task is None:
                event = TelemetryEvent(
                    event_id=event_id,
                    run_id=run_id,
                    type=event_type,
                    message=message,
                )
                task = asyncio.create_task(
                    self._emit_with_retry(event),
                    name=f"le-maillon:api-emit:{run_id}:{event_id}",
                )
                self._emission_inflight[key] = task
                task.add_done_callback(
                    lambda done: self._emission_done(key, done)
                )
        # L'annulation d'un seul waiter ne doit pas annuler les autres.
        return await asyncio.shield(task)

    def _emission_done(
        self, key: tuple[str, str], task: asyncio.Task[EmissionStatus]
    ) -> None:
        with self._lock:
            if self._emission_inflight.get(key) is task:
                self._emission_inflight.pop(key, None)
        if task.cancelled():
            return
        error = task.exception()
        if error is not None:
            with self._lock:
                self.errors.append(error)

    async def flush_ready(self, run_id: str) -> FlushResult:
        """Publie les événements prêts et conserve tout échec retryable."""
        if self._closed:
            return FlushResult(completed=False)
        self.bind_loop()
        with self._lock:
            if self._closed:
                return FlushResult(completed=False)
        current = asyncio.current_task()
        while True:
            with self._lock:
                if self._closed:
                    return FlushResult(completed=False)
                candidates = [
                    (key, pending)
                    for key, pending in self._pending.items()
                    if key[0] == run_id
                    and pending.ready
                    and (
                        current is None
                        or self._emission_inflight.get(key) is not current
                    )
                ]
            if not candidates:
                return FlushResult(completed=True)
            for key, pending in candidates:
                with self._lock:
                    if self._closed:
                        return FlushResult(completed=False)
                event = pending.event
                try:
                    status = await self._emit(
                        event.run_id,
                        event.event_id,
                        event.type,
                        event.message,
                    )
                except asyncio.CancelledError:
                    with self._lock:
                        closed = self._closed
                    if closed:
                        return FlushResult(completed=False)
                    raise
                with self._lock:
                    if self._closed:
                        return FlushResult(completed=False)
                if status not in _TERMINAL_EMISSION_STATUSES:
                    return FlushResult(completed=False, retryable=True)
                with self._lock:
                    if self._closed:
                        return FlushResult(completed=False)
                    if self._pending.get(key) is pending:
                        self._pending.pop(key, None)

    async def wait_for_flush(self, run_id: str) -> FlushResult:
        """Attend les retries du run puis rend l'état réel de sa file prête."""
        if self._closed:
            return FlushResult(completed=False)
        self.bind_loop()
        with self._lock:
            if self._closed:
                return FlushResult(completed=False)
        current = asyncio.current_task()

        def tasks_locked() -> set[asyncio.Task[Any]]:
            tasks = {
                task
                for (task_run_id, _), task in (
                    self._finalization_retry_tasks.items()
                )
                if task_run_id == run_id and task is not current
            }
            tasks.update(
                task
                for (task_run_id, _), task in self._emission_inflight.items()
                if task_run_id == run_id and task is not current
            )
            return tasks

        def active_locked() -> bool:
            return any(
                key[0] == run_id
                for key in (
                    *self._finalization_retries,
                    *self._finalization_inflight,
                )
            ) or any(
                task_run_id == run_id and task is not current
                for (task_run_id, _), task in self._emission_inflight.items()
            )

        while True:
            with self._lock:
                if self._closed:
                    return FlushResult(completed=False)
                tasks = tasks_locked()
            if tasks:
                try:
                    # Chaque waiter possède son gather ; shield isole les tâches
                    # partagées de l'annulation d'un seul appelant.
                    await asyncio.shield(
                        asyncio.gather(*tasks, return_exceptions=True)
                    )
                except asyncio.CancelledError:
                    with self._lock:
                        closed = self._closed
                    if closed:
                        return FlushResult(completed=False)
                    raise
                continue
            try:
                result = await self.flush_ready(run_id)
            except asyncio.CancelledError:
                with self._lock:
                    closed = self._closed
                if closed:
                    return FlushResult(completed=False)
                raise
            with self._lock:
                if self._closed:
                    return FlushResult(completed=False)
                active = active_locked()
                failed = any(
                    key[0] == run_id for key in self.failed_finalizations
                )
                ready_remaining = any(
                    key[0] == run_id and pending.ready
                    for key, pending in self._pending.items()
                )
                tasks = tasks_locked()
            if active:
                # Toute branche active yield, même si une tâche vient d'apparaître.
                await asyncio.sleep(0)
                with self._lock:
                    if self._closed:
                        return FlushResult(completed=False)
                    tasks = tasks_locked()
                    active = active_locked()
                if tasks:
                    continue
                if active:
                    # Une clé active sans tâche ne doit jamais provoquer un spin.
                    return FlushResult(completed=False, retryable=True)
                continue
            if tasks:
                continue
            if failed:
                return FlushResult(completed=False)
            if ready_remaining and result.completed:
                return FlushResult(completed=False, retryable=True)
            return result

    async def aclose(self) -> None:
        """Annule et attend toutes les tâches de retry de l'instrumentation."""
        with self._lock:
            self._closed = True
            tasks = set(self._retry_tasks)
            tasks.update(self._emission_inflight.values())
        current = asyncio.current_task()
        selected = {task for task in tasks if task is not current}
        for task in selected:
            if not task.done():
                task.cancel()
        if selected:
            await asyncio.gather(*selected, return_exceptions=True)
        with self._lock:
            self._retry_tasks.clear()
            self._finalization_retry_tasks.clear()
            self._finalization_retries.clear()
            self._emission_inflight.clear()
            self._finalization_inflight.clear()

    def _proof_height(self, run_id: str, data: dict[str, Any]) -> int:
        simulator = self.collector.simulator
        if simulator.run_id == run_id:
            heights = [
                block.proposal.header.height
                for block in simulator.archive_storage.iter_blocks()
                if block.proposal.proof_manifest is not None
            ]
            if heights:
                return heights[-1]
            return max(0, simulator.committee.height - 1)
        return 0

    async def emit_scenario_result(
        self,
        run_id: str,
        scenario_id: str,
        result: ScenarioResult,
    ) -> None:
        initial = await self.wait_for_flush(run_id)
        if not initial.completed:
            return
        data = result.result if isinstance(result.result, dict) else {}

        # Load_test expose les checkpoints et purges dans sa progression réelle.
        # Les événements de résultat sont ready immédiatement ; ceux dérivés des
        # blocs restent soumis au hook archive dans finalization_succeeded.
        with self._lock:
            if self._closed:
                return
            progress = data.get("progress")
            if isinstance(progress, (list, tuple)):
                for item in progress:
                    if not isinstance(item, dict):
                        continue
                    height = item.get("height")
                    if isinstance(height, bool) or not isinstance(height, int):
                        continue
                    if item.get("checkpoint") is not None:
                        self._queue_event_locked(
                            run_id,
                            f"{run_id}:{height}:CHECKPOINT_FINALIZED",
                            "CHECKPOINT_FINALIZED",
                            f"Checkpoint finalisé au bloc {height}",
                            height,
                            ready=True,
                        )
                    pruning = item.get("pruning")
                    if isinstance(pruning, dict):
                        for node_id in sorted(pruning):
                            self._queue_event_locked(
                                run_id,
                                (
                                    f"{run_id}:{height}:PRUNING_COMPLETED:"
                                    f"{node_id}"
                                ),
                                "PRUNING_COMPLETED",
                                f"Pruning terminé sur {node_id} au bloc {height}",
                                height,
                                ready=True,
                            )

            events = data.get("events")
            if isinstance(events, (list, tuple)):
                covered_by_finalization = {
                    "BLOCK_FINALIZED",
                    "PAYMENT_ACCEPTED",
                    "CHECKPOINT_FINALIZED",
                    "PARTITION_STARTED",
                    "PARTITION_HEALED",
                }
                for index, event_type in enumerate(events):
                    if not isinstance(event_type, str) or not event_type:
                        continue
                    # Les purges ont une source unique : progress[*].pruning.
                    if (
                        event_type in covered_by_finalization
                        or event_type == "PRUNING_COMPLETED"
                    ):
                        continue
                    if event_type == "PQC_VERIFIED":
                        height = self._proof_height(run_id, data)
                        event_id = f"{run_id}:{height}:PQC_VERIFIED"
                        message = f"Preuve PQC vérifiée au bloc {height}"
                    else:
                        height = 0
                        event_id = (
                            f"{run_id}:{scenario_id}:result:{index}:{event_type}"
                        )
                        message = (
                            f"{event_type} dans le scénario {scenario_id}"
                        )
                    self._queue_event_locked(
                        run_id,
                        event_id,
                        event_type,
                        message,
                        height,
                        ready=True,
                    )

        settled = await self.wait_for_flush(run_id)
        if not settled.completed:
            return
        completed = result.status == "completed"
        suffix = "completed" if completed else "failed"
        event_type = "SCENARIO_COMPLETED" if completed else "SCENARIO_FAILED"
        message = (
            f"Scénario {result.requested_name} {scenario_id} "
            f"{'terminé' if completed else 'en échec'}"
        )
        with self._lock:
            if self._closed:
                return
            self._queue_event_locked(
                run_id,
                f"{run_id}:{scenario_id}:{suffix}",
                event_type,
                message,
                0,
                ready=True,
            )
        await self.flush_ready(run_id)

    def emitted_events(self, run_id: str) -> tuple[TelemetryEvent, ...]:
        with self._lock:
            return tuple(self._emitted.get(run_id, ()))


async def _watch_scenario(
    app: FastAPI,
    handle: ScenarioHandle,
    run_id: str,
    scenario_id: str,
) -> None:
    simulator: NetworkSimulator = app.state.simulator
    instrumentation: ApiInstrumentation = app.state.instrumentation
    try:
        try:
            result = await handle
        except (RuntimeError, ValueError):
            # Un run courant suspendu reste observable. Seuls un remplacement
            # ou une fermeture terminale empêchent l'événement de scénario.
            run = simulator._run
            if (
                run is None
                or run.run_id != run_id
                or run.closed
                or simulator._closed
            ):
                return
            if handle.done():
                result = handle.result()
            else:
                # Ne pas réenregistrer un waiter pendant une transition ; le
                # reset API attend explicitement ce watcher après le reset.
                result = await handle._task
    except asyncio.CancelledError:
        if handle.cancelled():
            return
        raise
    except Exception as exc:  # noqa: BLE001 - diagnostic watcher visible
        with instrumentation._lock:
            instrumentation.errors.append(exc)
        return

    run = simulator._run
    if (
        run is None
        or run.run_id != run_id
        or run.closed
        or simulator._closed
    ):
        return
    try:
        await instrumentation.emit_scenario_result(run_id, scenario_id, result)
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # noqa: BLE001 - diagnostic watcher visible
        with instrumentation._lock:
            instrumentation.errors.append(exc)


def _start_watcher(
    app: FastAPI,
    handle: ScenarioHandle,
    run_id: str,
    scenario_id: str,
) -> None:
    task = asyncio.create_task(
        _watch_scenario(app, handle, run_id, scenario_id),
        name=f"le-maillon:api-watcher:{run_id}:{scenario_id}",
    )
    app.state.waiters.add(task)
    app.state.waiter_runs[task] = (run_id, scenario_id)

    def done(waiter: asyncio.Task[Any]) -> None:
        app.state.waiters.discard(waiter)
        app.state.waiter_runs.pop(waiter, None)
        if not waiter.cancelled():
            try:
                waiter.exception()
            except asyncio.CancelledError:
                pass

    task.add_done_callback(done)


async def snapshot_async(app: FastAPI):
    """Snapshot réel avec retry borné des lectures concurrentes."""
    for attempt in range(20):
        try:
            return await app.state.telemetry_collector.snapshot_async()
        except ConcurrentSnapshotError:
            if attempt == 19:
                raise
            await asyncio.sleep(0.005)
    raise RuntimeError("snapshot télémétrie inaccessible")


def _validation_json_safe(value: Any) -> Any:
    """Rend les erreurs Pydantic sérialisables, y compris NaN/Infinity."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else repr(value)
    if isinstance(value, dict):
        return {
            str(key): _validation_json_safe(item)
            for key, item in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [_validation_json_safe(item) for item in value]
    return str(value)


async def _request_validation_error(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content={"detail": _validation_json_safe(exc.errors())},
    )


async def _exception_response(request: Request, exc: Exception) -> JSONResponse:
    # Import tardif pour éviter le cycle app -> routes -> schemas à l'import.
    from le_maillon.api.routes import CONFLICT_ERRORS

    if isinstance(exc, CONFLICT_ERRORS):
        return JSONResponse(status_code=409, content={"detail": str(exc)})
    if isinstance(exc, ValueError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})
    logger.error(
        "erreur interne API sur %s %s",
        request.method,
        request.url.path,
        exc_info=(type(exc), exc, exc.__traceback__),
    )
    return JSONResponse(
        status_code=500,
        content={"detail": "erreur interne inattendue"},
    )


def create_app(
    *,
    var_root: str | Path = "var",
    config: SimulatorConfig | None = None,
    simulator: NetworkSimulator | None = None,
    cors_origins: Iterable[str] | None = None,
) -> FastAPI:
    """Crée une application isolée, sans ouvrir de socket réseau.

    Le lifespan prend possession du cycle de vie du simulateur, y compris
    lorsqu'il est injecté. ``cors_origins=None`` autorise les variantes
    localhost/127.0.0.1 des ports 3000, 8080 et 5173 ainsi que ``null`` ; une
    itérable fournie remplace cette liste par défaut.
    """
    initial_config = (
        config.model_copy(deep=True)
        if config is not None
        else default_simulator_config()
    )
    if simulator is None:
        simulator = NetworkSimulator(var_root=var_root)
    collector = TelemetryCollector(simulator)
    hub = TelemetryHub(collector)
    instrumentation = ApiInstrumentation(collector, hub)
    simulator.set_instrumentation(instrumentation)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        instrumentation.bind_loop()
        try:
            if simulator.run_id is None:
                await simulator.configure(initial_config.model_copy(deep=True))
            await register_scenarios(simulator)
            # Initialise la fenêtre du run avant la première signature ou
            # finalisation, y compris lorsque le backend réel est lent à créer.
            await collector.snapshot_async()
            await hub.start()
            run_id = simulator.run_id
            if run_id is None:  # pragma: no cover - guaranteed by configure
                raise RuntimeError("simulateur non configuré")
            await instrumentation.crypto_backend_changed(
                run_id, simulator.backend
            )
            yield
        finally:
            await instrumentation.aclose()
            await hub.close()
            await simulator.close()
            waiters = tuple(app.state.waiters)
            if waiters:
                await asyncio.gather(*waiters, return_exceptions=True)
            app.state.waiters.clear()
            app.state.waiter_runs.clear()

    app = FastAPI(title="Le Maillon P0", lifespan=lifespan)
    app.add_exception_handler(RequestValidationError, _request_validation_error)
    app.add_exception_handler(Exception, _exception_response)
    app.state.simulator = simulator
    app.state.telemetry_collector = collector
    # Alias de commodité pour les clients de test et les outils de diagnostic.
    app.state.collector = collector
    app.state.telemetry_hub = hub
    app.state.instrumentation = instrumentation
    app.state.config_lock = asyncio.Lock()
    app.state.waiters = set()
    app.state.waiter_runs = {}
    app.state.initial_config = initial_config
    app.state.start_watcher = partial(_start_watcher, app)
    app.state.snapshot_async = partial(snapshot_async, app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(
            _DEFAULT_CORS_ORIGINS if cors_origins is None else cors_origins
        ),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["content-type"],
    )

    from le_maillon.api.routes import router
    from le_maillon.api.websocket import telemetry_websocket

    app.include_router(router)
    app.add_api_websocket_route("/ws/telemetry", telemetry_websocket)
    return app


app = create_app()


__all__ = [
    "ApiInstrumentation",
    "app",
    "create_app",
    "default_simulator_config",
    "snapshot_async",
]
