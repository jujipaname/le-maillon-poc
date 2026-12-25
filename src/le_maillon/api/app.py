"""Factory FastAPI et instrumentation locale de la Task 18."""

from __future__ import annotations

import asyncio
import math
import threading
import time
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
from le_maillon.telemetry.hub import TelemetryHub
from le_maillon.telemetry.models import TelemetryEvent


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
        self._emitted: dict[str, list[TelemetryEvent]] = {}
        self._emitted_ids: set[tuple[str, str]] = set()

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

    def finalization_started(self, run_id: str) -> int:
        return time.monotonic_ns()

    def _queue_event_locked(
        self,
        run_id: str,
        event_id: str,
        event_type: str,
        message: str,
        height: int,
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
            if key in self._finalized_heights:
                return
            self._finalized_heights.add(key)
        if proposition_ns is None:
            with self._lock:
                self.errors.append(
                    RuntimeError("horloge de proposition absente pour la finalisation")
                )
            return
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
                self.errors.append(exc)
            return
        if not recorded:
            return

        with self._lock:
            # Le bloc est réel et finalisé ; ces événements dérivés de son
            # contenu sont stables au retry et distincts pour chaque paiement.
            self._queue_event_locked(
                run_id,
                f"{run_id}:{height}:BLOCK_FINALIZED",
                "BLOCK_FINALIZED",
                f"Bloc {height} finalisé",
                height,
            )
            for transaction in block.proposal.transactions:
                self._queue_event_locked(
                    run_id,
                    (
                        f"{run_id}:{height}:PAYMENT_ACCEPTED:"
                        f"{transaction.tx_id}"
                    ),
                    "PAYMENT_ACCEPTED",
                    f"Paiement {transaction.tx_id} accepté au bloc {height}",
                    height,
                )
            if block.checkpoint is not None:
                self._queue_event_locked(
                    run_id,
                    f"{run_id}:{height}:CHECKPOINT_FINALIZED",
                    "CHECKPOINT_FINALIZED",
                    f"Checkpoint finalisé au bloc {height}",
                    height,
                )
            for index, event_type in enumerate(events):
                if not event_type or event_type in {
                    "BLOCK_FINALIZED",
                    "PAYMENT_ACCEPTED",
                    "CHECKPOINT_FINALIZED",
                }:
                    continue
                self._queue_event_locked(
                    run_id,
                    f"{run_id}:{height}:event:{index}:{event_type}",
                    event_type,
                    f"{event_type} au bloc {height}",
                    height,
                )

    def archive_synchronized(
        self, run_id: str, blocks: tuple[Block, ...]
    ) -> None:
        heights = {block.proposal.header.height for block in blocks}
        with self._lock:
            for pending in self._pending.values():
                if pending.event.run_id == run_id and pending.height in heights:
                    pending.ready = True

    def _remember_emitted(self, event: TelemetryEvent) -> None:
        key = (event.run_id, event.event_id)
        if key in self._emitted_ids:
            return
        self._emitted_ids.add(key)
        self._emitted.setdefault(event.run_id, []).append(event)

    async def _emit(
        self,
        run_id: str,
        event_id: str,
        event_type: str,
        message: str,
    ) -> bool:
        key = (run_id, event_id)
        with self._lock:
            if key in self._emitted_ids:
                return True
        event = TelemetryEvent(
            event_id=event_id,
            run_id=run_id,
            type=event_type,
            message=message,
        )
        for attempt in range(12):
            try:
                emitted = await self.hub.emit_event(
                    run_id, event_id, event_type, message
                )
            except ConcurrentSnapshotError:
                if attempt == 11:
                    with self._lock:
                        self.errors.append(
                            RuntimeError(
                                f"snapshot instable pour l'événement {event_id}"
                            )
                        )
                    return False
                await asyncio.sleep(0.002)
                continue
            except Exception as exc:  # noqa: BLE001 - isolation du métier
                with self._lock:
                    self.errors.append(exc)
                return False
            if emitted is not None:
                with self._lock:
                    self._remember_emitted(emitted)
                return True
            # Un run obsolète ou un hub fermé ne doit pas laisser une file
            # applicative bloquée. Un doublon courant est déjà enregistré par
            # le collecteur et ne doit pas être publié une seconde fois.
            if (
                not self.collector.is_current_run(run_id)
                or getattr(self.hub, "_closed", False)
            ):
                return True
            with self._lock:
                self._remember_emitted(event)
            return True
        return False

    async def flush_ready(self, run_id: str) -> None:
        """Publie les événements dont les blocs sont dans l'archive."""
        while True:
            with self._lock:
                candidates = [
                    (key, pending)
                    for key, pending in self._pending.items()
                    if key[0] == run_id and pending.ready
                ]
            if not candidates:
                return
            for key, pending in candidates:
                event = pending.event
                delivered = await self._emit(
                    event.run_id,
                    event.event_id,
                    event.type,
                    event.message,
                )
                with self._lock:
                    if delivered:
                        self._pending.pop(key, None)
                if not delivered:
                    return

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
        await self.flush_ready(run_id)
        data = result.result if isinstance(result.result, dict) else {}

        # Load_test expose les checkpoints et purges dans sa progression réelle.
        progress = data.get("progress")
        if isinstance(progress, (list, tuple)):
            for item in progress:
                if not isinstance(item, dict):
                    continue
                height = item.get("height")
                if isinstance(height, bool) or not isinstance(height, int):
                    continue
                if item.get("checkpoint") is not None:
                    await self._emit(
                        run_id,
                        f"{run_id}:{height}:CHECKPOINT_FINALIZED",
                        "CHECKPOINT_FINALIZED",
                        f"Checkpoint finalisé au bloc {height}",
                    )
                pruning = item.get("pruning")
                if isinstance(pruning, dict):
                    for node_id in sorted(pruning):
                        await self._emit(
                            run_id,
                            (
                                f"{run_id}:{height}:PRUNING_COMPLETED:"
                                f"{node_id}"
                            ),
                            "PRUNING_COMPLETED",
                            f"Pruning terminé sur {node_id} au bloc {height}",
                        )

        events = data.get("events")
        if isinstance(events, (list, tuple)):
            covered_by_finalization = {
                "BLOCK_FINALIZED",
                "PAYMENT_ACCEPTED",
                "CHECKPOINT_FINALIZED",
                "PARTITION_STARTED",
                "PARTITION_HEALED",
                "PRUNING_COMPLETED",
            }
            for index, event_type in enumerate(events):
                if not isinstance(event_type, str) or not event_type:
                    continue
                if event_type in covered_by_finalization:
                    continue
                if event_type == "PQC_VERIFIED":
                    height = self._proof_height(run_id, data)
                    event_id = f"{run_id}:{height}:PQC_VERIFIED"
                    message = f"Preuve PQC vérifiée au bloc {height}"
                else:
                    event_id = (
                        f"{run_id}:{scenario_id}:result:{index}:{event_type}"
                    )
                    message = f"{event_type} dans le scénario {scenario_id}"
                await self._emit(run_id, event_id, event_type, message)

        completed = result.status == "completed"
        suffix = "completed" if completed else "failed"
        event_type = "SCENARIO_COMPLETED" if completed else "SCENARIO_FAILED"
        message = (
            f"Scénario {result.requested_name} {scenario_id} "
            f"{'terminé' if completed else 'en échec'}"
        )
        await self._emit(
            run_id,
            f"{run_id}:{scenario_id}:{suffix}",
            event_type,
            message,
        )

    def emitted_events(self, run_id: str) -> tuple[TelemetryEvent, ...]:
        with self._lock:
            return tuple(self._emitted.get(run_id, ()))


async def _watch_scenario(
    app: FastAPI,
    handle: ScenarioHandle,
    run_id: str,
    scenario_id: str,
) -> None:
    try:
        result = await handle
    except asyncio.CancelledError:
        if handle.cancelled():
            return
        raise
    simulator: NetworkSimulator = app.state.simulator
    run = simulator._run
    if run is None or run.run_id != run_id or not run.accepting:
        return
    await app.state.instrumentation.emit_scenario_result(
        run_id, scenario_id, result
    )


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


def create_app(
    *,
    var_root: str | Path = "var",
    config: SimulatorConfig | None = None,
    simulator: NetworkSimulator | None = None,
) -> FastAPI:
    """Crée une application isolée, sans ouvrir de socket réseau."""
    initial_config = (
        config.model_copy(deep=True)
        if config is not None
        else default_simulator_config()
    )
    owned_simulator = simulator is None
    simulator = simulator or NetworkSimulator(var_root=var_root)
    collector = TelemetryCollector(simulator)
    hub = TelemetryHub(collector)
    instrumentation = ApiInstrumentation(collector, hub)
    simulator.set_instrumentation(instrumentation)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        try:
            if simulator.run_id is None:
                await simulator.configure(initial_config.model_copy(deep=True))
            await register_scenarios(simulator)
            # Initialise la fenêtre du run avant la première signature ou
            # finalisation, y compris lorsque le backend réel est lent à créer.
            await collector.snapshot_async()
            await hub.start()
            yield
        finally:
            await hub.close()
            await simulator.close()
            waiters = tuple(app.state.waiters)
            if waiters:
                await asyncio.gather(*waiters, return_exceptions=True)
            app.state.waiters.clear()
            app.state.waiter_runs.clear()

    app = FastAPI(title="Le Maillon P0", lifespan=lifespan)
    app.add_exception_handler(RequestValidationError, _request_validation_error)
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
    app.state.owned_simulator = owned_simulator
    app.state.start_watcher = partial(_start_watcher, app)
    app.state.snapshot_async = partial(snapshot_async, app)

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[
            "http://localhost:3000",
            "http://127.0.0.1:3000",
            "null",
        ],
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
