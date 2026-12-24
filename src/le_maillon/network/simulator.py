"""Simulateur local : identités signées, stockage par run et cycle de vie."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import tempfile
import uuid
import warnings
from collections.abc import Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Literal

from le_maillon.config import (
    SimulatorConfig,
    percentage_to_bps,
    validate_run_id,
)
from le_maillon.crypto.base import KeyPair, SignatureBackend
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
from le_maillon.crypto.mldsa import create_backend
from le_maillon.domain.ledger import Ledger, LedgerError
from le_maillon.domain.models import (
    PUBLIC_KEY_BYTES,
    SIGNATURE_BYTES,
    BlockProposal,
    Checkpoint,
    Committee,
    ScenarioResult,
    Transaction,
    TxAcceptance,
    Vote,
)
from le_maillon.network.committee import select_committee
from le_maillon.network.consensus import ConsensusEngine, VoteResult
from le_maillon.network.node import NodeStatus, VirtualNode
from le_maillon.storage.active_node import ActiveNodeStorage
from le_maillon.storage.archive import ArchiveStorage
from le_maillon.storage.metrics import StorageMetrics
from le_maillon.util.clock import Clock, SimulatedClock
from le_maillon.util.ids import compute_tx_id

ScenarioRunner = Callable[
    ["NetworkSimulator", SimulatorConfig],
    Awaitable[ScenarioResult | Mapping[str, Any]],
]

_DEMO_ACCOUNTS: tuple[
    tuple[str, Literal["association", "citizen", "merchant"]], ...
] = (
    ("association-demo", "association"),
    ("citizen-demo", "citizen"),
    ("merchant-demo", "merchant"),
    ("supplier-demo", "merchant"),
)


@dataclass(repr=False)
class _RunState:
    run_id: str
    config: SimulatorConfig
    root: Path
    nodes: tuple[VirtualNode, ...]
    active_storages: dict[str, ActiveNodeStorage]
    archive_storage: ArchiveStorage
    ledgers: dict[str, Ledger]
    backend: SignatureBackend
    validator_keypairs: dict[str, KeyPair]
    account_keypairs: dict[str, KeyPair]
    account_public_keys: dict[str, bytes]
    committee: Committee
    consensuses: dict[str, ConsensusEngine]
    partition: tuple[frozenset[str], ...] | None
    accepting: bool = True
    closed: bool = False


@dataclass(frozen=True)
class RunCleanupWarning:
    """Erreur de fermeture survenue après une bascule déjà commitée."""

    run_id: str
    error: Exception


class ScenarioHandle:
    """Handle awaitable qui enregistre aussi les appelants directs."""

    def __init__(
        self,
        simulator: NetworkSimulator,
        task: asyncio.Task[ScenarioResult],
        run_id: str,
    ) -> None:
        self._simulator = simulator
        self._task = task
        self._run_id = run_id

    async def _wait(self) -> ScenarioResult:
        waiter = asyncio.current_task()
        async with self._simulator._lock:
            tracked = self._simulator._track_scenario_waiter(
                self._run_id, waiter
            )
            if not tracked:
                raise RuntimeError("run de scénario obsolète")
        try:
            return await self._task
        finally:
            async with self._simulator._lock:
                self._simulator._untrack_scenario_waiter(
                    self._run_id, waiter
                )

    def __await__(self):
        return self._wait().__await__()

    def done(self) -> bool:
        return self._task.done()

    def cancelled(self) -> bool:
        return self._task.cancelled()

    def cancel(self) -> bool:
        return self._task.cancel()

    def get_name(self) -> str:
        return self._task.get_name()

    def result(self) -> ScenarioResult:
        return self._task.result()

    def exception(self) -> BaseException | None:
        return self._task.exception()


@dataclass
class _ScenarioRegistration:
    task: asyncio.Task[ScenarioResult]
    run_id: str
    handle: ScenarioHandle


def _result_tx_id(tx: object) -> str:
    if isinstance(tx, Transaction) and type(tx.tx_id) is str:
        return tx.tx_id
    return ""


def _close_run(run: _RunState) -> None:
    first_error: Exception | None = None
    for storage in run.active_storages.values():
        try:
            storage.close()
        except Exception as exc:  # noqa: BLE001 - tous les stockages doivent être fermés
            if first_error is None:
                first_error = exc
    try:
        run.archive_storage.close()
    except Exception as exc:  # noqa: BLE001
        if first_error is None:
            first_error = exc
    run.accepting = False
    run.closed = True
    if first_error is not None:
        raise first_error


class NetworkSimulator:
    """Possède un seul run courant et préserve tous les runs précédents."""

    def __init__(
        self,
        config: SimulatorConfig | None = None,
        var_root: str | Path = "var",
        *,
        clock: Clock | None = None,
        backend: SignatureBackend | None = None,
        scenario_runners: Mapping[str, ScenarioRunner] | None = None,
    ) -> None:
        if config is not None and not isinstance(config, SimulatorConfig):
            raise TypeError("config doit être une instance de SimulatorConfig")
        self.var_root = Path(var_root)
        self.clock = clock if clock is not None else SimulatedClock()
        self._backend = backend
        self._backend_explicit = backend is not None
        self._backend_mode: str | None = None
        self._lock = asyncio.Lock()
        self._transition_lock = asyncio.Lock()
        self._closed = False
        self._run: _RunState | None = None
        self._scenario_tasks: dict[str, _ScenarioRegistration] = {}
        self._scenario_tasks_by_run: dict[str, set[asyncio.Task[Any]]] = {}
        self._scenario_waiters_by_run: dict[str, set[asyncio.Task[Any]]] = {}
        self._scenario_history: dict[str, list[ScenarioResult]] = {}
        self._cleanup_warnings: list[RunCleanupWarning] = []
        self._scenario_runners: dict[str, ScenarioRunner] = dict(
            scenario_runners or {}
        )
        if config is not None:
            self._activate_initial(config)

    # --- Interfaces en lecture du run courant --------------------------------

    @property
    def _current(self) -> _RunState:
        if self._run is None:
            raise RuntimeError("simulateur non configuré")
        return self._run

    @property
    def _current_accepting(self) -> _RunState:
        run = self._current
        if not run.accepting:
            raise RuntimeError("run en transition")
        return run

    @property
    def config(self) -> SimulatorConfig:
        return self._current.config

    @property
    def run_id(self) -> str | None:
        return self._run.run_id if self._run is not None else None

    @property
    def run_root(self) -> Path | None:
        return self._run.root if self._run is not None else None

    @property
    def nodes(self) -> tuple[VirtualNode, ...]:
        return self._run.nodes if self._run is not None else ()

    @staticmethod
    def _validate_node_id(run: _RunState, node_id: str) -> str:
        if type(node_id) is not str or node_id not in run.active_storages:
            raise ValueError(f"node_id inconnu: {node_id!r}")
        return node_id

    def ledger_for(self, node_id: str) -> Ledger:
        run = self._current
        return run.ledgers[self._validate_node_id(run, node_id)]

    def consensus_for(self, node_id: str) -> ConsensusEngine:
        run = self._current
        return run.consensuses[self._validate_node_id(run, node_id)]

    @property
    def backend(self) -> SignatureBackend:
        if self._run is not None:
            return self._run.backend
        if self._backend is not None:
            return self._backend
        raise RuntimeError("simulateur non configuré")

    @property
    def committee(self) -> Committee:
        return self._current.committee

    @property
    def committee_size_requested(self) -> int:
        return self._current.config.network.committee_size

    @property
    def committee_size_effective(self) -> int:
        return len(self._current.committee.member_ids)

    @property
    def active_storages(self) -> Mapping[str, ActiveNodeStorage]:
        if self._run is None:
            return MappingProxyType({})
        return MappingProxyType(dict(self._run.active_storages))

    @property
    def archive_storage(self) -> ArchiveStorage:
        return self._current.archive_storage

    @property
    def validator_keypairs(self) -> Mapping[str, KeyPair]:
        if self._run is None:
            return MappingProxyType({})
        return MappingProxyType(dict(self._run.validator_keypairs))

    @property
    def account_keypairs(self) -> Mapping[str, KeyPair]:
        if self._run is None:
            return MappingProxyType({})
        return MappingProxyType(dict(self._run.account_keypairs))

    @property
    def account_public_keys(self) -> Mapping[str, bytes]:
        if self._run is None:
            return MappingProxyType({})
        return MappingProxyType(dict(self._run.account_public_keys))

    @property
    def scenario_tasks(self) -> Mapping[str, ScenarioHandle]:
        if self._run is None:
            return MappingProxyType({})
        run_id = self._run.run_id
        return MappingProxyType(
            {
                scenario_id: registration.handle
                for scenario_id, registration in self._scenario_tasks.items()
                if registration.run_id == run_id
            }
        )

    @property
    def scenario_results(self) -> tuple[ScenarioResult, ...]:
        if self._run is None:
            return ()
        return tuple(self._scenario_history.get(self._run.run_id, ()))

    @property
    def cleanup_warnings(self) -> tuple[RunCleanupWarning, ...]:
        return tuple(self._cleanup_warnings)

    # --- Construction et bascule atomique ------------------------------------

    def _backend_for(self, config: SimulatorConfig) -> SignatureBackend:
        if self._backend is not None and (
            self._backend_explicit or self._backend_mode == config.crypto_backend
        ):
            return self._backend
        return create_backend(config.crypto_backend)

    @staticmethod
    def _generate_keypair(
        backend: SignatureBackend,
        config: SimulatorConfig,
        run_id: str,
        purpose: str,
        index: int,
    ) -> KeyPair:
        if isinstance(backend, SimulatedMLDSA65Backend):
            digest = hashlib.sha256(
                f"{config.seed}:{run_id}:{purpose}:{index}".encode("utf-8")
            ).digest()
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                key_backend = SimulatedMLDSA65Backend(
                    seed=int.from_bytes(digest, "big")
                )
            return key_backend.generate_keypair()
        return backend.generate_keypair()

    def _build_run(
        self, config: SimulatorConfig, requested_run_id: str | None
    ) -> _RunState:
        if not isinstance(config, SimulatorConfig):
            raise TypeError("config doit être une instance de SimulatorConfig")
        exit_fee_bps = percentage_to_bps(
            config.economy.exit_fee_pct, "exit_fee_pct"
        )
        validate_run_id(config.run_id)
        if requested_run_id is not None:
            validate_run_id(requested_run_id)
        self.var_root.mkdir(parents=True, exist_ok=True)
        runs_root = self.var_root / "runs"
        runs_root.mkdir(parents=True, exist_ok=True)
        resolved_runs_root = runs_root.resolve()

        while True:
            run_id = requested_run_id or uuid.uuid4().hex
            validate_run_id(run_id)
            run_root = runs_root / run_id
            if run_root.resolve().parent != resolved_runs_root:
                raise ValueError("run_id doit confiner le run dans runs_root")
            try:
                run_root.mkdir(exist_ok=False)
                break
            except FileExistsError:
                if requested_run_id is not None:
                    raise
                requested_run_id = None

        active_storages: dict[str, ActiveNodeStorage] = {}
        archive_storage: ArchiveStorage | None = None
        try:
            backend = self._backend_for(config)
            node_ids = tuple(
                f"rpi-{index:02d}" for index in range(1, config.node_count + 1)
            )
            validator_keypairs = {
                node_id: self._generate_keypair(
                    backend, config, run_id, "validator", index
                )
                for index, node_id in enumerate(node_ids)
            }
            account_keypairs = {
                account_id: self._generate_keypair(
                    backend, config, run_id, "account", index
                )
                for index, (account_id, _) in enumerate(_DEMO_ACCOUNTS)
            }
            account_public_keys = {
                account_id: keypair.public_key
                for account_id, keypair in account_keypairs.items()
            }

            merchant_count = min(
                max(config.network.merchant_rpi, 0), config.node_count
            )
            citizen_count = min(
                max(config.network.citizen_rpi, 0),
                config.node_count - merchant_count,
            )
            roles = (
                ["merchant"] * merchant_count
                + ["citizen"] * citizen_count
                + ["merchant"]
                * (config.node_count - merchant_count - citizen_count)
            )
            committee = select_committee(
                node_ids,
                height=0,
                seed=config.seed,
                requested_size=config.network.committee_size,
            )
            active_config = config.model_copy(
                deep=True, update={"run_id": run_id}
            )
            ledgers: dict[str, Ledger] = {}
            for node_id in node_ids:
                ledger = Ledger(
                    self.clock,
                    treasury_id="association-demo",
                    exit_fee_bps=exit_fee_bps,
                    quota_bps=(
                        config.economy.monthly_reconversion_quota_pct * 100
                    ),
                )
                for account_id, role in _DEMO_ACCOUNTS[1:]:
                    ledger.register_account(account_id, role)
                ledgers[node_id] = ledger

            for node_id, role in zip(node_ids, roles, strict=True):
                storage_path = (
                    run_root / "nodes" / node_id / "node.db"
                )
                storage = ActiveNodeStorage(storage_path)
                active_storages[node_id] = storage
            archive_storage = ArchiveStorage(run_root / "archive")
            nodes = tuple(
                VirtualNode(
                    node_id=node_id,
                    role=role,  # type: ignore[arg-type]
                    storage=active_storages[node_id],
                    keypair=validator_keypairs[node_id],
                    storage_path=run_root / "nodes" / node_id / "node.db",
                    status="healthy",
                )
                for node_id, role in zip(node_ids, roles, strict=True)
            )
            member_keys = {
                node_id: keypair.public_key
                for node_id, keypair in validator_keypairs.items()
            }
            consensuses = {
                node_id: ConsensusEngine(
                    committee,
                    backend,
                    active_storages[node_id],
                    member_keys=member_keys,
                    node_ids=node_ids,
                    requested_size=config.network.committee_size,
                )
                for node_id in node_ids
            }
            return _RunState(
                run_id=run_id,
                config=active_config,
                root=run_root,
                nodes=nodes,
                active_storages=active_storages,
                archive_storage=archive_storage,
                ledgers=ledgers,
                backend=backend,
                validator_keypairs=validator_keypairs,
                account_keypairs=account_keypairs,
                account_public_keys=account_public_keys,
                committee=committee,
                consensuses=consensuses,
                partition=None,
            )
        except Exception:
            for storage in active_storages.values():
                try:
                    storage.close()
                except Exception:  # noqa: BLE001 - préserve l'erreur initiale
                    pass
            if archive_storage is not None:
                try:
                    archive_storage.close()
                except Exception:  # noqa: BLE001
                    pass
            raise

    def _fsync_directory(self) -> None:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        try:
            directory_fd = os.open(self.var_root, flags)
        except OSError:
            return
        try:
            try:
                os.fsync(directory_fd)
            except OSError:
                pass
        finally:
            os.close(directory_fd)

    def _write_current_atomic(self, run_id: str) -> None:
        self.var_root.mkdir(parents=True, exist_ok=True)
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=".current-", dir=self.var_root
        )
        temporary_path = Path(temporary_name)
        replaced = False
        try:
            handle = os.fdopen(descriptor, "wb")
            descriptor = -1
            with handle:
                handle.write(f"{run_id}\n".encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_path, self.var_root / "current")
            replaced = True
            self._fsync_directory()
        finally:
            if descriptor >= 0:
                os.close(descriptor)
            if not replaced:
                try:
                    temporary_path.unlink()
                except FileNotFoundError:
                    pass

    def _activate_initial(self, config: SimulatorConfig) -> None:
        if self._closed:
            raise RuntimeError("simulateur fermé")
        if self._run is not None:
            raise RuntimeError("le simulateur est déjà configuré")
        new_run = self._build_run(config, config.run_id)
        try:
            self._write_current_atomic(new_run.run_id)
        except Exception:
            try:
                _close_run(new_run)
            except Exception:  # noqa: BLE001 - préserve l'erreur de bascule
                pass
            raise
        self._run = new_run
        self._backend = new_run.backend
        self._backend_mode = config.crypto_backend
        self._scenario_tasks_by_run.setdefault(new_run.run_id, set())
        self._scenario_waiters_by_run.setdefault(new_run.run_id, set())
        self._scenario_history.setdefault(new_run.run_id, [])

    def _detach_scenarios_locked(self, run_id: str) -> list[_ScenarioRegistration]:
        detached = [
            (scenario_id, registration)
            for scenario_id, registration in self._scenario_tasks.items()
            if registration.run_id == run_id
        ]
        for scenario_id, _ in detached:
            del self._scenario_tasks[scenario_id]
        return [registration for _, registration in detached]

    def _ensure_not_reentrant_locked(self) -> None:
        current = asyncio.current_task()
        if current is None:
            return
        if any(
            current in tasks
            for tasks in self._scenario_tasks_by_run.values()
        ) or any(
            current in waiters
            for waiters in self._scenario_waiters_by_run.values()
        ):
            raise RuntimeError(
                "transition réentrante interdite depuis un scénario "
                "ou un appelant du run"
            )

    def _track_scenario_waiter(
        self, run_id: str, waiter: asyncio.Task[Any] | None
    ) -> bool:
        """Enregistre un awaiter sous ``_lock`` si son run reste courant."""
        run = self._run
        if (
            waiter is None
            or run is None
            or run.run_id != run_id
            or not run.accepting
        ):
            return False
        waiters = self._scenario_waiters_by_run.get(run_id)
        if waiters is None:
            return False
        waiters.add(waiter)
        return True

    def _untrack_scenario_waiter(
        self, run_id: str, waiter: asyncio.Task[Any] | None
    ) -> None:
        if waiter is None:
            return
        run = self._run
        if (
            run is not None
            and run.run_id == run_id
            and not run.accepting
        ):
            # Le cleanup appelant suit la sortie de ``await handle`` : garder
            # son identification jusqu'au détachement terminal de la transition.
            return
        waiters = self._scenario_waiters_by_run.get(run_id)
        if waiters is not None:
            waiters.discard(waiter)

    def _capture_run_work_locked(
        self, run: _RunState
    ) -> tuple[set[asyncio.Task[Any]], set[asyncio.Task[Any]]]:
        scenario_tasks = set(
            self._scenario_tasks_by_run.get(run.run_id, set())
        )
        scenario_tasks.update(
            registration.task
            for registration in self._scenario_tasks.values()
            if registration.run_id == run.run_id
        )
        scenario_waiters = set(
            self._scenario_waiters_by_run.get(run.run_id, set())
        )
        return scenario_tasks, scenario_waiters

    def _detach_run_work_locked(
        self, run: _RunState
    ) -> tuple[set[asyncio.Task[Any]], set[asyncio.Task[Any]]]:
        scenario_tasks, scenario_waiters = self._capture_run_work_locked(run)
        self._detach_scenarios_locked(run.run_id)
        self._scenario_tasks_by_run.pop(run.run_id, None)
        self._scenario_waiters_by_run.pop(run.run_id, None)
        run.accepting = False
        return scenario_tasks, scenario_waiters

    def _restore_accepting_locked(self, run: _RunState) -> None:
        """Annule un retiring provisoire sans détacher de travail actif."""
        run.accepting = True
        for scenario_id, registration in list(self._scenario_tasks.items()):
            if (
                registration.run_id == run.run_id
                and registration.task.done()
            ):
                del self._scenario_tasks[scenario_id]
        waiters = self._scenario_waiters_by_run.get(run.run_id)
        if waiters is not None:
            done_waiters = {waiter for waiter in waiters if waiter.done()}
            waiters.difference_update(done_waiters)

    @staticmethod
    def _cancel_scenarios_locked(tasks: set[asyncio.Task[Any]]) -> None:
        current = asyncio.current_task()
        for task in tasks:
            if task is not current and not task.done():
                task.cancel()

    @staticmethod
    async def _wait_for_scenarios_and_callers(
        scenario_tasks: set[asyncio.Task[Any]],
        scenario_waiters: set[asyncio.Task[Any]],
    ) -> None:
        """Attend la propagation, sans jamais annuler une seconde fois."""
        current = asyncio.current_task()
        scenarios = [task for task in scenario_tasks if task is not current]
        if scenarios:
            await asyncio.gather(*scenarios, return_exceptions=True)
        waiters = [
            task
            for task in scenario_waiters - scenario_tasks
            if task is not current
        ]
        if waiters:
            await asyncio.gather(*waiters, return_exceptions=True)

    async def _reset(self, config: SimulatorConfig, *, fresh: bool) -> None:
        if not isinstance(config, SimulatorConfig):
            raise TypeError("config doit être une instance de SimulatorConfig")
        async with self._lock:
            if self._closed:
                raise RuntimeError("simulateur fermé")
            self._ensure_not_reentrant_locked()
            old_run = self._run
            if old_run is not None:
                # L'API reste sur l'ancien run, mais toutes ses mutations sont
                # refusées pendant la préparation et le cleanup.
                old_run.accepting = False

        try:
            new_run = self._build_run(
                config, None if fresh else config.run_id
            )
        except Exception:
            async with self._lock:
                if old_run is not None and self._run is old_run:
                    self._restore_accepting_locked(old_run)
            raise

        scenario_tasks: set[asyncio.Task[Any]] = set()
        scenario_waiters: set[asyncio.Task[Any]] = set()
        async with self._lock:
            if self._closed:
                try:
                    _close_run(new_run)
                finally:
                    raise RuntimeError("simulateur fermé")
            try:
                self._ensure_not_reentrant_locked()
                self._scenario_tasks_by_run.setdefault(new_run.run_id, set())
                self._scenario_waiters_by_run.setdefault(new_run.run_id, set())
                self._scenario_history.setdefault(new_run.run_id, [])
                # Fenêtre de commit : current nomme déjà le remplaçant alors
                # que self._run et les lectures restent sur l'ancien retiring.
                self._write_current_atomic(new_run.run_id)
            except Exception:
                try:
                    _close_run(new_run)
                except Exception:  # noqa: BLE001 - préserve l'erreur de bascule
                    pass
                self._scenario_tasks_by_run.pop(new_run.run_id, None)
                self._scenario_waiters_by_run.pop(new_run.run_id, None)
                self._scenario_history.pop(new_run.run_id, None)
                if old_run is not None and self._run is old_run:
                    self._restore_accepting_locked(old_run)
                raise

            if old_run is None:
                self._run = new_run
                self._backend = new_run.backend
                self._backend_mode = config.crypto_backend
            else:
                # Conserver tous les registres jusqu'à la fin des appelants.
                scenario_tasks, scenario_waiters = (
                    self._capture_run_work_locked(old_run)
                )
                self._cancel_scenarios_locked(scenario_tasks)

        if old_run is not None:
            await self._wait_for_scenarios_and_callers(
                scenario_tasks, scenario_waiters
            )
            async with self._lock:
                self._detach_run_work_locked(old_run)
                self._run = new_run
                self._backend = new_run.backend
                self._backend_mode = config.crypto_backend
            try:
                _close_run(old_run)
            except Exception as exc:  # noqa: BLE001 - bascule déjà commitée
                self._cleanup_warnings.append(
                    RunCleanupWarning(run_id=old_run.run_id, error=exc)
                )

    async def _preflight_transition(self) -> None:
        """Refuse la réentrance avant toute attente du verrou de transition."""
        async with self._lock:
            self._ensure_not_reentrant_locked()

    async def configure(self, config: SimulatorConfig) -> None:
        """Configure le premier run ; tout appel suivant effectue un reset."""
        await self._preflight_transition()
        async with self._transition_lock:
            async with self._lock:
                self._ensure_not_reentrant_locked()
                if self._closed:
                    raise RuntimeError("simulateur fermé")
                fresh = self._run is not None
            await self._reset(config, fresh=fresh)

    async def reset(self, config: SimulatorConfig) -> None:
        """Alloue toujours un UUID4 neuf, même avec le même objet config."""
        await self._preflight_transition()
        async with self._transition_lock:
            await self._reset(config, fresh=True)

    # --- Soumission signée ----------------------------------------------------

    @staticmethod
    def _rejection(tx: object, reason: str) -> TxAcceptance:
        return TxAcceptance(
            tx_id=_result_tx_id(tx), status="rejected", reason=reason
        )

    def _submit_to_run(
        self,
        run: _RunState,
        node_id: str,
        tx: Transaction,
        block_height: int,
    ) -> TxAcceptance:
        self._validate_node_id(run, node_id)
        if not isinstance(tx, Transaction):
            return self._rejection(tx, "Transaction attendue")
        if type(tx.public_key) is not bytes or len(tx.public_key) != PUBLIC_KEY_BYTES:
            return self._rejection(
                tx, f"public_key doit être bytes({PUBLIC_KEY_BYTES})"
            )
        if type(tx.signature) is not bytes or len(tx.signature) != SIGNATURE_BYTES:
            return self._rejection(
                tx, f"signature doit être bytes({SIGNATURE_BYTES})"
            )
        if type(tx.sender) is not str:
            return self._rejection(tx, "expéditeur invalide")
        expected_public_key = run.account_public_keys.get(tx.sender)
        if expected_public_key is None:
            return self._rejection(tx, "clé publique expéditeur inconnue")
        if not hmac.compare_digest(tx.public_key, expected_public_key):
            return self._rejection(tx, "clé publique étrangère à l'expéditeur")
        try:
            if type(tx.tx_id) is not str or compute_tx_id(tx) != tx.tx_id:
                return self._rejection(tx, "tx_id incohérent")
            payload = tx.canonical_payload()
        except Exception as exc:  # noqa: BLE001 - entrée hostile rejetée proprement
            return self._rejection(tx, f"transaction canonique invalide: {exc}")
        try:
            verified = run.backend.verify(
                tx.public_key, payload, tx.signature
            )
        except Exception as exc:  # noqa: BLE001 - aucun apply sur erreur backend
            return self._rejection(tx, f"vérification signature impossible: {exc}")
        if verified is not True:
            return self._rejection(tx, "signature invalide")
        try:
            run.ledgers[node_id].apply(tx, block_height=block_height)
        except (LedgerError, ValueError, TypeError) as exc:
            return self._rejection(tx, str(exc))
        return TxAcceptance(
            tx_id=tx.tx_id,
            status="accepted",
            block_height=block_height,
        )

    async def submit_transaction(
        self,
        tx: Transaction,
        *,
        node_id: str,
        run_id: str | None = None,
        block_height: int = 0,
    ) -> TxAcceptance:
        async with self._lock:
            run = self._run
            if self._closed:
                return self._rejection(tx, "simulateur fermé")
            if run is None:
                return self._rejection(tx, "simulateur non configuré")
            if run_id is not None and run_id != run.run_id:
                return self._rejection(tx, "run_id obsolète")
            if not run.accepting:
                return self._rejection(tx, "run en transition")
            return self._submit_to_run(run, node_id, tx, block_height)

    # --- Routage explicite des votes et des fautes ---------------------------

    def set_partition(self, groups: Iterable[Iterable[str]]) -> None:
        run = self._current_accepting
        if isinstance(groups, (str, bytes)):
            raise ValueError("groups doit être une collection de groupes")
        try:
            raw_groups = tuple(groups)
        except TypeError as exc:
            raise ValueError("groups doit être itérable") from exc
        if not raw_groups:
            raise ValueError("au moins un groupe de partition est requis")
        expected = set(run.active_storages)
        seen: set[str] = set()
        normalized: list[frozenset[str]] = []
        for group in raw_groups:
            if isinstance(group, (str, bytes)):
                raise ValueError("chaque partition doit être une collection d'IDs")
            try:
                node_ids = tuple(group)
            except TypeError as exc:
                raise ValueError("chaque partition doit être itérable") from exc
            if not node_ids:
                raise ValueError("une partition ne peut pas être vide")
            if any(
                type(node_id) is not str or node_id not in expected
                for node_id in node_ids
            ):
                raise ValueError("node_id inconnu dans la partition")
            if len(set(node_ids)) != len(node_ids) or seen.intersection(node_ids):
                raise ValueError("les partitions doivent être disjointes")
            seen.update(node_ids)
            normalized.append(frozenset(node_ids))
        if seen != expected:
            raise ValueError("les partitions doivent couvrir exactement tous les nœuds")
        run.partition = tuple(normalized)

    def clear_partition(self) -> None:
        self._current_accepting.partition = None

    def set_node_status(self, node_id: str, status: NodeStatus) -> None:
        run = self._current_accepting
        self._validate_node_id(run, node_id)
        if status not in ("healthy", "offline", "compromised"):
            raise ValueError(f"statut de nœud invalide: {status!r}")
        node = next(node for node in run.nodes if node.node_id == node_id)
        node.status = status

    @staticmethod
    def _routing_group(
        group: Iterable[str] | None,
        *,
        node_ids: Iterable[str],
    ) -> frozenset[str]:
        expected = set(node_ids)
        if group is None:
            return frozenset(expected)
        if isinstance(group, (str, bytes)):
            raise ValueError("group doit être une collection d'identifiants")
        try:
            recipients = tuple(group)
        except TypeError as exc:
            raise ValueError("group doit être itérable") from exc
        if not recipients or any(
            type(node_id) is not str or node_id not in expected
            for node_id in recipients
        ):
            raise ValueError("groupe de destinataires invalide")
        if len(set(recipients)) != len(recipients):
            raise ValueError("les destinataires doivent être uniques")
        return frozenset(recipients)

    def broadcast_vote(
        self,
        vote: Vote,
        *,
        sender_node_id: str,
        group: Iterable[str] | None = None,
        proposal: BlockProposal | None = None,
        checkpoint: Checkpoint | None = None,
    ) -> dict[str, VoteResult]:
        run = self._current_accepting
        self._validate_node_id(run, sender_node_id)
        if not isinstance(vote, Vote):
            raise ValueError("Vote attendu")
        if vote.voter_id != sender_node_id:
            raise ValueError("sender_node_id doit correspondre au votant")
        nodes = {node.node_id: node for node in run.nodes}
        sender = nodes[sender_node_id]
        if sender.status == "offline":
            raise RuntimeError("expéditeur offline : vote refusé")
        if sender.status == "compromised":
            return {}

        recipients = self._routing_group(group, node_ids=run.active_storages)
        if run.partition is not None:
            sender_groups = [
                partition
                for partition in run.partition
                if sender_node_id in partition
            ]
            if len(sender_groups) != 1:
                raise RuntimeError("partition de l'expéditeur incohérente")
            if group is None:
                recipients = sender_groups[0]
            elif not recipients.issubset(sender_groups[0]):
                raise ValueError("le groupe demande franchirait la partition")

        results: dict[str, VoteResult] = {}
        for node_id in run.active_storages:
            if node_id not in recipients or nodes[node_id].status != "healthy":
                continue
            results[node_id] = run.consensuses[node_id].submit_vote(
                vote,
                proposal=proposal,
                checkpoint=checkpoint,
            )
        return results

    # --- Registre et historique des scénarios --------------------------------

    async def register_scenario(
        self, name: str, runner: ScenarioRunner
    ) -> None:
        if type(name) is not str or not name:
            raise ValueError("nom de scénario invalide")
        if not callable(runner):
            raise TypeError("runner de scénario invalide")
        async with self._lock:
            if self._closed:
                raise RuntimeError("simulateur fermé")
            run = self._run
            if run is None:
                raise RuntimeError("simulateur non configuré")
            if not run.accepting:
                raise RuntimeError("run en transition")
            self._scenario_runners[name] = runner

    def _start_scenario_locked(
        self,
        name: str,
        config: SimulatorConfig | None,
        run_id: str | None,
        runner: ScenarioRunner | None,
    ) -> _ScenarioRegistration:
        if self._closed:
            raise RuntimeError("simulateur fermé")
        run = self._run
        if run is None:
            raise RuntimeError("simulateur non configuré")
        if run_id is not None and run_id != run.run_id:
            raise ValueError("run_id obsolète")
        if not run.accepting:
            raise RuntimeError("run en transition")
        if type(name) is not str or not name:
            raise ValueError("nom de scénario invalide")
        if config is None:
            scenario_config = run.config
        else:
            if not isinstance(config, SimulatorConfig):
                raise TypeError("config doit être une instance de SimulatorConfig")
            if config.run_id != run.run_id:
                raise ValueError("run_id obsolète")
            scenario_config = config
        selected_runner = runner or self._scenario_runners.get(name)
        if selected_runner is None:
            async def missing_scenario(sim, scenario_config):
                raise ValueError(f"scénario inconnu: {name}")

            selected_runner = missing_scenario
        if not callable(selected_runner):
            raise TypeError("runner de scénario invalide")

        scenario_id = uuid.uuid4().hex
        task = asyncio.create_task(
            self._scenario_entry(
                run.run_id,
                scenario_id,
                name,
                scenario_config,
                selected_runner,
            ),
            name=f"le-maillon:scenario:{run.run_id}:{scenario_id}",
        )
        handle = ScenarioHandle(self, task, run.run_id)
        registration = _ScenarioRegistration(
            task=task, run_id=run.run_id, handle=handle
        )
        self._scenario_tasks[scenario_id] = registration
        self._scenario_tasks_by_run.setdefault(run.run_id, set()).add(task)
        return registration

    async def start_scenario(
        self,
        name: str,
        config: SimulatorConfig | None = None,
        *,
        run_id: str | None = None,
        runner: ScenarioRunner | None = None,
    ) -> ScenarioHandle:
        async with self._lock:
            registration = self._start_scenario_locked(
                name, config, run_id, runner
            )
            return registration.handle

    async def run_scenario(
        self,
        name: str,
        config: SimulatorConfig | None = None,
        *,
        run_id: str | None = None,
        runner: ScenarioRunner | None = None,
    ) -> ScenarioResult:
        async with self._lock:
            registration = self._start_scenario_locked(
                name, config, run_id, runner
            )
        return await registration.handle

    async def _finish_scenario(
        self,
        run_id: str,
        scenario_id: str,
        result: ScenarioResult,
    ) -> None:
        async with self._lock:
            registration = self._scenario_tasks.get(scenario_id)
            run = self._run
            retiring = (
                run is not None
                and run.run_id == run_id
                and not run.accepting
            )
            if (
                not retiring
                and registration is not None
                and registration.task is asyncio.current_task()
            ):
                del self._scenario_tasks[scenario_id]
            self._scenario_history.setdefault(run_id, []).append(result)

    async def _scenario_entry(
        self,
        run_id: str,
        scenario_id: str,
        name: str,
        config: SimulatorConfig,
        runner: ScenarioRunner,
    ) -> ScenarioResult:
        try:
            raw_result = await runner(self, config)
            if isinstance(raw_result, ScenarioResult):
                result = ScenarioResult(
                    scenario_id=scenario_id,
                    requested_name=name,
                    canonical_name=name,
                    status=raw_result.status,
                    result=dict(raw_result.result),
                    error=raw_result.error,
                )
            elif isinstance(raw_result, Mapping):
                result = ScenarioResult(
                    scenario_id=scenario_id,
                    requested_name=name,
                    canonical_name=name,
                    status="completed",
                    result=dict(raw_result),
                )
            else:
                raise TypeError("résultat de scénario invalide")
        except asyncio.CancelledError:
            await self._finish_scenario(
                run_id,
                scenario_id,
                ScenarioResult(
                    scenario_id=scenario_id,
                    requested_name=name,
                    canonical_name=name,
                    status="failed",
                    result={},
                    error="scénario annulé",
                ),
            )
            raise
        except Exception as exc:  # noqa: BLE001 - échec capturé dans le résultat
            result = ScenarioResult(
                scenario_id=scenario_id,
                requested_name=name,
                canonical_name=name,
                status="failed",
                result={},
                error=str(exc),
            )
        await self._finish_scenario(run_id, scenario_id, result)
        return result

    # --- Métriques et fermeture ----------------------------------------------

    def metrics_snapshot(self) -> dict[str, Any]:
        run = self._current
        collections = []
        readers = []
        for node in run.nodes:
            if node.storage_path is None:
                raise RuntimeError("chemin de stockage actif absent")
            reader = StorageMetrics(
                node.storage_path, run.archive_storage.directory
            )
            readers.append(reader)
            collections.append((node.node_id, reader.collect_active()))
        archive = readers[0].collect_archive()
        active_node_bytes = {
            node_id: metrics["disk_bytes"]
            for node_id, metrics in collections
        }
        active_bytes = sum(active_node_bytes.values())
        archive_bytes = archive["disk_bytes"]
        canonical_bytes = sum(
            metrics["canonical_bytes"] for _, metrics in collections
        ) + archive["canonical_bytes"]
        crypto_bytes = sum(
            metrics["crypto_raw_bytes"] for _, metrics in collections
        ) + archive["crypto_raw_bytes"]
        block_count = sum(
            metrics["block_count"] for _, metrics in collections
        ) + archive["block_count"]
        return {
            "run_id": run.run_id,
            "run_root": str(run.root),
            "nodes": [
                {
                    "node_id": node.node_id,
                    "role": node.role,
                    "status": node.status,
                }
                for node in run.nodes
            ],
            "committee_size_requested": self.committee_size_requested,
            "committee_size_effective": self.committee_size_effective,
            "committee_member_ids": run.committee.member_ids,
            "crypto_mode": run.backend.info.mode,
            "active_scenarios": len(self.scenario_tasks),
            "scenario_results": self.scenario_results,
            "storage": {
                "active_bytes": active_bytes,
                "active_node_bytes": active_node_bytes,
                "archive_bytes": archive_bytes,
                "disk_bytes": active_bytes + archive_bytes,
                "canonical_bytes": canonical_bytes,
                "crypto_raw_bytes": crypto_bytes,
                "container_overhead_bytes": (
                    active_bytes + archive_bytes - canonical_bytes
                ),
                "block_count": block_count,
                "archive": archive,
            },
        }

    def snapshot(self) -> dict[str, Any]:
        return self.metrics_snapshot()

    async def close(self) -> None:
        await self._preflight_transition()
        async with self._transition_lock:
            async with self._lock:
                self._ensure_not_reentrant_locked()
                if self._closed:
                    return
                self._closed = True
                run = self._run
                scenario_tasks: set[asyncio.Task[Any]] = set()
                scenario_waiters: set[asyncio.Task[Any]] = set()
                if run is not None:
                    run.accepting = False
                    scenario_tasks, scenario_waiters = (
                        self._capture_run_work_locked(run)
                    )
                    self._cancel_scenarios_locked(scenario_tasks)
            await self._wait_for_scenarios_and_callers(
                scenario_tasks, scenario_waiters
            )
            if run is not None:
                async with self._lock:
                    self._detach_run_work_locked(run)
                _close_run(run)


__all__ = ["NetworkSimulator", "ScenarioHandle", "ScenarioRunner"]
