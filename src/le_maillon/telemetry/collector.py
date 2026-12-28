"""Collecteur de télémétrie du run courant, sans Mutation du consensus."""

from __future__ import annotations

import asyncio
import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from le_maillon.config import SimulatorConfig
from le_maillon.domain.economy import (
    actual_economy_snapshot,
    simulate_html_model,
)
from le_maillon.domain.models import Block, LedgerState
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.storage.metrics import StorageMetrics
from le_maillon.telemetry.models import TelemetryEvent, TelemetrySnapshot

TPS_WINDOW_NS = 60 * 1_000_000_000
SIGNATURE_WINDOW = 100
_MIB = 1024 * 1024
_OMIT = object()


class ConcurrentSnapshotError(RuntimeError):
    """Mutation concurrente détectée pendant la collecte d'un snapshot."""


@dataclass
class _FinalizedSample:
    at_ns: int
    transactions: int


@dataclass
class _RunTelemetryState:
    started_ns: int
    revision: int = 0
    last_latency_ms: float = 0.0
    last_latency_key: tuple[int, int] | None = None
    finalized_samples: list[_FinalizedSample] = field(default_factory=list)
    finalized_samples_pre_start: int = 0
    signature_durations_ns: deque[int] = field(
        default_factory=lambda: deque(maxlen=SIGNATURE_WINDOW)
    )
    total_signature_samples: int = 0
    total_finalized_samples: int = 0
    seen_event_ids: set[str] = field(default_factory=set)
    recorded_fraud_event_ids: set[str] = field(default_factory=set)


@dataclass(frozen=True)
class _FileStamp:
    path: str
    exists: bool
    size: int
    mtime_ns: int
    inode: int


@dataclass(frozen=True)
class _NodeCapture:
    node_id: str
    role: str
    status: str
    storage_path: Path


@dataclass(frozen=True)
class _ScenarioCapture:
    snapshot: dict[str, Any]
    fraud_source: bool
    fraud_total: int


@dataclass(frozen=True)
class _TelemetryStateCapture:
    started_ns: int
    revision: int
    last_latency_ms: float
    finalized_samples: tuple[_FinalizedSample, ...]
    finalized_samples_pre_start: int
    signature_durations_ns: tuple[int, ...]
    total_signature_samples: int
    total_finalized_samples: int
    manual_fraud_event_count: int


@dataclass(frozen=True)
class _SnapshotContext:
    run_id: str
    run_root: Path
    var_root: Path
    nodes: tuple[_NodeCapture, ...]
    config: SimulatorConfig
    committee_height: int
    committee_members: tuple[str, ...]
    committee_quorum: int
    committee_requested: int
    committee_effective: int
    backend_mode: str
    backend_name: str
    backend_public_key_bytes: int
    backend_secret_key_bytes: int
    backend_signature_bytes: int
    archive_dir: Path
    scenario: _ScenarioCapture
    ledger_snapshot: LedgerState
    telemetry: _TelemetryStateCapture
    tracked_paths: tuple[Path, ...]
    fingerprints: tuple[_FileStamp, ...]


def _require_int(value: object, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{label} doit être un entier")
    if value < minimum:
        raise ValueError(f"{label} doit être supérieur ou égal à {minimum}")
    return value


def _require_nonempty_str(value: object, label: str) -> str:
    if type(value) is not str:
        raise TypeError(f"{label} doit être une chaîne")
    if not value:
        raise ValueError(f"{label} ne peut pas être vide")
    return value


def _json_safe(value: object, *, depth: int = 0) -> object:
    """Résumé JSON sûr des résultats de scénario, sans objets binaires."""
    if depth > 8:
        return _OMIT
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else _OMIT
    if isinstance(value, (list, tuple)):
        items = []
        for item in value:
            safe = _json_safe(item, depth=depth + 1)
            if safe is not _OMIT:
                items.append(safe)
        return items
    if isinstance(value, dict):
        result: dict[str, object] = {}
        for key, item in value.items():
            if type(key) is not str:
                continue
            safe = _json_safe(item, depth=depth + 1)
            if safe is not _OMIT:
                result[key] = safe
        return result
    # Les dataclasses, bytes et objets métier ne sont pas recopiés dans la
    # trame périodique : ils restent dans le résultat de scénario autoritaire.
    return _OMIT


def _file_stamp(path: Path) -> _FileStamp:
    """Empreinte optimiste, sans garantie contre une réécriture ABA délibérée.

    Un writer peut restaurer taille, mtime_ns et inode après avoir modifié les
    octets. Cette limite est acceptée : aucun hash fort ni verrou fichier.
    """
    try:
        stat = path.stat()
    except FileNotFoundError:
        return _FileStamp(
            path=str(path),
            exists=False,
            size=0,
            mtime_ns=0,
            inode=0,
        )
    return _FileStamp(
        path=str(path),
        exists=True,
        size=stat.st_size,
        mtime_ns=stat.st_mtime_ns,
        inode=stat.st_ino,
    )


def _fingerprints(paths: tuple[Path, ...]) -> tuple[_FileStamp, ...]:
    return tuple(_file_stamp(path) for path in paths)


def _context_version(context: _SnapshotContext) -> tuple[Any, ...]:
    return (
        context.run_id,
        context.run_root,
        context.var_root,
        context.nodes,
        context.config,
        context.committee_height,
        context.committee_members,
        context.committee_quorum,
        context.committee_requested,
        context.committee_effective,
        context.backend_mode,
        context.backend_name,
        context.backend_public_key_bytes,
        context.backend_secret_key_bytes,
        context.backend_signature_bytes,
        context.archive_dir,
        context.scenario,
        context.ledger_snapshot,
        context.telemetry,
    )


class TelemetryCollector:
    """Agrège les mesures du run courant et rejette les runs obsolètes."""

    def __init__(
        self,
        simulator: NetworkSimulator,
        *,
        monotonic_ns: Callable[[], int] = time.monotonic_ns,
        psutil_module: Any | None = None,
    ) -> None:
        if not isinstance(simulator, NetworkSimulator):
            raise TypeError("simulator doit être une instance de NetworkSimulator")
        if not callable(monotonic_ns):
            raise TypeError("monotonic_ns doit être callable")
        self.simulator = simulator
        self._monotonic_ns = monotonic_ns
        self._psutil = psutil_module
        self._collector_started_ns = self._monotonic_ns()
        self._initial_run_id = self.simulator.run_id
        self._states: dict[str, _RunTelemetryState] = {}
        # RLock : les helpers internes (_state_for_current_run) peuvent être
        # appelés depuis les enregistrements et la capture du snapshot.
        self._lock = threading.RLock()

    # --- Lecture du run pointé par var/current -------------------------------

    def _verify_current_run(self) -> str:
        run_id = self.simulator.run_id
        run_root = self.simulator.run_root
        if run_id is None or run_root is None:
            raise RuntimeError("simulateur non configuré")
        current_path = self.simulator.var_root / "current"
        try:
            raw = current_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise RuntimeError("var/current illisible") from exc
        if raw.endswith("\n"):
            raw = raw[:-1]
        if raw != run_id or "\n" in raw:
            raise RuntimeError("var/current ne correspond pas au run courant")
        expected_root = (
            self.simulator.var_root / "runs" / run_id
        ).resolve()
        if run_root.resolve() != expected_root:
            raise RuntimeError("run_root ne correspond pas à var/current")
        return run_id

    @property
    def current_run_id(self) -> str | None:
        try:
            return self._verify_current_run()
        except RuntimeError:
            return None

    def is_current_run(self, run_id: object) -> bool:
        if type(run_id) is not str:
            return False
        try:
            return self._verify_current_run() == run_id
        except RuntimeError:
            return False

    def _state_for_current_run(self) -> tuple[str, _RunTelemetryState]:
        with self._lock:
            run_id = self._verify_current_run()
            for stale_run_id in tuple(self._states):
                if stale_run_id != run_id:
                    del self._states[stale_run_id]
            state = self._states.get(run_id)
            if state is None:
                started_ns = (
                    self._collector_started_ns
                    if run_id == self._initial_run_id
                    else self._monotonic_ns()
                )
                state = _RunTelemetryState(started_ns=started_ns)
                self._states[run_id] = state
            return run_id, state

    # --- Enregistrements publics pour la Task 18 -----------------------------

    def record_finalized(
        self,
        run_id: str,
        block: Block,
        proposition_ns: int,
        commit_ns: int,
        transaction_count: int | None = None,
    ) -> bool:
        """Enregistre un bloc finalisé ; retourne ``False`` si run obsolète.

        L'échantillon TPS est horodaté au ``commit_ns`` réel et non à l'appel.
        Les timestamps sont validés avant toute mutation ; les commits futurs
        sont refusés et les commits antérieurs au démarrage du run sont exclus
        de la fenêtre TPS et de la latence, puis comptés dans l'audit.
        """
        _require_nonempty_str(run_id, "run_id")
        if not isinstance(block, Block):
            raise TypeError("block doit être une instance de Block")
        proposition = _require_int(proposition_ns, "proposition_ns")
        commit = _require_int(commit_ns, "commit_ns")
        if commit < proposition:
            raise ValueError("commit_ns doit être >= proposition_ns")
        if transaction_count is None:
            count = len(block.proposal.transactions)
        else:
            count = _require_int(transaction_count, "transaction_count")
        height = block.proposal.header.height
        if isinstance(height, bool) or not isinstance(height, int) or height < 0:
            raise ValueError("hauteur de bloc invalide")

        with self._lock:
            now_ns = self._monotonic_ns()
            if commit > now_ns:
                raise ValueError("commit_ns ne doit pas être dans le futur")
            if not self.is_current_run(run_id):
                return False
            current_run_id, state = self._state_for_current_run()
            if current_run_id != run_id:
                return False
            if commit < state.started_ns:
                state.finalized_samples_pre_start += 1
                state.total_finalized_samples += 1
                state.revision += 1
                return True
            state.finalized_samples.append(
                _FinalizedSample(at_ns=commit, transactions=count)
            )
            state.total_finalized_samples += 1
            latency_key = (commit, height)
            if (
                state.last_latency_key is None
                or latency_key >= state.last_latency_key
            ):
                state.last_latency_key = latency_key
                state.last_latency_ms = (
                    commit - proposition
                ) / 1_000_000.0
            state.revision += 1
            return True

    def record_signature(self, run_id: str, duration_ns: int) -> bool:
        """Ajoute une durée de signature ; retourne ``False`` si obsolète."""
        _require_nonempty_str(run_id, "run_id")
        duration = _require_int(duration_ns, "duration_ns")
        with self._lock:
            if not self.is_current_run(run_id):
                return False
            current_run_id, state = self._state_for_current_run()
            if current_run_id != run_id:
                return False
            state.signature_durations_ns.append(duration)
            state.total_signature_samples += 1
            state.revision += 1
            return True

    def record_event(
        self,
        run_id: str,
        event_id: str,
        type: str,
        message: str,
    ) -> TelemetryEvent | None:
        """Enregistre un événement unique ; ``None`` si obsolète ou dupliqué."""
        _require_nonempty_str(run_id, "run_id")
        _require_nonempty_str(event_id, "event_id")
        _require_nonempty_str(type, "type")
        if message.__class__ is not str:
            raise TypeError("message doit être une chaîne")
        with self._lock:
            if not self.is_current_run(run_id):
                return None
            current_run_id, state = self._state_for_current_run()
            if current_run_id != run_id:
                return None
            if event_id in state.seen_event_ids:
                return None
            state.seen_event_ids.add(event_id)
            if type == "FRAUD_DETECTED":
                state.recorded_fraud_event_ids.add(event_id)
            state.revision += 1
            return TelemetryEvent(
                event_id=event_id,
                run_id=run_id,
                type=type,
                message=message,
            )

    def rollback_event(self, run_id: str, event_id: str) -> bool:
        """Révoke une réservation d'événement sans créer d'état pour un run.

        Ne touche jamais l'état d'un autre run : après un reset, l'ancien état
        peut avoir été purgé et la méthode retourne alors ``False``.
        """
        _require_nonempty_str(run_id, "run_id")
        _require_nonempty_str(event_id, "event_id")
        with self._lock:
            state = self._states.get(run_id)
            if state is None:
                return False
            existed = (
                event_id in state.seen_event_ids
                or event_id in state.recorded_fraud_event_ids
            )
            if not existed:
                return False
            state.seen_event_ids.discard(event_id)
            state.recorded_fraud_event_ids.discard(event_id)
            state.revision += 1
            return True

    # --- Audit et snapshot ----------------------------------------------------

    @property
    def signature_sample_count(self) -> int:
        try:
            with self._lock:
                _, state = self._state_for_current_run()
                return state.total_signature_samples
        except RuntimeError:
            return 0

    def _load_psutil(self) -> Any:
        if self._psutil is not None:
            return self._psutil
        try:
            import psutil  # type: ignore[import-untyped]
        except ImportError as exc:  # pragma: no cover - dépend de l'environnement
            raise RuntimeError(
                "psutil requis pour la télémétrie ; aucune installation automatique"
            ) from exc
        return psutil

    def _host_metrics(self) -> tuple[dict[str, Any], float, float]:
        psutil = self._load_psutil()
        cpu_pct = float(psutil.cpu_percent(interval=None))
        if not math.isfinite(cpu_pct):
            cpu_pct = 0.0
        memory = psutil.virtual_memory()
        total = int(memory.total)
        available = int(memory.available)
        used = max(0, total - available)
        ram_mb = used / _MIB
        cpu_count = getattr(psutil, "cpu_count", None)
        logical = int(cpu_count(logical=True) or 1) if callable(cpu_count) else 1
        host = {
            "host": "WSL2",
            "scope": "host_not_per_node",
            "cpu_pct_source": "psutil",
            "ram_mb_source": "psutil",
            "cpu_count": logical,
            "ram_total_bytes": total,
            "ram_available_bytes": available,
            "ram_used_bytes": used,
        }
        return host, cpu_pct, ram_mb

    def _metrics(
        self,
        telemetry: _TelemetryStateCapture,
        *,
        cpu_pct: float,
        ram_mb: float,
        block_height: int,
        fraud_alerts: int,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        now_ns = self._monotonic_ns()
        window_start_ns = max(
            telemetry.started_ns, now_ns - TPS_WINDOW_NS
        )
        samples = [
            sample
            for sample in telemetry.finalized_samples
            if window_start_ns <= sample.at_ns <= now_ns
        ]
        transaction_total = sum(sample.transactions for sample in samples)
        elapsed_ns = now_ns - telemetry.started_ns
        if elapsed_ns < 0:
            elapsed_ns = 0
        effective_window_ns = min(TPS_WINDOW_NS, elapsed_ns)
        if transaction_total == 0 or effective_window_ns <= 0:
            tps = 0.0
        else:
            tps = transaction_total / (
                effective_window_ns / 1_000_000_000.0
            )

        durations = telemetry.signature_durations_ns
        if durations:
            pqc_signing_ms = (
                sum(durations) / len(durations)
            ) / 1_000_000.0
        else:
            pqc_signing_ms = 0.0

        metrics = {
            "block_height": block_height,
            "tps": float(tps),
            "block_latency_ms": float(telemetry.last_latency_ms),
            "pqc_signing_ms": float(pqc_signing_ms),
            "cpu_pct": float(cpu_pct),
            "ram_mb": float(ram_mb),
            "fraud_alerts": fraud_alerts,
        }
        audit = {
            "signature_samples_total": telemetry.total_signature_samples,
            "signature_samples_window": len(durations),
            "finalized_samples_total": telemetry.total_finalized_samples,
            "finalized_samples_window": len(samples),
            "finalized_samples_pre_start": (
                telemetry.finalized_samples_pre_start
            ),
            "sources": {
                "block_height": "archive",
                "fraud_alerts": (
                    "scenario_results_then_recorded_events"
                ),
                "tps": "explicit_monotonic_instrumentation",
                "latencies": "explicit_monotonic_instrumentation",
            },
        }
        return metrics, audit

    @staticmethod
    def _scenario_fraud(results: tuple[Any, ...]) -> tuple[bool, int]:
        scenario_total = 0
        scenario_source = False
        for result in results:
            data = result.result
            if not isinstance(data, dict):
                continue
            alerts = data.get("fraud_alerts")
            if (
                "fraud_alerts" in data
                and isinstance(alerts, int)
                and not isinstance(alerts, bool)
                and alerts >= 0
            ):
                scenario_source = True
                scenario_total += alerts
                continue
            events = data.get("fraud_events")
            if "fraud_events" in data and isinstance(events, (list, tuple)):
                scenario_source = True
                scenario_total += len(events)
        return scenario_source, scenario_total

    def _scenario_snapshot_from(
        self,
        active_ids: tuple[str, ...],
        results: tuple[Any, ...],
    ) -> dict[str, Any]:
        active = [
            {"scenario_id": scenario_id, "status": "running"}
            for scenario_id in sorted(active_ids)
        ]
        serialized_results: list[dict[str, Any]] = []
        for result in results:
            safe_result = _json_safe(result.result)
            serialized_results.append(
                {
                    "scenario_id": result.scenario_id,
                    "requested_name": result.requested_name,
                    "canonical_name": result.canonical_name,
                    "status": result.status,
                    "error": result.error,
                    "result": (
                        safe_result if isinstance(safe_result, dict) else {}
                    ),
                }
            )
        return {
            "active_count": len(active),
            "active": active,
            "results": serialized_results,
        }

    def _capture_scenario(self) -> _ScenarioCapture:
        active_tasks = self.simulator.scenario_tasks
        results = tuple(self.simulator.scenario_results)
        snapshot = self._scenario_snapshot_from(
            tuple(sorted(active_tasks)), results
        )
        fraud_source, fraud_total = self._scenario_fraud(results)
        return _ScenarioCapture(
            snapshot=snapshot,
            fraud_source=fraud_source,
            fraud_total=fraud_total,
        )

    def _prune_finalized_samples(self, run_id: str) -> None:
        """Prune sur la boucle et versionne seulement une suppression effective."""
        with self._lock:
            current_run_id, state = self._state_for_current_run()
            if current_run_id != run_id:
                raise ConcurrentSnapshotError(
                    "run courant incohérent pendant la capture"
                )
            now_ns = self._monotonic_ns()
            window_start_ns = max(
                state.started_ns, now_ns - TPS_WINDOW_NS
            )
            retained = [
                sample
                for sample in state.finalized_samples
                if window_start_ns <= sample.at_ns <= now_ns
            ]
            if len(retained) != len(state.finalized_samples):
                state.finalized_samples = retained
                state.revision += 1

    def _capture_telemetry_state(
        self, run_id: str
    ) -> _TelemetryStateCapture:
        with self._lock:
            current_run_id, state = self._state_for_current_run()
            if current_run_id != run_id:
                raise ConcurrentSnapshotError(
                    "run courant incohérent pendant la capture"
                )
            return _TelemetryStateCapture(
                started_ns=state.started_ns,
                revision=state.revision,
                last_latency_ms=float(state.last_latency_ms),
                finalized_samples=tuple(state.finalized_samples),
                finalized_samples_pre_start=(
                    state.finalized_samples_pre_start
                ),
                signature_durations_ns=tuple(
                    state.signature_durations_ns
                ),
                total_signature_samples=state.total_signature_samples,
                total_finalized_samples=state.total_finalized_samples,
                manual_fraud_event_count=len(
                    state.recorded_fraud_event_ids
                ),
            )

    def _capture_snapshot_context(
        self, *, prune: bool = True
    ) -> _SnapshotContext:
        """Capture un contexte immuable, avec pruning initial optionnel.

        La recapture de vérification utilise ``prune=False`` : comparer le
        contexte ne doit jamais muter les échantillons ni leur révision.
        """
        run_id = self._verify_current_run()
        run_root = self.simulator.run_root
        if run_root is None:
            raise RuntimeError("simulateur non configuré")
        var_root = self.simulator.var_root
        config = self.simulator.config.model_copy(deep=True)
        nodes = self.simulator.nodes
        if not nodes:
            raise RuntimeError("simulateur sans nœud")
        node_captures: list[_NodeCapture] = []
        tracked_paths: list[Path] = []
        for node in nodes:
            if node.storage_path is None:
                raise RuntimeError("chemin de stockage actif absent")
            storage_path = Path(node.storage_path)
            node_captures.append(
                _NodeCapture(
                    node_id=node.node_id,
                    role=node.role,
                    status=node.status,
                    storage_path=storage_path,
                )
            )
            tracked_paths.extend(
                (
                    storage_path,
                    Path(f"{storage_path}-wal"),
                    Path(f"{storage_path}-shm"),
                )
            )
        archive = self.simulator.archive_storage
        archive_dir = Path(archive.directory)
        archive_blocks_path = Path(archive.blocks_path)
        archive_index_path = Path(archive.index_path)
        tracked_paths.extend(
            (
                archive_blocks_path,
                archive_index_path,
                Path(f"{archive_index_path}-wal"),
                Path(f"{archive_index_path}-shm"),
            )
        )
        committee = self.simulator.committee
        members = tuple(committee.member_ids)
        backend_info = self.simulator.backend.info
        scenario = self._capture_scenario()
        ledger_snapshot = self.simulator.ledger_for(
            node_captures[0].node_id
        ).snapshot()
        # Seul le pruning initial précède la capture : sa révision est incluse
        # dans le contexte. La vérification ne rejoue jamais cette mutation.
        if prune:
            self._prune_finalized_samples(run_id)
        telemetry = self._capture_telemetry_state(run_id)
        tracked = tuple(tracked_paths)
        return _SnapshotContext(
            run_id=run_id,
            run_root=run_root,
            var_root=var_root,
            nodes=tuple(node_captures),
            config=config,
            committee_height=committee.height,
            committee_members=members,
            committee_quorum=committee.quorum,
            committee_requested=config.network.committee_size,
            committee_effective=len(members),
            backend_mode=backend_info.mode,
            backend_name=backend_info.name,
            backend_public_key_bytes=backend_info.public_key_bytes,
            backend_secret_key_bytes=backend_info.secret_key_bytes,
            backend_signature_bytes=backend_info.signature_bytes,
            archive_dir=archive_dir,
            scenario=scenario,
            ledger_snapshot=ledger_snapshot,
            telemetry=telemetry,
            tracked_paths=tracked,
            fingerprints=_fingerprints(tracked),
        )

    def _collect_snapshot(
        self,
        context: _SnapshotContext,
        event: TelemetryEvent | None = None,
    ) -> tuple[TelemetrySnapshot, tuple[_FileStamp, ...]]:
        """Lectures lourdes dans le worker, uniquement depuis le contexte."""
        before = _fingerprints(context.tracked_paths)
        if before != context.fingerprints:
            raise ConcurrentSnapshotError(
                "fichiers modifiés avant la lecture du snapshot"
            )
        if event is not None and event.run_id != context.run_id:
            event = None

        readers: list[StorageMetrics] = []
        collections: list[tuple[str, dict[str, Any]]] = []
        for node in context.nodes:
            reader = StorageMetrics(node.storage_path, context.archive_dir)
            readers.append(reader)
            collections.append((node.node_id, reader.collect_active()))
        archive = readers[0].collect_archive()

        active_node_bytes = {
            node_id: metrics["disk_bytes"]
            for node_id, metrics in collections
        }
        active_bytes = sum(active_node_bytes.values())
        archive_bytes = archive["disk_bytes"]
        canonical_bytes = (
            sum(
                metrics["canonical_bytes"]
                for _, metrics in collections
            )
            + archive["canonical_bytes"]
        )
        crypto_bytes = (
            sum(
                metrics["crypto_raw_bytes"]
                for _, metrics in collections
            )
            + archive["crypto_raw_bytes"]
        )
        block_count = (
            sum(metrics["block_count"] for _, metrics in collections)
            + archive["block_count"]
        )
        storage = {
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
        }

        nodes = tuple(
            {
                "id": node.node_id,
                "role": node.role,
                "status": node.status,
                "fragments_served": 0,
            }
            for node in context.nodes
        )
        block_height = (
            archive["block_count"] - 1
            if archive["block_count"] > 0
            else 0
        )

        economy_config = context.config.economy
        economy = economy_config.model_dump()
        actual_economy = actual_economy_snapshot(
            context.ledger_snapshot, economy_config
        )
        economy.update(
            {
                "multiplier": actual_economy.multiplier,
                "activity_eurc": actual_economy.activity_eurc,
                "b2b_share_pct": actual_economy.b2b_share_pct,
                "vault_eurc": actual_economy.vault_eurc,
                "burn_eurc": actual_economy.burn_eurc,
                "treasury_eurc": actual_economy.treasury_eurc,
                "b2b_bonus_eurc": actual_economy.b2b_bonus_eurc,
            }
        )
        economy_model = simulate_html_model(economy_config).to_dict()

        consensus = {
            "committee_size_requested": context.committee_requested,
            "committee_size_effective": context.committee_effective,
            "members": list(context.committee_members),
            "quorum": context.committee_quorum,
            "height": context.committee_height,
        }
        crypto = {
            "mode": context.backend_mode,
            "name": context.backend_name,
            "backend": context.backend_name,
            "public_key_bytes": context.backend_public_key_bytes,
            "secret_key_bytes": context.backend_secret_key_bytes,
            "signature_bytes": context.backend_signature_bytes,
        }
        scenario = context.scenario.snapshot
        fraud_alerts = (
            context.scenario.fraud_total
            if context.scenario.fraud_source
            else context.telemetry.manual_fraud_event_count
        )
        host, cpu_pct, ram_mb = self._host_metrics()
        metrics, audit = self._metrics(
            context.telemetry,
            cpu_pct=cpu_pct,
            ram_mb=ram_mb,
            block_height=block_height,
            fraud_alerts=fraud_alerts,
        )

        after = _fingerprints(context.tracked_paths)
        if after != before:
            raise ConcurrentSnapshotError(
                "fichiers modifiés pendant la lecture du snapshot"
            )
        snapshot = TelemetrySnapshot(
            run_id=context.run_id,
            metrics=metrics,
            economy=economy,
            economy_model=economy_model,
            nodes=nodes,
            storage=storage,
            consensus=consensus,
            crypto=crypto,
            scenario=scenario,
            host=host,
            audit=audit,
            event=event,
        )
        return snapshot, after

    def _verify_snapshot_context(
        self,
        context: _SnapshotContext,
        after_stamps: tuple[_FileStamp, ...],
    ) -> None:
        try:
            latest = self._capture_snapshot_context(prune=False)
        except Exception as exc:
            raise ConcurrentSnapshotError(
                "contexte simulateur modifié pendant le snapshot"
            ) from exc
        if _context_version(latest) != _context_version(context):
            raise ConcurrentSnapshotError(
                "contexte simulateur modifié pendant le snapshot"
            )
        if latest.fingerprints != after_stamps:
            raise ConcurrentSnapshotError(
                "fichiers modifiés pendant le snapshot"
            )

    def snapshot(
        self, event: TelemetryEvent | None = None
    ) -> TelemetrySnapshot:
        """Snapshot synchrone : à appeler hors de la boucle asyncio.

        Exige l'absence de mutation concurrente du simulateur, de l'archive
        ou du ledger ; toute incohérence de version lève
        ``ConcurrentSnapshotError``. Dans une boucle événementielle (hub, API),
        utiliser ``snapshot_async`` qui capture le contexte sur la boucle et
        exécute les lectures lourdes dans un thread de travail.
        """
        if event is not None and not isinstance(event, TelemetryEvent):
            raise TypeError("event doit être une instance de TelemetryEvent")
        context = self._capture_snapshot_context()
        snapshot, after_stamps = self._collect_snapshot(context, event)
        self._verify_snapshot_context(context, after_stamps)
        return snapshot

    async def snapshot_async(
        self, event: TelemetryEvent | None = None
    ) -> TelemetrySnapshot:
        """Capture le contexte sur la boucle, collecte dans un worker.

        La collecte lourde (SQLite, fichiers, archive) s'exécute hors de la
        boucle asyncio ; le contexte est recapturé et comparé sur la boucle
        après la collecte. Un appel direct hors du hub n'est pas suivi par
        ``TelemetryHub.close()`` : l'appelant doit l'attendre lui-même.
        """
        if event is not None and not isinstance(event, TelemetryEvent):
            raise TypeError("event doit être une instance de TelemetryEvent")
        context = self._capture_snapshot_context()
        snapshot, after_stamps = await asyncio.to_thread(
            self._collect_snapshot, context, event
        )
        self._verify_snapshot_context(context, after_stamps)
        return snapshot


__all__ = [
    "ConcurrentSnapshotError",
    "SIGNATURE_WINDOW",
    "TPS_WINDOW_NS",
    "TelemetryCollector",
]
