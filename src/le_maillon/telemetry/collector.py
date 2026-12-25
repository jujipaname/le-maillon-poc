"""Collecteur de télémétrie du run courant, sans Mutation du consensus."""

from __future__ import annotations

import asyncio
import copy
import math
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from le_maillon.domain.economy import (
    actual_economy_snapshot,
    simulate_html_model,
)
from le_maillon.domain.models import Block
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.telemetry.models import TelemetryEvent, TelemetrySnapshot

TPS_WINDOW_NS = 60 * 1_000_000_000
SIGNATURE_WINDOW = 100
_MIB = 1024 * 1024
_OMIT = object()


@dataclass
class _FinalizedSample:
    at_ns: int
    transactions: int


@dataclass
class _RunTelemetryState:
    started_ns: int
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
        # RLock : les helpers internes (_state_for_current_run, _metrics)
        # peuvent être appelés depuis les enregistrements et le snapshot.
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
        de la fenêtre TPS puis comptés dans l'audit.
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
            else:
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
            return TelemetryEvent(
                event_id=event_id,
                run_id=run_id,
                type=type,
                message=message,
            )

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
        state: _RunTelemetryState,
        *,
        cpu_pct: float,
        ram_mb: float,
        block_height: int,
        fraud_alerts: int,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        with self._lock:
            now_ns = self._monotonic_ns()
            window_start_ns = max(
                state.started_ns, now_ns - TPS_WINDOW_NS
            )
            samples = [
                sample
                for sample in state.finalized_samples
                if window_start_ns <= sample.at_ns <= now_ns
            ]
            state.finalized_samples = samples
            transaction_total = sum(sample.transactions for sample in samples)
            elapsed_ns = now_ns - state.started_ns
            if elapsed_ns < 0:
                elapsed_ns = 0
            effective_window_ns = min(TPS_WINDOW_NS, elapsed_ns)
            if transaction_total == 0 or effective_window_ns <= 0:
                tps = 0.0
            else:
                tps = transaction_total / (
                    effective_window_ns / 1_000_000_000.0
                )

            durations = state.signature_durations_ns
            if durations:
                pqc_signing_ms = (
                    sum(durations) / len(durations)
                ) / 1_000_000.0
            else:
                pqc_signing_ms = 0.0

            metrics = {
                "block_height": block_height,
                "tps": float(tps),
                "block_latency_ms": float(state.last_latency_ms),
                "pqc_signing_ms": float(pqc_signing_ms),
                "cpu_pct": float(cpu_pct),
                "ram_mb": float(ram_mb),
                "fraud_alerts": fraud_alerts,
            }
            audit = {
                "signature_samples_total": state.total_signature_samples,
                "signature_samples_window": len(durations),
                "finalized_samples_total": state.total_finalized_samples,
                "finalized_samples_window": len(samples),
                "finalized_samples_pre_start": (
                    state.finalized_samples_pre_start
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

    def _archive_height(self) -> int:
        height = 0
        for block in self.simulator.archive_storage.iter_blocks():
            height = block.proposal.header.height
        return height

    def _fraud_alerts(
        self,
        state: _RunTelemetryState,
        results: tuple[Any, ...],
    ) -> int:
        """Compte les fraudes du run courant sans double comptage.

        Priorité aux résultats de scénario du run courant : si au moins un
        résultat expose ``fraud_alerts`` ou ``fraud_events``, on additionne
        ``fraud_alerts`` quand il est présent, sinon ``len(fraud_events)``.
        Les événements manuels ``FRAUD_DETECTED`` ne sont comptés uniques
        qu'en l'absence de résultat de scénario ; la Task 18 ne doit donc pas
        rejouer les mêmes fraudes en événements manuels.
        """
        scenario_total = 0
        scenario_source = False
        for result in results:
            data = result.result
            if not isinstance(data, dict):
                continue
            has_alerts = "fraud_alerts" in data
            has_events = "fraud_events" in data
            if not has_alerts and not has_events:
                continue
            scenario_source = True
            if has_alerts:
                value = data.get("fraud_alerts")
                if (
                    isinstance(value, int)
                    and not isinstance(value, bool)
                    and value >= 0
                ):
                    scenario_total += value
                    continue
            events = data.get("fraud_events")
            if isinstance(events, (list, tuple)):
                scenario_total += len(events)
        if scenario_source:
            return scenario_total
        with self._lock:
            return len(state.recorded_fraud_event_ids)

    def _scenario_snapshot(
        self, scenario_results: tuple[Any, ...] | None = None
    ) -> dict[str, Any]:
        active_tasks = self.simulator.scenario_tasks
        active = [
            {"scenario_id": scenario_id, "status": "running"}
            for scenario_id in sorted(active_tasks)
        ]
        results: list[dict[str, Any]] = []
        source_results = (
            self.simulator.scenario_results
            if scenario_results is None
            else scenario_results
        )
        for result in source_results:
            safe_result = _json_safe(result.result)
            results.append(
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
            "active_count": len(active_tasks),
            "active": active,
            "results": results,
        }

    def snapshot(
        self, event: TelemetryEvent | None = None
    ) -> TelemetrySnapshot:
        """Snapshot synchrone : à appeler hors de la boucle asyncio.

        Dans une boucle événementielle (hub, API), utiliser ``snapshot_async``
        qui exécute ce snapshot dans un thread de travail.
        """
        if event is not None and not isinstance(event, TelemetryEvent):
            raise TypeError("event doit être une instance de TelemetryEvent")
        with self._lock:
            run_id, state = self._state_for_current_run()
        if event is not None and event.run_id != run_id:
            event = None

        simulator_metrics = self.simulator.metrics_snapshot()
        if simulator_metrics.get("run_id") != run_id:
            raise RuntimeError("métriques du simulateur hors run courant")
        storage = copy.deepcopy(simulator_metrics["storage"])
        nodes = tuple(
            {
                "id": node["node_id"],
                "role": node["role"],
                "status": node["status"],
                "fragments_served": 0,
            }
            for node in simulator_metrics["nodes"]
        )

        config = self.simulator.config
        economy_config = config.economy.model_dump()
        ledger_snapshot = self.simulator.ledger_for(
            self.simulator.nodes[0].node_id
        ).snapshot()
        actual_economy = actual_economy_snapshot(
            ledger_snapshot, config.economy
        )
        economy = dict(economy_config)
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
        economy_model = simulate_html_model(config.economy).to_dict()

        committee = self.simulator.committee
        consensus = {
            "committee_size_requested": simulator_metrics[
                "committee_size_requested"
            ],
            "committee_size_effective": simulator_metrics[
                "committee_size_effective"
            ],
            "members": list(simulator_metrics["committee_member_ids"]),
            "quorum": committee.quorum,
            "height": committee.height,
        }

        backend_info = self.simulator.backend.info
        crypto = {
            "mode": backend_info.mode,
            "name": backend_info.name,
            "backend": backend_info.name,
            "public_key_bytes": backend_info.public_key_bytes,
            "secret_key_bytes": backend_info.secret_key_bytes,
            "signature_bytes": backend_info.signature_bytes,
        }

        scenario_results = self.simulator.scenario_results
        scenario = self._scenario_snapshot(scenario_results)
        block_height = self._archive_height()
        fraud_alerts = self._fraud_alerts(state, scenario_results)
        host, cpu_pct, ram_mb = self._host_metrics()
        with self._lock:
            metrics, audit = self._metrics(
                state,
                cpu_pct=cpu_pct,
                ram_mb=ram_mb,
                block_height=block_height,
                fraud_alerts=fraud_alerts,
            )
        if self.current_run_id != run_id:
            raise RuntimeError("run courant changé pendant le snapshot")
        return TelemetrySnapshot(
            run_id=run_id,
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

    async def snapshot_async(
        self, event: TelemetryEvent | None = None
    ) -> TelemetrySnapshot:
        """Exécute ``snapshot()`` via ``asyncio.to_thread``.

        La collecte lourde (SQLite, fichiers, archive) s'exécute hors de la
        boucle asyncio ; ``snapshot()`` synchrone reste disponible pour les
        appelants déjà hors boucle.
        """
        return await asyncio.to_thread(self.snapshot, event)


__all__ = [
    "SIGNATURE_WINDOW",
    "TPS_WINDOW_NS",
    "TelemetryCollector",
]
