"""Collecteur de télémétrie du run courant, sans Mutation du consensus."""

from __future__ import annotations

import copy
import math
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
    block_height: int = 0
    last_latency_ms: float = 0.0
    finalized_samples: list[_FinalizedSample] = field(default_factory=list)
    signature_durations_ns: deque[int] = field(
        default_factory=lambda: deque(maxlen=SIGNATURE_WINDOW)
    )
    total_signature_samples: int = 0
    total_finalized_samples: int = 0
    fraud_alerts: int = 0
    seen_event_ids: set[str] = field(default_factory=set)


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
        """Enregistre un bloc finalisé ; retourne ``False`` si run obsolète."""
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

        if not self.is_current_run(run_id):
            return False
        current_run_id, state = self._state_for_current_run()
        if current_run_id != run_id:
            return False
        now_ns = self._monotonic_ns()
        state.block_height = max(state.block_height, height)
        state.last_latency_ms = (commit - proposition) / 1_000_000.0
        state.finalized_samples.append(
            _FinalizedSample(at_ns=now_ns, transactions=count)
        )
        state.total_finalized_samples += 1
        return True

    def record_signature(self, run_id: str, duration_ns: int) -> bool:
        """Ajoute une durée de signature ; retourne ``False`` si obsolète."""
        _require_nonempty_str(run_id, "run_id")
        duration = _require_int(duration_ns, "duration_ns")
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
        if not self.is_current_run(run_id):
            return None
        current_run_id, state = self._state_for_current_run()
        if current_run_id != run_id:
            return None
        if event_id in state.seen_event_ids:
            return None
        state.seen_event_ids.add(event_id)
        if type == "FRAUD_DETECTED":
            state.fraud_alerts += 1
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
            _, state = self._state_for_current_run()
        except RuntimeError:
            return 0
        return state.total_signature_samples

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
        self, state: _RunTelemetryState, *, cpu_pct: float, ram_mb: float
    ) -> tuple[dict[str, Any], dict[str, int]]:
        now_ns = self._monotonic_ns()
        cutoff_ns = now_ns - TPS_WINDOW_NS
        samples = [
            sample
            for sample in state.finalized_samples
            if cutoff_ns <= sample.at_ns <= now_ns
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
            tps = transaction_total / (effective_window_ns / 1_000_000_000.0)

        durations = state.signature_durations_ns
        if durations:
            pqc_signing_ms = (sum(durations) / len(durations)) / 1_000_000.0
        else:
            pqc_signing_ms = 0.0

        metrics = {
            "block_height": state.block_height,
            "tps": float(tps),
            "block_latency_ms": float(state.last_latency_ms),
            "pqc_signing_ms": float(pqc_signing_ms),
            "cpu_pct": float(cpu_pct),
            "ram_mb": float(ram_mb),
            "fraud_alerts": state.fraud_alerts,
        }
        audit = {
            "signature_samples_total": state.total_signature_samples,
            "signature_samples_window": len(durations),
            "finalized_samples_total": state.total_finalized_samples,
            "finalized_samples_window": len(samples),
        }
        return metrics, audit

    def _scenario_snapshot(self) -> dict[str, Any]:
        active_tasks = self.simulator.scenario_tasks
        active = [
            {"scenario_id": scenario_id, "status": "running"}
            for scenario_id in sorted(active_tasks)
        ]
        results: list[dict[str, Any]] = []
        for result in self.simulator.scenario_results:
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
        if event is not None and not isinstance(event, TelemetryEvent):
            raise TypeError("event doit être une instance de TelemetryEvent")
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

        host, cpu_pct, ram_mb = self._host_metrics()
        metrics, audit = self._metrics(
            state, cpu_pct=cpu_pct, ram_mb=ram_mb
        )
        return TelemetrySnapshot(
            run_id=run_id,
            metrics=metrics,
            economy=economy,
            economy_model=economy_model,
            nodes=nodes,
            storage=storage,
            consensus=consensus,
            crypto=crypto,
            scenario=self._scenario_snapshot(),
            host=host,
            audit=audit,
            event=event,
        )


__all__ = [
    "SIGNATURE_WINDOW",
    "TPS_WINDOW_NS",
    "TelemetryCollector",
]
