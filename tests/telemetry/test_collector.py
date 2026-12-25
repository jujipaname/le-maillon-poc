"""Tests TDD Task 17 : collecteur de télémétrie en lecture du run courant."""

from __future__ import annotations

import asyncio
import importlib
import json
import math
import threading
import warnings
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest

from le_maillon.config import (
    EconomyConfig,
    NetworkConfig,
    PruningConfig,
    SimulatorConfig,
)
from le_maillon.crypto.base import BackendUnavailableError
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
from le_maillon.crypto.mldsa import PQCryptoMLDSA65Backend
from le_maillon.domain.models import (
    Block,
    BlockHeader,
    BlockProposal,
)
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.storage.metrics import StorageMetrics
from le_maillon.telemetry.collector import (
    ConcurrentSnapshotError,
    TelemetryCollector,
)
from le_maillon.telemetry.hub import TelemetryHub
from le_maillon.telemetry.models import TelemetryEvent
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import compute_transactions_root

START_MS = 1_700_000_000_000
GIB = 1024**3


class FakeMonotonic:
    def __init__(self, start_ns: int = 0) -> None:
        self.now_ns = start_ns

    def __call__(self) -> int:
        return self.now_ns

    def advance_ns(self, delta_ns: int) -> None:
        self.now_ns += delta_ns


class FakePsutil:
    def __init__(self) -> None:
        self.cpu_calls: list[float | None] = []

    def cpu_percent(self, interval: float | None = None) -> float:
        self.cpu_calls.append(interval)
        return 37.5

    def cpu_count(self, logical: bool = True) -> int:
        return 8

    def virtual_memory(self) -> SimpleNamespace:
        total = 16 * GIB
        available = 6 * GIB
        return SimpleNamespace(
            total=total,
            available=available,
            used=total - available,
        )


def _backend():
    try:
        return PQCryptoMLDSA65Backend()
    except BackendUnavailableError:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return SimulatedMLDSA65Backend(seed=17017)


def _config(backend=None) -> SimulatorConfig:
    backend = backend or _backend()
    return SimulatorConfig(
        economy=EconomyConfig(lock_duration_days=0),
        network=NetworkConfig(),
        node_count=4,
        pruning=PruningConfig(retention_blocks=20, checkpoint_interval=5),
        seed=17,
        crypto_backend=(
            "simulated" if backend.info.mode == "simulated" else "pqcrypto"
        ),
    )


@asynccontextmanager
async def _running_simulator(tmp_path: Path, backend=None):
    backend = backend or _backend()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend,
        clock=SimulatedClock(start_ms=START_MS),
    )
    await simulator.configure(_config(backend))
    try:
        yield simulator, backend
    finally:
        await simulator.close()


def _make_block(height: int) -> Block:
    header = BlockHeader(
        version=1,
        height=height,
        timestamp=1_700_000_000 + height,
        previous_hash=b"\x00" * 32,
        state_root=b"\x03" * 32,
        transactions_root=compute_transactions_root(()),
    )
    return Block(
        proposal=BlockProposal(
            header=header,
            transactions=(),
            treasury_entries=(),
            proof_manifest=None,
        ),
        prepare_votes=(),
        commit_votes=(),
        checkpoint=None,
    )


@pytest.mark.asyncio
async def test_snapshot_exposes_all_contract_fields_and_host_label(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, backend):
        clock = FakeMonotonic()
        psutil_fake = FakePsutil()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=psutil_fake,
        )
        snapshot = collector.snapshot()
        data = snapshot.to_dict()

        assert data["run_id"] == simulator.run_id
        json.dumps(data)

        metrics = data["metrics"]
        for key in (
            "block_height",
            "tps",
            "block_latency_ms",
            "pqc_signing_ms",
            "cpu_pct",
            "ram_mb",
            "fraud_alerts",
        ):
            assert key in metrics
        assert metrics["block_height"] == 0
        assert metrics["tps"] == 0.0
        assert metrics["block_latency_ms"] == 0.0
        assert metrics["pqc_signing_ms"] == 0.0
        assert metrics["cpu_pct"] == 37.5
        assert metrics["ram_mb"] == pytest.approx(10 * 1024.0)
        assert metrics["fraud_alerts"] == 0
        assert psutil_fake.cpu_calls == [None]
        assert data["host"]["host"] == "WSL2"
        assert data["host"]["scope"] == "host_not_per_node"
        assert data["host"]["cpu_pct_source"] == "psutil"
        assert data["host"]["ram_mb_source"] == "psutil"

        economy = data["economy"]
        for key in (
            "multiplier",
            "vault_eurc",
            "burn_eurc",
            "treasury_eurc",
            "monthly_injection_eurc",
            "exit_fee_pct",
            "monthly_reconversion_quota_pct",
            "lock_duration_days",
            "b2b_bonus_pct",
            "local_density_pct",
            "simulation_months",
        ):
            assert key in economy
        assert economy["multiplier"] == 0.0
        assert economy["vault_eurc"] == 0
        assert economy["burn_eurc"] == 0
        assert economy["treasury_eurc"] == 0
        assert economy["monthly_injection_eurc"] == 20_000
        assert economy["exit_fee_pct"] == 3
        assert economy["simulation_months"] == 24

        model = data["economy_model"]
        expected_model = importlib.import_module(
            "le_maillon.domain.economy"
        ).simulate_html_model(simulator.config.economy).to_dict()
        assert model == expected_model
        assert model["multiplier"] != economy["multiplier"]
        assert "rows" in model and len(model["rows"]) == 24

        nodes = data["nodes"]
        assert [node["id"] for node in nodes] == [
            "rpi-01",
            "rpi-02",
            "rpi-03",
            "rpi-04",
        ]
        assert all(
            set(node) == {"id", "role", "status", "fragments_served"}
            for node in nodes
        )
        assert all(node["status"] == "healthy" for node in nodes)
        assert all(node["fragments_served"] == 0 for node in nodes)

        simulator_storage = simulator.metrics_snapshot()["storage"]
        assert data["storage"] == simulator_storage
        assert data["storage"]["active_bytes"] == sum(
            data["storage"]["active_node_bytes"].values()
        )
        assert data["storage"]["archive_bytes"] == (
            simulator_storage["archive"]["disk_bytes"]
        )
        assert data["storage"]["active_node_bytes"] == {
            "rpi-01": simulator_storage["active_node_bytes"]["rpi-01"],
            "rpi-02": simulator_storage["active_node_bytes"]["rpi-02"],
            "rpi-03": simulator_storage["active_node_bytes"]["rpi-03"],
            "rpi-04": simulator_storage["active_node_bytes"]["rpi-04"],
        }

        consensus = data["consensus"]
        assert consensus["committee_size_requested"] == 70
        assert consensus["committee_size_effective"] == 4
        assert consensus["members"] == list(simulator.committee.member_ids)
        assert consensus["quorum"] == 3
        assert consensus["height"] == 0

        crypto = data["crypto"]
        assert crypto["mode"] == backend.info.mode
        assert crypto["name"] == backend.info.name
        assert crypto["backend"] == backend.info.name
        assert crypto["public_key_bytes"] == 1952
        assert crypto["secret_key_bytes"] == 4032
        assert crypto["signature_bytes"] == 3309

        scenario = data["scenario"]
        assert scenario["active_count"] == 0
        assert scenario["active"] == []
        assert scenario["results"] == []
        assert "event" not in data
        assert data["audit"] == {
            "signature_samples_total": 0,
            "signature_samples_window": 0,
            "finalized_samples_total": 0,
            "finalized_samples_window": 0,
            "finalized_samples_pre_start": 0,
            "sources": {
                "block_height": "archive",
                "fraud_alerts": "scenario_results_then_recorded_events",
                "tps": "explicit_monotonic_instrumentation",
                "latencies": "explicit_monotonic_instrumentation",
            },
        }


@pytest.mark.asyncio
async def test_tps_uses_monotone_60s_window_and_last_latency(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )

        assert collector.snapshot().metrics["block_latency_ms"] == 0.0
        assert collector.record_finalized(
            run_id,
            _make_block(1),
            proposition_ns=0,
            commit_ns=0,
            transaction_count=3,
        )
        initial = collector.snapshot()
        # La hauteur vient de l'archive, vide dans ce scénario instrumenté.
        assert initial.metrics["block_height"] == 0
        assert initial.metrics["block_latency_ms"] == pytest.approx(0.0)
        assert initial.metrics["tps"] == 0.0

        clock.advance_ns(30 * 10**9)
        assert collector.record_finalized(
            run_id,
            _make_block(2),
            proposition_ns=30 * 10**9 - 12_000_000,
            commit_ns=30 * 10**9,
            transaction_count=6,
        )
        at_30 = collector.snapshot()
        assert at_30.metrics["block_height"] == 0
        assert at_30.metrics["block_latency_ms"] == pytest.approx(12.0)
        assert at_30.metrics["tps"] == pytest.approx((3 + 6) / 30.0)
        assert at_30.audit["finalized_samples_total"] == 2
        assert at_30.audit["finalized_samples_window"] == 2

        clock.advance_ns(31 * 10**9)
        assert collector.record_finalized(
            run_id,
            _make_block(3),
            proposition_ns=61 * 10**9 - 1_500_000,
            commit_ns=61 * 10**9,
            transaction_count=1,
        )
        at_61 = collector.snapshot()
        assert at_61.metrics["block_height"] == 0
        assert at_61.metrics["block_latency_ms"] == pytest.approx(1.5)
        assert at_61.metrics["tps"] == pytest.approx((6 + 1) / 60.0)
        assert at_61.audit["finalized_samples_total"] == 3
        assert at_61.audit["finalized_samples_window"] == 2


@pytest.mark.asyncio
async def test_tps_caps_window_at_60s_since_collector_start(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        clock.advance_ns(100 * 10**9)
        assert collector.record_finalized(
            run_id,
            _make_block(1),
            proposition_ns=100 * 10**9,
            commit_ns=100 * 10**9,
            transaction_count=10,
        )
        assert collector.snapshot().metrics["tps"] == pytest.approx(10 / 60.0)

        clock.advance_ns(11 * 10**9)
        assert collector.record_finalized(
            run_id,
            _make_block(2),
            proposition_ns=111 * 10**9,
            commit_ns=111 * 10**9,
            transaction_count=5,
        )
        assert collector.snapshot().metrics["tps"] == pytest.approx(15 / 60.0)

        # À 60 s exactement, l'échantillon de 111 s reste inclus.
        clock.advance_ns(60 * 10**9)
        assert collector.snapshot().metrics["tps"] == pytest.approx(5 / 60.0)
        assert collector.snapshot().audit["finalized_samples_window"] == 1

        # À 61 s, il est exclu.
        clock.advance_ns(10**9)
        at_61 = collector.snapshot()
        assert at_61.metrics["tps"] == 0.0
        assert at_61.audit["finalized_samples_window"] == 0


@pytest.mark.asyncio
async def test_signature_average_uses_last_100_samples_and_counters(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        assert collector.snapshot().metrics["pqc_signing_ms"] == 0.0
        assert collector.signature_sample_count == 0

        for value_ms in range(1, 102):
            assert collector.record_signature(
                run_id, value_ms * 1_000_000
            )
        snapshot = collector.snapshot()
        # Les 100 dernières durées sont 2..101 ms, moyenne 51.5 ms.
        assert snapshot.metrics["pqc_signing_ms"] == pytest.approx(51.5)
        assert snapshot.audit["signature_samples_total"] == 101
        assert snapshot.audit["signature_samples_window"] == 100
        assert collector.signature_sample_count == 101

        before = snapshot.metrics["pqc_signing_ms"]
        for invalid in (True, -1, 1.5, "10"):
            with pytest.raises((TypeError, ValueError)):
                collector.record_signature(run_id, invalid)  # type: ignore[arg-type]
        after = collector.snapshot()
        assert after.metrics["pqc_signing_ms"] == before
        assert after.audit["signature_samples_total"] == 101


@pytest.mark.asyncio
async def test_record_validation_rejects_hostile_inputs_without_mutation(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        with pytest.raises((TypeError, ValueError)):
            collector.record_finalized(
                run_id, _make_block(1), 5, 2, transaction_count=1
            )
        with pytest.raises((TypeError, ValueError)):
            collector.record_finalized(
                run_id, _make_block(1), 2, 5, transaction_count=True
            )
        with pytest.raises((TypeError, ValueError)):
            collector.record_finalized(
                run_id, _make_block(1), 2, 5, transaction_count=-1
            )
        with pytest.raises((TypeError, ValueError)):
            collector.record_finalized(
                run_id, object(), 2, 5, transaction_count=1  # type: ignore[arg-type]
            )
        for bad_event in (
            (run_id, "", "BLOCK_FINALIZED", "message"),
            (run_id, "id", "", "message"),
            (run_id, "id", "BLOCK_FINALIZED", 42),
        ):
            with pytest.raises((TypeError, ValueError)):
                collector.record_event(*bad_event)  # type: ignore[arg-type]

        snapshot = collector.snapshot()
        assert snapshot.metrics["block_height"] == 0
        assert snapshot.metrics["pqc_signing_ms"] == 0.0
        assert snapshot.metrics["fraud_alerts"] == 0
        assert snapshot.audit["finalized_samples_total"] == 0
        assert snapshot.audit["signature_samples_total"] == 0


@pytest.mark.asyncio
async def test_events_deduplicate_per_event_id_and_count_fraud(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        event = collector.record_event(
            run_id, "evt-1", "FRAUD_DETECTED", "fragment altéré"
        )
        assert isinstance(event, TelemetryEvent)
        assert event.to_dict() == {
            "event_id": "evt-1",
            "run_id": run_id,
            "type": "FRAUD_DETECTED",
            "message": "fragment altéré",
        }
        assert collector.record_event(
            run_id, "evt-1", "FRAUD_DETECTED", "fragment altéré"
        ) is None
        assert collector.snapshot().metrics["fraud_alerts"] == 1

        snapshot = collector.snapshot(event=event)
        assert snapshot.to_dict()["event"] == event.to_dict()

        collector.record_event(
            run_id, "evt-2", "BLOCK_FINALIZED", "bloc finalisé"
        )
        assert collector.snapshot().metrics["fraud_alerts"] == 1
        assert "event" not in collector.snapshot().to_dict()


@pytest.mark.asyncio
async def test_real_storage_economy_scenario_and_reset_stale_run(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        old_run = simulator.run_id
        old_root = simulator.run_root
        assert old_root is not None

        registry = importlib.import_module("le_maillon.scenarios.registry")
        await registry.register_scenarios(simulator)
        result = await simulator.run_scenario("first_payment")
        assert result.status == "completed", result.error

        snapshot = collector.snapshot()
        data = snapshot.to_dict()
        assert data["scenario"]["active_count"] == 0
        assert len(data["scenario"]["results"]) == 1
        assert data["scenario"]["results"][0]["canonical_name"] == "first_payment"
        assert data["scenario"]["results"][0]["status"] == "completed"
        simulator_storage = simulator.metrics_snapshot()["storage"]
        assert data["storage"] == simulator_storage
        assert data["storage"]["active_bytes"] == sum(
            data["storage"]["active_node_bytes"].values()
        )
        assert data["storage"]["archive_bytes"] == (
            simulator_storage["archive"]["disk_bytes"]
        )
        assert data["storage"]["archive_bytes"] > 0
        assert data["economy"]["multiplier"] > 0.0
        assert data["economy"]["vault_eurc"] == simulator.ledger_for(
            "rpi-01"
        ).snapshot().minted_total
        model = importlib.import_module(
            "le_maillon.domain.economy"
        ).simulate_html_model(simulator.config.economy).to_dict()
        assert data["economy_model"] == model
        assert data["economy_model"]["multiplier"] != data["economy"]["multiplier"]

        collector.record_signature(old_run, 5_000_000)
        collector.record_finalized(
            old_run,
            _make_block(9),
            proposition_ns=0,
            commit_ns=0,
            transaction_count=4,
        )
        old_event = collector.record_event(
            old_run, "same-event", "BLOCK_FINALIZED", "ancien run"
        )
        assert old_event is not None

        await simulator.reset(_config())
        new_run = simulator.run_id
        assert new_run is not None and new_run != old_run
        assert (tmp_path / "current").read_text(encoding="utf-8") == f"{new_run}\n"
        assert old_root.exists()

        fresh = collector.snapshot().to_dict()
        assert fresh["run_id"] == new_run
        assert fresh["metrics"]["block_height"] == 0
        assert fresh["metrics"]["tps"] == 0.0
        assert fresh["metrics"]["block_latency_ms"] == 0.0
        assert fresh["metrics"]["pqc_signing_ms"] == 0.0
        assert fresh["metrics"]["fraud_alerts"] == 0
        assert fresh["economy"]["multiplier"] == 0.0
        assert fresh["scenario"]["results"] == []
        assert fresh["audit"] == {
            "signature_samples_total": 0,
            "signature_samples_window": 0,
            "finalized_samples_total": 0,
            "finalized_samples_window": 0,
            "finalized_samples_pre_start": 0,
            "sources": {
                "block_height": "archive",
                "fraud_alerts": "scenario_results_then_recorded_events",
                "tps": "explicit_monotonic_instrumentation",
                "latencies": "explicit_monotonic_instrumentation",
            },
        }

        assert collector.record_signature(old_run, 9_000_000) is False
        assert collector.record_finalized(
            old_run,
            _make_block(10),
            proposition_ns=0,
            commit_ns=0,
            transaction_count=5,
        ) is False
        assert collector.record_event(
            old_run, "old-after-reset", "FRAUD_DETECTED", "obsolète"
        ) is None
        unchanged = collector.snapshot().to_dict()
        assert unchanged["metrics"]["fraud_alerts"] == 0
        assert unchanged["metrics"]["block_height"] == 0
        assert unchanged["metrics"]["pqc_signing_ms"] == 0.0

        reused = collector.record_event(
            new_run, "same-event", "BLOCK_FINALIZED", "nouveau run"
        )
        assert reused is not None
        assert reused.run_id == new_run

        # Un fichier current divergent rend le snapshot strictement indisponible.
        (tmp_path / "current").write_text(f"{old_run}\n", encoding="utf-8")
        assert collector.current_run_id is None
        assert collector.is_current_run(new_run) is False
        with pytest.raises(RuntimeError):
            collector.snapshot()
        assert collector.record_signature(new_run, 1_000_000) is False
        (tmp_path / "current").write_text(f"{new_run}\n", encoding="utf-8")
        assert collector.current_run_id == new_run

        # Aucun secret dans le snapshot sérialisé.
        rendered = json.dumps(collector.snapshot().to_dict())
        for secret in (
            *simulator.account_keypairs.values(),
            *simulator.validator_keypairs.values(),
        ):
            assert secret.secret_key.hex() not in rendered
            assert repr(secret.secret_key) not in rendered

        assert math.isfinite(collector.snapshot().metrics["cpu_pct"])


@pytest.mark.asyncio
async def test_tps_uses_commit_timestamp_for_backfill_and_pre_start(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        clock.advance_ns(100 * 10**9)

        # Backfill récent dans la fenêtre : commit à 90 s, enregistré à 100 s.
        assert collector.record_finalized(
            run_id,
            _make_block(1),
            proposition_ns=89 * 10**9,
            commit_ns=90 * 10**9,
            transaction_count=6,
        )
        # Backfill ancien postérieur au démarrage mais hors fenêtre des 60 s.
        assert collector.record_finalized(
            run_id,
            _make_block(2),
            proposition_ns=9 * 10**9,
            commit_ns=10 * 10**9,
            transaction_count=4,
        )
        snapshot = collector.snapshot()
        assert snapshot.metrics["tps"] == pytest.approx(6 / 60.0)
        assert snapshot.audit["finalized_samples_total"] == 2
        assert snapshot.audit["finalized_samples_window"] == 1
        assert snapshot.audit["finalized_samples_pre_start"] == 0

        # Le backfill vieillit réellement : à 151 s le commit de 90 s est hors
        # fenêtre, contrairement à un horodatage à l'enregistrement.
        clock.advance_ns(51 * 10**9)
        aged = collector.snapshot()
        assert aged.metrics["tps"] == 0.0
        assert aged.audit["finalized_samples_window"] == 0

        # Un commit antérieur au démarrage est exclu et compté séparément.
        await simulator.reset(_config())
        new_run = simulator.run_id
        assert new_run is not None
        reset_clock = FakeMonotonic(start_ns=200 * 10**9)
        restarted = TelemetryCollector(
            simulator,
            monotonic_ns=reset_clock,
            psutil_module=FakePsutil(),
        )
        reset_clock.advance_ns(10 * 10**9)
        assert restarted.record_finalized(
            new_run,
            _make_block(1),
            proposition_ns=50 * 10**9,
            commit_ns=60 * 10**9,
            transaction_count=3,
        )
        pre_start = restarted.snapshot()
        assert pre_start.metrics["tps"] == 0.0
        assert pre_start.metrics["block_latency_ms"] == 0.0
        assert pre_start.audit["finalized_samples_pre_start"] == 1
        assert pre_start.audit["finalized_samples_window"] == 0


@pytest.mark.asyncio
async def test_future_commit_timestamp_is_rejected_without_mutation(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        clock = FakeMonotonic(start_ns=10 * 10**9)
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        now_ns = clock.now_ns
        with pytest.raises(ValueError):
            collector.record_finalized(
                run_id,
                _make_block(1),
                proposition_ns=now_ns,
                commit_ns=now_ns + 1,
                transaction_count=9,
            )
        snapshot = collector.snapshot()
        assert snapshot.metrics["block_latency_ms"] == 0.0
        assert snapshot.metrics["tps"] == 0.0
        assert snapshot.audit["finalized_samples_total"] == 0
        assert snapshot.audit["finalized_samples_window"] == 0
        assert snapshot.audit["finalized_samples_pre_start"] == 0


@pytest.mark.asyncio
async def test_last_latency_ignores_out_of_order_commits(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        clock.advance_ns(100 * 10**9)
        assert collector.record_finalized(
            run_id,
            _make_block(5),
            proposition_ns=100 * 10**9 - 10_000_000,
            commit_ns=100 * 10**9,
            transaction_count=1,
        )
        assert collector.snapshot().metrics["block_latency_ms"] == pytest.approx(
            10.0
        )
        # Commit plus ancien enregistré après : ne remplace pas la latence.
        assert collector.record_finalized(
            run_id,
            _make_block(4),
            proposition_ns=80 * 10**9,
            commit_ns=90 * 10**9,
            transaction_count=1,
        )
        assert collector.snapshot().metrics["block_latency_ms"] == pytest.approx(
            10.0
        )
        # Même commit mais hauteur plus élevée : tuple (commit, height) gagne.
        assert collector.record_finalized(
            run_id,
            _make_block(6),
            proposition_ns=100 * 10**9 - 2_000_000,
            commit_ns=100 * 10**9,
            transaction_count=1,
        )
        assert collector.snapshot().metrics["block_latency_ms"] == pytest.approx(
            2.0
        )


@pytest.mark.asyncio
async def test_snapshot_async_captures_on_loop_and_collects_in_worker_thread(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        loop_thread = threading.get_ident()
        capture_threads: list[int] = []
        capture_prune_flags: list[bool] = []
        collect_threads: list[int] = []
        original_capture = collector._capture_snapshot_context
        original_collect = collector._collect_snapshot

        def tracked_capture(*, prune: bool = True):
            capture_threads.append(threading.get_ident())
            capture_prune_flags.append(prune)
            return original_capture(prune=prune)

        def tracked_collect(context, event=None):
            collect_threads.append(threading.get_ident())
            return original_collect(context, event)

        collector._capture_snapshot_context = tracked_capture  # type: ignore[method-assign]
        collector._collect_snapshot = tracked_collect  # type: ignore[method-assign]
        snapshot = await collector.snapshot_async()
        assert snapshot.run_id == simulator.run_id
        assert len(capture_threads) >= 2
        assert all(thread == loop_thread for thread in capture_threads)
        assert capture_prune_flags == [True, False]
        assert len(collect_threads) == 1
        assert collect_threads[0] != loop_thread


@pytest.mark.asyncio
async def test_real_scenario_derives_height_and_fraud_without_instrumentation(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        registry = importlib.import_module("le_maillon.scenarios.registry")
        await registry.register_scenarios(simulator)
        payment = await simulator.run_scenario("first_payment")
        assert payment.status == "completed", payment.error
        attack = await simulator.run_scenario("attack_corrupt_node")
        assert attack.status == "completed", attack.error

        blocks = list(simulator.archive_storage.iter_blocks())
        assert blocks
        expected_height = blocks[-1].proposal.header.height
        assert expected_height > 0
        expected_fraud = attack.result["fraud_alerts"]
        assert expected_fraud > 0

        snapshot = collector.snapshot()
        assert snapshot.metrics["block_height"] == expected_height
        assert snapshot.metrics["fraud_alerts"] == expected_fraud
        # TPS/latences restent explicitement non instrumentés : zéro honnête.
        assert snapshot.metrics["tps"] == 0.0
        assert snapshot.metrics["block_latency_ms"] == 0.0
        assert snapshot.audit["finalized_samples_total"] == 0
        assert snapshot.audit["sources"]["block_height"] == "archive"
        assert (
            snapshot.audit["sources"]["fraud_alerts"]
            == "scenario_results_then_recorded_events"
        )

        # Un événement manuel FRAUD_DETECTED ne double pas le résultat réel.
        run_id = simulator.run_id
        assert run_id is not None
        assert collector.record_event(
            run_id, "manual-fraud", "FRAUD_DETECTED", "alerte doublon"
        )
        assert collector.snapshot().metrics["fraud_alerts"] == expected_fraud

        # Sans instrumentation record_finalized, la hauteur suit toujours
        # l'archive réelle.
        assert collector.snapshot().metrics["block_height"] == expected_height


@pytest.mark.asyncio
async def test_fraud_alerts_prioritize_scenario_results_over_manual_events(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )

        async def alerts_and_events(_sim, _config):
            return {
                "fraud_alerts": 5,
                "fraud_events": [{"id": 1}, {"id": 2}],
            }

        async def events_only(_sim, _config):
            return {"fraud_events": [{"id": 3}, {"id": 4}]}

        first = await simulator.run_scenario(
            "alerts_and_events", runner=alerts_and_events
        )
        second = await simulator.run_scenario(
            "events_only", runner=events_only
        )
        assert first.status == "completed", first.error
        assert second.status == "completed", second.error
        assert collector.record_event(
            run_id, "manual-1", "FRAUD_DETECTED", "alerte manuelle"
        )
        snapshot = collector.snapshot()
        # 5 (fraud_alerts prioritaire sur ses 2 fraud_events) + 2 events_only.
        # L'événement manuel n'est pas ajouté en présence de résultats.
        assert snapshot.metrics["fraud_alerts"] == 7


async def _wait_thread_event(event: threading.Event, timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not event.is_set():
        if loop.time() >= deadline:
            raise AssertionError("événement worker non reçu avant le délai")
        await asyncio.sleep(0.005)


def _block_collector_worker(collector: TelemetryCollector):
    started = threading.Event()
    release = threading.Event()
    original = collector._collect_snapshot

    def blocking(context, event=None):
        started.set()
        assert release.wait(timeout=2.0)
        return original(context, event)

    collector._collect_snapshot = blocking  # type: ignore[method-assign]
    return original, started, release


@pytest.mark.asyncio
async def test_pre_start_commit_never_updates_block_latency(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        clock = FakeMonotonic(start_ns=10 * 10**9)
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        assert collector.record_finalized(
            run_id,
            _make_block(1),
            proposition_ns=1 * 10**9,
            commit_ns=5 * 10**9,
            transaction_count=4,
        )
        assert collector.record_finalized(
            run_id,
            _make_block(2),
            proposition_ns=2 * 10**9,
            commit_ns=6 * 10**9,
            transaction_count=4,
        )
        pre_start = collector.snapshot()
        assert pre_start.metrics["block_latency_ms"] == 0.0
        assert pre_start.metrics["tps"] == 0.0
        assert pre_start.audit["finalized_samples_pre_start"] == 2
        assert pre_start.audit["finalized_samples_total"] == 2
        assert pre_start.audit["finalized_samples_window"] == 0

        clock.advance_ns(10 * 10**9)
        assert collector.record_finalized(
            run_id,
            _make_block(3),
            proposition_ns=20_000_000_000 - 1_000_000,
            commit_ns=20_000_000_000,
            transaction_count=6,
        )
        valid = collector.snapshot()
        assert valid.metrics["block_latency_ms"] == pytest.approx(1.0)
        assert valid.metrics["tps"] == pytest.approx(6 / 10.0)
        assert valid.audit["finalized_samples_pre_start"] == 2
        assert valid.audit["finalized_samples_total"] == 3
        assert valid.audit["finalized_samples_window"] == 1


@pytest.mark.asyncio
async def test_rollback_event_restores_dedup_and_never_touches_new_run(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        old_run = simulator.run_id
        assert old_run is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        assert collector.record_event(
            old_run, "evt-1", "FRAUD_DETECTED", "alerte"
        )
        assert collector.snapshot().metrics["fraud_alerts"] == 1
        assert collector.rollback_event(old_run, "evt-1") is True
        assert collector.snapshot().metrics["fraud_alerts"] == 0
        assert collector.rollback_event(old_run, "missing") is False
        retried = collector.record_event(
            old_run, "evt-1", "FRAUD_DETECTED", "alerte"
        )
        assert retried is not None
        assert collector.snapshot().metrics["fraud_alerts"] == 1

        await simulator.reset(_config())
        new_run = simulator.run_id
        assert new_run is not None and new_run != old_run
        fresh = collector.snapshot()
        assert fresh.run_id == new_run
        new_event = collector.record_event(
            new_run, "evt-1", "FRAUD_DETECTED", "nouveau"
        )
        assert new_event is not None
        assert collector.snapshot().metrics["fraud_alerts"] == 1

        # L'ancien état a été purgé : aucun effet sur le nouveau run.
        assert collector.rollback_event(old_run, "evt-1") is False
        assert collector.snapshot().metrics["fraud_alerts"] == 1
        assert collector.record_event(
            new_run, "evt-1", "FRAUD_DETECTED", "doublon"
        ) is None
        assert collector.rollback_event(new_run, "evt-1") is True
        assert collector.snapshot().metrics["fraud_alerts"] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"fraud_alerts": None},
        {"fraud_alerts": True},
        {"fraud_alerts": False},
        {"fraud_alerts": -1},
        {"fraud_events": None},
        {"fraud_events": "not-a-list"},
        {"fraud_alerts": None, "fraud_events": "absent"},
    ],
)
async def test_invalid_scenario_fraud_fields_fall_back_to_manual_events(
    tmp_path: Path, payload: dict[str, object]
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        assert collector.record_event(
            run_id, "manual", "FRAUD_DETECTED", "alerte manuelle"
        )

        async def invalid_result(_sim, _config):
            return dict(payload)

        result = await simulator.run_scenario(
            "invalid_fraud", runner=invalid_result
        )
        assert result.status == "completed", result.error
        assert collector.snapshot().metrics["fraud_alerts"] == 1


@pytest.mark.asyncio
async def test_valid_scenario_fraud_fields_ignore_invalid_and_avoid_double_count(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        assert collector.record_event(
            run_id, "manual", "FRAUD_DETECTED", "alerte manuelle"
        )

        async def alerts_and_events(_sim, _config):
            return {
                "fraud_alerts": 3,
                "fraud_events": [{"id": 1}, {"id": 2}],
            }

        async def invalid_alerts_valid_events(_sim, _config):
            return {"fraud_alerts": False, "fraud_events": ["a", "b", "c"]}

        async def invalid_only(_sim, _config):
            return {"fraud_alerts": None, "fraud_events": "nope"}

        for name, runner in (
            ("alerts_and_events", alerts_and_events),
            ("events_fallback", invalid_alerts_valid_events),
            ("invalid_only", invalid_only),
        ):
            result = await simulator.run_scenario(name, runner=runner)
            assert result.status == "completed", result.error

        assert collector.snapshot().metrics["fraud_alerts"] == 6


@pytest.mark.asyncio
async def test_snapshot_async_rejects_real_scenario_mutation_during_worker(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        original, started, release = _block_collector_worker(collector)
        task = asyncio.create_task(collector.snapshot_async())
        try:
            await _wait_thread_event(started)

            async def late_fraud(_sim, _config):
                return {"fraud_alerts": 4}

            result = await simulator.run_scenario(
                "late_fraud", runner=late_fraud
            )
            assert result.status == "completed", result.error
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(task, 2.0)
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]

        fresh = await collector.snapshot_async()
        assert fresh.run_id == simulator.run_id
        assert fresh.metrics["fraud_alerts"] == 4
        assert any(
            result["requested_name"] == "late_fraud"
            for result in fresh.scenario["results"]
        )


@pytest.mark.asyncio
async def test_snapshot_async_rejects_real_reset_during_worker(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        old_run = simulator.run_id
        assert old_run is not None
        original, started, release = _block_collector_worker(collector)
        task = asyncio.create_task(collector.snapshot_async())
        try:
            await _wait_thread_event(started)
            await simulator.reset(_config())
            new_run = simulator.run_id
            assert new_run is not None and new_run != old_run
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(task, 2.0)
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]

        fresh = await collector.snapshot_async()
        assert fresh.run_id == new_run
        assert fresh.metrics["tps"] == 0.0
        assert fresh.metrics["fraud_alerts"] == 0
        assert fresh.audit["finalized_samples_pre_start"] == 0


@pytest.mark.asyncio
async def test_snapshot_async_rejects_real_archive_mutation_after_fingerprint(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        registry = importlib.import_module("le_maillon.scenarios.registry")
        await registry.register_scenarios(simulator)
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        started = threading.Event()
        release = threading.Event()
        original = StorageMetrics.collect_archive

        def blocking_archive(reader):
            started.set()
            assert release.wait(timeout=2.0)
            return original(reader)

        StorageMetrics.collect_archive = blocking_archive  # type: ignore[method-assign]
        task = asyncio.create_task(collector.snapshot_async())
        try:
            await _wait_thread_event(started)
            # L'archive réelle mute après l'empreinte « avant » du worker.
            result = await simulator.run_scenario("first_payment")
            assert result.status == "completed", result.error
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(task, 2.0)
        finally:
            release.set()
            StorageMetrics.collect_archive = original  # type: ignore[method-assign]
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        fresh = await collector.snapshot_async()
        data = fresh.to_dict()
        assert data["run_id"] == simulator.run_id
        assert data["metrics"]["block_height"] > 0
        assert data["storage"]["archive_bytes"] > 0


@pytest.mark.asyncio
async def test_revision_increments_only_after_effective_mutations(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        clock = FakeMonotonic(start_ns=10 * 10**9)
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        assert collector.record_signature(run_id, 2_000_000)
        state = collector._states[run_id]
        assert state.revision == 1

        event = collector.record_event(
            run_id, "evt-rev", "FRAUD_DETECTED", "alerte"
        )
        assert event is not None
        assert state.revision == 2
        assert collector.record_event(
            run_id, "evt-rev", "FRAUD_DETECTED", "doublon"
        ) is None
        assert state.revision == 2
        assert collector.rollback_event(run_id, "missing") is False
        assert state.revision == 2
        assert collector.rollback_event(run_id, "evt-rev") is True
        assert state.revision == 3

        assert collector.record_finalized(
            run_id,
            _make_block(1),
            proposition_ns=9 * 10**9,
            commit_ns=10 * 10**9,
            transaction_count=3,
        )
        assert state.revision == 4
        with pytest.raises(ValueError):
            collector.record_finalized(
                run_id,
                _make_block(2),
                proposition_ns=10 * 10**9,
                commit_ns=11 * 10**9,
                transaction_count=1,
            )
        assert state.revision == 4
        with pytest.raises(ValueError):
            collector.record_signature(run_id, -1)
        assert state.revision == 4

        snapshot = collector.snapshot()
        assert snapshot.audit["finalized_samples_window"] == 1
        assert state.revision == 4
        clock.advance_ns(61 * 10**9)
        aged = collector.snapshot()
        assert aged.audit["finalized_samples_window"] == 0
        assert aged.audit["finalized_samples_total"] == 1
        assert state.revision == 5
        assert collector.snapshot().audit["finalized_samples_window"] == 0
        assert state.revision == 5


@pytest.mark.asyncio
async def test_snapshot_async_verification_does_not_prune_from_60_to_61(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        assert collector.record_finalized(
            run_id,
            _make_block(1),
            proposition_ns=0,
            commit_ns=0,
            transaction_count=6,
        )
        state = collector._states[run_id]
        assert state.revision == 1
        clock.advance_ns(60 * 10**9)

        original, started, release = _block_collector_worker(collector)
        task = asyncio.create_task(collector.snapshot_async())
        try:
            await _wait_thread_event(started)
            # La capture initiale à 60 s inclut encore l'échantillon.
            assert state.revision == 1
            assert len(state.finalized_samples) == 1
            clock.advance_ns(10**9)
            release.set()
            snapshot = await asyncio.wait_for(task, 2.0)
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        # À 61 s, métriques et audit excluent l'échantillon sans le pruner.
        assert snapshot.metrics["tps"] == 0.0
        assert snapshot.audit["finalized_samples_total"] == 1
        assert snapshot.audit["finalized_samples_window"] == 0
        assert state.revision == 1
        assert len(state.finalized_samples) == 1

        # Le snapshot initial suivant effectue ce pruning une seule fois.
        pruned = await collector.snapshot_async()
        assert pruned.metrics["tps"] == 0.0
        assert pruned.audit["finalized_samples_total"] == 1
        assert pruned.audit["finalized_samples_window"] == 0
        assert state.revision == 2
        assert state.finalized_samples == []
        assert (await collector.snapshot_async()).audit == pruned.audit
        assert state.revision == 2


@pytest.mark.asyncio
async def test_concurrent_snapshot_pruning_rejects_stale_frame_then_retries(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        clock = FakeMonotonic()
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        assert collector.record_finalized(
            run_id,
            _make_block(1),
            proposition_ns=0,
            commit_ns=0,
            transaction_count=6,
        )
        state = collector._states[run_id]
        clock.advance_ns(60 * 10**9)
        hub = TelemetryHub(collector)
        queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=1)
        hub._clients.append(
            SimpleNamespace(queue=queue, sender_task=None, websocket=None)
        )

        original = collector._collect_snapshot
        started = threading.Event()
        release = threading.Event()
        block_first = True

        def block_first_collect(context, event=None):
            nonlocal block_first
            if block_first:
                block_first = False
                started.set()
                assert release.wait(timeout=2.0)
            return original(context, event)

        collector._collect_snapshot = (  # type: ignore[method-assign]
            block_first_collect
        )
        stale_publish = asyncio.create_task(hub.publish())
        try:
            await _wait_thread_event(started)
            clock.advance_ns(10**9)

            # Le second snapshot prune réellement pendant le worker du premier.
            second = await asyncio.wait_for(collector.snapshot_async(), 2.0)
            assert second.audit["finalized_samples_total"] == 1
            assert second.audit["finalized_samples_window"] == 0
            assert state.revision == 2
            assert state.finalized_samples == []

            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(stale_publish, 2.0)
            assert queue.empty()

            collector._collect_snapshot = original  # type: ignore[method-assign]
            assert await hub.publish() == 1
            frame = queue.get_nowait()
            retried = frame["telemetry"]
            assert retried["metrics"]["tps"] == second.metrics["tps"] == 0.0
            assert retried["audit"] == second.audit
            assert retried["audit"]["finalized_samples_total"] == 1
            assert retried["audit"]["finalized_samples_window"] == 0
            assert state.revision == 2
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if not stale_publish.done():
                stale_publish.cancel()
            await asyncio.gather(stale_publish, return_exceptions=True)
            await hub.close()


@pytest.mark.asyncio
async def test_snapshot_async_rejects_record_finalized_during_worker(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        clock = FakeMonotonic(start_ns=10 * 10**9)
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=clock,
            psutil_module=FakePsutil(),
        )
        clock.advance_ns(10 * 10**9)
        original, started, release = _block_collector_worker(collector)
        task = asyncio.create_task(collector.snapshot_async())
        try:
            await _wait_thread_event(started)
            assert collector.record_finalized(
                run_id,
                _make_block(1),
                proposition_ns=20 * 10**9 - 1_000_000,
                commit_ns=20 * 10**9,
                transaction_count=3,
            )
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(task, 2.0)
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        fresh = await collector.snapshot_async()
        assert fresh.audit["finalized_samples_total"] == 1
        assert fresh.audit["finalized_samples_window"] == 1
        assert fresh.metrics["block_latency_ms"] == pytest.approx(1.0)
        assert fresh.metrics["tps"] == pytest.approx(3 / 10.0)


@pytest.mark.asyncio
async def test_snapshot_async_rejects_record_signature_during_worker(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        original, started, release = _block_collector_worker(collector)
        task = asyncio.create_task(collector.snapshot_async())
        try:
            await _wait_thread_event(started)
            assert collector.record_signature(run_id, 4_000_000)
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(task, 2.0)
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        fresh = await collector.snapshot_async()
        assert fresh.audit["signature_samples_total"] == 1
        assert fresh.audit["signature_samples_window"] == 1
        assert fresh.metrics["pqc_signing_ms"] == pytest.approx(4.0)


@pytest.mark.asyncio
async def test_snapshot_async_rejects_record_event_during_worker(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        original, started, release = _block_collector_worker(collector)
        task = asyncio.create_task(collector.snapshot_async())
        try:
            await _wait_thread_event(started)
            event = collector.record_event(
                run_id, "evt-during", "FRAUD_DETECTED", "alerte concurrente"
            )
            assert event is not None
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(task, 2.0)
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        fresh = await collector.snapshot_async()
        assert fresh.metrics["fraud_alerts"] == 1
        assert collector.record_event(
            run_id, "evt-during", "FRAUD_DETECTED", "doublon"
        ) is None
        assert collector.snapshot().metrics["fraud_alerts"] == 1


@pytest.mark.asyncio
async def test_snapshot_async_rejects_rollback_event_during_worker(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        event = collector.record_event(
            run_id, "evt-rb", "FRAUD_DETECTED", "réservé"
        )
        assert event is not None
        assert collector.snapshot().metrics["fraud_alerts"] == 1

        original, started, release = _block_collector_worker(collector)
        task = asyncio.create_task(collector.snapshot_async())
        try:
            await _wait_thread_event(started)
            assert collector.rollback_event(run_id, "evt-rb") is True
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(task, 2.0)
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if not task.done():
                task.cancel()
                try:
                    await task
                except (asyncio.CancelledError, Exception):
                    pass

        fresh = await collector.snapshot_async()
        assert fresh.metrics["fraud_alerts"] == 0

        hub = TelemetryHub(collector)
        queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=1)
        hub._clients.append(
            SimpleNamespace(queue=queue, sender_task=None, websocket=None)
        )
        try:
            retried = await hub.emit_event(
                run_id, "evt-rb", "FRAUD_DETECTED", "réessayé"
            )
            assert retried is not None
            assert queue.qsize() == 1
            frame = queue.get_nowait()
            assert frame["event"]["event_id"] == "evt-rb"
            assert await hub.emit_event(
                run_id, "evt-rb", "FRAUD_DETECTED", "doublon"
            ) is None
            assert queue.empty()
            assert collector.snapshot().metrics["fraud_alerts"] == 1
        finally:
            await hub.close()
