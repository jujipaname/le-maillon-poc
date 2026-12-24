"""Tests TDD Task 14 : load_test, alias load_ramp, mesures et pruning."""

from __future__ import annotations

import asyncio
import importlib
import warnings
from contextlib import asynccontextmanager
from pathlib import Path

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
from le_maillon.network.consensus import vote_signing_payload
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.storage.active_node import PrunedBlockError
from le_maillon.storage.metrics import StorageMetrics
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
    compute_transactions_root,
    compute_tx_id,
)

CHECKPOINT_HEIGHTS = (5, 10, 15, 20, 25, 30)
START_MS = 1_700_000_000_000
EXPECTED_NODES = ("rpi-01", "rpi-02", "rpi-03", "rpi-04")


def _load_test_module():
    return importlib.import_module("le_maillon.scenarios.load_test")


def _backend():
    try:
        return PQCryptoMLDSA65Backend()
    except BackendUnavailableError:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return SimulatedMLDSA65Backend(seed=14014)


@asynccontextmanager
async def _running_simulator(
    tmp_path: Path,
    *,
    economy: EconomyConfig | None = None,
    clock_start_ms: int = START_MS,
):
    backend = _backend()
    config = SimulatorConfig(
        economy=economy
        if economy is not None
        else EconomyConfig(lock_duration_days=0),
        network=NetworkConfig(),
        node_count=4,
        pruning=PruningConfig(retention_blocks=20, checkpoint_interval=5),
        seed=17,
        crypto_backend=(
            "simulated" if backend.info.mode == "simulated" else "pqcrypto"
        ),
    )
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend,
        clock=SimulatedClock(start_ms=clock_start_ms),
    )
    await simulator.configure(config)
    try:
        yield simulator, backend
    finally:
        await simulator.close()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("requested_name", "canonical_name"),
    [("load_test", "load_test"), ("load_ramp", "load_test")],
)
async def test_load_scenario_end_to_end_counters_pruning_metrics_and_secrets(
    tmp_path, requested_name, canonical_name
):
    async with _running_simulator(tmp_path) as (simulator, backend):
        registry = importlib.import_module("le_maillon.scenarios.registry")
        runner = await registry.register_scenarios(simulator)
        assert callable(runner)
        assert {
            "first_payment",
            "load_test",
            "load_ramp",
        } <= set(simulator._scenario_runners)
        assert "load-test" not in simulator._scenario_runners
        assert (
            simulator._scenario_runners["load_ramp"]
            is simulator._scenario_runners["load_test"]
        )

        secrets = [
            keypair.secret_key
            for keypair in (
                *simulator.account_keypairs.values(),
                *simulator.validator_keypairs.values(),
            )
        ]
        result = await simulator.run_scenario(requested_name)
        assert result.status == "completed", result.error
        assert result.requested_name == requested_name
        assert result.canonical_name == canonical_name
        summary = result.result

        for key in (
            "parameters",
            "final_height",
            "archive",
            "active",
            "checkpoints",
            "pruning",
            "metrics",
            "host_metrics",
            "progress",
            "crypto_mode",
            "crypto_backend",
            "crypto_public_key_bytes",
            "crypto_secret_key_bytes",
            "crypto_signature_bytes",
        ):
            assert key in summary

        assert summary["final_height"] == 30
        assert summary["parameters"]["block_count"] == 30
        assert summary["parameters"]["tx_per_block"] == 2
        assert 1 <= summary["parameters"]["burst_size"] <= 5
        assert summary["parameters"]["total_transactions"] == 60

        # Backend crypto réel si installé, sinon fallback explicitement étiqueté.
        assert summary["crypto_mode"] == backend.info.mode
        assert summary["crypto_backend"] == backend.info.name
        assert summary["crypto_public_key_bytes"] == 1952
        assert summary["crypto_secret_key_bytes"] == 4032
        assert summary["crypto_signature_bytes"] == 3309
        assert backend.info.public_key_bytes == 1952
        assert backend.info.secret_key_bytes == 4032
        assert backend.info.signature_bytes == 3309

        archive = list(simulator.archive_storage.iter_blocks())
        assert [block.proposal.header.height for block in archive] == list(
            range(31)
        )
        assert len(archive) == 31
        assert archive[0].proposal.header.height == 0
        assert archive[0].proposal.transactions == ()
        assert archive[0].proposal.header.previous_hash == b"\x00" * 32
        assert archive[0].proposal.header.timestamp == START_MS // 1000
        assert (
            archive[0].proposal.header.transactions_root
            == compute_transactions_root(())
        )
        assert [len(block.proposal.transactions) for block in archive[1:]] == [
            2
        ] * 30
        assert sum(
            len(block.proposal.transactions) for block in archive
        ) == 60
        assert [
            block.proposal.header.height
            for block in archive
            if block.checkpoint is not None
        ] == list(CHECKPOINT_HEIGHTS)

        assert summary["archive"]["block_count"] == 31
        assert summary["archive"]["header_count"] == 31
        assert summary["archive"]["transaction_count"] == 60
        assert summary["archive"]["checkpoint_heights"] == list(
            CHECKPOINT_HEIGHTS
        )

        for height, block in enumerate(archive):
            for vote in (*block.prepare_votes, *block.commit_votes):
                assert len(vote.public_key) == 1952
                assert len(vote.signature) == 3309
                assert (
                    vote.public_key
                    == simulator.validator_keypairs[vote.voter_id].public_key
                )
                assert (
                    backend.verify(
                        vote.public_key,
                        vote_signing_payload(vote),
                        vote.signature,
                    )
                    is True
                )
            checkpoint = block.checkpoint
            if height in CHECKPOINT_HEIGHTS:
                assert checkpoint is not None
                assert checkpoint.height == height
                assert checkpoint.block_hash == compute_block_hash(
                    block.proposal
                )
                assert (
                    checkpoint.state_root
                    == block.proposal.header.state_root
                )
                assert len(checkpoint.votes) >= simulator.committee.quorum
                target = compute_checkpoint_target_hash(
                    height,
                    checkpoint.block_hash,
                    checkpoint.state_root,
                )
                for vote in checkpoint.votes:
                    assert vote.height == height
                    assert vote.round == "checkpoint"
                    assert vote.target_hash == target
                    assert len(vote.public_key) == 1952
                    assert len(vote.signature) == 3309
                    assert (
                        backend.verify(
                            vote.public_key,
                            vote_signing_payload(vote),
                            vote.signature,
                        )
                        is True
                    )
            else:
                assert checkpoint is None
            if height == 0:
                continue
            transactions = block.proposal.transactions
            expected_created_at = START_MS + height * 1000
            mint, reconversion = transactions
            expected_transactions = (
                (
                    mint,
                    "mint",
                    "association-demo",
                    "merchant-demo",
                    1000,
                    0,
                    0,
                    f"load_test:{height}:mint",
                ),
                (
                    reconversion,
                    "reconversion",
                    "merchant-demo",
                    "association-demo",
                    100,
                    3,
                    97,
                    f"load_test:{height}:reconversion",
                ),
            )
            for (
                tx,
                tx_type,
                sender,
                recipient,
                amount,
                fee_amount,
                net_amount,
                memo,
            ) in expected_transactions:
                assert tx.type == tx_type
                assert tx.sender == sender
                assert tx.recipient == recipient
                assert tx.amount == amount
                assert tx.nonce == height
                assert tx.fee_amount == fee_amount
                assert tx.net_amount == net_amount
                assert tx.memo == memo
                assert tx.created_at_ms == expected_created_at
                assert tx.lock_duration_ms == 0
                assert compute_tx_id(tx) == tx.tx_id
                assert len(tx.public_key) == 1952
                assert len(tx.signature) == 3309
                assert (
                    tx.public_key
                    == simulator.account_public_keys[tx.sender]
                )
                assert (
                    backend.verify(
                        tx.public_key,
                        tx.canonical_payload(),
                        tx.signature,
                    )
                    is True
                )

        checkpoint_summary = summary["checkpoints"]
        assert len(checkpoint_summary) == 6
        assert [
            item["height"] for item in checkpoint_summary
        ] == list(CHECKPOINT_HEIGHTS)
        assert all(item["votes"] >= simulator.committee.quorum for item in checkpoint_summary)

        final_root = archive[-1].proposal.header.state_root
        expected_ledger_snapshot = None
        for node in simulator.nodes:
            node_id = node.node_id
            storage = simulator.active_storages[node_id]
            headers = list(storage.iter_headers())
            assert [header.height for header in headers] == list(range(31))
            assert headers[0].transactions_root == compute_transactions_root(())
            active_blocks = list(storage.iter_blocks())
            assert [
                block.proposal.header.height for block in active_blocks
            ] == list(range(11, 31))
            assert len(active_blocks) == 20
            assert active_blocks == archive[11:]
            assert sum(
                len(block.proposal.transactions) for block in active_blocks
            ) == 40
            stored_checkpoints = list(storage.iter_checkpoints())
            assert [
                checkpoint.height for checkpoint in stored_checkpoints
            ] == list(CHECKPOINT_HEIGHTS)
            for checkpoint in stored_checkpoints:
                block = archive[checkpoint.height]
                assert block.checkpoint == checkpoint
                assert storage.read_checkpoint(checkpoint.height) == checkpoint
                assert storage.read_header(checkpoint.height).height == (
                    checkpoint.height
                )

            for purged_height in range(0, 11):
                with pytest.raises(PrunedBlockError):
                    storage.read_block(purged_height)

            conn = storage._require_conn()
            assert conn.execute(
                "SELECT COUNT(*) FROM headers"
            ).fetchone()[0] == 31
            assert [
                row[0]
                for row in conn.execute(
                    "SELECT height FROM headers ORDER BY height"
                )
            ] == list(range(31))
            assert conn.execute(
                "SELECT COUNT(*) FROM transactions"
            ).fetchone()[0] == 40
            assert conn.execute(
                "SELECT COUNT(*) FROM transactions "
                "WHERE block_height BETWEEN 11 AND 30"
            ).fetchone()[0] == 40
            assert conn.execute(
                "SELECT COUNT(*) FROM transactions WHERE block_height <= 10"
            ).fetchone()[0] == 0
            assert conn.execute(
                "SELECT COUNT(*) FROM checkpoints"
            ).fetchone()[0] == 6
            assert [
                row[0]
                for row in conn.execute(
                    "SELECT height FROM checkpoints ORDER BY height"
                )
            ] == list(CHECKPOINT_HEIGHTS)
            assert conn.execute(
                "SELECT COUNT(*) FROM votes WHERE round IN ('prepare', 'commit') "
                "AND block_height <= 10"
            ).fetchone()[0] == 0
            checkpoint_vote_rows = conn.execute(
                "SELECT block_height, COUNT(*) FROM votes "
                "WHERE round = 'checkpoint' GROUP BY block_height "
                "ORDER BY block_height"
            ).fetchall()
            assert [row[0] for row in checkpoint_vote_rows] == list(
                CHECKPOINT_HEIGHTS
            )
            assert sum(row[1] for row in checkpoint_vote_rows) == sum(
                len(checkpoint.votes) for checkpoint in stored_checkpoints
            )
            for height, count in checkpoint_vote_rows:
                assert count >= simulator.committee.quorum

            prune_rows = conn.execute(
                "SELECT checkpoint_height, purged_through_height, "
                "removed_transactions, removed_votes, removed_bytes, "
                "disk_bytes_before, disk_bytes_after FROM prune_log "
                "ORDER BY id"
            ).fetchall()
            assert [row[0] for row in prune_rows] == [20, 25, 30]
            assert [
                row[1] for row in prune_rows
            ] == [0, 5, 10]
            assert sum(row[2] for row in prune_rows) == 20
            assert sum(row[3] for row in prune_rows) > 0
            assert sum(row[4] for row in prune_rows) > 0
            assert all(
                row[4] > 0
                and row[5] > 0
                and row[6] <= row[5]
                for row in prune_rows
            )

            result_pruning = summary["pruning"][node_id]
            events = result_pruning["events"]
            assert len(events) == 6
            assert [
                event["checkpoint_height"] for event in events
            ] == list(CHECKPOINT_HEIGHTS)
            assert [event["removed_transactions"] for event in events] == [
                0,
                0,
                0,
                0,
                10,
                10,
            ]
            assert result_pruning["removed_transactions"] == 20
            assert result_pruning["removed_bytes"] == sum(
                row[4] for row in prune_rows
            )
            assert result_pruning["removed_bytes"] > 0
            assert events[-1]["removed_bytes"] > 0
            assert events[-1]["disk_bytes_before"] > 0
            assert events[-1]["disk_bytes_after"] <= events[-1][
                "disk_bytes_before"
            ]
            assert events[-1]["prune_log_id"] is not None
            assert events[-1]["disk_bytes_after"] == storage.disk_bytes()

            active_summary = summary["active"][node_id]
            assert active_summary["block_count"] == 20
            assert active_summary["header_count"] == 31
            assert active_summary["transaction_count"] == 40
            assert active_summary["purged_transaction_count"] == 20
            assert active_summary["checkpoint_count"] == 6
            assert active_summary["active_heights"] == list(range(11, 31))

            ledger = simulator.ledger_for(node_id)
            snapshot = ledger.snapshot()
            assert snapshot.minted_total == 30_000
            assert snapshot.burned_total == 3_000
            assert ledger.balance("association-demo") == 0
            assert ledger.balance("merchant-demo") == 27_000
            assert ledger.balance("citizen-demo") == 0
            assert ledger.balance("supplier-demo") == 0
            assert dict(snapshot.nonces) == {
                "association-demo": 30,
                "citizen-demo": 0,
                "merchant-demo": 30,
                "supplier-demo": 0,
            }
            assert ledger.state_root() == final_root
            if expected_ledger_snapshot is None:
                expected_ledger_snapshot = snapshot
            else:
                assert snapshot == expected_ledger_snapshot

            engine = simulator.consensus_for(node_id)
            for height, block in enumerate(archive):
                block_hash = compute_block_hash(block.proposal)
                prepare = engine.state(height, "prepare", block_hash)
                commit = engine.state(height, "commit", block_hash)
                assert prepare.prepared is True
                assert prepare.valid_votes == 4
                assert prepare.valid_votes >= prepare.quorum
                assert commit.finalized is True
                assert commit.valid_votes == 4
                assert commit.valid_votes >= commit.quorum
                if block.checkpoint is not None:
                    checkpoint_target = compute_checkpoint_target_hash(
                        height,
                        block_hash,
                        block.proposal.header.state_root,
                    )
                    checkpoint_state = engine.state(
                        height, "checkpoint", checkpoint_target
                    )
                    assert checkpoint_state.finalized is True
                    assert (
                        checkpoint_state.valid_votes
                        >= checkpoint_state.quorum
                    )
            # Chaque finalisation consomme les événements du tour précédent ;
            # la purge finale émet bien son événement consensus.
            assert engine.drain_events() == ["PRUNING_COMPLETED"]

        assert summary["metrics"]["duration_ns"] > 0
        assert summary["metrics"]["duration_s"] > 0
        assert summary["metrics"]["tps"] > 0
        assert summary["metrics"]["average_latency_ns"] > 0
        assert summary["metrics"]["average_latency_ms"] > 0
        latencies = summary["metrics"]["finalization_latencies_ns"]
        assert len(latencies) == 31
        assert all(
            isinstance(value, int) and value >= 0 for value in latencies
        )
        assert sum(latencies) <= summary["metrics"]["duration_ns"]
        assert summary["metrics"]["transactions"] == 60
        assert summary["metrics"]["tps"] == pytest.approx(
            60 / summary["metrics"]["duration_s"]
        )

        host_metrics = summary["host_metrics"]
        assert host_metrics["host"] == "WSL2"
        assert host_metrics["scope"] == "host_not_per_node"
        assert host_metrics["cpu_percent"] >= 0
        assert host_metrics["cpu_count"] >= 1
        assert host_metrics["ram_total_bytes"] > 0
        assert host_metrics["ram_available_bytes"] >= 0

        progress = summary["progress"]
        assert len(progress) == 31
        assert [event["height"] for event in progress] == list(range(31))
        assert [event["blocks_completed"] for event in progress] == list(
            range(1, 32)
        )
        assert [
            event["transactions_completed"] for event in progress
        ] == [height * 2 for height in range(31)]
        event_ids = [event["event_id"] for event in progress]
        assert len(set(event_ids)) == 31
        assert all(isinstance(event_id, str) and event_id for event_id in event_ids)
        assert all(
            event["run_id"] == simulator.run_id for event in progress
        )
        for event in progress:
            if event["height"] in CHECKPOINT_HEIGHTS:
                assert event["checkpoint"] is not None
                assert event["checkpoint"]["height"] == event["height"]
                assert event["checkpoint"]["votes"] >= 3
                assert set(event["pruning"]) == set(EXPECTED_NODES)
            else:
                assert event["checkpoint"] is None
                assert event["pruning"] is None

        # Aucun secret dans les résultats ni sur disque.
        rendered = repr(result) + repr(summary)
        for secret in secrets:
            assert repr(secret) not in rendered
            assert secret.hex() not in rendered
        for path in tmp_path.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                assert all(secret not in content for secret in secrets)


@pytest.mark.asyncio
async def test_first_payment_requested_and_canonical_name_remain_unchanged(
    tmp_path,
):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        registry = importlib.import_module("le_maillon.scenarios.registry")
        await registry.register_scenarios(simulator)
        result = await simulator.run_scenario("first_payment")
        assert result.status == "completed", result.error
        assert result.requested_name == "first_payment"
        assert result.canonical_name == "first_payment"


def test_load_test_parameters_are_strictly_bounded():
    load_test = _load_test_module()
    assert load_test.BLOCK_COUNT == 30
    assert load_test.TX_PER_BLOCK == 2
    assert load_test.MAX_BURST_BLOCKS == 5
    assert load_test.CHECKPOINT_HEIGHTS == CHECKPOINT_HEIGHTS
    scenario = load_test.LoadTestScenario()
    assert scenario.name == scenario.canonical_name == "load_test"
    assert scenario.parameters.block_count == 30
    assert scenario.parameters.tx_per_block == 2
    assert 1 <= scenario.parameters.burst_size <= 5
    invalid_cases = (
        {"block_count": 0},
        {"block_count": 31},
        {"block_count": True},
        {"block_count": "30"},
        {"tx_per_block": 1},
        {"tx_per_block": 3},
        {"tx_per_block": True},
        {"burst_size": 0},
        {"burst_size": 6},
        {"burst_size": True},
    )
    for kwargs in invalid_cases:
        with pytest.raises(ValueError):
            load_test.LoadTestScenario(**kwargs)


@pytest.mark.asyncio
async def test_progress_callback_is_ordered_unique_stable_and_bursts_yield(
    tmp_path, monkeypatch
):
    load_test = _load_test_module()
    observed = []
    scenario = load_test.LoadTestScenario(
        block_count=10,
        burst_size=4,
        progress_callback=lambda event: observed.append(dict(event)),
    )
    real_sleep = asyncio.sleep
    sleep_calls = []

    async def sleep_spy(delay, *args, **kwargs):
        sleep_calls.append(delay)
        return await real_sleep(delay, *args, **kwargs)

    monkeypatch.setattr(asyncio, "sleep", sleep_spy)
    async with _running_simulator(tmp_path) as (simulator, _backend):
        run_id = simulator.run_id
        result = await simulator.run_scenario(
            "load_test", runner=scenario.run
        )
        assert result.status == "completed", result.error
        assert result.requested_name == result.canonical_name == "load_test"
        summary = result.result
        progress = summary["progress"]
        assert observed == progress
        assert [event["height"] for event in progress] == list(range(11))
        assert [
            event["blocks_completed"] for event in progress
        ] == list(range(1, 12))
        assert [
            event["transactions_completed"] for event in progress
        ] == [height * 2 for height in range(11)]
        event_ids = [event["event_id"] for event in progress]
        assert len(set(event_ids)) == len(event_ids) == 11
        assert all(event["run_id"] == run_id for event in progress)
        assert [
            event["height"]
            for event in progress
            if event["checkpoint"] is not None
        ] == [5, 10]
        for event in progress:
            if event["height"] in (5, 10):
                assert set(event["pruning"]) == set(EXPECTED_NODES)
            else:
                assert event["checkpoint"] is None
                assert event["pruning"] is None
        assert sleep_calls == [0, 0]
        assert not [
            task
            for task in asyncio.all_tasks()
            if task.get_name().startswith(
                f"le-maillon:scenario:{run_id}:"
            )
        ]
        assert simulator.scenario_tasks == {}


@pytest.mark.asyncio
async def test_economic_refusal_stops_without_mutating_configuration(tmp_path):
    economy = EconomyConfig(lock_duration_days=0, exit_fee_pct=2)
    async with _running_simulator(
        tmp_path, economy=economy
    ) as (simulator, _backend):
        registry = importlib.import_module("le_maillon.scenarios.registry")
        await registry.register_scenarios(simulator)
        result = await simulator.run_scenario("load_test")
        assert result.status == "failed"
        assert "fee_amount/net_amount incohérents" in (result.error or "")
        assert simulator.config.economy.exit_fee_pct == 2
        assert simulator.config.economy.lock_duration_days == 0
