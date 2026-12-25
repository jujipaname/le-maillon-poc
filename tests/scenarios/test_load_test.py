"""Tests TDD Task 14 : load_test, alias load_ramp, mesures et pruning."""

from __future__ import annotations

import asyncio
import importlib
import warnings
from contextlib import asynccontextmanager
from dataclasses import replace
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


def _scenario_task_names(run_id: str) -> set[str]:
    prefix = f"le-maillon:scenario:{run_id}:"
    return {
        task.get_name()
        for task in asyncio.all_tasks()
        if task.get_name().startswith(prefix)
    }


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
            assert headers == [block.proposal.header for block in archive]
            assert headers[0].transactions_root == compute_transactions_root(())
            assert headers[0].previous_hash == b"\x00" * 32
            for height in range(1, 31):
                assert headers[height].previous_hash == compute_block_hash(
                    archive[height - 1].proposal
                )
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
@pytest.mark.parametrize(
    ("block_count", "burst_size"),
    [
        (1, 1),
        (19, 5),
        (20, 1),
        (21, 5),
        (24, 1),
        (25, 5),
        (26, 1),
        (30, 1),
    ],
)
async def test_accepted_bounds_transitions_windows_counters_and_burst_yields(
    tmp_path, monkeypatch, block_count, burst_size
):
    load_test = _load_test_module()
    sleep_calls = []
    real_sleep = asyncio.sleep

    async def sleep_spy(delay, *args, **kwargs):
        sleep_calls.append(delay)
        return await real_sleep(delay, *args, **kwargs)

    monkeypatch.setattr(asyncio, "sleep", sleep_spy)
    async with _running_simulator(tmp_path) as (simulator, _backend):
        scenario = load_test.LoadTestScenario(
            block_count=block_count, burst_size=burst_size
        )
        result = await simulator.run_scenario(
            "load_ramp", runner=scenario.run
        )
        assert result.status == "completed", result.error
        assert result.requested_name == "load_ramp"
        assert result.canonical_name == "load_test"
        summary = result.result

        expected_checkpoints = [
            height for height in CHECKPOINT_HEIGHTS if height <= block_count
        ]
        last_purged = (
            expected_checkpoints[-1] - load_test.RETENTION_BLOCKS
            if expected_checkpoints
            else -1
        )
        active_start = max(0, last_purged + 1)
        expected_active_heights = list(
            range(active_start, block_count + 1)
        )
        expected_active_transactions = sum(
            2 for height in expected_active_heights if height > 0
        )
        expected_transactions = block_count * 2
        expected_purged_transactions = (
            expected_transactions - expected_active_transactions
        )
        expected_burst_count = (
            block_count + burst_size - 1
        ) // burst_size

        assert summary["final_height"] == block_count
        assert summary["parameters"] == {
            "block_count": block_count,
            "tx_per_block": 2,
            "burst_size": burst_size,
            "max_burst_blocks": 5,
            "total_transactions": expected_transactions,
            "burst_count": expected_burst_count,
            "checkpoint_heights": expected_checkpoints,
            "checkpoint_interval": 5,
            "retention_blocks": 20,
        }
        assert summary["archive"]["block_count"] == block_count + 1
        assert summary["archive"]["header_count"] == block_count + 1
        assert summary["archive"]["transaction_count"] == expected_transactions
        assert summary["archive"]["checkpoint_heights"] == expected_checkpoints
        assert summary["metrics"]["finalization_count"] == block_count + 1
        assert summary["metrics"]["transactions"] == expected_transactions
        assert sleep_calls == [0] * (expected_burst_count - 1)

        archive = list(simulator.archive_storage.iter_blocks())
        archive_headers = [block.proposal.header for block in archive]
        assert [header.height for header in archive_headers] == list(
            range(block_count + 1)
        )
        for node_id in EXPECTED_NODES:
            storage = simulator.active_storages[node_id]
            headers = list(storage.iter_headers())
            assert headers == archive_headers
            active_blocks = list(storage.iter_blocks())
            assert [
                block.proposal.header.height for block in active_blocks
            ] == expected_active_heights
            assert sum(
                len(block.proposal.transactions) for block in active_blocks
            ) == expected_active_transactions
            assert [
                checkpoint.height
                for checkpoint in storage.iter_checkpoints()
            ] == expected_checkpoints
            for purged_height in range(active_start):
                with pytest.raises(PrunedBlockError):
                    storage.read_block(purged_height)

            active = summary["active"][node_id]
            assert active["block_count"] == len(expected_active_heights)
            assert active["header_count"] == block_count + 1
            assert active["transaction_count"] == expected_active_transactions
            assert (
                active["purged_transaction_count"]
                == expected_purged_transactions
            )
            assert active["checkpoint_count"] == len(expected_checkpoints)
            assert active["active_heights"] == expected_active_heights
            assert active["header_heights"] == list(range(block_count + 1))
            assert active["checkpoint_heights"] == expected_checkpoints
            pruning = summary["pruning"][node_id]
            assert pruning["removed_transactions"] == expected_purged_transactions
            assert [
                event["checkpoint_height"] for event in pruning["events"]
            ] == expected_checkpoints

        progress = summary["progress"]
        assert [event["height"] for event in progress] == list(
            range(block_count + 1)
        )
        assert [event["blocks_completed"] for event in progress] == list(
            range(1, block_count + 2)
        )
        assert [
            event["transactions_completed"] for event in progress
        ] == [height * 2 for height in range(block_count + 1)]
        assert [event["event_id"] for event in progress] == [
            f"{simulator.run_id}:load_test:{height:04d}"
            for height in range(block_count + 1)
        ]
        assert all(event["scenario"] == "load_test" for event in progress)
        assert all(
            event["run_id"] == simulator.run_id for event in progress
        )
        for event in progress:
            if event["height"] in expected_checkpoints:
                assert event["checkpoint"]["height"] == event["height"]
                assert set(event["pruning"]) == set(EXPECTED_NODES)
            else:
                assert event["checkpoint"] is None
                assert event["pruning"] is None
        assert simulator.scenario_tasks == {}
        assert not _scenario_task_names(simulator.run_id)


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
@pytest.mark.parametrize(
    ("corrupted_field", "expected_error"),
    [
        ("state_root", "en-tête actif divergent de l'archive"),
        ("previous_hash", "chaînage previous_hash incohérent"),
    ],
)
async def test_validation_detects_real_sqlite_corruption_of_purged_header(
    tmp_path, monkeypatch, corrupted_field, expected_error
):
    load_test = _load_test_module()
    async with _running_simulator(tmp_path) as (simulator, _backend):
        scenario = load_test.LoadTestScenario(
            block_count=25, burst_size=5
        )
        original_collect = scenario._collect_result

        def corrupt_purged_header_then_collect(**kwargs):
            storage = simulator.active_storages["rpi-01"]
            assert storage.path is not None and storage.path.is_file()
            with pytest.raises(PrunedBlockError):
                storage.read_block(5)
            header = storage.read_header(5)
            original_value = getattr(header, corrupted_field)
            corrupted_value = (
                bytes([original_value[0] ^ 0xFF]) + original_value[1:]
            )
            corrupted = replace(
                header, **{corrupted_field: corrupted_value}
            )
            connection = storage._require_conn()
            connection.execute(
                "UPDATE headers SET header = ? WHERE height = 5",
                (corrupted.canonical_payload(),),
            )
            assert storage.read_header(5) == corrupted
            return original_collect(**kwargs)

        monkeypatch.setattr(
            scenario, "_collect_result", corrupt_purged_header_then_collect
        )
        result = await simulator.run_scenario(
            "load_test", runner=scenario.run
        )

        assert result.status == "failed"
        assert result.requested_name == result.canonical_name == "load_test"
        assert expected_error in (result.error or "")
        assert "rpi-01" in (result.error or "")
        assert "hauteur 5" in (result.error or "")


@pytest.mark.asyncio
async def test_archive_height_error_uses_actual_final_height(
    tmp_path, monkeypatch
):
    load_test = _load_test_module()
    async with _running_simulator(tmp_path) as (simulator, _backend):
        scenario = load_test.LoadTestScenario(
            block_count=1, burst_size=1
        )
        original_collect = scenario._collect_result

        def truncate_archive_then_collect(**kwargs):
            blocks = list(simulator.archive_storage.iter_blocks())
            assert [block.proposal.header.height for block in blocks] == [0, 1]
            monkeypatch.setattr(
                simulator.archive_storage,
                "iter_blocks",
                lambda: iter(blocks[:-1]),
            )
            return original_collect(**kwargs)

        monkeypatch.setattr(
            scenario, "_collect_result", truncate_archive_then_collect
        )
        result = await simulator.run_scenario(
            "load_test", runner=scenario.run
        )

        assert result.status == "failed"
        assert result.error == "hauteurs d'archive non contiguës 0..1"


@pytest.mark.asyncio
async def test_load_ramp_cancellation_records_canonical_alias_without_orphan(
    tmp_path, monkeypatch
):
    load_test = _load_test_module()
    async with _running_simulator(tmp_path) as (simulator, _backend):
        registry = importlib.import_module("le_maillon.scenarios.registry")
        await registry.register_scenarios(simulator)
        run_id = simulator.run_id
        yielded = asyncio.Event()
        real_sleep = asyncio.sleep

        async def sleep_spy(delay, *args, **kwargs):
            if delay == 0:
                yielded.set()
            return await real_sleep(delay, *args, **kwargs)

        monkeypatch.setattr(asyncio, "sleep", sleep_spy)
        handle = await simulator.start_scenario("load_ramp")
        await asyncio.wait_for(yielded.wait(), timeout=1)
        assert handle.cancel()
        with pytest.raises(asyncio.CancelledError):
            await handle._task

        assert handle.done() and handle.cancelled()
        assert simulator.scenario_tasks == {}
        assert not _scenario_task_names(run_id)
        history = simulator._scenario_history[run_id]
        assert len(history) == 1
        cancelled = history[0]
        assert cancelled.status == "failed"
        assert cancelled.requested_name == "load_ramp"
        assert cancelled.canonical_name == "load_test"
        assert cancelled.error == "scénario annulé"
        assert simulator.scenario_results == (cancelled,)
        assert load_test.LoadTestScenario.canonical_name == "load_test"


@pytest.mark.asyncio
async def test_reset_during_load_ramp_yield_preserves_new_run_and_alias_history(
    tmp_path, monkeypatch
):
    load_test = _load_test_module()
    async with _running_simulator(tmp_path) as (simulator, _backend):
        registry = importlib.import_module("le_maillon.scenarios.registry")
        await registry.register_scenarios(simulator)
        old_run_id = simulator.run_id
        yielded = asyncio.Event()
        real_sleep = asyncio.sleep

        async def sleep_spy(delay, *args, **kwargs):
            if delay == 0:
                yielded.set()
            return await real_sleep(delay, *args, **kwargs)

        monkeypatch.setattr(asyncio, "sleep", sleep_spy)
        handle = await simulator.start_scenario("load_ramp")
        await asyncio.wait_for(yielded.wait(), timeout=1)
        old_task = handle._task
        await simulator.reset(simulator.config)
        new_run_id = simulator.run_id

        assert new_run_id != old_run_id
        assert old_task.done() and old_task.cancelled()
        assert not _scenario_task_names(old_run_id)
        assert not _scenario_task_names(new_run_id)
        assert simulator.scenario_tasks == {}
        old_history = simulator._scenario_history[old_run_id]
        assert len(old_history) == 1
        assert old_history[0].status == "failed"
        assert old_history[0].requested_name == "load_ramp"
        assert old_history[0].canonical_name == "load_test"
        assert old_history[0].error == "scénario annulé"

        new_scenario = load_test.LoadTestScenario(
            block_count=1, burst_size=1
        )
        new_result = await simulator.run_scenario(
            "load_ramp", runner=new_scenario.run
        )
        assert new_result.status == "completed", new_result.error
        assert new_result.requested_name == "load_ramp"
        assert new_result.canonical_name == "load_test"
        assert new_result.result["final_height"] == 1
        assert simulator.run_id == new_run_id
        assert simulator.scenario_results == (new_result,)
        assert simulator._scenario_history[old_run_id] == old_history
        assert simulator.scenario_tasks == {}
        assert not _scenario_task_names(old_run_id)
        assert not _scenario_task_names(new_run_id)


@pytest.mark.asyncio
async def test_economic_refusal_preserves_configuration_and_documents_partial_effects(
    tmp_path,
):
    economy = EconomyConfig(lock_duration_days=0, exit_fee_pct=2)
    async with _running_simulator(
        tmp_path, economy=economy
    ) as (simulator, _backend):
        registry = importlib.import_module("le_maillon.scenarios.registry")
        await registry.register_scenarios(simulator)
        configuration_before = simulator.config.economy.model_copy(deep=True)
        result = await simulator.run_scenario("load_ramp")

        assert result.status == "failed"
        assert result.requested_name == "load_ramp"
        assert result.canonical_name == "load_test"
        assert "fee_amount/net_amount incohérents" in (result.error or "")
        assert result.result == {}
        assert simulator.config.economy == configuration_before
        assert simulator.config.economy.exit_fee_pct == 2
        assert simulator.config.economy.lock_duration_days == 0

        # Option A : le refus n'est pas atomique. La genèse et l'avance
        # d'horloge précèdent volontairement l'échec de la hauteur 1.
        archive = list(simulator.archive_storage.iter_blocks())
        assert [block.proposal.header.height for block in archive] == [0]
        assert archive[0].proposal.transactions == ()
        assert simulator.clock.now_ms() == START_MS + 1000
        genesis_hash = compute_block_hash(archive[0].proposal)
        for node in simulator.nodes:
            storage = simulator.active_storages[node.node_id]
            assert [
                block.proposal.header.height
                for block in storage.iter_blocks()
            ] == [0]
            assert [header.height for header in storage.iter_headers()] == [0]
            engine = simulator.consensus_for(node.node_id)
            assert engine.state(0, "prepare", genesis_hash).prepared is True
            assert engine.state(0, "commit", genesis_hash).finalized is True
        assert simulator.scenario_tasks == {}
