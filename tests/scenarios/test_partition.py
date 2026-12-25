"""Tests TDD Task 16 : scénario de partition réseau 2+2 et reprise."""

from __future__ import annotations

import hashlib
import importlib
import uuid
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
from le_maillon.network.committee import select_committee
from le_maillon.network.consensus import vote_signing_payload
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import compute_block_hash, encode_block

START_MS = 1_700_000_000_000
GROUPS = [["rpi-01", "rpi-02"], ["rpi-03", "rpi-04"]]


def _backend():
    try:
        return PQCryptoMLDSA65Backend()
    except BackendUnavailableError:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return SimulatedMLDSA65Backend(seed=16016)


def _partition_module():
    return importlib.import_module("le_maillon.scenarios.partition")


def _registry_module():
    return importlib.import_module("le_maillon.scenarios.registry")


@asynccontextmanager
async def _running_simulator(tmp_path: Path):
    backend = _backend()
    config = SimulatorConfig(
        economy=EconomyConfig(lock_duration_days=0),
        network=NetworkConfig(),
        node_count=4,
        pruning=PruningConfig(retention_blocks=20, checkpoint_interval=5),
        seed=16,
        crypto_backend=(
            "simulated" if backend.info.mode == "simulated" else "pqcrypto"
        ),
    )
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend,
        clock=SimulatedClock(start_ms=START_MS),
    )
    await simulator.configure(config)
    try:
        yield simulator, backend
    finally:
        await simulator.close()


def _archive_file_hashes(simulator: NetworkSimulator) -> dict[str, str]:
    archive = simulator.archive_storage
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (archive.blocks_path, archive.index_path)
    }


def _secrets(simulator: NetworkSimulator) -> list[bytes]:
    return [
        keypair.secret_key
        for keypair in (
            *simulator.account_keypairs.values(),
            *simulator.validator_keypairs.values(),
        )
    ]


def _assert_no_secrets(tmp_path: Path, simulator, result) -> None:
    rendered = repr(result)
    for secret in _secrets(simulator):
        assert secret.hex() not in rendered
        assert repr(secret) not in rendered
    for path in tmp_path.rglob("*"):
        if path.is_file():
            content = path.read_bytes()
            for secret in _secrets(simulator):
                assert secret not in content


def _assert_signatures(backend, block) -> None:
    for vote in (
        *block.prepare_votes,
        *block.commit_votes,
        *(block.checkpoint.votes if block.checkpoint is not None else ()),
    ):
        assert backend.verify(
            vote.public_key,
            vote_signing_payload(vote),
            vote.signature,
        ) is True


def _committee_summary(committee) -> dict[str, object]:
    return {
        "height": committee.height,
        "member_ids": list(committee.member_ids),
        "proposer_id": committee.proposer_id,
        "quorum": committee.quorum,
        "seed": committee.seed,
    }


@pytest.mark.asyncio
async def test_partition_registry_exposes_exact_public_name(tmp_path):
    async with _running_simulator(tmp_path) as (simulator, _backend_):
        registry = _registry_module()
        await registry.register_scenarios(simulator)
        assert "network_partition" in simulator._scenario_runners
        assert "network-partition" not in simulator._scenario_runners
        partition = _partition_module()
        assert callable(partition.network_partition)
        scenario = partition.NetworkPartitionScenario()
        assert scenario.name == "network_partition"
        assert scenario.canonical_name == "network_partition"


@pytest.mark.asyncio
async def test_network_partition_blocks_finality_heals_and_rotates_once(tmp_path):
    async with _running_simulator(tmp_path) as (simulator, backend):
        registry = _registry_module()
        await registry.register_scenarios(simulator)
        node_ids = [node.node_id for node in simulator.nodes]
        initial_committee = simulator.committee
        expected_next_committee = select_committee(
            node_ids,
            height=1,
            seed=simulator.config.seed,
            requested_size=simulator.config.network.committee_size,
        )
        assert initial_committee.quorum == 3

        result = await simulator.run_scenario("network_partition")
        assert result.status == "completed", result.error
        assert result.requested_name == result.canonical_name == "network_partition"
        summary = result.result

        assert summary["attempts"] == 3
        assert summary["groups"] == GROUPS
        assert summary["quorum_required"] == 3
        assert summary["cross_partition_rejected"] is True
        assert "partition" in summary["cross_partition_error"]
        assert summary["height_before"] == 0
        assert summary["height_during_partition"] == 0
        assert summary["height_after_finalization"] == 0
        assert summary["height_after"] == 1
        assert summary["committee_before"] == _committee_summary(initial_committee)
        assert summary["committee_after"] == _committee_summary(
            expected_next_committee
        )
        assert summary["committee_height_before"] == 0
        assert summary["committee_height_after"] == 1
        assert summary["committee_member_ids_before"] == list(
            initial_committee.member_ids
        )
        assert summary["committee_member_ids_after"] == list(
            expected_next_committee.member_ids
        )
        assert summary["finalized"] is True
        assert summary["rotated"] is True
        assert simulator._current.partition is None

        events = summary["events"]
        assert events.count("PARTITION_STARTED") == 1
        assert events.count("PARTITION_HEALED") == 1
        assert events.count("BLOCK_FINALIZED") == 4
        assert events.index("PARTITION_STARTED") < events.index("PARTITION_HEALED")
        assert events.index("PARTITION_HEALED") < events.index("BLOCK_FINALIZED")

        for node_id in node_ids:
            assert summary["votes_before"][node_id] == {
                "prepare": 0,
                "commit": 0,
                "prepared": False,
                "finalized": False,
            }
            during = summary["votes_during_partition"][node_id]
            assert during == {
                "prepare": 2,
                "commit": 0,
                "prepared": False,
                "finalized": False,
            }
            after = summary["votes_after"][node_id]
            assert after["prepare"] >= 3
            assert after["commit"] >= 3
            assert after["prepared"] is True
            assert after["finalized"] is True
            engine = simulator.consensus_for(node_id)
            assert engine.committee == expected_next_committee
            assert engine.state(0, "prepare", bytes.fromhex(summary["target_hash"])).prepared
            assert engine.state(0, "commit", bytes.fromhex(summary["target_hash"])).finalized
            assert simulator.active_storages[node_id].read_block(0) == simulator.archive_storage.read_block(0)

        assert simulator.committee == expected_next_committee
        assert summary["archive_block_count_before"] == 0
        assert summary["archive_block_count"] == 1
        assert summary["archive_block_count_after"] == 1
        assert summary["archive_heights_after"] == [0]
        assert summary["archive_hash_before"] == summary["archive_hash_during_partition"]
        assert summary["archive_hash_after"] == summary["archive_hash_after_replay"]
        assert summary["archive_hash_before"] != summary["archive_hash_after"]
        assert summary["archive_intact"] is True
        assert summary["commit_replay_idempotent"] is True

        archive = list(simulator.archive_storage.iter_blocks())
        assert len(archive) == 1
        block = archive[0]
        assert block.proposal.header.height == 0
        assert compute_block_hash(block.proposal).hex() == summary["target_hash"]
        assert len(block.prepare_votes) == 4
        assert len(block.commit_votes) == 3
        assert summary["archive_block_hashes_after"] == [
            compute_block_hash(block.proposal).hex()
        ]
        stored = [
            simulator.active_storages[node_id].read_block(0)
            for node_id in node_ids
        ]
        assert all(encode_block(item) == encode_block(block) for item in stored)
        _assert_signatures(backend, block)
        assert summary["crypto_mode"] == backend.info.mode
        assert summary["crypto_backend"] == backend.info.name
        assert summary["crypto_public_key_bytes"] == 1952
        assert summary["crypto_secret_key_bytes"] == 4032
        assert summary["crypto_signature_bytes"] == 3309
        _assert_no_secrets(tmp_path, simulator, result)


@pytest.mark.asyncio
async def test_network_partition_rejects_stale_run_id_before_any_mutation(
    tmp_path,
):
    async with _running_simulator(tmp_path) as (simulator, _backend_):
        partition = _partition_module()
        before_committee = simulator.committee
        before_archive_hashes = _archive_file_hashes(simulator)
        stale_config = simulator.config.model_copy(
            update={"run_id": uuid.uuid4().hex}
        )
        with pytest.raises(ValueError, match="run_id obsolète"):
            await partition.network_partition(simulator, stale_config)

        assert simulator._current.partition is None
        assert simulator.committee == before_committee
        assert list(simulator.archive_storage.iter_blocks()) == []
        assert _archive_file_hashes(simulator) == before_archive_hashes
        for node in simulator.nodes:
            assert node.status == "healthy"
            assert list(simulator.active_storages[node.node_id].iter_blocks()) == []
            engine = simulator.consensus_for(node.node_id)
            assert engine.committee == before_committee
            assert engine._view.votes == {}
            assert engine._view.proposals == {}
            assert simulator.ledger_for(node.node_id).balance("citizen-demo") == 0


@pytest.mark.asyncio
async def test_network_partition_always_clears_partition_on_error(
    tmp_path, monkeypatch
):
    async with _running_simulator(tmp_path) as (simulator, _backend_):
        partition = _partition_module()
        original_broadcast = simulator.broadcast_vote
        calls = 0

        def failing_broadcast(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls >= 3:
                raise RuntimeError("panne injectée pendant la partition")
            return original_broadcast(*args, **kwargs)

        monkeypatch.setattr(simulator, "broadcast_vote", failing_broadcast)
        with pytest.raises(RuntimeError, match="panne injectée"):
            await partition.network_partition(simulator, simulator.config)

        assert calls >= 3
        assert simulator._current.partition is None
        assert list(simulator.archive_storage.iter_blocks()) == []
        for node in simulator.nodes:
            assert list(simulator.active_storages[node.node_id].iter_blocks()) == []


@pytest.mark.asyncio
async def test_network_partition_archive_sync_replay_is_idempotent(tmp_path):
    async with _running_simulator(tmp_path) as (simulator, _backend_):
        registry = _registry_module()
        await registry.register_scenarios(simulator)
        result = await simulator.run_scenario("network_partition")
        assert result.status == "completed", result.error
        first_payment = importlib.import_module("le_maillon.scenarios.first_payment")
        block = simulator.archive_storage.read_block(0)
        archive_hashes = _archive_file_hashes(simulator)
        active_before = {
            node.node_id: encode_block(
                simulator.active_storages[node.node_id].read_block(0)
            )
            for node in simulator.nodes
        }
        committee_after = simulator.committee

        synchronized = first_payment.synchronize_archive(
            simulator, (block,), run_id=simulator.run_id
        )
        assert synchronized == (block,)
        assert _archive_file_hashes(simulator) == archive_hashes
        assert simulator.committee == committee_after
        assert [b.proposal.header.height for b in simulator.archive_storage.iter_blocks()] == [0]
        assert {
            node.node_id: encode_block(
                simulator.active_storages[node.node_id].read_block(0)
            )
            for node in simulator.nodes
        } == active_before
        assert result.result["archive_hash_after_replay"] == result.result[
            "archive_hash_after"
        ]
