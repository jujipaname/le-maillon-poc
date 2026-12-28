"""Tests TDD Task 15 : scénarios byzantins, corruption RS et quorum perdu."""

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
from le_maillon.network.consensus import vote_signing_payload
from le_maillon.network.light_client import LightClient
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import compute_block_hash

START_MS = 1_700_000_000_000
ATTACK_NAMES = (
    "attack_corrupt_node",
    "attack_sybil_flood",
    "byzantine_attack",
)


def _backend():
    try:
        return PQCryptoMLDSA65Backend()
    except BackendUnavailableError:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return SimulatedMLDSA65Backend(seed=15015)


def _attacks_module():
    return importlib.import_module("le_maillon.scenarios.attacks")


def _registry_module():
    return importlib.import_module("le_maillon.scenarios.registry")


def _first_payment_module():
    return importlib.import_module("le_maillon.scenarios.first_payment")


@asynccontextmanager
async def _running_simulator(tmp_path: Path):
    backend = _backend()
    config = SimulatorConfig(
        economy=EconomyConfig(lock_duration_days=0),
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


def _assert_signatures(backend, blocks) -> None:
    for block in blocks:
        for vote in (*block.prepare_votes, *block.commit_votes):
            assert backend.verify(
                vote.public_key,
                vote_signing_payload(vote),
                vote.signature,
            ) is True
        for tx in block.proposal.transactions:
            assert backend.verify(
                tx.public_key, tx.canonical_payload(), tx.signature
            ) is True


def _assert_archive_index(simulator: NetworkSimulator, heights) -> None:
    index_rows = simulator.archive_storage._require_conn().execute(
        "SELECT height, offset, length, block_hash FROM blocks ORDER BY height"
    ).fetchall()
    assert [row[0] for row in index_rows] == list(heights)
    for height, _offset, _length, block_hash in index_rows:
        block = simulator.archive_storage.read_block(height)
        assert block_hash == compute_block_hash(block.proposal)
    archive = list(simulator.archive_storage.iter_blocks())
    assert [block.proposal.header.height for block in archive] == list(heights)
    assert len({compute_block_hash(block.proposal) for block in archive}) == len(
        archive
    )
    for node in simulator.nodes:
        active = list(simulator.active_storages[node.node_id].iter_blocks())
        assert [block.proposal.header.height for block in active] == list(heights)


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


@pytest.mark.asyncio
async def test_attack_registry_exposes_exact_names_without_alias(tmp_path):
    async with _running_simulator(tmp_path) as (simulator, _backend_):
        registry = _registry_module()
        await registry.register_scenarios(simulator)
        assert set(ATTACK_NAMES) <= set(simulator._scenario_runners)
        assert "attack-corrupt-node" not in simulator._scenario_runners
        assert "attack-sybil-flood" not in simulator._scenario_runners
        attacks = _attacks_module()
        for name in ATTACK_NAMES:
            assert callable(getattr(attacks, name))
        for class_name, name in (
            ("AttackCorruptNodeScenario", "attack_corrupt_node"),
            ("AttackSybilFloodScenario", "attack_sybil_flood"),
            ("ByzantineAttackScenario", "byzantine_attack"),
        ):
            scenario = getattr(attacks, class_name)()
            assert scenario.name == name
            assert scenario.canonical_name == name


@pytest.mark.asyncio
async def test_attack_corrupt_node_alerts_compromises_and_recovers_three_fragments(
    tmp_path,
):
    async with _running_simulator(tmp_path) as (simulator, backend):
        registry = _registry_module()
        await registry.register_scenarios(simulator)
        before_blocks = [
            block
            for block in simulator.archive_storage.iter_blocks()
        ]
        assert before_blocks == []

        result = await simulator.run_scenario("attack_corrupt_node")
        assert result.status == "completed", result.error
        assert result.requested_name == result.canonical_name == "attack_corrupt_node"
        summary = result.result

        assert summary["fraud_alerts"] == 2
        assert len(summary["compromised_nodes"]) == 1
        compromised_id = summary["compromised_nodes"][0]
        assert next(
            node for node in simulator.nodes if node.node_id == compromised_id
        ).status == "compromised"
        assert sum(1 for node in simulator.nodes if node.status == "healthy") == 3
        assert summary["rejected_transactions"] == 0

        assert summary["height_before"] == summary["height_after"] == 2
        assert summary["archive_block_count_before"] == 3
        assert summary["archive_block_count_after"] == 3
        assert summary["archive_hash_before"] == summary["archive_hash_after"]
        assert summary["archive_intact"] is True
        assert summary["ledger_unchanged"] is True
        assert summary["proof_manifest_k"] == 3
        assert summary["proof_manifest_m"] == 4
        assert summary["fragments_total"] == 4
        assert summary["tampered_fragments"] == 2
        assert summary["altered_fragment_rejected"] is True
        assert summary["altered_fragment_event"] == "FRAUD_DETECTED"
        assert summary["reconstructed_with_three_fragments"] is True
        assert summary["reconstructed_proof_preserved"] is True
        assert summary["two_invalid_fragments_rejected"] is True
        assert summary["two_invalid_fragments_event"] == "FRAUD_DETECTED"
        assert summary["remaining_two_fragments_accepted"] is False
        assert summary["remaining_two_fragments_reason"] == "INSUFFICIENT_FRAGMENTS"
        assert summary["reference_fragments_unchanged"] is True
        assert summary["events"].count("PAYMENT_ACCEPTED") >= 3
        assert summary["events"].count("FRAUD_DETECTED") == 2
        assert summary["crypto_mode"] == backend.info.mode
        assert summary["crypto_backend"] == backend.info.name
        assert summary["crypto_public_key_bytes"] == 1952
        assert summary["crypto_secret_key_bytes"] == 4032
        assert summary["crypto_signature_bytes"] == 3309

        _assert_archive_index(simulator, (0, 1, 2))
        archive = list(simulator.archive_storage.iter_blocks())
        first_payment = _first_payment_module()
        demo = await first_payment.ensure_demo_funds(simulator)
        assert demo.blocks == tuple(archive)
        assert summary["remaining_fragment_indices"] == [1, 2, 3]
        assert summary["tampered_fragment_indices"] == [0, 1]
        reconstructed = LightClient.verify(
            demo.blocks[2],
            demo.proof_bundle.manifest,
            demo.fragments[1:],
        )
        assert reconstructed.accepted is True
        assert reconstructed.event == "PAYMENT_ACCEPTED"
        two_valid = LightClient.verify(
            demo.blocks[2],
            demo.proof_bundle.manifest,
            demo.fragments[2:],
        )
        assert two_valid.accepted is False
        assert two_valid.reason == "INSUFFICIENT_FRAGMENTS"
        _assert_signatures(backend, archive)
        assert simulator.ledger_for("rpi-01").balance("citizen-demo") == 87_500_000
        assert simulator.ledger_for("rpi-01").balance("merchant-demo") == 7_500_000
        _assert_no_secrets(tmp_path, simulator, result)


@pytest.mark.asyncio
async def test_attack_sybil_flood_spam_double_spend_equivocation_and_quorum_loss(
    tmp_path,
):
    async with _running_simulator(tmp_path) as (simulator, backend):
        registry = _registry_module()
        await registry.register_scenarios(simulator)
        result = await simulator.run_scenario("attack_sybil_flood")
        assert result.status == "completed", result.error
        assert result.requested_name == result.canonical_name == "attack_sybil_flood"
        summary = result.result

        assert summary["spam_attempts"] == 20
        assert summary["spam_rejected"] == 20
        assert summary["rejected_transactions"] == 20
        assert len(summary["spam_rejection_reasons"]) == 1
        assert summary["spam_rejection_reasons"][0]
        assert summary["double_spend_rejected"] is True
        assert summary["double_spend_reason"]
        assert summary["double_spend_balances_unchanged"] is True
        assert summary["double_spend_attempts"] == 1
        assert summary["equivocation_detected"] is True
        assert summary["equivocators"]
        assert len(summary["concurrent_hashes"]) == 2
        assert len(set(summary["concurrent_hashes"])) == 2
        assert summary["hashes_finalized"] == [False, False]
        assert summary["concurrent_hashes_finalized"] is False
        assert summary["concurrent_proposal_rejected"] is True
        assert summary["equivocation_advance_height_rejected"] is True
        assert len(summary["commit_attempts"]) == 2
        assert all(attempt["reason"] for attempt in summary["commit_attempts"])
        assert summary["fraud_alerts"] == 2
        assert summary["events"].count("FRAUD_DETECTED") == 2

        assert summary["height_before"] == summary["height_after"] == 2
        assert summary["archive_hash_before"] == summary["archive_hash_after"]
        assert summary["archive_intact"] is True
        assert summary["ledger_unchanged"] is True
        assert summary["compromised_nodes"] and len(summary["compromised_nodes"]) == 2
        compromised = set(summary["compromised_nodes"])
        for node in simulator.nodes:
            if node.node_id in compromised:
                assert node.status == "compromised"
            else:
                assert node.status == "healthy"
        assert len(summary["healthy_nodes"]) == 2
        assert set(summary["healthy_nodes"]).isdisjoint(compromised)
        assert summary["quorum_required"] == 3
        assert summary["quorum_valid_votes"] == 2
        assert summary["quorum_lost"] is True
        assert "quorum impossible" in summary["quorum_error"]
        assert len(summary["advance_attempts_rejected"]) == 4
        assert summary["committee_height_before"] == 3
        assert summary["committee_height_after"] == 3
        assert summary["committee_rotated"] is False
        assert summary["committee_member_ids_before"] == summary[
            "committee_member_ids_after"
        ]
        assert summary["crypto_mode"] == backend.info.mode
        assert summary["crypto_backend"] == backend.info.name
        assert summary["crypto_public_key_bytes"] == 1952
        assert summary["crypto_secret_key_bytes"] == 4032
        assert summary["crypto_signature_bytes"] == 3309

        archive = list(simulator.archive_storage.iter_blocks())
        _assert_archive_index(simulator, (0, 1, 2))
        _assert_signatures(backend, archive)
        for node in simulator.nodes:
            ledger = simulator.ledger_for(node.node_id)
            assert ledger.balance("citizen-demo") == 87_500_000
            assert ledger.balance("merchant-demo") == 7_500_000
            assert ledger.balance("supplier-demo") == 5_000_000
            assert dict(ledger.snapshot().nonces) == {
                "association-demo": 1,
                "citizen-demo": 1,
                "merchant-demo": 1,
                "supplier-demo": 0,
            }
            if node.status == "healthy":
                engine = simulator.consensus_for(node.node_id)
                assert (
                    engine.state(3, "prepare", bytes.fromhex(
                        summary["concurrent_hashes"][0]
                    )).valid_votes
                    == 2
                )
            else:
                engine = simulator.consensus_for(node.node_id)
                assert (
                    engine.state(3, "prepare", bytes.fromhex(
                        summary["concurrent_hashes"][0]
                    )).valid_votes
                    == 0
                )
        _assert_no_secrets(tmp_path, simulator, result)


@pytest.mark.asyncio
async def test_byzantine_attack_combines_faults_and_keeps_archive_intact(tmp_path):
    async with _running_simulator(tmp_path) as (simulator, backend):
        registry = _registry_module()
        await registry.register_scenarios(simulator)
        result = await simulator.run_scenario("byzantine_attack")
        assert result.status == "completed", result.error
        assert result.requested_name == result.canonical_name == "byzantine_attack"
        summary = result.result

        assert summary["fraud_alerts"] >= 2
        assert summary["fraud_alerts"] == 4
        assert summary["rejected_transactions"] == 20
        assert len(summary["compromised_nodes"]) == 2
        compromised = set(summary["compromised_nodes"])
        for node in simulator.nodes:
            assert node.status == ("compromised" if node.node_id in compromised else "healthy")
        assert len(summary["healthy_nodes"]) == 2
        assert summary["height_before"] == summary["height_after"] == 2
        assert summary["archive_hash_before"] == summary["archive_hash_after"]
        assert summary["archive_intact"] is True
        assert summary["ledger_unchanged"] is True
        assert summary["events"].count("FRAUD_DETECTED") >= 2
        assert summary["corruption"]["reconstructed_with_three_fragments"] is True
        assert summary["corruption"]["two_invalid_fragments_rejected"] is True
        assert summary["sybil"]["quorum_lost"] is True
        assert summary["sybil"]["double_spend_rejected"] is True
        assert summary["sybil"]["equivocation_detected"] is True
        assert summary["crypto_mode"] == backend.info.mode
        assert summary["crypto_backend"] == backend.info.name
        assert summary["crypto_public_key_bytes"] == 1952
        assert summary["crypto_secret_key_bytes"] == 4032
        assert summary["crypto_signature_bytes"] == 3309

        archive = list(simulator.archive_storage.iter_blocks())
        heights = [block.proposal.header.height for block in archive]
        assert heights == [0, 1, 2]
        assert len(heights) == len(set(heights))
        assert summary["archive_heights_before"] == heights
        assert summary["archive_heights_after"] == heights
        assert summary["archive_block_hashes_before"] == summary[
            "archive_block_hashes_after"
        ]
        assert summary["archive_block_count_before"] == 3
        assert summary["archive_block_count_after"] == 3
        _assert_archive_index(simulator, (0, 1, 2))
        _assert_signatures(backend, archive)
        _assert_no_secrets(tmp_path, simulator, result)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ATTACK_NAMES)
async def test_attacks_reuse_existing_demo_funds_without_adding_blocks(
    tmp_path, name
):
    async with _running_simulator(tmp_path) as (simulator, _backend_):
        registry = _registry_module()
        await registry.register_scenarios(simulator)
        first = await simulator.run_scenario("first_payment")
        assert first.status == "completed", first.error
        archive = list(simulator.archive_storage.iter_blocks())
        hashes = [compute_block_hash(block.proposal) for block in archive]
        files_before = _archive_file_hashes(simulator)

        result = await simulator.run_scenario(name)
        assert result.status == "completed", result.error
        assert result.result["height_before"] == 2
        assert result.result["height_after"] == 2
        assert result.result["archive_hash_before"] == result.result[
            "archive_hash_after"
        ]
        current = list(simulator.archive_storage.iter_blocks())
        assert [compute_block_hash(block.proposal) for block in current] == hashes
        assert _archive_file_hashes(simulator) == files_before


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ATTACK_NAMES)
async def test_attacks_reject_stale_run_id_before_any_mutation(tmp_path, name):
    async with _running_simulator(tmp_path) as (simulator, _backend_):
        stale_config = simulator.config.model_copy(
            update={"run_id": uuid.uuid4().hex}
        )
        with pytest.raises(ValueError, match="run_id obsolète"):
            await getattr(_attacks_module(), name)(simulator, stale_config)
        assert list(simulator.archive_storage.iter_blocks()) == []
        for node in simulator.nodes:
            assert node.status == "healthy"
            assert (
                list(simulator.active_storages[node.node_id].iter_blocks()) == []
            )
            assert simulator.ledger_for(node.node_id).balance("citizen-demo") == 0
