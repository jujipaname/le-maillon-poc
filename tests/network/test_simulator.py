"""Tests TDD des nœuds virtuels, signatures et du cycle de vie des runs."""

from __future__ import annotations

import asyncio
import hashlib
import os
import sqlite3
import uuid
import warnings
from contextlib import asynccontextmanager, suppress
from dataclasses import replace
from pathlib import Path

import pytest

import le_maillon.network.simulator as simulator_module
import le_maillon.storage.metrics as metrics_module
from le_maillon.config import EconomyConfig, NetworkConfig, SimulatorConfig
from le_maillon.crypto.base import BackendUnavailableError, KeyPair
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
from le_maillon.crypto.mldsa import PQCryptoMLDSA65Backend
from le_maillon.domain.models import (
    Block,
    BlockHeader,
    BlockProposal,
    ScenarioResult,
    Transaction,
)
from le_maillon.network.committee import select_committee
from le_maillon.network.consensus import sign_vote
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.storage.metrics import StorageMetrics
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import (
    compute_block_hash,
    compute_tx_id,
    compute_transactions_root,
    encode_block,
)


def make_config(**changes) -> SimulatorConfig:
    values = {
        "economy": EconomyConfig(),
        "network": NetworkConfig(),
        "crypto_backend": "simulated",
    }
    values.update(changes)
    return SimulatorConfig(**values)


def simulated_backend(seed: int = 11) -> SimulatedMLDSA65Backend:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return SimulatedMLDSA65Backend(seed=seed)


@asynccontextmanager
async def running_simulator(
    tmp_path: Path,
    config: SimulatorConfig | None = None,
    *,
    backend=None,
    clock: SimulatedClock | None = None,
):
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend or simulated_backend(),
        clock=clock or SimulatedClock(),
    )
    await simulator.configure(config or make_config())
    try:
        yield simulator
    finally:
        await simulator.close()


def signed_tx(
    simulator: NetworkSimulator,
    *,
    sender: str = "association-demo",
    recipient: str = "citizen-demo",
    tx_type: str = "mint",
    amount: int = 100_000_000,
    nonce: int = 1,
) -> Transaction:
    keypair = simulator.account_keypairs[sender]
    unsigned = Transaction(
        tx_id="",
        type=tx_type,  # type: ignore[arg-type]
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo="task-11",
        created_at_ms=simulator.clock.now_ms(),
        lock_duration_ms=0,
        nonce=nonce,
        public_key=keypair.public_key,
        signature=b"\x00" * 3309,
        fee_amount=0,
        net_amount=0,
    )
    with_tx_id = replace(unsigned, tx_id=compute_tx_id(unsigned))
    signature = simulator.backend.sign(keypair, with_tx_id.canonical_payload())
    return replace(with_tx_id, signature=signature)


def make_proposal(*, height: int = 0, timestamp: int = 1_700_000_000):
    header = BlockHeader(
        version=1,
        height=height,
        timestamp=timestamp,
        previous_hash=b"\x00" * 32,
        state_root=b"\x03" * 32,
        transactions_root=compute_transactions_root(()),
    )
    return BlockProposal(
        header=header,
        transactions=(),
        treasury_entries=(),
        proof_manifest=None,
    )


def propose_to_all(simulator: NetworkSimulator, proposal) -> bytes:
    target = compute_block_hash(proposal)
    for node in simulator.nodes:
        engine = simulator.consensus_for(node.node_id)
        assert engine.propose(simulator.committee.proposer_id, proposal) == target
    return target


def make_node_vote(
    simulator: NetworkSimulator,
    voter_id: str,
    round_name: str,
    target: bytes,
):
    return sign_vote(
        simulator.backend,
        simulator.validator_keypairs[voter_id],
        simulator.committee.height,
        round_name,
        target,
        voter_id,
    )


def tree_hashes(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def run_task_names(run_id: str) -> set[str]:
    prefix = f"le-maillon:scenario:{run_id}:"
    return {
        task.get_name()
        for task in asyncio.all_tasks()
        if task.get_name().startswith(prefix)
    }


async def _cancel_tasks(*tasks) -> None:
    """Nettoie aussi les tâches laissées bloquées par un RED attendu."""
    current = asyncio.current_task()
    selected = {
        task for task in tasks if task is not None and task is not current
    }
    for task in selected:
        if not task.done():
            task.cancel()
    await asyncio.gather(*selected, return_exceptions=True)


# --- Configuration, rôles, genèse et comité ---------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("value", "expected_bps"),
    [(None, 300), (1.5, 150), (2.67, 267), (0, 0), (10, 1000)],
)
async def test_exit_fee_pct_converts_to_exact_basis_points_before_run_creation(
    tmp_path, value, expected_bps
):
    economy = EconomyConfig() if value is None else EconomyConfig(exit_fee_pct=value)
    simulator = NetworkSimulator(
        config=make_config(economy=economy),
        var_root=tmp_path,
        backend=simulated_backend(),
    )
    try:
        assert simulator.ledger_for("rpi-01")._exit_fee_bps == expected_bps
        assert simulator.run_id is not None
        assert uuid.UUID(simulator.run_id).version == 4
        assert simulator.run_id == simulator.run_id.lower()
        assert len(simulator.run_id) == 32
        assert simulator.run_root is not None
        assert simulator.run_root.resolve().parent == (tmp_path / "runs").resolve()
    finally:
        await simulator.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("value", [0.001, 0.015])
async def test_exit_fee_pct_rejects_fractional_basis_point_without_creating_run(
    tmp_path, value
):
    simulator = None
    try:
        with pytest.raises(ValueError, match="point de base"):
            simulator = NetworkSimulator(
                config=make_config(economy=EconomyConfig(exit_fee_pct=value)),
                var_root=tmp_path,
                backend=simulated_backend(),
            )
    finally:
        if simulator is not None:
            await simulator.close()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.asyncio
@pytest.mark.parametrize("api", ["constructor", "configure"])
@pytest.mark.parametrize(
    "run_id",
    [
        "../../escaped",
        "..",
        "a/b",
        "a\\b",
        uuid.uuid4().hex.upper(),
        "g" * 32,
        uuid.uuid1().hex,
    ],
)
async def test_mutated_run_id_is_revalidated_before_any_mkdir(
    tmp_path, api, run_id
):
    config = make_config()
    config.run_id = run_id
    var_root = tmp_path / "var"
    simulator = None
    try:
        with pytest.raises(ValueError, match="run_id"):
            if api == "constructor":
                simulator = NetworkSimulator(
                    config=config,
                    var_root=var_root,
                    backend=simulated_backend(),
                )
            else:
                simulator = NetworkSimulator(
                    var_root=var_root,
                    backend=simulated_backend(),
                )
                await simulator.configure(config)
    finally:
        if simulator is not None:
            await simulator.close()
    assert not var_root.exists()


@pytest.mark.asyncio
async def test_default_config_has_four_healthy_nodes_and_real_pqcrypto_if_available(
    tmp_path,
):
    config = SimulatorConfig(economy=EconomyConfig(), network=NetworkConfig())
    try:
        backend = PQCryptoMLDSA65Backend()
    except BackendUnavailableError:
        backend = simulated_backend()

    async with running_simulator(tmp_path, config, backend=backend) as simulator:
        assert [node.node_id for node in simulator.nodes] == [
            "rpi-01",
            "rpi-02",
            "rpi-03",
            "rpi-04",
        ]
        assert all(node.status == "healthy" for node in simulator.nodes)
        assert all(node.healthy for node in simulator.nodes)
        assert simulator.committee_size_requested == 70
        assert simulator.committee_size_effective == 4
        assert simulator.committee == select_committee(
            [node.node_id for node in simulator.nodes],
            height=0,
            seed=config.seed,
            requested_size=70,
        )
        if backend.info.mode == "real":
            acceptance = await simulator.submit_transaction(
                signed_tx(simulator), node_id="rpi-01"
            )
            assert acceptance.status == "accepted"


@pytest.mark.asyncio
async def test_fifty_nodes_are_bounded_and_use_explicit_simulated_backend(tmp_path):
    config = make_config(node_count=50)
    backend = simulated_backend(seed=50)
    async with running_simulator(tmp_path, config, backend=backend) as simulator:
        assert backend.info.mode == "simulated"
        assert len(simulator.nodes) == 50
        assert simulator.nodes[0].node_id == "rpi-01"
        assert simulator.nodes[-1].node_id == "rpi-50"
        assert len({node.node_id for node in simulator.nodes}) == 50
        assert all(node.status == "healthy" for node in simulator.nodes)
        assert simulator.committee_size_requested == 70
        assert simulator.committee_size_effective == 50


@pytest.mark.asyncio
async def test_root_node_count_and_deterministic_role_remainder(tmp_path):
    network = NetworkConfig(
        merchant_rpi=4,
        citizen_rpi=1,
        availability_pct=50,
        malicious_pct=45,
    )
    config = make_config(node_count=6, network=network)
    async with running_simulator(tmp_path, config) as simulator:
        assert [node.role for node in simulator.nodes] == [
            "merchant",
            "merchant",
            "merchant",
            "merchant",
            "citizen",
            "merchant",
        ]
        assert all(node.status == "healthy" for node in simulator.nodes)


@pytest.mark.asyncio
async def test_genesis_accounts_have_no_free_balance_and_keys_are_separate(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        accounts = {
            account.account_id: account
            for account in simulator.ledger_for("rpi-01").snapshot().accounts
        }
        assert set(accounts) == {
            "association-demo",
            "citizen-demo",
            "merchant-demo",
            "supplier-demo",
        }
        assert accounts["association-demo"].role == "association"
        assert accounts["citizen-demo"].role == "citizen"
        assert accounts["merchant-demo"].role == "merchant"
        assert accounts["supplier-demo"].role == "merchant"
        assert all(account.balance == 0 for account in accounts.values())
        ledgers = [
            simulator.ledger_for(node.node_id) for node in simulator.nodes
        ]
        assert len({id(ledger) for ledger in ledgers}) == len(simulator.nodes)
        assert all(
            ledger.snapshot() == ledgers[0].snapshot() for ledger in ledgers[1:]
        )
        with pytest.raises(ValueError, match="node_id"):
            simulator.ledger_for("rpi-99")
        assert set(simulator.account_public_keys) == set(accounts)
        assert set(simulator.validator_keypairs) == {
            node.node_id for node in simulator.nodes
        }
        assert all(
            isinstance(keypair, KeyPair)
            for keypair in simulator.account_keypairs.values()
        )
        assert all(
            validator is not account
            for validator in simulator.validator_keypairs.values()
            for account in simulator.account_keypairs.values()
        )
        all_keypairs = (
            *simulator.account_keypairs.values(),
            *simulator.validator_keypairs.values(),
        )
        for keypair in all_keypairs:
            assert keypair.secret_key.hex() not in repr(simulator.account_keypairs)
            assert keypair.secret_key.hex() not in repr(
                simulator.validator_keypairs
            )
            assert keypair.secret_key.hex() not in repr(simulator.nodes)
        for path in tmp_path.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                assert all(
                    keypair.secret_key not in content
                    for keypair in all_keypairs
                )


# --- Identité expéditeur et signature avant Ledger.apply ---------------------


@pytest.mark.asyncio
async def test_valid_mint_then_b2c_use_real_ledger(tmp_path, monkeypatch):
    async with running_simulator(tmp_path) as simulator:
        other_ledger_before = simulator.ledger_for("rpi-02").snapshot()
        original_apply = simulator.ledger_for("rpi-01").apply
        calls = []

        def apply_spy(tx, *, block_height):
            calls.append((tx.tx_id, block_height))
            return original_apply(tx, block_height=block_height)

        events = []
        original_verify = simulator.backend.verify

        def verify_spy(public_key, message, signature):
            events.append("verify")
            return original_verify(public_key, message, signature)

        def ordered_apply_spy(tx, *, block_height):
            events.append("apply")
            return apply_spy(tx, block_height=block_height)

        monkeypatch.setattr(simulator.backend, "verify", verify_spy)
        monkeypatch.setattr(simulator.ledger_for("rpi-01"), "apply", ordered_apply_spy)
        mint = signed_tx(simulator)
        mint_acceptance = await simulator.submit_transaction(
            mint, node_id="rpi-01", block_height=0
        )
        assert mint_acceptance.status == "accepted"
        assert mint_acceptance.block_height == 0
        assert simulator.ledger_for("rpi-01").balance("citizen-demo") == 100_000_000
        assert simulator.ledger_for("rpi-02").snapshot() == other_ledger_before

        b2c = signed_tx(
            simulator,
            sender="citizen-demo",
            recipient="merchant-demo",
            tx_type="B2C",
            amount=12_500_000,
        )
        b2c_acceptance = await simulator.submit_transaction(
            b2c, node_id="rpi-01", block_height=1
        )
        assert b2c_acceptance.status == "accepted"
        assert b2c_acceptance.block_height == 1
        assert simulator.ledger_for("rpi-01").balance("citizen-demo") == 87_500_000
        assert simulator.ledger_for("rpi-01").balance("merchant-demo") == 12_500_000
        assert simulator.ledger_for("rpi-02").snapshot() == other_ledger_before
        assert calls == [(mint.tx_id, 0), (b2c.tx_id, 1)]
        assert events == ["verify", "apply", "verify", "apply"]


@pytest.mark.asyncio
async def test_foreign_key_altered_signature_bad_lengths_and_tx_id_never_reach_apply(
    tmp_path,
    monkeypatch,
):
    async with running_simulator(tmp_path) as simulator:
        valid = signed_tx(simulator)
        foreign_keypair = simulator.account_keypairs["merchant-demo"]
        foreign = replace(
            valid,
            public_key=foreign_keypair.public_key,
            signature=b"\x00" * 3309,
        )
        foreign = replace(foreign, tx_id=compute_tx_id(foreign))
        foreign = replace(
            foreign,
            signature=simulator.backend.sign(
                foreign_keypair, foreign.canonical_payload()
            ),
        )
        altered_signature = replace(
            valid,
            signature=bytes([valid.signature[0] ^ 1]) + valid.signature[1:],
        )
        invalid_transactions = [
            foreign,
            altered_signature,
            replace(valid, tx_id="0" * 64),
            replace(valid, public_key=b"short"),
            replace(valid, public_key=bytearray(valid.public_key)),
            replace(valid, signature=b"short"),
            replace(valid, signature=bytearray(valid.signature)),
            replace(valid, sender="unknown-demo"),
        ]
        original_apply = simulator.ledger_for("rpi-01").apply
        apply_calls = []

        def apply_spy(tx, *, block_height):
            apply_calls.append(tx.tx_id)
            return original_apply(tx, block_height=block_height)

        verify_calls = []
        original_verify = simulator.backend.verify

        def verify_spy(public_key, message, signature):
            verify_calls.append(message)
            return original_verify(public_key, message, signature)

        monkeypatch.setattr(simulator.ledger_for("rpi-01"), "apply", apply_spy)
        monkeypatch.setattr(simulator.backend, "verify", verify_spy)
        for invalid in invalid_transactions:
            before = simulator.ledger_for("rpi-01").snapshot()
            acceptance = await simulator.submit_transaction(
                invalid, node_id="rpi-01"
            )
            assert acceptance.status == "rejected"
            assert acceptance.reason
            assert simulator.ledger_for("rpi-01").snapshot() == before
        assert apply_calls == []
        assert verify_calls == [altered_signature.canonical_payload()]


@pytest.mark.asyncio
async def test_valid_signature_with_ledger_rejection_leaves_snapshot_unchanged(
    tmp_path,
):
    async with running_simulator(tmp_path) as simulator:
        unfunded = signed_tx(
            simulator,
            sender="citizen-demo",
            recipient="merchant-demo",
            tx_type="B2C",
            amount=1,
        )
        before = simulator.ledger_for("rpi-01").snapshot()
        acceptance = await simulator.submit_transaction(
            unfunded, node_id="rpi-01"
        )
        assert acceptance.status == "rejected"
        assert "solde" in acceptance.reason
        assert simulator.ledger_for("rpi-01").snapshot() == before


# --- États par nœud, routage et partitions ----------------------------------


@pytest.mark.asyncio
async def test_two_plus_two_partition_heals_with_idempotent_votes_and_own_blocks(
    tmp_path,
):
    async with running_simulator(tmp_path) as simulator:
        initial_committee = simulator.committee
        assert initial_committee.quorum == 3
        proposal = make_proposal()
        target = propose_to_all(simulator, proposal)
        engines = {
            node.node_id: simulator.consensus_for(node.node_id)
            for node in simulator.nodes
        }
        assert len({id(engine) for engine in engines.values()}) == 4
        assert not hasattr(simulator, "ledger")
        assert not hasattr(simulator, "consensus")
        with pytest.raises(ValueError, match="node_id"):
            simulator.consensus_for("rpi-99")
        groups = (("rpi-01", "rpi-02"), ("rpi-03", "rpi-04"))
        simulator.set_partition(groups)
        with pytest.raises(ValueError, match="partition"):
            simulator.broadcast_vote(
                make_node_vote(simulator, "rpi-01", "prepare", target),
                sender_node_id="rpi-01",
                group=groups[1],
                proposal=proposal,
            )

        for group in groups:
            for voter_id in group:
                results = simulator.broadcast_vote(
                    make_node_vote(simulator, voter_id, "prepare", target),
                    sender_node_id=voter_id,
                    group=group,
                    proposal=proposal,
                )
                assert set(results) == set(group)
                assert all(
                    result.accepted and result.counted
                    for result in results.values()
                )
        for group in groups:
            for voter_id in group:
                results = simulator.broadcast_vote(
                    make_node_vote(simulator, voter_id, "commit", target),
                    sender_node_id=voter_id,
                    group=group,
                    proposal=proposal,
                )
                assert set(results) == set(group)
                assert all(
                    not result.accepted and not result.counted
                    for result in results.values()
                )
        for engine in engines.values():
            prepare = engine.state(0, "prepare", target)
            commit = engine.state(0, "commit", target)
            assert prepare.valid_votes == 2
            assert not prepare.prepared
            assert commit.valid_votes == 0
            assert not commit.finalized
            assert engine.drain_events() == []
        assert list(simulator.archive_storage.iter_blocks()) == []

        simulator.clear_partition()
        first_replay = simulator.broadcast_vote(
            make_node_vote(simulator, "rpi-01", "prepare", target),
            sender_node_id="rpi-01",
            proposal=proposal,
        )
        assert not first_replay["rpi-01"].counted
        assert not first_replay["rpi-02"].counted
        assert first_replay["rpi-03"].counted
        assert first_replay["rpi-04"].counted
        for voter_id in ("rpi-02", "rpi-03", "rpi-04"):
            results = simulator.broadcast_vote(
                make_node_vote(simulator, voter_id, "prepare", target),
                sender_node_id=voter_id,
                proposal=proposal,
            )
            assert set(results) == set(engines)
        for engine in engines.values():
            prepare = engine.state(0, "prepare", target)
            assert prepare.valid_votes == 4
            assert prepare.prepared

        for voter_id in engines:
            results = simulator.broadcast_vote(
                make_node_vote(simulator, voter_id, "commit", target),
                sender_node_id=voter_id,
                proposal=proposal,
            )
            assert set(results) == set(engines)
            assert all(result.accepted for result in results.values())
        for node_id, engine in engines.items():
            commit = engine.state(0, "commit", target)
            assert commit.valid_votes == 4
            assert commit.finalized
            assert engine.committee == initial_committee
            assert engine.committee.height == 0
            assert engine.drain_events() == ["BLOCK_FINALIZED"]
            stored = simulator.active_storages[node_id].read_block(0)
            assert stored.proposal == proposal

        for voter_id in engines:
            duplicates = simulator.broadcast_vote(
                make_node_vote(simulator, voter_id, "commit", target),
                sender_node_id=voter_id,
                proposal=proposal,
            )
            assert all(
                result.accepted and not result.counted
                for result in duplicates.values()
            )
        for node_id, engine in engines.items():
            assert engine.drain_events() == []
            assert len(list(simulator.active_storages[node_id].iter_blocks())) == 1
        assert list(simulator.archive_storage.iter_blocks()) == []


@pytest.mark.asyncio
async def test_partition_groups_must_be_disjoint_and_cover_exact_nodes(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        valid = (("rpi-01", "rpi-02"), ("rpi-03", "rpi-04"))
        simulator.set_partition(valid)
        invalid_groups = [
            (("rpi-01", "rpi-02"), ("rpi-02", "rpi-03", "rpi-04")),
            (("rpi-01", "rpi-02"), ("rpi-03",)),
            (("rpi-01", "rpi-02"), ("rpi-03", "rpi-04", "rpi-99")),
            (("rpi-01", "rpi-01"), ("rpi-02", "rpi-03", "rpi-04")),
            (("rpi-01", "rpi-02"), ()),
        ]
        for groups in invalid_groups:
            with pytest.raises(ValueError):
                simulator.set_partition(groups)
        with pytest.raises(ValueError):
            simulator.set_partition("rpi-01")
        simulator.clear_partition()


@pytest.mark.asyncio
async def test_compromised_and_offline_nodes_are_excluded_but_byzantine_direct_access_remains(
    tmp_path,
):
    async with running_simulator(tmp_path) as simulator:
        proposal = make_proposal()
        target = propose_to_all(simulator, proposal)
        simulator.set_node_status("rpi-03", "compromised")
        simulator.set_node_status("rpi-04", "compromised")
        for voter_id in ("rpi-01", "rpi-02"):
            results = simulator.broadcast_vote(
                make_node_vote(simulator, voter_id, "prepare", target),
                sender_node_id=voter_id,
                proposal=proposal,
            )
            assert set(results) == {"rpi-01", "rpi-02"}
        for node_id in ("rpi-01", "rpi-02"):
            state = simulator.consensus_for(node_id).state(0, "prepare", target)
            assert state.valid_votes == 2
            assert not state.prepared
        for node_id in ("rpi-03", "rpi-04"):
            assert simulator.consensus_for(node_id).state(
                0, "prepare", target
            ).valid_votes == 0

        compromised_vote = make_node_vote(simulator, "rpi-03", "prepare", target)
        assert simulator.broadcast_vote(
            compromised_vote, sender_node_id="rpi-03", proposal=proposal
        ) == {}
        byzantine_engine = simulator.consensus_for("rpi-03")
        first = byzantine_engine.submit_vote(
            compromised_vote, proposal=proposal
        )
        assert first.accepted and first.counted
        other_proposal = make_proposal(timestamp=1_700_000_001)
        other_target = compute_block_hash(other_proposal)
        fraud = byzantine_engine.submit_vote(
            make_node_vote(simulator, "rpi-03", "prepare", other_target),
            proposal=other_proposal,
        )
        assert fraud.event == "FRAUD_DETECTED"
        assert fraud.state.equivocators == ("rpi-03",)

        simulator.set_node_status("rpi-01", "offline")
        with pytest.raises(RuntimeError, match="offline"):
            simulator.broadcast_vote(
                make_node_vote(simulator, "rpi-01", "prepare", target),
                sender_node_id="rpi-01",
                proposal=proposal,
            )
        simulator.set_node_status("rpi-01", "healthy")
        simulator.set_node_status("rpi-02", "offline")
        results = simulator.broadcast_vote(
            make_node_vote(simulator, "rpi-01", "prepare", target),
            sender_node_id="rpi-01",
            proposal=proposal,
        )
        assert set(results) == {"rpi-01"}
        assert not results["rpi-01"].counted
        with pytest.raises(ValueError, match="node_id"):
            simulator.set_node_status("rpi-99", "offline")
        with pytest.raises(ValueError, match="statut"):
            simulator.set_node_status("rpi-01", "unknown")


# --- Runs, stockage atomique et annulation ----------------------------------


@pytest.mark.asyncio
async def test_metrics_snapshot_reads_nonempty_archive_once_without_file_changes(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path) as simulator:
        header = BlockHeader(
            version=1,
            height=0,
            timestamp=1_700_000_000,
            previous_hash=b"\x00" * 32,
            state_root=b"\x03" * 32,
            transactions_root=compute_transactions_root(()),
        )
        block = Block(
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
        for storage in simulator.active_storages.values():
            storage.append_block(block)
        simulator.archive_storage.append_block(block)

        expected_active = {
            node.node_id: StorageMetrics(
                node.storage_path, simulator.archive_storage.directory
            ).collect()["active"]
            for node in simulator.nodes
        }
        expected_archive = StorageMetrics(
            simulator.nodes[0].storage_path,
            simulator.archive_storage.directory,
        ).collect()["archive"]
        hashes_before = tree_hashes(tmp_path)
        archive_reads = []
        original_iter = metrics_module.iter_archive_blocks

        def counted_iter(path):
            archive_reads.append(Path(path))
            yield from original_iter(path)

        monkeypatch.setattr(metrics_module, "iter_archive_blocks", counted_iter)
        snapshot = simulator.metrics_snapshot()

        assert archive_reads == [simulator.archive_storage.blocks_path]
        storage = snapshot["storage"]
        assert storage["archive"] == expected_archive
        assert storage["active_node_bytes"] == {
            node_id: metrics["disk_bytes"]
            for node_id, metrics in expected_active.items()
        }
        assert storage["block_count"] == 5
        assert storage["canonical_bytes"] == 5 * len(encode_block(block))
        assert storage["active_bytes"] == sum(
            metrics["disk_bytes"] for metrics in expected_active.values()
        )
        assert storage["archive_bytes"] == expected_archive["disk_bytes"]
        assert tree_hashes(tmp_path) == hashes_before


@pytest.mark.asyncio
async def test_reset_awaits_cancellation_preserves_old_run_and_switches_current(
    tmp_path,
):
    config = make_config()
    async with running_simulator(tmp_path, config) as simulator:
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        old_hashes = tree_hashes(old_root)
        started = asyncio.Event()
        cleaned = asyncio.Event()

        async def blocking_scenario(sim, scenario_config):
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0)
                cleaned.set()
                raise

        task = await simulator.start_scenario(
            "blocking", config, runner=blocking_scenario
        )
        await started.wait()
        scenario_id = next(iter(simulator.scenario_tasks))
        assert simulator.scenario_tasks[scenario_id] is task
        assert run_task_names(old_run_id)

        await simulator.reset(config)
        new_run_id = simulator.run_id

        assert new_run_id != old_run_id
        assert uuid.UUID(new_run_id).version == 4
        assert config.run_id == old_run_id
        assert cleaned.is_set()
        assert task.done()
        assert task.cancelled()
        assert not run_task_names(old_run_id)
        assert not run_task_names(new_run_id)
        assert simulator.scenario_tasks == {}
        assert simulator.scenario_results == ()
        assert old_root.is_dir()
        assert tree_hashes(old_root) == old_hashes
        old_db = old_root / "nodes" / "rpi-01" / "node.db"
        connection = sqlite3.connect(
            f"{old_db.resolve().as_uri()}?mode=ro", uri=True
        )
        try:
            assert connection.execute("SELECT COUNT(*) FROM meta").fetchone() == (0,)
        finally:
            connection.close()
        with (old_root / "archive" / "blocks.bin").open("rb") as archive:
            assert archive.read() == b""
        assert tree_hashes(old_root) == old_hashes
        assert simulator.run_root != old_root
        assert simulator.run_root.parent == old_root.parent

        current = tmp_path / "current"
        assert current.is_file()
        assert not current.is_symlink()
        assert current.read_bytes() == f"{new_run_id}\n".encode("utf-8")
        assert not list(tmp_path.glob(".current-*"))
        for node in simulator.nodes:
            assert node.storage is not None
            assert node.storage_path == (
                simulator.run_root / "nodes" / node.node_id / "node.db"
            )
            assert node.storage_path.is_file()
        assert simulator.archive_storage.blocks_path.is_file()
        assert simulator.archive_storage.index_path.is_file()

        snapshot = simulator.metrics_snapshot()
        assert snapshot["run_id"] == new_run_id
        assert snapshot["run_root"] == str(simulator.run_root)
        assert old_run_id not in repr(snapshot)
        stale = await simulator.submit_transaction(
            signed_tx(simulator), node_id="rpi-01", run_id=old_run_id
        )
        assert stale.status == "rejected"
        with pytest.raises(ValueError, match="obsolète"):
            await simulator.start_scenario(
                "blocking", config, run_id=old_run_id, runner=blocking_scenario
            )


@pytest.mark.asyncio
async def test_reset_also_awaits_run_scenario_caller_without_orphan(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        started = asyncio.Event()
        cleaned = asyncio.Event()

        async def blocking_scenario(sim, config):
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0)
                cleaned.set()
                raise

        caller = asyncio.create_task(
            simulator.run_scenario(
                "blocking", simulator.config, runner=blocking_scenario
            )
        )
        await started.wait()
        await simulator.reset(simulator.config)

        assert cleaned.is_set()
        assert caller.done()
        assert caller.cancelled()
        assert caller not in asyncio.all_tasks()
        assert not run_task_names(old_run_id)
        assert not run_task_names(simulator.run_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("api", ["start_scenario", "run_scenario"])
async def test_reset_tracks_finishing_scenario_and_its_waiter(
    tmp_path,
    monkeypatch,
    api,
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        original_finish = simulator._finish_scenario
        finishing = asyncio.Event()
        release = asyncio.Event()

        async def paused_finish(run_id, scenario_id, result):
            await original_finish(run_id, scenario_id, result)
            finishing.set()
            await release.wait()

        async def quick_scenario(sim, config):
            return {"value": 42}

        monkeypatch.setattr(simulator, "_finish_scenario", paused_finish)
        if api == "start_scenario":
            handle = await simulator.start_scenario(
                "quick", simulator.config, runner=quick_scenario
            )

            async def await_handle():
                return await handle

            caller = asyncio.create_task(await_handle())
        else:
            caller = asyncio.create_task(
                simulator.run_scenario(
                    "quick", simulator.config, runner=quick_scenario
                )
            )
        await finishing.wait()
        reset_task = asyncio.create_task(simulator.reset(simulator.config))
        for _ in range(5):
            await asyncio.sleep(0)
        orphan_during_reset = reset_task.done() and not caller.done()
        release.set()
        await asyncio.gather(reset_task, caller, return_exceptions=True)

        assert not orphan_during_reset
        assert caller.done()
        assert not run_task_names(old_run_id)
        assert not run_task_names(simulator.run_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["reset", "close"])
async def test_reentrant_transition_is_refused_before_any_mutation(
    tmp_path, operation
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        current_before = (tmp_path / "current").read_bytes()
        observed = {}

        async def reentrant_scenario(sim, config):
            current = asyncio.current_task()
            registrations_before = dict(sim.scenario_tasks)
            observed["tracked_before"] = current in sim._scenario_tasks_by_run[
                old_run_id
            ]
            try:
                if operation == "reset":
                    await sim.reset(config)
                else:
                    await sim.close()
            except RuntimeError as exc:
                observed["error"] = str(exc)
                observed["run_intact"] = (
                    sim.run_id == old_run_id and sim.run_root == old_root
                )
                observed["registry_intact"] = (
                    sim.scenario_tasks == registrations_before
                    and current in sim._scenario_tasks_by_run[old_run_id]
                )
                observed["current_intact"] = (
                    tmp_path / "current"
                ).read_bytes() == current_before
            return {"value": 42}

        handle = await simulator.start_scenario(
            "reentrant", simulator.config, runner=reentrant_scenario
        )
        result = await handle

        assert result.status == "completed"
        assert observed["tracked_before"]
        assert "réentrante" in observed["error"]
        assert observed["run_intact"]
        assert observed["registry_intact"]
        assert observed["current_intact"]
        assert simulator.run_id == old_run_id
        assert simulator.run_root == old_root
        assert (tmp_path / "current").read_bytes() == current_before
        assert not simulator._closed
        assert not run_task_names(old_run_id)
        acceptance = await simulator.submit_transaction(
            signed_tx(simulator), node_id="rpi-01"
        )
        assert acceptance.status == "accepted"


@pytest.mark.asyncio
@pytest.mark.parametrize("api", ["start_scenario", "run_scenario"])
@pytest.mark.parametrize("operation", ["reset", "close"])
async def test_transition_awaits_both_caller_apis_without_double_cancellation(
    tmp_path, api, operation
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        started = asyncio.Event()
        scenario_cleanup_started = asyncio.Event()
        scenario_cleanup_finished = asyncio.Event()
        caller_cleanup_started = asyncio.Event()
        caller_cleanup_finished = asyncio.Event()

        async def blocking_scenario(sim, config):
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                scenario_cleanup_started.set()
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                scenario_cleanup_finished.set()
                raise

        async def cleanup_on_cancellation(awaitable):
            try:
                return await awaitable
            except asyncio.CancelledError:
                caller_cleanup_started.set()
                await asyncio.sleep(0)
                await asyncio.sleep(0)
                caller_cleanup_finished.set()
                raise

        handle = None
        if api == "start_scenario":
            handle = await simulator.start_scenario(
                "blocking", simulator.config, runner=blocking_scenario
            )
            caller = asyncio.create_task(cleanup_on_cancellation(handle))
        else:
            caller = asyncio.create_task(
                cleanup_on_cancellation(
                    simulator.run_scenario(
                        "blocking",
                        simulator.config,
                        runner=blocking_scenario,
                    )
                )
            )
        await started.wait()
        await asyncio.sleep(0)

        if operation == "reset":
            await simulator.reset(simulator.config)
        else:
            await simulator.close()

        assert scenario_cleanup_started.is_set()
        assert scenario_cleanup_finished.is_set()
        assert caller_cleanup_started.is_set()
        assert caller_cleanup_finished.is_set()
        assert caller.done() and caller.cancelled()
        assert caller not in asyncio.all_tasks()
        if handle is not None:
            assert handle.done() and handle.cancelled()
        assert not run_task_names(old_run_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("source", ["scenario", "caller"])
@pytest.mark.parametrize("outer_operation", ["reset", "close"])
@pytest.mark.parametrize("inner_operation", ["reset", "close", "configure"])
async def test_cleanup_transition_is_rejected_before_transition_lock(
    tmp_path, source, outer_operation, inner_operation
):
    """I2 : le préflight précède le verrou déjà détenu par la transition externe."""
    config = make_config()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=simulated_backend(),
        clock=SimulatedClock(),
    )
    await simulator.configure(config)
    old_run_id = simulator.run_id
    started = asyncio.Event()
    observed = {}
    outer_task = None
    caller = None
    scenario_task = None

    async def reentrant_transition():
        try:
            if inner_operation == "reset":
                await simulator.reset(config)
            elif inner_operation == "close":
                await simulator.close()
            else:
                await simulator.configure(config)
        except RuntimeError as exc:
            observed["error"] = str(exc)
            observed["run_id"] = simulator.run_id
            observed["accepting"] = (
                simulator._run.accepting if simulator._run is not None else None
            )

    async def blocking_scenario(sim, scenario_config):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            if source == "scenario":
                await reentrant_transition()

    try:
        if source == "scenario":
            handle = await simulator.start_scenario(
                "blocking", config, runner=blocking_scenario
            )
            scenario_task = handle._task
        else:
            async def call_scenario():
                try:
                    return await simulator.run_scenario(
                        "blocking", config, runner=blocking_scenario
                    )
                finally:
                    await reentrant_transition()

            caller = asyncio.create_task(call_scenario())

        await asyncio.wait_for(started.wait(), timeout=1)
        if scenario_task is None:
            scenario_task = next(
                iter(simulator._scenario_tasks_by_run[old_run_id])
            )
        await asyncio.sleep(0)

        if outer_operation == "reset":
            outer_task = asyncio.create_task(simulator.reset(config))
        else:
            outer_task = asyncio.create_task(simulator.close())
        await asyncio.wait_for(outer_task, timeout=1)

        assert "réentrante" in observed["error"]
        assert observed["run_id"] == old_run_id
        assert observed["accepting"] is False
        assert not run_task_names(old_run_id)
        if outer_operation == "reset":
            assert simulator.run_id != old_run_id
            assert not simulator._closed
            assert not run_task_names(simulator.run_id)
            acceptance = await simulator.submit_transaction(
                signed_tx(simulator), node_id="rpi-01"
            )
            assert acceptance.status == "accepted"
        else:
            assert simulator._closed
    finally:
        await _cancel_tasks(outer_task, caller, scenario_task)
        with suppress(Exception):
            await asyncio.wait_for(simulator.close(), timeout=1)


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["reset", "close"])
@pytest.mark.parametrize("phase", ["during", "after"])
async def test_late_scenario_handle_is_obsolete_during_and_after_transition(
    tmp_path, operation, phase
):
    """I3 : un handle non enregistré ne doit jamais attendre l'ancienne tâche."""
    config = make_config()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=simulated_backend(),
        clock=SimulatedClock(),
    )
    await simulator.configure(config)
    old_run_id = simulator.run_id
    started = asyncio.Event()
    cleanup_started = asyncio.Event()
    release_cleanup = asyncio.Event()
    transition_task = None
    late_caller = None
    scenario_task = None

    async def blocking_scenario(sim, scenario_config):
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            cleanup_started.set()
            await release_cleanup.wait()
            raise

    async def await_late_handle(handle):
        try:
            return await handle
        except RuntimeError as exc:
            return str(exc)
        except asyncio.CancelledError:
            return "cancelled"

    try:
        handle = await simulator.start_scenario(
            "blocking", config, runner=blocking_scenario
        )
        scenario_task = handle._task
        await asyncio.wait_for(started.wait(), timeout=1)
        if operation == "reset":
            transition_task = asyncio.create_task(simulator.reset(config))
        else:
            transition_task = asyncio.create_task(simulator.close())
        await asyncio.wait_for(cleanup_started.wait(), timeout=1)

        if phase == "after":
            release_cleanup.set()
            await asyncio.wait_for(transition_task, timeout=1)

        late_caller = asyncio.create_task(await_late_handle(handle))
        outcome = await asyncio.wait_for(
            asyncio.shield(late_caller), timeout=1
        )
        assert "run de scénario obsolète" in outcome

        if phase == "during":
            assert not transition_task.done()
            assert simulator.run_id == old_run_id
            assert not simulator._run.accepting
            release_cleanup.set()
            await asyncio.wait_for(transition_task, timeout=1)
        assert not run_task_names(old_run_id)
    finally:
        release_cleanup.set()
        await _cancel_tasks(late_caller, transition_task, scenario_task)
        with suppress(Exception):
            await asyncio.wait_for(simulator.close(), timeout=1)


@pytest.mark.asyncio
async def test_reset_keeps_old_run_retiring_until_tracked_caller_cleanup(
    tmp_path,
):
    """Le nouvel run reste invisible et un awaiter suivi n'est pas reconduit."""
    config = make_config()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=simulated_backend(),
        clock=SimulatedClock(),
    )
    await simulator.configure(config)
    old_run_id = simulator.run_id
    started = asyncio.Event()
    scenario_cleanup_started = asyncio.Event()
    release_scenario = asyncio.Event()
    caller_cleanup_started = asyncio.Event()
    release_caller = asyncio.Event()
    reset_task = None
    caller = None
    scenario_task = None

    async def blocking_scenario(sim, scenario_config):
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            scenario_cleanup_started.set()
            await release_scenario.wait()
            raise

    async def await_handle(handle):
        try:
            return await handle
        except asyncio.CancelledError:
            caller_cleanup_started.set()
            await release_caller.wait()
            raise

    try:
        handle = await simulator.start_scenario(
            "blocking", config, runner=blocking_scenario
        )
        scenario_task = handle._task
        caller = asyncio.create_task(await_handle(handle))
        await asyncio.wait_for(started.wait(), timeout=1)
        await asyncio.sleep(0)
        assert caller in simulator._scenario_waiters_by_run[old_run_id]

        reset_task = asyncio.create_task(simulator.reset(config))
        await asyncio.wait_for(scenario_cleanup_started.wait(), timeout=1)

        assert simulator.run_id == old_run_id
        assert not simulator._run.accepting
        assert scenario_task in simulator._scenario_tasks_by_run[old_run_id]
        assert caller in simulator._scenario_waiters_by_run[old_run_id]
        current_during_cleanup = (tmp_path / "current").read_text().strip()
        assert current_during_cleanup != old_run_id
        assert not reset_task.done()

        release_scenario.set()
        await asyncio.wait_for(caller_cleanup_started.wait(), timeout=1)
        assert not reset_task.done()
        assert simulator.run_id == old_run_id
        assert caller.cancelling() == 0

        release_caller.set()
        await asyncio.wait_for(reset_task, timeout=1)
        with pytest.raises(asyncio.CancelledError):
            await caller
        assert caller.cancelling() == 0
        assert simulator.run_id != old_run_id
        assert (tmp_path / "current").read_text().strip() == simulator.run_id
        assert old_run_id not in simulator._scenario_tasks_by_run
        assert old_run_id not in simulator._scenario_waiters_by_run
        assert old_run_id in simulator._scenario_history
        assert not run_task_names(old_run_id)
        assert not run_task_names(simulator.run_id)
    finally:
        release_scenario.set()
        release_caller.set()
        await _cancel_tasks(reset_task, caller, scenario_task)
        with suppress(Exception):
            await asyncio.wait_for(simulator.close(), timeout=1)


@pytest.mark.asyncio
async def test_old_runner_cleanup_cannot_mutate_or_create_work_in_replacement(
    tmp_path,
):
    """N1 : toutes les mutations du cleanup restent confinées à l'ancien run."""
    config = make_config()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=simulated_backend(),
        clock=SimulatedClock(),
    )
    await simulator.configure(config)
    old_run_id = simulator.run_id
    started = asyncio.Event()
    observed = {}
    scenario_task = None

    async def late_runner(sim, scenario_config):
        await asyncio.Event().wait()

    async def old_scenario(sim, scenario_config):
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            try:
                await sim.register_scenario("late-registered", late_runner)
                observed["register"] = "returned"
            except Exception as exc:  # noqa: BLE001 - observation du RED
                observed["register"] = exc
            try:
                late_handle = await sim.start_scenario(
                    "late", runner=late_runner
                )
                observed["start"] = "returned"
                observed["late_handle"] = late_handle
            except Exception as exc:  # noqa: BLE001 - observation du RED
                observed["start"] = exc

            acceptance = await sim.submit_transaction(
                signed_tx(sim), node_id="rpi-01"
            )
            observed["submit"] = acceptance

            mutations = {
                "status": lambda: sim.set_node_status("rpi-04", "offline"),
                "partition": lambda: sim.set_partition(
                    tuple((node.node_id,) for node in sim.nodes)
                ),
            }
            proposal = make_proposal()
            target = compute_block_hash(proposal)
            vote = make_node_vote(sim, "rpi-01", "prepare", target)
            mutations["vote"] = lambda: sim.broadcast_vote(
                vote,
                sender_node_id="rpi-01",
                proposal=proposal,
            )
            mutations["clear"] = sim.clear_partition
            observed["target"] = target
            for name, mutation in mutations.items():
                try:
                    mutation()
                    observed[name] = "returned"
                except Exception as exc:  # noqa: BLE001 - observation du RED
                    observed[name] = exc

    try:
        handle = await simulator.start_scenario(
            "old", config, runner=old_scenario
        )
        scenario_task = handle._task
        await asyncio.wait_for(started.wait(), timeout=1)
        await asyncio.wait_for(simulator.reset(config), timeout=1)

        for name in ("register", "start", "status", "partition", "vote", "clear"):
            assert isinstance(observed[name], RuntimeError), (name, observed[name])
            assert "transition" in str(observed[name])
        acceptance = observed["submit"]
        assert acceptance.status == "rejected"
        assert "transition" in acceptance.reason
        assert "late_handle" not in observed
        assert "late-registered" not in simulator._scenario_runners

        new_run_id = simulator.run_id
        assert new_run_id != old_run_id
        assert not run_task_names(old_run_id)
        assert not run_task_names(new_run_id)
        assert simulator.scenario_tasks == {}
        assert simulator._run.partition is None
        assert all(node.status == "healthy" for node in simulator.nodes)
        assert all(
            simulator.ledger_for(node.node_id).balance("citizen-demo") == 0
            for node in simulator.nodes
        )
        assert all(
            simulator.consensus_for(node.node_id)
            .state(0, "prepare", observed["target"])
            .valid_votes
            == 0
            for node in simulator.nodes
        )
    finally:
        late_handle = observed.get("late_handle")
        late_task = late_handle._task if late_handle is not None else None
        await _cancel_tasks(scenario_task, late_task)
        with suppress(Exception):
            await asyncio.wait_for(simulator.close(), timeout=1)


@pytest.mark.asyncio
@pytest.mark.parametrize("failure", ["construction", "replace"])
async def test_failed_preparation_preserves_active_scenario_caller_and_registries(
    tmp_path, monkeypatch, failure
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        started = asyncio.Event()
        release = asyncio.Event()

        async def blocking_scenario(sim, config):
            started.set()
            await release.wait()
            return {"value": 42}

        caller = asyncio.create_task(
            simulator.run_scenario(
                "blocking", simulator.config, runner=blocking_scenario
            )
        )
        await started.wait()
        await asyncio.sleep(0)
        registrations_before = dict(simulator.scenario_tasks)
        tasks_before = set(simulator._scenario_tasks_by_run[old_run_id])
        waiters_before = set(simulator._scenario_waiters_by_run[old_run_id])
        current_before = (tmp_path / "current").read_bytes()

        if failure == "construction":
            def fail_storage(path):
                raise OSError("initialisation injectée")

            monkeypatch.setattr(
                simulator_module, "ActiveNodeStorage", fail_storage
            )
            expected_error = "initialisation injectée"
        else:
            def fail_replace(source, destination):
                raise OSError("remplacement injecté")

            monkeypatch.setattr(simulator_module.os, "replace", fail_replace)
            expected_error = "remplacement injecté"

        with pytest.raises(OSError, match=expected_error):
            await simulator.reset(simulator.config)

        assert simulator.run_id == old_run_id
        assert (tmp_path / "current").read_bytes() == current_before
        assert not caller.done()
        assert simulator.scenario_tasks == registrations_before
        assert simulator._scenario_tasks_by_run[old_run_id] == tasks_before
        assert simulator._scenario_waiters_by_run[old_run_id] == waiters_before
        assert all(not task.done() for task in tasks_before)
        acceptance = await simulator.submit_transaction(
            signed_tx(simulator), node_id="rpi-01"
        )
        assert acceptance.status == "accepted"

        release.set()
        result = await caller
        assert result.status == "completed"
        assert result.result == {"value": 42}


@pytest.mark.asyncio
async def test_old_run_close_error_is_structured_warning_after_committed_switch(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        old_storage = simulator.active_storages["rpi-01"]
        replace_called = False
        original_replace = simulator_module.os.replace

        def observed_replace(source, destination):
            nonlocal replace_called
            replace_called = True
            return original_replace(source, destination)

        def fail_close():
            raise OSError("fermeture ancienne injectée")

        monkeypatch.setattr(simulator_module.os, "replace", observed_replace)
        monkeypatch.setattr(old_storage, "close", fail_close)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            await simulator.reset(simulator.config)

        assert replace_called
        assert caught == []
        assert simulator.run_id != old_run_id
        assert (tmp_path / "current").read_bytes() == (
            f"{simulator.run_id}\n".encode()
        )
        assert len(simulator.cleanup_warnings) == 1
        warning = simulator.cleanup_warnings[0]
        assert warning.run_id == old_run_id
        assert isinstance(warning.error, OSError)
        assert "fermeture ancienne injectée" in str(warning.error)
        acceptance = await simulator.submit_transaction(
            signed_tx(simulator), node_id="rpi-01"
        )
        assert acceptance.status == "accepted"


@pytest.mark.asyncio
async def test_atomic_replace_failure_preserves_old_current_and_accepting_run(
    tmp_path,
    monkeypatch,
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        old_hashes = tree_hashes(old_root)

        def fail_replace(source, destination):
            raise OSError("remplacement injecté")

        monkeypatch.setattr(simulator_module.os, "replace", fail_replace)
        with pytest.raises(OSError, match="remplacement injecté"):
            await simulator.reset(simulator.config)

        assert simulator.run_id == old_run_id
        assert simulator.run_root == old_root
        assert (tmp_path / "current").read_bytes() == f"{old_run_id}\n".encode()
        assert tree_hashes(old_root) == old_hashes
        assert not list(tmp_path.glob(".current-*"))
        acceptance = await simulator.submit_transaction(
            signed_tx(simulator), node_id="rpi-01"
        )
        assert acceptance.status == "accepted"


@pytest.mark.asyncio
async def test_failed_new_run_initialization_keeps_old_current_and_state(
    tmp_path,
    monkeypatch,
):
    async with running_simulator(tmp_path) as simulator:
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        old_hashes = tree_hashes(old_root)

        def fail_storage(path):
            raise OSError("initialisation injectée")

        monkeypatch.setattr(simulator_module, "ActiveNodeStorage", fail_storage)
        with pytest.raises(OSError, match="initialisation injectée"):
            await simulator.reset(make_config())

        assert simulator.run_id == old_run_id
        assert simulator.run_root == old_root
        assert (tmp_path / "current").read_text(encoding="utf-8") == (
            f"{old_run_id}\n"
        )
        assert tree_hashes(old_root) == old_hashes
        assert simulator.metrics_snapshot()["run_id"] == old_run_id


@pytest.mark.asyncio
async def test_scenario_results_history_is_separate_from_active_tasks(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        async def quick_scenario(sim, config):
            return {"value": 42}

        result = await simulator.run_scenario(
            "quick", simulator.config, runner=quick_scenario
        )
        assert result.status == "completed"
        assert result.result == {"value": 42}
        assert simulator.scenario_tasks == {}
        assert simulator.scenario_results == (result,)


@pytest.mark.asyncio
async def test_scenario_result_keeps_its_own_canonical_name_on_alias_success(
    tmp_path,
):
    async with running_simulator(tmp_path) as simulator:
        class Runner:
            canonical_name = "owner-canonical"

            async def run(self, sim, config):
                return ScenarioResult(
                    scenario_id="raw-id",
                    requested_name="raw-requested",
                    canonical_name="raw-canonical",
                    status="completed",
                    result={"value": 42},
                )

        result = await simulator.run_scenario(
            "public-alias", simulator.config, runner=Runner().run
        )
        assert result.status == "completed"
        assert result.requested_name == "public-alias"
        assert result.canonical_name == "raw-canonical"
        assert result.result == {"value": 42}


@pytest.mark.asyncio
async def test_mapping_success_keeps_requested_name_as_canonical_on_alias(
    tmp_path,
):
    async with running_simulator(tmp_path) as simulator:
        class Runner:
            canonical_name = "owner-canonical"

            async def run(self, sim, config):
                return {"value": 42, "canonical_name": "mapping-value"}

        result = await simulator.run_scenario(
            "public-alias", simulator.config, runner=Runner().run
        )
        assert result.status == "completed"
        assert result.requested_name == result.canonical_name == "public-alias"
        assert result.result == {
            "value": 42,
            "canonical_name": "mapping-value",
        }


@pytest.mark.asyncio
async def test_scenario_error_uses_runner_owner_canonical_name_on_alias(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        class Runner:
            canonical_name = "owner-canonical"

            async def run(self, sim, config):
                raise RuntimeError("échec injecté")

        result = await simulator.run_scenario(
            "public-alias", simulator.config, runner=Runner().run
        )
        assert result.status == "failed"
        assert result.requested_name == "public-alias"
        assert result.canonical_name == "owner-canonical"
        assert result.error == "échec injecté"

        missing = await simulator.run_scenario("missing")
        assert missing.status == "failed"
        assert missing.requested_name == missing.canonical_name == "missing"


@pytest.mark.asyncio
async def test_scenario_error_falls_back_when_canonical_name_descriptor_raises(
    tmp_path,
):
    async with running_simulator(tmp_path) as simulator:
        class Runner:
            @property
            def canonical_name(self):
                raise RuntimeError("nom canonique indisponible")

            async def run(self, sim, config):
                raise RuntimeError("échec injecté")

        result = await simulator.run_scenario(
            "public-alias", simulator.config, runner=Runner().run
        )
        assert result.status == "failed"
        assert result.requested_name == result.canonical_name == "public-alias"
        assert result.error == "échec injecté"
        assert simulator.scenario_tasks == {}
        assert simulator.scenario_results == (result,)


@pytest.mark.asyncio
async def test_close_is_idempotent_terminal_and_awaits_scenario_cleanup(tmp_path):
    config = make_config()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=simulated_backend(),
        clock=SimulatedClock(),
    )
    await simulator.configure(config)
    run_id = simulator.run_id
    started = asyncio.Event()
    cleaned = asyncio.Event()

    async def blocking_scenario(sim, scenario_config):
        started.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            await asyncio.sleep(0)
            cleaned.set()
            raise

    task = await simulator.start_scenario(
        "blocking", config, runner=blocking_scenario
    )
    await started.wait()
    tx = signed_tx(simulator)
    await simulator.close()
    await simulator.close()

    assert cleaned.is_set()
    assert task.cancelled()
    assert not run_task_names(run_id)
    assert (
        await simulator.submit_transaction(tx, node_id="rpi-01")
    ).status == "rejected"
    with pytest.raises(RuntimeError, match="fermé"):
        await simulator.start_scenario("blocking", config, runner=blocking_scenario)
    with pytest.raises(RuntimeError, match="fermé"):
        await simulator.reset(config)


@pytest.mark.asyncio
async def test_current_is_replaced_atomically_not_a_symlink(tmp_path):
    async with running_simulator(tmp_path) as simulator:
        current = tmp_path / "current"
        assert os.path.isfile(current)
        assert not os.path.islink(current)
        first = current.read_bytes()
        await simulator.reset(simulator.config)
        second = current.read_bytes()
        assert first != second
        assert second == f"{simulator.run_id}\n".encode()
