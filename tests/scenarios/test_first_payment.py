"""Tests TDD du scénario first_payment et de ses garanties de reprise."""

from __future__ import annotations

import hashlib
import importlib
import itertools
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
from le_maillon.domain.models import SIGNATURE_BYTES, Transaction
from le_maillon.network.consensus import vote_signing_payload
from le_maillon.network.light_client import LightClient
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import (
    compute_block_hash,
    compute_tx_id,
    decode_account_leaf,
    encode_block,
)


def _first_payment_module():
    return importlib.import_module("le_maillon.scenarios.first_payment")


def _backend():
    try:
        return PQCryptoMLDSA65Backend()
    except BackendUnavailableError:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return SimulatedMLDSA65Backend(seed=13013)


@asynccontextmanager
async def _running_simulator(tmp_path: Path, *, checkpoint_interval: int = 5):
    backend = _backend()
    config = SimulatorConfig(
        economy=EconomyConfig(lock_duration_days=0),
        network=NetworkConfig(),
        node_count=4,
        pruning=PruningConfig(
            retention_blocks=20, checkpoint_interval=checkpoint_interval
        ),
        crypto_backend=(
            "simulated" if backend.info.mode == "simulated" else "pqcrypto"
        ),
    )
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend,
        clock=SimulatedClock(start_ms=1_700_000_000_000),
    )
    await simulator.configure(config)
    try:
        yield simulator, backend
    finally:
        await simulator.close()


def _signed_tx(
    simulator: NetworkSimulator,
    *,
    sender: str,
    recipient: str,
    tx_type: str,
    amount: int,
) -> Transaction:
    keypair = simulator.account_keypairs[sender]
    unsigned = Transaction(
        tx_id="",
        type=tx_type,  # type: ignore[arg-type]
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=f"first_payment:{tx_type}",
        created_at_ms=simulator.clock.now_ms(),
        lock_duration_ms=simulator.config.economy.lock_duration_days * 86_400_000,
        nonce=1,
        public_key=keypair.public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
        fee_amount=0,
        net_amount=0,
    )
    identified = replace(unsigned, tx_id=compute_tx_id(unsigned))
    return replace(
        identified,
        signature=simulator.backend.sign(keypair, identified.canonical_payload()),
    )


def _mint(simulator: NetworkSimulator) -> Transaction:
    return _signed_tx(
        simulator,
        sender="association-demo",
        recipient="citizen-demo",
        tx_type="mint",
        amount=100_000_000,
    )


def _logical_block_hashes(simulator: NetworkSimulator) -> dict[str, tuple[str, ...]]:
    return {
        node.node_id: tuple(
            hashlib.sha256(encode_block(block)).hexdigest()
            for block in simulator.active_storages[node.node_id].iter_blocks()
        )
        for node in simulator.nodes
    }


def _archive_hashes(simulator: NetworkSimulator) -> dict[str, str]:
    archive = simulator.archive_storage
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in (archive.blocks_path, archive.index_path)
    }


@pytest.mark.asyncio
async def test_first_payment_end_to_end_signatures_balances_archive_and_light_proof(
    tmp_path,
):
    async with _running_simulator(tmp_path) as (simulator, backend):
        registry = importlib.import_module("le_maillon.scenarios.registry")
        runner = await registry.register_scenarios(simulator)
        assert callable(runner)
        assert "first_payment" in simulator._scenario_runners
        assert "first-payment" not in simulator._scenario_runners

        handle = await simulator.start_scenario("first_payment")
        result = await handle
        assert result.status == "completed", result.error
        assert result.requested_name == result.canonical_name == "first_payment"
        assert result.result["crypto_mode"] == backend.info.mode

        first_payment = _first_payment_module()
        demo = await first_payment.ensure_demo_funds(simulator)
        assert (demo.mint.amount, demo.b2c.amount, demo.b2b.amount) == (
            100_000_000,
            12_500_000,
            5_000_000,
        )
        assert len(demo.blocks) == 3
        assert demo.light_proof is not None and demo.proof_bundle is not None
        assert demo.proof_bundle.manifest.k == 3
        assert demo.proof_bundle.manifest.m == 4
        assert len(demo.fragments) == 4
        assert {"PAYMENT_ACCEPTED", "BLOCK_FINALIZED", "PQC_VERIFIED"}.issubset(
            set(demo.events)
        )
        assert demo.events.count("PAYMENT_ACCEPTED") >= 3
        assert demo.events.count("BLOCK_FINALIZED") >= 3

        expected = (
            ("mint", "association-demo", "citizen-demo", 100_000_000),
            ("B2C", "citizen-demo", "merchant-demo", 12_500_000),
            ("B2B", "merchant-demo", "supplier-demo", 5_000_000),
        )
        archived = list(simulator.archive_storage.iter_blocks())
        assert [block.proposal.header.height for block in archived] == [0, 1, 2]
        for node in simulator.nodes:
            node_id = node.node_id
            storage = simulator.active_storages[node_id]
            blocks = list(storage.iter_blocks())
            assert [block.proposal.header.height for block in blocks] == [0, 1, 2]
            assert blocks == archived
            engine = simulator.consensus_for(node_id)
            for block in blocks:
                height = block.proposal.header.height
                target = compute_block_hash(block.proposal)
                assert engine.state(height, "prepare", target).valid_votes == 4
                assert engine.state(height, "commit", target).valid_votes == 4
            ledger = simulator.ledger_for(node_id)
            assert ledger.balance("citizen-demo") == 87_500_000
            assert ledger.balance("merchant-demo") == 7_500_000
            assert ledger.balance("supplier-demo") == 5_000_000
            state = ledger.snapshot()
            assert state.minted_total == 100_000_000
            assert state.burned_total == 0
            assert state.minted_total == sum(
                account.balance for account in state.accounts
            ) + state.burned_total
            assert dict(state.nonces)["association-demo"] == 1
            assert dict(state.nonces)["citizen-demo"] == 1
            assert dict(state.nonces)["merchant-demo"] == 1
            persisted_state = storage._require_conn().execute(
                "SELECT value FROM meta WHERE key = 'ledger_state'"
            ).fetchone()
            assert persisted_state is not None
            assert persisted_state[0] == state.canonical_payload()
            conn = storage._require_conn()
            assert conn.execute(
                "SELECT COUNT(*) FROM transactions"
            ).fetchone() == (3,)
            assert conn.execute(
                "SELECT COUNT(DISTINCT tx_id) FROM transactions"
            ).fetchone() == (3,)
            assert dict(
                conn.execute(
                    "SELECT round, COUNT(*) FROM votes GROUP BY round"
                ).fetchall()
            ) == {
                "prepare": 12,
                "commit": 3 * simulator.committee.quorum,
            }

        for block, fields in zip(archived, expected, strict=True):
            assert len(block.proposal.transactions) == 1
            tx = block.proposal.transactions[0]
            assert (tx.type, tx.sender, tx.recipient, tx.amount) == fields
            assert len(tx.public_key) == 1952
            assert len(tx.signature) == 3309
            assert compute_tx_id(tx) == tx.tx_id
            assert (
                backend.verify(tx.public_key, tx.canonical_payload(), tx.signature)
                is True
            )
            assert len(block.prepare_votes) == 4
            assert {vote.voter_id for vote in block.prepare_votes} == set(
                simulator.validator_keypairs
            )
            assert len(block.commit_votes) >= simulator.committee.quorum
            for votes in (block.prepare_votes, block.commit_votes):
                voter_ids = [vote.voter_id for vote in votes]
                assert len(voter_ids) == len(set(voter_ids))
                assert set(voter_ids) <= set(simulator.validator_keypairs)
            for vote in (*block.prepare_votes, *block.commit_votes):
                assert len(vote.public_key) == 1952
                assert len(vote.signature) == 3309
                assert vote.public_key == simulator.validator_keypairs[
                    vote.voter_id
                ].public_key
                assert (
                    backend.verify(
                        vote.public_key,
                        vote_signing_payload(vote),
                        vote.signature,
                    )
                    is True
                )

        b2b_block = demo.blocks[2]
        manifest = b2b_block.proposal.proof_manifest
        assert manifest == demo.proof_bundle.manifest
        assert demo.light_proof.header == b2b_block.proposal.header
        assert decode_account_leaf(
            demo.light_proof.state_merkle_proof.canonical_leaf
        ).account_id == demo.b2b.sender
        client = LightClient()
        assert client.__dict__ == {}
        for fragments in itertools.combinations(demo.fragments, 3):
            verified = client.verify(b2b_block, manifest, fragments)
            assert verified.accepted is True
            assert verified.event == "PAYMENT_ACCEPTED"
            assert verified.block_hash == compute_block_hash(b2b_block.proposal)
            assert verified.tx_id == demo.b2b.tx_id
            assert verified.state_root == b2b_block.proposal.header.state_root
        altered = replace(
            demo.fragments[0],
            payload=bytes([demo.fragments[0].payload[0] ^ 1])
            + demo.fragments[0].payload[1:],
        )
        rejected = client.verify(
            b2b_block, manifest, (altered, *demo.fragments[1:3])
        )
        assert rejected.accepted is False
        assert rejected.event == "FRAUD_DETECTED"
        assert client.__dict__ == {}

        assert backend.info.public_key_bytes == 1952
        assert backend.info.signature_bytes == 3309
        secrets = [
            keypair.secret_key
            for keypair in (
                *simulator.account_keypairs.values(),
                *simulator.validator_keypairs.values(),
            )
        ]
        assert all(secret.hex() not in repr(result.result) for secret in secrets)
        assert all(secret.hex() not in repr(demo) for secret in secrets)
        for path in tmp_path.rglob("*"):
            if path.is_file():
                content = path.read_bytes()
                assert all(secret not in content for secret in secrets)


@pytest.mark.asyncio
async def test_atomic_write_failure_rolls_back_every_node_then_retry_applies_once(
    tmp_path, monkeypatch
):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        first_payment = _first_payment_module()
        mint = _mint(simulator)
        before = {
            node.node_id: simulator.ledger_for(node.node_id).snapshot()
            for node in simulator.nodes
        }
        target = simulator.active_storages["rpi-02"]
        original = target._replace_ledger_state_in_transaction

        def fail_write(conn, state):
            raise OSError("panne atomique injectée")

        # Le BLOB du bloc est déjà inséré quand l'écriture d'état échoue.
        monkeypatch.setattr(
            target, "_replace_ledger_state_in_transaction", fail_write
        )
        with pytest.raises(OSError, match="panne atomique"):
            await first_payment.finalize_proposal(simulator, (mint,), height=0)

        assert _logical_block_hashes(simulator) == {
            node.node_id: () for node in simulator.nodes
        }
        for node in simulator.nodes:
            node_id = node.node_id
            assert simulator.ledger_for(node_id).snapshot() == before[node_id]
            engine = simulator.consensus_for(node_id)
            assert engine._view.votes == {}
            assert engine._view.proposals == {}
            assert engine.drain_events() == []
            assert simulator.active_storages[node_id]._require_conn().execute(
                "SELECT value FROM meta WHERE key = 'ledger_state'"
            ).fetchone() is None

        monkeypatch.setattr(
            target, "_replace_ledger_state_in_transaction", original
        )
        finalized = await first_payment.finalize_proposal(simulator, (mint,), height=0)
        assert finalized.block.proposal.transactions == (mint,)
        for node in simulator.nodes:
            node_id = node.node_id
            blocks = list(simulator.active_storages[node_id].iter_blocks())
            assert len(blocks) == 1
            assert blocks[0].proposal.transactions == (mint,)
            ledger = simulator.ledger_for(node_id)
            assert ledger.balance("citizen-demo") == 100_000_000
            assert ledger.receipt(mint.tx_id) == mint
            state = ledger.snapshot()
            assert dict(state.nonces)["association-demo"] == 1
            storage = simulator.active_storages[node_id]
            assert storage._require_conn().execute(
                "SELECT value FROM meta WHERE key = 'ledger_state'"
            ).fetchone() == (state.canonical_payload(),)

        active_before = _logical_block_hashes(simulator)

        def unexpected_vote(*args, **kwargs):
            raise AssertionError("un retry idempotent ne doit pas voter")

        monkeypatch.setattr(simulator, "broadcast_vote", unexpected_vote)
        reused = await first_payment.finalize_proposal(
            simulator, (mint,), height=0
        )
        assert reused.block == finalized.block
        assert reused.events == ()
        assert _logical_block_hashes(simulator) == active_before
        for node in simulator.nodes:
            ledger = simulator.ledger_for(node.node_id)
            assert ledger.balance("citizen-demo") == 100_000_000
            assert dict(ledger.snapshot().nonces)["association-demo"] == 1


@pytest.mark.asyncio
async def test_active_retry_reuses_finalized_progress_and_only_signs_missing_payments(
    tmp_path, monkeypatch
):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        first_payment = _first_payment_module()
        original_finalize = first_payment.finalize_proposal
        failed = False

        async def fail_height_one(sim, transactions, **kwargs):
            nonlocal failed
            if kwargs.get("height") == 1 and not failed:
                failed = True
                raise OSError("panne active injectée")
            return await original_finalize(sim, transactions, **kwargs)

        monkeypatch.setattr(
            first_payment, "finalize_proposal", fail_height_one
        )
        with pytest.raises(OSError, match="panne active"):
            await first_payment.ensure_demo_funds(simulator)
        assert failed

        original_mint = simulator.active_storages["rpi-01"].read_block(
            0
        ).proposal.transactions[0]
        original_mint_hash = compute_block_hash(
            simulator.active_storages["rpi-01"].read_block(0).proposal
        )
        assert all(
            len(list(storage.iter_blocks())) == 1
            for storage in simulator.active_storages.values()
        )

        # Les paiements absents sont créés à la nouvelle horloge ; le mint
        # déjà finalisé conserve son enveloppe, son hash et son application.
        simulator.clock.advance_ms(1_000)
        sign_calls = []
        vote_sign_calls = []
        account_public_keys = set(simulator.account_public_keys.values())
        original_sign = simulator.backend.sign

        def sign_spy(keypair, payload):
            if keypair.public_key in account_public_keys:
                sign_calls.append(payload)
            else:
                vote_sign_calls.append(payload)
            return original_sign(keypair, payload)

        monkeypatch.setattr(simulator.backend, "sign", sign_spy)
        monkeypatch.setattr(
            first_payment, "finalize_proposal", original_finalize
        )
        demo = await first_payment.ensure_demo_funds(simulator)

        assert len(sign_calls) == 2
        assert len(vote_sign_calls) == 16  # prepare+commit des blocs 1 et 2
        assert demo.mint == original_mint
        assert demo.b2c.created_at_ms == simulator.clock.now_ms()
        assert demo.b2b.created_at_ms == simulator.clock.now_ms()
        for node in simulator.nodes:
            storage = simulator.active_storages[node.node_id]
            blocks = list(storage.iter_blocks())
            assert [block.proposal.header.height for block in blocks] == [0, 1, 2]
            assert blocks[0].proposal.transactions == (original_mint,)
            assert compute_block_hash(blocks[0].proposal) == original_mint_hash
            ledger = simulator.ledger_for(node.node_id)
            assert ledger.balance("citizen-demo") == 87_500_000
            assert ledger.balance("merchant-demo") == 7_500_000
            assert ledger.balance("supplier-demo") == 5_000_000
            assert dict(ledger.snapshot().nonces)["association-demo"] == 1


@pytest.mark.asyncio
async def test_divergent_fork_is_refused_before_votes_or_real_mutation(
    tmp_path, monkeypatch
):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        first_payment = _first_payment_module()
        mint = _mint(simulator)
        before = {
            node.node_id: simulator.ledger_for(node.node_id).snapshot()
            for node in simulator.nodes
        }
        ledger = simulator.ledger_for("rpi-03")
        original_fork = ledger.fork

        def divergent_fork(*, clock=None):
            fork = original_fork(clock=clock)
            monkeypatch.setattr(fork, "state_root", lambda: b"\x09" * 32)
            return fork

        monkeypatch.setattr(ledger, "fork", divergent_fork)
        sign_calls = []
        original_sign = simulator.backend.sign

        def sign_spy(keypair, payload):
            sign_calls.append(payload)
            return original_sign(keypair, payload)

        monkeypatch.setattr(simulator.backend, "sign", sign_spy)
        with pytest.raises(ValueError, match="diverg"):
            await first_payment.finalize_proposal(simulator, (mint,), height=0)
        assert sign_calls == []
        assert _logical_block_hashes(simulator) == {
            node.node_id: () for node in simulator.nodes
        }
        for node in simulator.nodes:
            node_id = node.node_id
            assert simulator.ledger_for(node_id).snapshot() == before[node_id]
            engine = simulator.consensus_for(node_id)
            assert engine._view.votes == {}
            assert engine._view.proposals == {}


@pytest.mark.asyncio
async def test_archive_retry_uses_active_cache_without_new_signatures_or_double_apply(
    tmp_path, monkeypatch
):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        first_payment = _first_payment_module()
        archive = simulator.archive_storage
        original_append = archive.append_block
        failed = False

        def fail_height_one(block):
            nonlocal failed
            if block.proposal.header.height == 1 and not failed:
                failed = True
                raise OSError("panne archive injectée")
            return original_append(block)

        monkeypatch.setattr(archive, "append_block", fail_height_one)
        with pytest.raises(OSError, match="panne archive"):
            await first_payment.ensure_demo_funds(simulator)
        assert failed
        active_before = _logical_block_hashes(simulator)
        assert all(len(hashes) == 3 for hashes in active_before.values())
        assert simulator.archive_storage.read_block(0).proposal.header.height == 0

        sign_calls = []
        original_sign = simulator.backend.sign

        def sign_spy(keypair, payload):
            sign_calls.append(payload)
            return original_sign(keypair, payload)

        monkeypatch.setattr(simulator.backend, "sign", sign_spy)
        monkeypatch.setattr(archive, "append_block", original_append)
        demo = await first_payment.ensure_demo_funds(simulator)
        assert sign_calls == []
        assert _logical_block_hashes(simulator) == active_before
        assert [
            block.proposal.header.height for block in archive.iter_blocks()
        ] == [0, 1, 2]
        for node in simulator.nodes:
            ledger = simulator.ledger_for(node.node_id)
            assert ledger.balance("citizen-demo") == 87_500_000
            assert ledger.balance("merchant-demo") == 7_500_000
            assert ledger.balance("supplier-demo") == 5_000_000
            assert len(list(simulator.active_storages[node.node_id].iter_blocks())) == 3

        archive_before = _archive_hashes(simulator)
        cached = await first_payment.ensure_demo_funds(simulator)
        assert cached is demo
        assert sign_calls == []
        assert _logical_block_hashes(simulator) == active_before
        assert _archive_hashes(simulator) == archive_before


@pytest.mark.asyncio
async def test_mixed_active_presence_is_refused_without_new_votes(
    tmp_path, monkeypatch
):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        first_payment = _first_payment_module()
        mint = _mint(simulator)
        await first_payment.finalize_proposal(simulator, (mint,), height=0)
        active_before = _logical_block_hashes(simulator)
        target = simulator.active_storages["rpi-04"]
        original_read = target.read_block

        def missing_height_zero(height):
            if height == 0:
                raise KeyError("présence mixte injectée")
            return original_read(height)

        def unexpected_vote(*args, **kwargs):
            raise AssertionError("une présence mixte ne doit pas voter")

        monkeypatch.setattr(target, "read_block", missing_height_zero)
        monkeypatch.setattr(simulator, "broadcast_vote", unexpected_vote)
        with pytest.raises(ValueError, match="présence mixte"):
            await first_payment.finalize_proposal(simulator, (mint,), height=0)

        assert _logical_block_hashes(simulator) == active_before
        for node in simulator.nodes:
            ledger = simulator.ledger_for(node.node_id)
            assert ledger.balance("citizen-demo") == 100_000_000
            assert dict(ledger.snapshot().nonces)["association-demo"] == 1


@pytest.mark.asyncio
async def test_archive_conflict_is_refused_without_file_mutation(tmp_path):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        first_payment = _first_payment_module()
        demo = await first_payment.ensure_demo_funds(simulator)
        archive_before = _archive_hashes(simulator)
        original = demo.blocks[1]
        conflicting = replace(
            original,
            proposal=replace(
                original.proposal,
                header=replace(
                    original.proposal.header,
                    timestamp=original.proposal.header.timestamp + 1,
                ),
            ),
        )

        with pytest.raises(ValueError, match="conflit archive"):
            first_payment.synchronize_archive(simulator, (conflicting,))
        assert _archive_hashes(simulator) == archive_before
        assert list(simulator.archive_storage.iter_blocks()) == list(demo.blocks)


@pytest.mark.asyncio
async def test_required_checkpoint_is_checked_before_any_archive_copy(
    tmp_path, monkeypatch
):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        first_payment = _first_payment_module()
        archive = simulator.archive_storage
        original_append = archive.append_block

        def always_fail(block):
            raise OSError("archive indisponible")

        monkeypatch.setattr(archive, "append_block", always_fail)
        with pytest.raises(OSError, match="archive indisponible"):
            await first_payment.ensure_demo_funds(simulator)

        simulator.config.pruning.checkpoint_interval = 1
        with pytest.raises(ValueError, match="checkpoint requis"):
            await first_payment.ensure_demo_funds(simulator)
        assert list(archive.iter_blocks()) == []

        simulator.config.pruning.checkpoint_interval = 5
        monkeypatch.setattr(archive, "append_block", original_append)
        demo = await first_payment.ensure_demo_funds(simulator)
        assert len(demo.blocks) == 3
        assert [
            block.proposal.header.height for block in archive.iter_blocks()
        ] == [0, 1, 2]


@pytest.mark.asyncio
async def test_checkpoint_interval_finalizes_and_archives_required_checkpoints(
    tmp_path,
):
    async with _running_simulator(
        tmp_path, checkpoint_interval=1
    ) as (simulator, _backend):
        first_payment = _first_payment_module()
        demo = await first_payment.ensure_demo_funds(simulator)
        assert demo.blocks[0].checkpoint is None
        assert demo.blocks[1].checkpoint is not None
        assert demo.blocks[2].checkpoint is not None
        archived = list(simulator.archive_storage.iter_blocks())
        assert archived == list(demo.blocks)
        for block in archived[1:]:
            checkpoint = block.checkpoint
            assert checkpoint is not None
            assert checkpoint.height == block.proposal.header.height
            assert checkpoint.block_hash == compute_block_hash(block.proposal)
            assert len(checkpoint.votes) >= simulator.committee.quorum


@pytest.mark.asyncio
async def test_ledger_fork_deep_copies_state_and_receipts_but_shares_clock(tmp_path):
    async with _running_simulator(tmp_path) as (simulator, _backend):
        first_payment = _first_payment_module()
        mint = _mint(simulator)
        finalized = await first_payment.finalize_proposal(simulator, (mint,), height=0)
        assert finalized.block.proposal.header.height == 0
        ledger = simulator.ledger_for("rpi-01")
        fork = ledger.fork(clock=simulator.clock)
        assert fork._clock is simulator.clock
        assert fork.snapshot() == ledger.snapshot()
        assert fork.snapshot() is not ledger.snapshot()
        assert fork.receipt(mint.tx_id) == mint
        fork.register_account("fork-only", "citizen")
        assert "fork-only" not in {
            account.account_id for account in ledger.snapshot().accounts
        }
