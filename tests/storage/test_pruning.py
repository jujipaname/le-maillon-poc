"""TDD Task 12 : purge par checkpoint, mesures réelles et attachement atomique."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import warnings
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

import le_maillon.network.simulator as simulator_module
import le_maillon.storage.active_node as active_node_module
from le_maillon.config import EconomyConfig, NetworkConfig, SimulatorConfig
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
from le_maillon.crypto.mldsa import PQCryptoMLDSA65Backend
from le_maillon.domain.ledger import Ledger
from le_maillon.domain.models import (
    Block,
    BlockHeader,
    BlockProposal,
    Checkpoint,
    Committee,
    Transaction,
)
from le_maillon.network.committee import select_committee
from le_maillon.network.consensus import ConsensusEngine, sign_vote
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.first_payment import ensure_demo_funds
from le_maillon.storage.active_node import ActiveNodeStorage
from le_maillon.storage.archive import ArchiveStorage
from le_maillon.storage.metrics import StorageMetrics
from le_maillon.util.clock import SimulatedClock
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
    compute_tx_id,
    compute_transactions_root,
    encode_block,
    encode_checkpoint,
    encode_vote,
)

NODE_IDS = ("rpi-01", "rpi-02", "rpi-03", "rpi-04")
ACCOUNT_ROLES = {
    "association-demo": "association",
    "citizen-demo": "citizen",
    "merchant-demo": "merchant",
    "supplier-demo": "merchant",
}
CHECKPOINT_HEIGHTS = (5, 10, 15, 20, 25, 30)


@dataclass
class ChainFixture:
    mode: str
    backend: object
    validator_keypairs: dict
    account_keypairs: dict
    blocks: tuple[Block, ...]
    committees: tuple[Committee, ...]
    ledger: Ledger
    clock: SimulatedClock
    node_ids: tuple[str, ...]
    equivocators: dict[int, frozenset[str]]


def make_backend(mode: str):
    if mode == "real":
        return PQCryptoMLDSA65Backend()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return SimulatedMLDSA65Backend(seed=12012)


def signed_transaction(
    backend,
    keypair,
    *,
    tx_type: str,
    sender: str,
    recipient: str,
    amount: int,
    nonce: int,
    created_at_ms: int,
    fee_amount: int = 0,
    net_amount: int = 0,
) -> Transaction:
    unsigned = Transaction(
        tx_id="",
        type=tx_type,  # type: ignore[arg-type]
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo="task-12",
        created_at_ms=created_at_ms,
        lock_duration_ms=0,
        nonce=nonce,
        public_key=keypair.public_key,
        signature=b"\x00" * 3309,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )
    identified = replace(unsigned, tx_id=compute_tx_id(unsigned))
    signature = backend.sign(keypair, identified.canonical_payload())
    return replace(identified, signature=signature)


def build_chain(
    mode: str,
    backend,
    *,
    validator_keypairs: dict | None = None,
    account_keypairs: dict | None = None,
    clock: SimulatedClock | None = None,
    ledger: Ledger | None = None,
    requested_size: int = 4,
    node_ids: tuple[str, ...] = NODE_IDS,
    equivocation_height: int | None = None,
    checkpoint_equivocation_height: int | None = None,
    additional_checkpoint_heights: tuple[int, ...] = (),
    double_reconversion_height: int | None = None,
    allow_halted: bool = False,
) -> ChainFixture:
    """Construit exactement genèse 0 + 30 blocs de deux transactions signées."""
    if validator_keypairs is None:
        validator_keypairs = {}
        for index, node_id in enumerate(node_ids):
            if mode == "fallback":
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    key_backend = SimulatedMLDSA65Backend(seed=12100 + index)
                validator_keypairs[node_id] = key_backend.generate_keypair()
            else:
                validator_keypairs[node_id] = backend.generate_keypair()
    if account_keypairs is None:
        account_keypairs = {}
        for index, account_id in enumerate(ACCOUNT_ROLES):
            if mode == "fallback":
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    key_backend = SimulatedMLDSA65Backend(seed=12200 + index)
                account_keypairs[account_id] = key_backend.generate_keypair()
            else:
                account_keypairs[account_id] = backend.generate_keypair()
    clock = clock or SimulatedClock()
    if ledger is None:
        ledger = Ledger(
            clock,
            treasury_id="association-demo",
            exit_fee_bps=300,
            quota_bps=10_000,
        )
        for account_id, role in ACCOUNT_ROLES.items():
            if account_id != "association-demo":
                ledger.register_account(account_id, role)  # type: ignore[arg-type]

    committees = [select_committee(node_ids, 0, 17, requested_size)]
    equivocators: dict[int, frozenset[str]] = {}

    def committee_at(height: int) -> Committee:
        try:
            return select_committee(
                node_ids,
                height,
                17,
                requested_size,
                excluded=equivocators.get(height - 1, frozenset()),
            )
        except ValueError:
            if not allow_halted:
                raise
            # Continue la fixture archivable ; la resync devra détecter le halt.
            return select_committee(node_ids, height, 17, requested_size)

    blocks: list[Block] = []
    previous_hash = b"\x00" * 32

    genesis_header = BlockHeader(
        version=1,
        height=0,
        timestamp=0,
        previous_hash=previous_hash,
        state_root=ledger.state_root(),
        transactions_root=compute_transactions_root(()),
    )
    genesis_proposal = BlockProposal(
        header=genesis_header,
        transactions=(),
        treasury_entries=(),
        proof_manifest=None,
    )
    genesis_hash = compute_block_hash(genesis_proposal)
    genesis_committee = committees[0]
    genesis_prepare = tuple(
        sign_vote(
            backend,
            validator_keypairs[voter],
            0,
            "prepare",
            genesis_hash,
            voter,
        )
        for voter in genesis_committee.member_ids
    )
    genesis_commit = tuple(
        sign_vote(
            backend,
            validator_keypairs[voter],
            0,
            "commit",
            genesis_hash,
            voter,
        )
        for voter in genesis_committee.member_ids
    )
    blocks.append(
        Block(
            proposal=genesis_proposal,
            prepare_votes=genesis_prepare,
            commit_votes=genesis_commit,
            checkpoint=None,
        )
    )
    previous_hash = genesis_hash

    for height in range(1, 31):
        if len(committees) == height:
            committees.append(committee_at(height))
        created_at_ms = height * 1000
        delta = created_at_ms - clock.now_ms()
        if delta:
            clock.advance_ms(delta)
        mint = signed_transaction(
            backend,
            account_keypairs["association-demo"],
            tx_type="mint",
            sender="association-demo",
            recipient="merchant-demo",
            amount=1000,
            nonce=height,
            created_at_ms=created_at_ms,
        )
        ledger.apply(mint, block_height=height)
        reconversion_nonce = (
            height * 1000 if double_reconversion_height is not None else height
        )
        reconversion = signed_transaction(
            backend,
            account_keypairs["merchant-demo"],
            tx_type="reconversion",
            sender="merchant-demo",
            recipient="association-demo",
            amount=100,
            nonce=reconversion_nonce,
            created_at_ms=created_at_ms,
            fee_amount=3,
            net_amount=97,
        )
        effects = [ledger.apply(reconversion, block_height=height)]
        transactions = (mint, reconversion)
        if height == double_reconversion_height:
            second_reconversion = None
            for attempt in range(999):
                candidate = signed_transaction(
                    backend,
                    account_keypairs["merchant-demo"],
                    tx_type="reconversion",
                    sender="merchant-demo",
                    recipient="association-demo",
                    amount=100,
                    nonce=reconversion_nonce + 1 + attempt,
                    created_at_ms=created_at_ms,
                    fee_amount=3,
                    net_amount=97,
                )
                if candidate.tx_id < reconversion.tx_id:
                    second_reconversion = candidate
                    break
            assert second_reconversion is not None
            effects.append(
                ledger.apply(second_reconversion, block_height=height)
            )
            transactions = (mint, reconversion, second_reconversion)
        header = BlockHeader(
            version=1,
            height=height,
            timestamp=height,
            previous_hash=previous_hash,
            state_root=ledger.state_root(),
            transactions_root=compute_transactions_root(transactions),
        )
        proposal = BlockProposal(
            header=header,
            transactions=transactions,
            treasury_entries=tuple(
                entry
                for effect in effects
                for entry in effect.treasury_entries
            ),
            proof_manifest=None,
        )
        block_hash = compute_block_hash(proposal)
        committee = committees[height]
        prepare = tuple(
            sign_vote(
                backend,
                validator_keypairs[voter],
                height,
                "prepare",
                block_hash,
                voter,
            )
            for voter in committee.member_ids
        )
        if height == equivocation_height:
            equivocator = committee.member_ids[0]
            equivocators[height] = frozenset({equivocator})
            alternative = replace(
                proposal,
                header=replace(proposal.header, timestamp=height + 1000),
            )
            prepare = (
                *prepare,
                sign_vote(
                    backend,
                    validator_keypairs[equivocator],
                    height,
                    "prepare",
                    compute_block_hash(alternative),
                    equivocator,
                ),
            )
        commit = tuple(
            sign_vote(
                backend,
                validator_keypairs[voter],
                height,
                "commit",
                block_hash,
                voter,
            )
            for voter in committee.member_ids
        )
        checkpoint = None
        if height in CHECKPOINT_HEIGHTS or height in additional_checkpoint_heights:
            checkpoint_target = compute_checkpoint_target_hash(
                height, block_hash, header.state_root
            )
            checkpoint_votes = [
                sign_vote(
                    backend,
                    validator_keypairs[voter],
                    height,
                    "checkpoint",
                    checkpoint_target,
                    voter,
                )
                for voter in committee.member_ids[: committee.quorum]
            ]
            if height == checkpoint_equivocation_height:
                equivocator = committee.member_ids[0]
                alternate_target = (
                    bytes([checkpoint_target[0] ^ 0xFF])
                    + checkpoint_target[1:]
                )
                checkpoint_votes.append(
                    sign_vote(
                        backend,
                        validator_keypairs[equivocator],
                        height,
                        "checkpoint",
                        alternate_target,
                        equivocator,
                    )
                )
                equivocators[height] = equivocators.get(
                    height, frozenset()
                ) | frozenset({equivocator})
            checkpoint = Checkpoint(
                height=height,
                block_hash=block_hash,
                state_root=header.state_root,
                votes=tuple(checkpoint_votes),
            )
        blocks.append(
            Block(
                proposal=proposal,
                prepare_votes=prepare,
                commit_votes=commit,
                checkpoint=checkpoint,
            )
        )
        previous_hash = block_hash

    committees.append(committee_at(31))
    return ChainFixture(
        mode=mode,
        backend=backend,
        validator_keypairs=validator_keypairs,
        account_keypairs=account_keypairs,
        blocks=tuple(blocks),
        committees=tuple(committees),
        ledger=ledger,
        clock=clock,
        node_ids=node_ids,
        equivocators=equivocators,
    )


@pytest.fixture(scope="module")
def environments() -> dict[str, ChainFixture]:
    result = {}
    for mode in ("fallback", "real"):
        backend = make_backend(mode)
        result[mode] = build_chain(mode, backend)
    return result


def file_hashes(paths: tuple[Path, ...]) -> dict[str, str]:
    return {
        str(path): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in paths
        if path.exists()
    }


def populate_storage(
    storage: ActiveNodeStorage,
    fixture: ChainFixture,
    *,
    archive: ArchiveStorage | None = None,
) -> None:
    for committee in fixture.committees:
        storage.register_committee(committee)
    for block in fixture.blocks:
        storage.append_block(block)
        if archive is not None:
            archive.append_block(block)
    storage.replace_ledger_state(fixture.ledger.snapshot())


def logical_snapshot(storage: ActiveNodeStorage, ledger: Ledger) -> dict:
    conn = storage._require_conn()
    return {
        "blocks": [encode_block(block) for block in storage.iter_blocks()],
        "headers": [
            (height, block_hash, header)
            for height, block_hash, header in conn.execute(
                "SELECT height, block_hash, header FROM headers ORDER BY height"
            )
        ],
        "checkpoints": [
            (height, payload)
            for height, payload in conn.execute(
                "SELECT height, payload FROM checkpoints ORDER BY height"
            )
        ],
        "ledger": ledger.snapshot().canonical_payload(),
        "state_root": ledger.state_root(),
    }


def test_exact_fixture_prune_quorum_vacuum_measures_and_archive(
    tmp_path, environments
):
    observations = {}
    for mode, fixture in environments.items():
        root = tmp_path / mode
        db_path = root / "node.db"
        archive_dir = root / "archive"
        archive_dir.mkdir(parents=True)
        with ActiveNodeStorage(db_path) as storage, ArchiveStorage(
            archive_dir
        ) as archive:
            assert len(fixture.blocks) == 31
            assert fixture.blocks[0].proposal.header.previous_hash == b"\x00" * 32
            assert fixture.blocks[0].proposal.transactions == ()
            assert fixture.blocks[0].checkpoint is None
            assert [len(block.proposal.transactions) for block in fixture.blocks[1:]] == [2] * 30
            assert [
                block.proposal.header.height
                for block in fixture.blocks
                if block.checkpoint is not None
            ] == list(CHECKPOINT_HEIGHTS)
            populate_storage(storage, fixture, archive=archive)

            metrics = StorageMetrics(db_path, archive_dir)
            active_before = metrics.collect_active()
            archive_before = metrics.collect_archive()
            archive_paths = (archive.blocks_path, archive.index_path)
            archive_hashes_before = file_hashes(archive_paths)
            counts_before = {
                table: storage._require_conn()
                .execute(f"SELECT COUNT(*) FROM {table}")
                .fetchone()[0]
                for table in (
                    "headers",
                    "accounts",
                    "tranches",
                    "treasury_entries",
                    "checkpoints",
                )
            }
            assert counts_before["headers"] == 31
            assert counts_before["checkpoints"] == 6
            assert counts_before["accounts"] == 4
            assert counts_before["tranches"] > 0
            assert counts_before["treasury_entries"] == 30

            engine = ConsensusEngine(
                fixture.committees[30],
                fixture.backend,
                storage,
                member_keys={
                    node_id: keypair.public_key
                    for node_id, keypair in fixture.validator_keypairs.items()
                },
                node_ids=NODE_IDS,
                requested_size=4,
            )
            engine.drain_events()
            result = engine.prune_through_checkpoint(30)

            assert result.checkpoint_height == 30
            assert result.purged_through_height == 10
            assert result.removed_transactions == 20
            assert result.removed_votes == 88
            expected_removed_bytes = sum(
                len(encode_block(block)) for block in fixture.blocks[:11]
            )
            expected_removed_bytes += sum(
                len(tx.canonical_payload())
                for block in fixture.blocks[:11]
                for tx in block.proposal.transactions
            )
            expected_removed_bytes += sum(
                len(encode_vote(vote))
                for block in fixture.blocks[:11]
                for vote in (*block.prepare_votes, *block.commit_votes)
            )
            assert result.removed_bytes == expected_removed_bytes > 0
            assert result.prune_log_id is not None
            assert result.disk_bytes_before == active_before["disk_bytes"]
            assert result.disk_bytes_after <= result.disk_bytes_before
            assert result.disk_bytes_after == metrics.collect_active()["disk_bytes"]
            assert engine.drain_events() == ["PRUNING_COMPLETED"]

            active_blocks = list(storage.iter_blocks())
            assert [block.proposal.header.height for block in active_blocks] == list(range(11, 31))
            assert sum(len(block.proposal.transactions) for block in active_blocks) == 40
            assert len(list(archive.iter_blocks())) == 31
            assert sum(
                len(block.proposal.transactions) for block in archive.iter_blocks()
            ) == 60
            assert file_hashes(archive_paths) == archive_hashes_before
            assert metrics.collect_archive() == archive_before

            conn = storage._require_conn()
            assert conn.execute("SELECT COUNT(*) FROM headers").fetchone()[0] == 31
            assert conn.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0] == 6
            assert conn.execute(
                "SELECT COUNT(*) FROM votes WHERE round = 'checkpoint'"
            ).fetchone()[0] == 18
            assert conn.execute(
                "SELECT COUNT(*) FROM votes WHERE round IN ('prepare', 'commit') "
                "AND block_height <= 10"
            ).fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM transactions").fetchone()[0] == 40
            for table, expected in counts_before.items():
                assert conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == expected
            assert [header.height for header in storage.iter_headers()] == list(range(31))
            with pytest.raises(active_node_module.PrunedBlockError, match="archive"):
                storage.read_block(10)
            with pytest.raises(KeyError):
                storage.read_block(99)
            log_row = conn.execute(
                "SELECT checkpoint_height, purged_through_height, "
                "removed_transactions, removed_votes, removed_bytes, "
                "disk_bytes_before, disk_bytes_after FROM prune_log WHERE id = ?",
                (result.prune_log_id,),
            ).fetchone()
            assert log_row == (
                30,
                10,
                20,
                88,
                expected_removed_bytes,
                result.disk_bytes_before,
                result.disk_bytes_after,
            )

            active_after = metrics.collect_active()
            assert active_after["container_overhead_bytes"] == (
                active_after["disk_bytes"] - active_after["canonical_bytes"]
            )
            assert archive_before["container_overhead_bytes"] == (
                archive_before["disk_bytes"] - archive_before["canonical_bytes"]
            )
            for block in fixture.blocks:
                for tx in block.proposal.transactions:
                    assert len(tx.public_key) == 1952
                    assert len(tx.signature) == 3309
            observations[mode] = (
                active_after["canonical_bytes"],
                active_after["crypto_raw_bytes"],
            )
            for keypair in (
                *fixture.validator_keypairs.values(),
                *fixture.account_keypairs.values(),
            ):
                assert keypair.secret_key not in db_path.read_bytes()
                assert keypair.secret_key not in archive.blocks_path.read_bytes()

    assert observations["fallback"] == observations["real"]


def test_negative_purge_height_is_explicit_and_deletes_nothing(
    tmp_path, environments
):
    """M1/A1 : un no-op négatif ne écrit, ne journalise ni n'émet rien."""
    fixture = environments["fallback"]
    with ActiveNodeStorage(tmp_path / "node.db") as storage:
        populate_storage(storage, fixture)
        storage.retention_blocks = 40
        engine = ConsensusEngine(
            fixture.committees[30],
            fixture.backend,
            storage,
            member_keys={
                node_id: keypair.public_key
                for node_id, keypair in fixture.validator_keypairs.items()
            },
            node_ids=NODE_IDS,
            requested_size=4,
        )
        engine.drain_events()
        before = logical_snapshot(storage, fixture.ledger)
        statements: list[str] = []
        conn = storage._require_conn()
        conn.set_trace_callback(statements.append)
        result = engine.prune_through_checkpoint(30)
        conn.set_trace_callback(None)
        assert result.purged_through_height == -10
        assert result.removed_transactions == 0
        assert result.removed_votes == 0
        assert result.removed_bytes == 0
        assert result.prune_log_id is None
        assert result.disk_bytes_after == result.disk_bytes_before
        assert logical_snapshot(storage, fixture.ledger) == before
        assert conn.execute("SELECT COUNT(*) FROM prune_log").fetchone()[0] == 0
        assert not any(
            statement.lstrip().upper().startswith(("DELETE", "VACUUM"))
            or "PRUNE_LOG" in statement.upper()
            and statement.lstrip().upper().startswith(("INSERT", "UPDATE"))
            for statement in statements
        )
        assert engine.drain_events() == []


@pytest.mark.parametrize(
    "case",
    ["quorum", "target", "duplicate", "foreign", "committee", "quorum-altered"],
)
def test_invalid_checkpoint_quorum_never_deletes_or_vacuums(
    tmp_path, environments, case
):
    fixture = environments["fallback"]
    original = fixture.blocks[30]
    checkpoint = original.checkpoint
    assert checkpoint is not None
    if case == "quorum":
        checkpoint = replace(checkpoint, votes=checkpoint.votes[:-1])
    elif case == "target":
        checkpoint = replace(
            checkpoint,
            votes=(
                replace(checkpoint.votes[0], target_hash=b"\x99" * 32),
                *checkpoint.votes[1:],
            ),
        )
    elif case == "duplicate":
        checkpoint = replace(
            checkpoint,
            votes=(checkpoint.votes[0], checkpoint.votes[0], *checkpoint.votes[2:]),
        )
    elif case == "foreign":
        checkpoint = replace(
            checkpoint,
            votes=(
                replace(checkpoint.votes[0], voter_id="outside"),
                *checkpoint.votes[1:],
            ),
        )
    block = replace(original, checkpoint=checkpoint)
    db_path = tmp_path / "node.db"
    with ActiveNodeStorage(db_path) as storage:
        storage.append_block(block)
        storage.register_committee(fixture.committees[30])
        if case == "committee":
            storage._require_conn().execute(
                "UPDATE committees SET member_ids = ? WHERE height = 30",
                (json.dumps(["rpi-01", "rpi-01", "rpi-03", "rpi-04"]),),
            )
        elif case == "quorum-altered":
            storage._require_conn().execute(
                "UPDATE committees SET quorum = quorum + 1 WHERE height = 30"
            )
        before_hash = hashlib.sha256(db_path.read_bytes()).hexdigest()
        statements = []
        storage._require_conn().set_trace_callback(statements.append)
        with pytest.raises(ValueError):
            storage.prune_through_checkpoint(30)
        storage._require_conn().set_trace_callback(None)
        assert not any(
            statement.lstrip().upper().startswith(("DELETE", "VACUUM"))
            for statement in statements
        )
        assert hashlib.sha256(db_path.read_bytes()).hexdigest() == before_hash
        assert storage.read_block(30) == block
        assert storage._require_conn().execute(
            "SELECT COUNT(*) FROM prune_log"
        ).fetchone()[0] == 0


def test_checkpoint_attach_is_atomic_idempotent_and_rolls_back_consensus(
    tmp_path, environments
):
    fixture = environments["fallback"]
    height = 1
    source = fixture.blocks[height]
    committee = fixture.committees[height]
    db_path = tmp_path / "node.db"
    with ActiveNodeStorage(db_path) as storage:
        engine = ConsensusEngine(
            committee,
            fixture.backend,
            storage,
            member_keys={
                node_id: keypair.public_key
                for node_id, keypair in fixture.validator_keypairs.items()
            },
            node_ids=NODE_IDS,
            requested_size=4,
        )
        proposal = source.proposal
        target = compute_block_hash(proposal)
        assert engine.propose(committee.proposer_id, proposal) == target
        for vote in source.prepare_votes[: committee.quorum]:
            assert engine.submit_vote(vote).accepted
        for vote in source.commit_votes[: committee.quorum]:
            engine.submit_vote(vote)
        assert storage.read_block(height).checkpoint is None
        engine.drain_events()

        checkpoint_target = compute_checkpoint_target_hash(
            height, target, proposal.header.state_root
        )
        votes = tuple(
            sign_vote(
                fixture.backend,
                fixture.validator_keypairs[voter],
                height,
                "checkpoint",
                checkpoint_target,
                voter,
            )
            for voter in committee.member_ids[: committee.quorum]
        )
        checkpoint = Checkpoint(
            height=height,
            block_hash=target,
            state_root=proposal.header.state_root,
            votes=votes,
        )
        conn = storage._require_conn()
        conn.executescript(
            """
            CREATE TRIGGER fail_checkpoint_attach
            BEFORE INSERT ON checkpoints
            BEGIN
                SELECT RAISE(ABORT, 'injected checkpoint attach failure');
            END;
            """
        )
        canonical_before = conn.execute(
            "SELECT value FROM meta WHERE key = 'block:1'"
        ).fetchone()[0]
        with pytest.raises(sqlite3.IntegrityError, match="injected"):
            engine.propose_checkpoint(checkpoint)
        assert conn.execute(
            "SELECT value FROM meta WHERE key = 'block:1'"
        ).fetchone()[0] == canonical_before
        assert conn.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM votes WHERE round = 'checkpoint'"
        ).fetchone()[0] == 0
        assert engine.state(height, "checkpoint", checkpoint_target).valid_votes == 0
        assert engine._view.locks == {
            key: value
            for key, value in engine._view.locks.items()
            if key[0] != "checkpoint"
        }
        assert engine.drain_events() == []

        conn.execute("DROP TRIGGER fail_checkpoint_attach")
        assert engine.propose_checkpoint(checkpoint) == checkpoint_target
        assert engine.drain_events() == ["CHECKPOINT_FINALIZED"]
        attached = storage.read_block(height)
        assert attached.checkpoint == checkpoint
        assert conn.execute(
            "SELECT payload FROM checkpoints WHERE height = 1"
        ).fetchone()[0] == encode_checkpoint(checkpoint)
        assert engine.propose_checkpoint(checkpoint) == checkpoint_target
        assert engine.drain_events() == []
        assert storage.read_block(height) == attached
        conflicting = replace(
            checkpoint, votes=tuple(reversed(checkpoint.votes))
        )
        with pytest.raises(ValueError, match="différent|conflit|another|déjà"):
            storage.attach_checkpoint(height, conflicting)
        assert storage.read_block(height) == attached


def checkpoint_attach_snapshot(storage: ActiveNodeStorage, height: int) -> dict:
    conn = storage._require_conn()
    tables = (
        "meta",
        "headers",
        "transactions",
        "votes",
        "checkpoints",
        "accounts",
        "tranches",
        "treasury_entries",
        "prune_log",
        "committees",
    )
    return {
        "rows": {
            table: conn.execute(
                f"SELECT * FROM {table} ORDER BY rowid"
            ).fetchall()
            for table in tables
        },
        "full_blob": conn.execute(
            "SELECT value FROM meta WHERE key = ?", (f"block:{height}",)
        ).fetchone(),
    }


def test_checkpoint_attach_rejects_inconsistent_legacy_idempotent_without_mutation(
    tmp_path, environments
):
    fixture = environments["fallback"]
    height = 1
    source = fixture.blocks[height]
    committee = fixture.committees[height]
    block_hash = compute_block_hash(source.proposal)
    state_root = b"\x88" * 32
    assert state_root != source.proposal.header.state_root
    target = compute_checkpoint_target_hash(height, block_hash, state_root)
    votes = tuple(
        sign_vote(
            fixture.backend,
            fixture.validator_keypairs[voter],
            height,
            "checkpoint",
            target,
            voter,
        )
        for voter in committee.member_ids[: committee.quorum]
    )
    checkpoint = Checkpoint(
        height=height,
        block_hash=block_hash,
        state_root=state_root,
        votes=votes,
    )

    with ActiveNodeStorage(tmp_path / "legacy.db") as storage:
        storage.append_block(source)
        conn = storage._require_conn()
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "UPDATE meta SET value = ? WHERE key = ?",
            (
                encode_block(replace(source, checkpoint=checkpoint)),
                f"block:{height}",
            ),
        )
        storage._insert_checkpoint(conn, height, checkpoint)
        conn.execute("COMMIT")

        assert storage.read_block(height).checkpoint == checkpoint
        assert storage.read_checkpoint(height) == checkpoint
        assert conn.execute(
            "SELECT voter_id, target_hash, payload FROM votes "
            "WHERE block_height = ? AND round = 'checkpoint' ORDER BY id",
            (height,),
        ).fetchall() == [
            (vote.voter_id, vote.target_hash, encode_vote(vote)) for vote in votes
        ]
        before = checkpoint_attach_snapshot(storage, height)

        with pytest.raises(ValueError, match="state_root du checkpoint incorrect"):
            storage.attach_checkpoint(height, checkpoint)

        assert checkpoint_attach_snapshot(storage, height) == before


def test_checkpoint_attach_preserves_idempotent_conflict_and_absent(
    tmp_path, environments
):
    fixture = environments["fallback"]
    height = 5
    attached = fixture.blocks[height]
    checkpoint = attached.checkpoint
    assert checkpoint is not None

    with ActiveNodeStorage(tmp_path / "controls.db") as storage:
        storage.append_block(attached)
        conn = storage._require_conn()

        before = checkpoint_attach_snapshot(storage, height)
        changes_before = conn.total_changes
        assert storage.attach_checkpoint(height, checkpoint) is True
        assert checkpoint_attach_snapshot(storage, height) == before
        assert conn.total_changes == changes_before

        conflicting = replace(
            checkpoint, votes=tuple(reversed(checkpoint.votes))
        )
        assert conflicting != checkpoint
        assert conflicting.block_hash == compute_block_hash(attached.proposal)
        assert conflicting.state_root == attached.proposal.header.state_root
        before = checkpoint_attach_snapshot(storage, height)
        with pytest.raises(ValueError, match="différent|conflit|another|déjà"):
            storage.attach_checkpoint(height, conflicting)
        assert checkpoint_attach_snapshot(storage, height) == before

        absent_height = height + 1
        absent = replace(
            checkpoint,
            height=absent_height,
            block_hash=b"\x99" * 32,
            state_root=b"\x88" * 32,
        )
        before = checkpoint_attach_snapshot(storage, absent_height)
        assert storage.attach_checkpoint(absent_height, absent) is False
        assert checkpoint_attach_snapshot(storage, absent_height) == before


def test_compaction_failure_reports_committed_deletion_and_log_id(
    tmp_path, environments, monkeypatch
):
    fixture = environments["fallback"]
    with ActiveNodeStorage(tmp_path / "node.db") as storage:
        storage.append_block(fixture.blocks[0])
        storage.append_block(fixture.blocks[30])
        storage.register_committee(fixture.committees[30])
        conn = storage._require_conn()
        conn.executescript(
            """
            CREATE TRIGGER fail_prune_log_update
            BEFORE UPDATE ON prune_log
            BEGIN
                SELECT RAISE(ABORT, 'injected prune log update failure');
            END;
            """
        )
        with pytest.raises(active_node_module.PruneCompactionError) as caught:
            storage.prune_through_checkpoint(30)
        message = str(caught.value)
        assert "prune_log_id" in message
        assert "suppression commitée, compactage à terminer" in message
        assert conn.execute(
            "SELECT COUNT(*) FROM meta WHERE key = 'block:0'"
        ).fetchone()[0] == 0
        row = conn.execute(
            "SELECT id, disk_bytes_after FROM prune_log"
        ).fetchone()
        assert row is not None and row[1] is None
        assert str(row[0]) in message


@asynccontextmanager
async def running_simulator(tmp_path: Path, mode: str, *, node_count: int = 4):
    backend = make_backend(mode)
    config = SimulatorConfig(
        economy=EconomyConfig(),
        network=NetworkConfig(),
        node_count=node_count,
        seed=17,
        crypto_backend="pqcrypto" if mode == "real" else "simulated",
    )
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend,
        clock=SimulatedClock(),
    )
    await simulator.configure(config)
    try:
        yield simulator
    finally:
        await simulator.close()


def build_simulator_fixture(
    simulator: NetworkSimulator,
    mode: str,
    *,
    ledger: Ledger | None = None,
    equivocation_height: int | None = None,
    checkpoint_equivocation_height: int | None = None,
    additional_checkpoint_heights: tuple[int, ...] = (),
    double_reconversion_height: int | None = None,
) -> ChainFixture:
    return build_chain(
        mode,
        simulator.backend,
        validator_keypairs=dict(simulator.validator_keypairs),
        account_keypairs=dict(simulator.account_keypairs),
        clock=simulator.clock,
        ledger=ledger,
        requested_size=simulator.config.network.committee_size,
        node_ids=tuple(simulator.active_storages),
        equivocation_height=equivocation_height,
        checkpoint_equivocation_height=checkpoint_equivocation_height,
        additional_checkpoint_heights=additional_checkpoint_heights,
        double_reconversion_height=double_reconversion_height,
        allow_halted=(
            equivocation_height is not None
            or checkpoint_equivocation_height is not None
        ),
    )


def append_archive_fixture(
    simulator: NetworkSimulator,
    fixture: ChainFixture,
    transform=None,
) -> None:
    for original in fixture.blocks:
        block = original if transform is None else transform(original)
        simulator.archive_storage.append_block(block)


def assert_no_resync_temporary(simulator: NetworkSimulator, node_id: str) -> None:
    node = next(node for node in simulator.nodes if node.node_id == node_id)
    assert node.storage_path is not None
    assert {path.name for path in node.storage_path.parent.iterdir()} == {"node.db"}


def assert_failed_resync_preserves_node(
    simulator: NetworkSimulator,
    node_id: str,
    old_storage: ActiveNodeStorage,
    old_ledger: Ledger,
    old_engine: ConsensusEngine,
    old_snapshot: dict,
    archive_hashes: dict[str, str],
) -> None:
    assert simulator.active_storages[node_id] is old_storage
    assert simulator.ledger_for(node_id) is old_ledger
    assert simulator.consensus_for(node_id) is old_engine
    assert next(node for node in simulator.nodes if node.node_id == node_id).storage is old_storage
    assert logical_snapshot(old_storage, old_ledger) == old_snapshot
    assert file_hashes(
        (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
    ) == archive_hashes
    assert simulator._run is not None and simulator._run.accepting
    assert_no_resync_temporary(simulator, node_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["fallback", "real"])
async def test_resync_replays_validated_ledger_committees_and_swaps_atomically(
    tmp_path, mode
):
    async with running_simulator(tmp_path, mode) as simulator:
        source = "rpi-01"
        target = "rpi-02"
        fixture = build_simulator_fixture(
            simulator, mode, ledger=simulator.ledger_for(source)
        )
        source_storage = simulator.active_storages[source]
        populate_storage(
            source_storage, fixture, archive=simulator.archive_storage
        )
        prune = simulator.prune_through_checkpoint(source, 30)
        assert prune.purged_through_height == 10
        assert simulator.consensus_for(source).drain_events() == [
            "PRUNING_COMPLETED"
        ]
        source_snapshot = logical_snapshot(source_storage, fixture.ledger)
        source_metrics = StorageMetrics(
            source_storage.path, simulator.archive_storage.directory
        ).collect_active()

        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        disk_bytes_before = old_storage.disk_bytes()
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)
        result = await simulator.resync_from_archive(
            target, run_id=simulator.run_id
        )

        assert result.node_id == target
        assert result.restored_blocks == 31
        assert result.restored_transactions == 60
        assert result.checkpoint_height == 30
        assert result.purged_through_height == 10
        assert result.active_window_start == 11
        assert result.active_window_end == 30
        assert result.state_root == fixture.ledger.state_root()
        assert result.disk_bytes_before == disk_bytes_before
        new_storage = simulator.active_storages[target]
        new_ledger = simulator.ledger_for(target)
        new_engine = simulator.consensus_for(target)
        assert new_storage is not old_storage
        assert new_ledger is not old_ledger
        assert new_engine is not old_engine
        assert old_storage._conn is None
        assert next(node for node in simulator.nodes if node.node_id == target).storage is new_storage
        assert new_engine.committee == fixture.committees[31]
        assert new_engine.committee.height == 31
        assert new_engine._view.votes == {}
        assert logical_snapshot(new_storage, new_ledger) == source_snapshot
        assert result.disk_bytes_after == new_storage.disk_bytes()
        new_metrics = StorageMetrics(
            new_storage.path, simulator.archive_storage.directory
        ).collect_active()
        assert new_metrics["canonical_bytes"] == source_metrics["canonical_bytes"]
        assert new_metrics["crypto_raw_bytes"] == source_metrics["crypto_raw_bytes"]
        assert new_metrics["container_overhead_bytes"] == (
            new_metrics["disk_bytes"] - new_metrics["canonical_bytes"]
        )
        assert file_hashes(archive_paths) == archive_hashes
        assert simulator._run is not None and simulator._run.accepting
        assert_no_resync_temporary(simulator, target)
        for keypair in (
            *fixture.validator_keypairs.values(),
            *fixture.account_keypairs.values(),
        ):
            assert keypair.secret_key not in new_storage.path.read_bytes()
            assert keypair.secret_key not in simulator.archive_storage.blocks_path.read_bytes()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "case",
    [
        "tx-signature",
        "vote-signature",
        "checkpoint-target",
        "checkpoint-quorum",
        "prepare-quorum",
    ],
)
async def test_resync_rejects_tampering_without_touching_old_node_or_archive(
    tmp_path, case
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(simulator, "fallback")

        def tamper(block: Block) -> Block:
            height = block.proposal.header.height
            if case == "tx-signature" and height == 1:
                transactions = list(block.proposal.transactions)
                tx = transactions[0]
                transactions[0] = replace(
                    tx,
                    signature=bytes([tx.signature[0] ^ 1]) + tx.signature[1:],
                )
                return replace(
                    block,
                    proposal=replace(
                        block.proposal, transactions=tuple(transactions)
                    ),
                )
            if case == "vote-signature" and height == 1:
                vote = block.prepare_votes[0]
                altered = replace(
                    vote,
                    signature=bytes([vote.signature[0] ^ 1]) + vote.signature[1:],
                )
                return replace(
                    block, prepare_votes=(altered, *block.prepare_votes[1:])
                )
            if case == "checkpoint-target" and height == 5:
                checkpoint = block.checkpoint
                assert checkpoint is not None
                vote = checkpoint.votes[0]
                altered = replace(vote, target_hash=b"\x99" * 32)
                return replace(
                    block,
                    checkpoint=replace(
                        checkpoint, votes=(altered, *checkpoint.votes[1:])
                    ),
                )
            if case == "checkpoint-quorum" and height == 5:
                checkpoint = block.checkpoint
                assert checkpoint is not None
                return replace(
                    block,
                    checkpoint=replace(checkpoint, votes=checkpoint.votes[:-1]),
                )
            if case == "prepare-quorum" and height == 1:
                return replace(block, prepare_votes=block.prepare_votes[:2])
            return block

        append_archive_fixture(simulator, fixture, tamper)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        old_snapshot = logical_snapshot(old_storage, old_ledger)
        archive_hashes = file_hashes(
            (
                simulator.archive_storage.blocks_path,
                simulator.archive_storage.index_path,
            )
        )
        with pytest.raises(ValueError):
            await simulator.resync_from_archive(target)
        assert_failed_resync_preserves_node(
            simulator,
            target,
            old_storage,
            old_ledger,
            old_engine,
            old_snapshot,
            archive_hashes,
        )


@pytest.mark.asyncio
async def test_resync_construction_failure_preserves_old_node_and_cleans_temp(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(simulator, "fallback")
        append_archive_fixture(simulator, fixture)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        old_snapshot = logical_snapshot(old_storage, old_ledger)
        archive_hashes = file_hashes(
            (
                simulator.archive_storage.blocks_path,
                simulator.archive_storage.index_path,
            )
        )
        original_append = ActiveNodeStorage.append_block

        def failing_append(self, block):
            if block.proposal.header.height == 7:
                raise RuntimeError("injected construction failure")
            return original_append(self, block)

        monkeypatch.setattr(ActiveNodeStorage, "append_block", failing_append)
        with pytest.raises(RuntimeError, match="injected construction"):
            await simulator.resync_from_archive(target)
        assert_failed_resync_preserves_node(
            simulator,
            target,
            old_storage,
            old_ledger,
            old_engine,
            old_snapshot,
            archive_hashes,
        )


@pytest.mark.asyncio
async def test_resync_swap_failure_restores_same_old_objects_and_cleans_temp(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(simulator, "fallback")
        append_archive_fixture(simulator, fixture)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        old_snapshot = logical_snapshot(old_storage, old_ledger)
        archive_hashes = file_hashes(
            (
                simulator.archive_storage.blocks_path,
                simulator.archive_storage.index_path,
            )
        )
        real_replace = simulator_module.os.replace
        calls = []

        def fail_second_replace(src, dst):
            calls.append((Path(src), Path(dst)))
            if len(calls) == 2:
                raise OSError("injected swap failure")
            return real_replace(src, dst)

        monkeypatch.setattr(simulator_module.os, "replace", fail_second_replace)
        with pytest.raises(OSError, match="injected swap"):
            await simulator.resync_from_archive(target)
        assert len(calls) >= 3
        assert_failed_resync_preserves_node(
            simulator,
            target,
            old_storage,
            old_ledger,
            old_engine,
            old_snapshot,
            archive_hashes,
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(("node_count", "succeeds"), [(5, True), (4, False)])
async def test_resync_equivocation_recomputes_next_committee_or_halts(
    tmp_path, node_count, succeeds
):
    async with running_simulator(
        tmp_path, "fallback", node_count=node_count
    ) as simulator:
        fixture = build_simulator_fixture(
            simulator, "fallback", equivocation_height=1
        )
        append_archive_fixture(simulator, fixture)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        old_snapshot = logical_snapshot(old_storage, old_ledger)
        archive_hashes = file_hashes(
            (
                simulator.archive_storage.blocks_path,
                simulator.archive_storage.index_path,
            )
        )
        equivocator = next(iter(fixture.equivocators[1]))
        if succeeds:
            result = await simulator.resync_from_archive(target)
            assert result.restored_blocks == 31
            new_storage = simulator.active_storages[target]
            member_ids = json.loads(
                new_storage._require_conn()
                .execute(
                    "SELECT member_ids FROM committees WHERE height = 2"
                )
                .fetchone()[0]
            )
            assert equivocator not in member_ids
            assert simulator.consensus_for(target).committee == fixture.committees[31]
            assert file_hashes(
                (
                    simulator.archive_storage.blocks_path,
                    simulator.archive_storage.index_path,
                )
            ) == archive_hashes
            assert_no_resync_temporary(simulator, target)
        else:
            with pytest.raises(ValueError, match="éligibles|minimum|halt"):
                await simulator.resync_from_archive(target)
            assert_failed_resync_preserves_node(
                simulator,
                target,
                old_storage,
                old_ledger,
                old_engine,
                old_snapshot,
                archive_hashes,
            )


# --- Correctif A/1 : régressions I1 à I6 et M1 -------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(("node_count", "succeeds"), [(5, True), (4, False)])
async def test_a1_i1_checkpoint_equivocation_replays_canonical_quorum_and_excludes(
    tmp_path, node_count, succeeds
):
    async with running_simulator(
        tmp_path, "fallback", node_count=node_count
    ) as simulator:
        height = 5
        fixture = build_simulator_fixture(
            simulator,
            "fallback",
            checkpoint_equivocation_height=height,
        )
        append_archive_fixture(simulator, fixture)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        old_snapshot = logical_snapshot(old_storage, old_ledger)
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)
        equivocator = next(iter(fixture.equivocators[height]))
        proof = fixture.blocks[height].checkpoint
        assert proof is not None
        canonical_target = compute_checkpoint_target_hash(
            height, proof.block_hash, proof.state_root
        )
        assert len(
            {vote.voter_id for vote in proof.votes if vote.target_hash == canonical_target}
        ) == fixture.committees[height].quorum
        assert any(
            vote.voter_id == equivocator and vote.target_hash != canonical_target
            for vote in proof.votes
        )

        if succeeds:
            result = await simulator.resync_from_archive(target)
            assert result.restored_blocks == 31
            assert result.checkpoint_height == 30
            new_storage = simulator.active_storages[target]
            next_members = json.loads(
                new_storage._require_conn()
                .execute(
                    "SELECT member_ids FROM committees WHERE height = ?",
                    (height + 1,),
                )
                .fetchone()[0]
            )
            assert equivocator not in next_members
            assert tuple(next_members) == fixture.committees[height + 1].member_ids
            preserved = new_storage.read_checkpoint(height)
            assert preserved == proof
            assert len({vote.target_hash for vote in preserved.votes}) == 2
            assert new_storage._require_conn().execute(
                "SELECT COUNT(*) FROM votes "
                "WHERE block_height = ? AND round = 'checkpoint'",
                (height,),
            ).fetchone()[0] == len(proof.votes)
            assert file_hashes(archive_paths) == archive_hashes
            assert_no_resync_temporary(simulator, target)
        else:
            with pytest.raises(ValueError, match="éligibles|minimum|halt"):
                await simulator.resync_from_archive(target)
            assert_failed_resync_preserves_node(
                simulator,
                target,
                old_storage,
                old_ledger,
                old_engine,
                old_snapshot,
                archive_hashes,
            )


@pytest.mark.asyncio
async def test_a1_i1_prune_counts_only_canonical_target_and_preserves_proofs(
    tmp_path,
):
    async with running_simulator(tmp_path, "fallback", node_count=5) as simulator:
        height = 30
        fixture = build_simulator_fixture(
            simulator,
            "fallback",
            checkpoint_equivocation_height=height,
        )
        with ActiveNodeStorage(tmp_path / "prune.db") as storage:
            populate_storage(storage, fixture)
            proof = storage.read_checkpoint(height)
            canonical_target = compute_checkpoint_target_hash(
                height, proof.block_hash, proof.state_root
            )
            committee = fixture.committees[height]
            canonical_voters = {
                vote.voter_id
                for vote in proof.votes
                if vote.target_hash == canonical_target
            }
            assert len(canonical_voters) == committee.quorum
            assert len(proof.votes) == committee.quorum + 1
            assert len({vote.target_hash for vote in proof.votes}) == 2
            proof_rows_before = storage._require_conn().execute(
                "SELECT payload FROM votes "
                "WHERE block_height = ? AND round = 'checkpoint' "
                "ORDER BY payload",
                (height,),
            ).fetchall()
            engine = ConsensusEngine(
                committee,
                fixture.backend,
                storage,
                member_keys={
                    node_id: keypair.public_key
                    for node_id, keypair in fixture.validator_keypairs.items()
                },
                node_ids=fixture.node_ids,
                requested_size=simulator.config.network.committee_size,
            )
            engine.drain_events()

            result = engine.prune_through_checkpoint(height)

            assert result.purged_through_height == 10
            assert result.prune_log_id is not None
            assert engine.drain_events() == ["PRUNING_COMPLETED"]
            assert storage.read_checkpoint(height) == proof
            assert storage.read_block(height).checkpoint == proof
            assert storage._require_conn().execute(
                "SELECT payload FROM votes "
                "WHERE block_height = ? AND round = 'checkpoint' "
                "ORDER BY payload",
                (height,),
            ).fetchall() == proof_rows_before


@pytest.mark.asyncio
async def test_a1_i2_replay_sorts_treasury_entries_without_losing_multiplicity(
    tmp_path,
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(
            simulator, "fallback", double_reconversion_height=1
        )
        created = fixture.blocks[1].proposal.treasury_entries
        assert len(created) == 2
        first, second = created
        assert second.entry_id < first.entry_id
        append_archive_fixture(simulator, fixture)
        archived = list(simulator.archive_storage.iter_blocks())[1]
        canonical = archived.proposal.treasury_entries
        assert tuple(entry.entry_id for entry in canonical) == (
            second.entry_id,
            first.entry_id,
        )
        assert len(canonical) == len(created) == 2
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)

        result = await simulator.resync_from_archive("rpi-02")

        assert result.restored_blocks == 31
        assert result.restored_transactions == 61
        assert result.state_root == fixture.ledger.state_root()
        assert file_hashes(archive_paths) == archive_hashes
        assert_no_resync_temporary(simulator, "rpi-02")


@pytest.mark.asyncio
async def test_a1_i5_additional_checkpoint_is_validated_and_can_be_latest(
    tmp_path,
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(
            simulator,
            "fallback",
            additional_checkpoint_heights=(1,),
        )
        for block in fixture.blocks[:2]:
            simulator.archive_storage.append_block(block)
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)

        result = await simulator.resync_from_archive("rpi-02")

        assert result.restored_blocks == 2
        assert result.checkpoint_height == 1
        assert result.purged_through_height == -19
        assert (result.active_window_start, result.active_window_end) == (0, 1)
        assert simulator.active_storages["rpi-02"].read_checkpoint(1) == (
            fixture.blocks[1].checkpoint
        )
        assert file_hashes(archive_paths) == archive_hashes
        assert_no_resync_temporary(simulator, "rpi-02")


@pytest.mark.asyncio
async def test_a1_i5_required_checkpoint_absent_is_still_rejected(tmp_path):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(simulator, "fallback")

        def remove_required(block: Block) -> Block:
            if block.proposal.header.height == 5:
                return replace(block, checkpoint=None)
            return block

        append_archive_fixture(simulator, fixture, remove_required)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        old_snapshot = logical_snapshot(old_storage, old_ledger)
        archive_hashes = file_hashes(
            (
                simulator.archive_storage.blocks_path,
                simulator.archive_storage.index_path,
            )
        )
        with pytest.raises(ValueError, match="checkpoint requis"):
            await simulator.resync_from_archive(target)
        assert_failed_resync_preserves_node(
            simulator,
            target,
            old_storage,
            old_ledger,
            old_engine,
            old_snapshot,
            archive_hashes,
        )


@pytest.mark.asyncio
async def test_resync_archive_without_checkpoint_from_first_payment_succeeds(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        demo = await ensure_demo_funds(simulator)
        archived = list(simulator.archive_storage.iter_blocks())
        assert archived == list(demo.blocks)
        assert [block.proposal.header.height for block in archived] == [0, 1, 2]
        assert all(block.checkpoint is None for block in archived)

        source = "rpi-01"
        target = "rpi-02"
        source_snapshot = logical_snapshot(
            simulator.active_storages[source], simulator.ledger_for(source)
        )
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)

        prune_calls: list[int] = []
        original_prune = ConsensusEngine.prune_through_checkpoint

        def recording_prune(engine, height):
            prune_calls.append(height)
            return original_prune(engine, height)

        monkeypatch.setattr(
            ConsensusEngine, "prune_through_checkpoint", recording_prune
        )

        result = await simulator.resync_from_archive(target)

        assert result.node_id == target
        assert result.restored_blocks == 3
        assert result.restored_transactions == 3
        assert result.checkpoint_height is None
        assert result.purged_through_height == -1
        assert (result.active_window_start, result.active_window_end) == (0, 2)
        assert result.state_root == simulator.ledger_for(source).state_root()
        new_storage = simulator.active_storages[target]
        new_ledger = simulator.ledger_for(target)
        new_engine = simulator.consensus_for(target)
        assert new_storage is not old_storage
        assert new_ledger is not old_ledger
        assert new_engine is not old_engine
        assert old_storage._conn is None
        assert logical_snapshot(new_storage, new_ledger) == source_snapshot
        assert new_ledger.state_root() == result.state_root
        assert prune_calls == []
        assert new_engine.drain_events() == []
        assert (
            new_storage._require_conn()
            .execute("SELECT COUNT(*) FROM prune_log")
            .fetchone()[0]
            == 0
        )
        assert file_hashes(archive_paths) == archive_hashes
        assert list(simulator.archive_storage.iter_blocks()) == archived
        assert simulator._run is not None and simulator._run.accepting
        assert_no_resync_temporary(simulator, target)


@pytest.mark.asyncio
async def test_resync_genesis_only_archive_without_checkpoint_succeeds(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(simulator, "fallback")
        genesis = fixture.blocks[0]
        assert genesis.proposal.header.height == 0
        assert genesis.checkpoint is None
        simulator.archive_storage.append_block(genesis)

        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)

        prune_calls: list[int] = []
        original_prune = ConsensusEngine.prune_through_checkpoint

        def recording_prune(engine, height):
            prune_calls.append(height)
            return original_prune(engine, height)

        monkeypatch.setattr(
            ConsensusEngine, "prune_through_checkpoint", recording_prune
        )

        result = await simulator.resync_from_archive(target)

        assert result.node_id == target
        assert result.restored_blocks == 1
        assert result.restored_transactions == 0
        assert result.checkpoint_height is None
        assert result.purged_through_height == -1
        assert (result.active_window_start, result.active_window_end) == (0, 0)
        assert result.state_root == genesis.proposal.header.state_root
        new_storage = simulator.active_storages[target]
        new_ledger = simulator.ledger_for(target)
        new_engine = simulator.consensus_for(target)
        assert new_storage is not old_storage
        assert new_ledger is not old_ledger
        assert new_engine is not old_engine
        assert list(new_storage.iter_blocks()) == [genesis]
        assert new_ledger.state_root() == result.state_root
        assert prune_calls == []
        assert new_engine.drain_events() == []
        assert (
            new_storage._require_conn()
            .execute("SELECT COUNT(*) FROM prune_log")
            .fetchone()[0]
            == 0
        )
        assert file_hashes(archive_paths) == archive_hashes
        assert list(simulator.archive_storage.iter_blocks()) == [genesis]
        assert simulator._run is not None and simulator._run.accepting
        assert_no_resync_temporary(simulator, target)


def test_a1_i3_append_block_rejects_checkpoint_state_root_without_persistence(
    tmp_path, environments
):
    fixture = environments["fallback"]
    source = fixture.blocks[5]
    checkpoint = source.checkpoint
    assert checkpoint is not None
    inconsistent = replace(
        source,
        checkpoint=replace(checkpoint, state_root=b"\x88" * 32),
    )
    with ActiveNodeStorage(tmp_path / "node.db") as storage:
        with pytest.raises(ValueError, match="state_root"):
            storage.append_block(inconsistent)
        assert not storage.has_block(5)
        conn = storage._require_conn()
        assert conn.execute("SELECT COUNT(*) FROM headers").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM checkpoints").fetchone()[0] == 0


@pytest.mark.asyncio
async def test_a1_i4_post_commit_backup_cleanup_error_is_structured_warning(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(simulator, "fallback")
        append_archive_fixture(simulator, fixture)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)
        real_unlink_exact = simulator_module._unlink_exact

        def fail_backup_cleanup(paths):
            paths = tuple(paths)
            if any(
                ".resync-backup-" in path.name and path.exists()
                for path in paths
            ):
                raise OSError("injected backup cleanup failure")
            return real_unlink_exact(paths)

        monkeypatch.setattr(
            simulator_module, "_unlink_exact", fail_backup_cleanup
        )

        result = await simulator.resync_from_archive(target)

        assert result.node_id == target
        new_storage = simulator.active_storages[target]
        assert new_storage is not old_storage
        assert new_storage.read_header(30).height == 30
        assert simulator.ledger_for(target).state_root() == result.state_root
        assert simulator._run is not None and simulator._run.accepting
        assert len(simulator.cleanup_warnings) == 1
        warning = simulator.cleanup_warnings[0]
        assert warning.run_id == simulator.run_id
        assert isinstance(warning.error, OSError)
        assert "injected backup cleanup failure" in str(warning.error)
        assert file_hashes(archive_paths) == archive_hashes
        node_directory = new_storage.path.parent
        names = {path.name for path in node_directory.iterdir()}
        assert new_storage.path.name in names
        assert any(".resync-backup-" in name for name in names)
        assert not any(
            name.startswith(f".{target}.resync-")
            and ".resync-backup-" not in name
            for name in names
        )
        acceptance = await simulator.submit_transaction(
            signed_transaction(
                simulator.backend,
                simulator.account_keypairs["association-demo"],
                tx_type="mint",
                sender="association-demo",
                recipient="merchant-demo",
                amount=1000,
                nonce=31,
                created_at_ms=simulator.clock.now_ms(),
            ),
            node_id=target,
            block_height=31,
        )
        assert acceptance.status == "accepted"


@pytest.mark.asyncio
async def test_a1_i4_cleanup_error_during_successful_restore_preserves_original(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(simulator, "fallback")
        append_archive_fixture(simulator, fixture)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        old_ledger = simulator.ledger_for(target)
        old_engine = simulator.consensus_for(target)
        old_snapshot = logical_snapshot(old_storage, old_ledger)
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)
        real_replace = simulator_module.os.replace
        calls = []

        def fail_second_replace(source, destination):
            calls.append((Path(source), Path(destination)))
            if len(calls) == 2:
                raise OSError("injected original swap failure")
            return real_replace(source, destination)

        def fail_cleanup(paths):
            raise OSError("injected restoration cleanup failure")

        monkeypatch.setattr(simulator_module.os, "replace", fail_second_replace)
        monkeypatch.setattr(simulator_module, "_unlink_exact", fail_cleanup)

        with pytest.raises(OSError, match="injected original swap failure") as caught:
            await simulator.resync_from_archive(target)

        context = "\n".join(
            [str(caught.value), *getattr(caught.value, "__notes__", [])]
        )
        assert "nettoyage" in context
        assert "injected restoration cleanup failure" in context
        assert len(calls) == 3
        assert simulator.active_storages[target] is old_storage
        assert simulator.ledger_for(target) is old_ledger
        assert simulator.consensus_for(target) is old_engine
        assert logical_snapshot(old_storage, old_ledger) == old_snapshot
        assert simulator._run is not None and simulator._run.accepting
        assert file_hashes(archive_paths) == archive_hashes


@pytest.mark.asyncio
async def test_a1_i6_failed_reopen_keeps_run_suspended_and_real_artifacts(
    tmp_path, monkeypatch
):
    async with running_simulator(tmp_path, "fallback") as simulator:
        fixture = build_simulator_fixture(simulator, "fallback")
        append_archive_fixture(simulator, fixture)
        target = "rpi-02"
        old_storage = simulator.active_storages[target]
        active_path = old_storage.path
        assert active_path is not None
        old_active_hash = hashlib.sha256(active_path.read_bytes()).hexdigest()
        archive_paths = (
            simulator.archive_storage.blocks_path,
            simulator.archive_storage.index_path,
        )
        archive_hashes = file_hashes(archive_paths)
        real_replace = simulator_module.os.replace
        calls = []

        def fail_second_replace(source, destination):
            calls.append((Path(source), Path(destination)))
            if len(calls) == 2:
                raise OSError("injected original swap failure")
            return real_replace(source, destination)

        def fail_reopen():
            raise OSError("injected old storage reopen failure")

        cleanup_calls = []

        def fail_cleanup(paths):
            cleanup_calls.append(tuple(paths))
            raise OSError("injected cleanup must not mask restoration")

        monkeypatch.setattr(simulator_module.os, "replace", fail_second_replace)
        monkeypatch.setattr(old_storage, "reopen", fail_reopen)
        monkeypatch.setattr(simulator_module, "_unlink_exact", fail_cleanup)

        with pytest.raises(RuntimeError) as caught:
            await simulator.resync_from_archive(target)

        assert len(calls) == 3
        backup_path = calls[0][1]
        temporary_path = calls[1][0]
        message = str(caught.value)
        assert "injected original swap failure" in message
        assert "injected old storage reopen failure" in message
        assert f"active_path={active_path} exists=True" in message
        assert f"temporary_path={temporary_path} exists=True" in message
        assert f"backup_path={backup_path} exists=False" in message
        assert active_path.exists()
        assert temporary_path.exists()
        assert not backup_path.exists()
        assert hashlib.sha256(active_path.read_bytes()).hexdigest() == old_active_hash
        assert cleanup_calls == []
        assert simulator._run is not None and not simulator._run.accepting
        assert simulator.active_storages[target] is old_storage
        assert old_storage._conn is None
        assert file_hashes(archive_paths) == archive_hashes
