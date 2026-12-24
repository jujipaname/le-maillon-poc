"""Tests des codecs canoniques complets et du stockage SQLite actif."""

from __future__ import annotations

import sqlite3
from dataclasses import replace

import pytest

from le_maillon.crypto.hashing import blake3_digest
from le_maillon.domain.models import (
    Block,
    BlockHeader,
    BlockProposal,
    Checkpoint,
    ProofManifest,
    Transaction,
    TreasuryEntry,
    Vote,
)
from le_maillon.domain.serialization import (
    encode_array,
    encode_fixed_bytes,
    encode_str,
    encode_u32,
    encode_u8,
)
from le_maillon.storage.active_node import ActiveNodeStorage
from le_maillon.util.ids import (
    compute_block_hash,
    compute_transactions_root,
    decode_block,
    decode_block_proposal,
    decode_checkpoint,
    decode_proof_manifest,
    decode_vote,
    encode_block,
    encode_block_proposal,
    encode_checkpoint,
    encode_proof_manifest,
    encode_vote,
)

PUBLIC_KEY = b"\x11" * 1952
SIGNATURE = b"\x22" * 3309


def make_manifest(*, seed: int = 0x10, fragments: int = 4) -> ProofManifest:
    return ProofManifest(
        original_proof_hash=bytes((seed,)) * 32,
        original_length=1_000,
        k=3,
        m=4,
        chunk_size=334,
        fragment_hashes=tuple(
            bytes((seed + 1 + index,)) * 32 for index in range(fragments)
        ),
        merkle_root=bytes((seed + 0x30,)) * 32,
    )


def make_tx(tx_id: str = "tx-0", *, nonce: int = 1) -> Transaction:
    return Transaction(
        tx_id=tx_id,
        type="B2C",
        sender="alice",
        recipient="bob",
        amount=100,
        memo="paiement",
        created_at_ms=1_000,
        lock_duration_ms=0,
        nonce=nonce,
        public_key=PUBLIC_KEY,
        signature=SIGNATURE,
        fee_amount=0,
        net_amount=100,
    )


def make_entry(entry_id: str = "entry-0") -> TreasuryEntry:
    return TreasuryEntry(
        entry_id=entry_id,
        block_height=0,
        month_index=0,
        kind="exit_fee",
        amount=10,
        related_tx_id="tx-0",
        created_at_ms=1_000,
    )


def make_proposal(
    *,
    height: int = 0,
    previous_hash: bytes | None = None,
    timestamp: int = 1_700_000_000,
    transactions: tuple[Transaction, ...] | None = None,
    treasury_entries: tuple[TreasuryEntry, ...] | None = None,
    proof_manifest: ProofManifest | None = None,
    with_manifest: bool = True,
) -> BlockProposal:
    txs = (make_tx(f"tx-{height}", nonce=height + 1),) if transactions is None else transactions
    entries = (make_entry(f"entry-{height}"),) if treasury_entries is None else treasury_entries
    if proof_manifest is None and with_manifest:
        proof_manifest = make_manifest()
    header = BlockHeader(
        version=1,
        height=height,
        timestamp=timestamp,
        previous_hash=b"\x00" * 32 if previous_hash is None else previous_hash,
        state_root=b"\x03" * 32,
        transactions_root=compute_transactions_root(txs),
    )
    return BlockProposal(
        header=header,
        transactions=txs,
        treasury_entries=entries,
        proof_manifest=proof_manifest,
    )


def make_vote(
    *,
    height: int,
    round_name: str,
    target_hash: bytes,
    voter_id: str = "node-1",
) -> Vote:
    return Vote(
        height=height,
        round=round_name,
        target_hash=target_hash,
        voter_id=voter_id,
        public_key=PUBLIC_KEY,
        signature=SIGNATURE,
    )


def make_full_block(
    *,
    height: int = 0,
    previous_hash: bytes | None = None,
    tx_id: str | None = None,
    timestamp: int = 1_700_000_000,
    with_manifest: bool = True,
    with_votes: bool = True,
    with_checkpoint: bool = True,
) -> Block:
    tx = make_tx(tx_id if tx_id is not None else f"tx-{height}", nonce=height + 1)
    proposal = make_proposal(
        height=height,
        previous_hash=previous_hash,
        timestamp=timestamp,
        transactions=(tx,),
        treasury_entries=(make_entry(f"entry-{height}"),),
        with_manifest=with_manifest,
    )
    block_hash = compute_block_hash(proposal)
    if with_votes:
        prepare = (
            make_vote(
                height=height,
                round_name="prepare",
                target_hash=block_hash,
                voter_id=f"prepare-{height}",
            ),
        )
        commit = (
            make_vote(
                height=height,
                round_name="commit",
                target_hash=block_hash,
                voter_id=f"commit-{height}",
            ),
        )
    else:
        prepare = ()
        commit = ()
    checkpoint = None
    if with_checkpoint:
        checkpoint = Checkpoint(
            height=height,
            block_hash=block_hash,
            state_root=proposal.header.state_root,
            votes=(
                make_vote(
                    height=height,
                    round_name="checkpoint",
                    target_hash=block_hash,
                    voter_id=f"checkpoint-{height}",
                ),
            ),
        )
    return Block(
        proposal=proposal,
        prepare_votes=prepare,
        commit_votes=commit,
        checkpoint=checkpoint,
    )


def make_chain(count: int) -> tuple[Block, ...]:
    blocks: list[Block] = []
    previous_hash = b"\x00" * 32
    for height in range(count):
        block = make_full_block(height=height, previous_hash=previous_hash)
        blocks.append(block)
        previous_hash = compute_block_hash(block.proposal)
    return tuple(blocks)


# --- Codecs canoniques -------------------------------------------------------


def test_proof_manifest_codec_explicit_layout_and_roundtrip():
    manifest = make_manifest(fragments=3)
    encoded = encode_proof_manifest(manifest)
    expected = b"".join(
        [
            encode_str("le-maillon:proof-manifest:v1"),
            encode_fixed_bytes(manifest.original_proof_hash, 32),
            encode_u32(manifest.original_length),
            encode_u32(manifest.k),
            encode_u32(manifest.m),
            encode_u32(manifest.chunk_size),
            encode_array(
                [
                    encode_fixed_bytes(fragment_hash, 32)
                    for fragment_hash in manifest.fragment_hashes
                ]
            ),
            encode_fixed_bytes(manifest.merkle_root, 32),
        ]
    )
    assert encoded == expected
    assert decode_proof_manifest(encoded) == manifest

    bad_payloads = [
        encoded + b"\x00",
        encoded[:-1],
        b"\x00" + encoded,
        encoded[:10],
        b"",
        bytearray(encoded),
        encode_str("le-maillon:proof-manifest:v2")
        + encoded[len(encode_str("le-maillon:proof-manifest:v1")) :],
    ]
    for bad in bad_payloads:
        with pytest.raises(ValueError):
            decode_proof_manifest(bad)


def test_vote_codec_explicit_layout_roundtrip_and_rejections():
    vote = make_vote(
        height=42,
        round_name="prepare",
        target_hash=b"\xab" * 32,
        voter_id="node-1",
    )
    encoded = encode_vote(vote)
    expected = b"".join(
        [
            encode_str("le-maillon:vote:v1"),
            encode_u32(vote.height),
            encode_str(vote.round),
            encode_fixed_bytes(vote.target_hash, 32),
            encode_str(vote.voter_id),
            encode_fixed_bytes(vote.public_key, 1952),
            encode_fixed_bytes(vote.signature, 3309),
        ]
    )
    assert encoded == expected
    decoded = decode_vote(encoded)
    assert decoded == vote
    assert len(decoded.public_key) == 1952
    assert len(decoded.signature) == 3309

    bad_round = b"".join(
        [
            encode_str("le-maillon:vote:v1"),
            encode_u32(42),
            encode_str("inconnu"),
            encode_fixed_bytes(vote.target_hash, 32),
            encode_str(vote.voter_id),
            encode_fixed_bytes(vote.public_key, 1952),
            encode_fixed_bytes(vote.signature, 3309),
        ]
    )
    bad_payloads = [
        encoded + b"\x00",
        encoded[:-1],
        b"\x00" + encoded,
        encoded[:12],
        b"",
        bytearray(encoded),
        bad_round,
        encode_str("le-maillon:vote:v2")
        + encoded[len(encode_str("le-maillon:vote:v1")) :],
        encoded[: len(encoded) - 3309],
    ]
    for bad in bad_payloads:
        with pytest.raises(ValueError):
            decode_vote(bad)


@pytest.mark.parametrize("round_name", ["prepare", "commit", "checkpoint"])
def test_vote_codec_accepts_all_round_names(round_name):
    vote = make_vote(
        height=7,
        round_name=round_name,
        target_hash=b"\xcd" * 32,
        voter_id="voter",
    )
    assert decode_vote(encode_vote(vote)) == vote


def test_checkpoint_codec_explicit_layout_order_and_rejections():
    votes = (
        make_vote(
            height=42,
            round_name="checkpoint",
            target_hash=b"\xaa" * 32,
            voter_id="node-2",
        ),
        make_vote(
            height=42,
            round_name="checkpoint",
            target_hash=b"\xab" * 32,
            voter_id="node-1",
        ),
    )
    checkpoint = Checkpoint(
        height=42,
        block_hash=b"\x10" * 32,
        state_root=b"\x20" * 32,
        votes=votes,
    )
    encoded = encode_checkpoint(checkpoint)
    expected = b"".join(
        [
            encode_str("le-maillon:checkpoint:v1"),
            encode_u32(checkpoint.height),
            encode_fixed_bytes(checkpoint.block_hash, 32),
            encode_fixed_bytes(checkpoint.state_root, 32),
            encode_array([encode_vote(vote) for vote in checkpoint.votes]),
        ]
    )
    assert encoded == expected
    decoded = decode_checkpoint(encoded)
    assert decoded == checkpoint
    assert tuple(vote.voter_id for vote in decoded.votes) == ("node-2", "node-1")
    assert all(len(vote.public_key) == 1952 for vote in decoded.votes)
    assert all(len(vote.signature) == 3309 for vote in decoded.votes)

    bad_payloads = [
        encoded + b"\x00",
        encoded[:-1],
        b"\x00" + encoded,
        encoded[:10],
        b"",
        bytearray(encoded),
        encode_str("le-maillon:checkpoint:v2")
        + encoded[len(encode_str("le-maillon:checkpoint:v1")) :],
    ]
    for bad in bad_payloads:
        with pytest.raises(ValueError):
            decode_checkpoint(bad)


def test_block_proposal_codec_explicit_layout_and_roundtrip():
    proposal = make_proposal(height=5)
    encoded = encode_block_proposal(proposal)
    assert len(proposal.header.canonical_payload()) == 105
    assert compute_block_hash(proposal) == blake3_digest(encoded)
    decoded = decode_block_proposal(encoded)
    assert decoded.header == proposal.header
    assert decoded.treasury_entries == proposal.treasury_entries
    assert decoded.proof_manifest == proposal.proof_manifest
    assert (
        decoded.transactions[0].canonical_payload()
        == proposal.transactions[0].canonical_payload()
    )
    assert encode_block_proposal(decoded) == encoded
    assert len(decoded.header.canonical_payload()) == 105
    assert len(decoded.transactions[0].public_key) == 1952
    # La proposition seule ne porte pas la signature : placeholder documenté.
    assert decoded.transactions[0].signature == b"\x00" * 3309
    assert decoded.transactions[0].tx_id == blake3_digest(
        decoded.transactions[0].canonical_payload()
    ).hex()

    bad_payloads = [
        encoded + b"\x00",
        encoded[:-1],
        b"\x00" + encoded,
        encoded[:10],
        b"",
        bytearray(encoded),
        encode_str("le-maillon:block-proposal:v2")
        + encoded[len(encode_str("le-maillon:block-proposal:v1")) :],
    ]
    for bad in bad_payloads:
        with pytest.raises(ValueError):
            decode_block_proposal(bad)


def test_block_proposal_codec_rejects_non_canonical_treasury_order():
    first = make_entry("entry-a")
    second = make_entry("entry-b")
    proposal = make_proposal(
        treasury_entries=(second, first),
        transactions=(),
        with_manifest=False,
    )
    encoded = encode_block_proposal(proposal)
    sorted_proposal = replace(proposal, treasury_entries=(first, second))
    decoded = decode_block_proposal(encoded)
    assert decoded == sorted_proposal
    # Un ordre non trié encodé à la main doit être refusé par le re-encodage.
    unsorted_payload = encode_str("le-maillon:block-proposal:v1")
    unsorted_payload += proposal.header.canonical_payload()
    unsorted_payload += encode_array([])
    unsorted_payload += encode_array(
        [second.canonical_payload(), first.canonical_payload()]
    )
    unsorted_payload += encode_u8(0)
    with pytest.raises(ValueError):
        decode_block_proposal(unsorted_payload)


def test_block_codec_full_roundtrip_explicit_layout_signatures_and_rejections():
    block = make_full_block(height=42)
    encoded = encode_block(block)
    expected = b"".join(
        [
            encode_str("le-maillon:block:v1"),
            encode_block_proposal(block.proposal),
            encode_array([encode_vote(vote) for vote in block.prepare_votes]),
            encode_array([encode_vote(vote) for vote in block.commit_votes]),
            encode_u8(1),
            encode_checkpoint(block.checkpoint),
            encode_array(
                [
                    encode_str(tx.tx_id)
                    + encode_fixed_bytes(tx.signature, 3309)
                    + tx.canonical_payload()
                    for tx in block.proposal.transactions
                ]
            ),
        ]
    )
    assert encoded == expected
    assert len(block.proposal.header.canonical_payload()) == 105
    decoded = decode_block(encoded)
    assert decoded == block
    # Seul decode_block restitue les signatures originales via les enveloppes.
    assert (
        decoded.proposal.transactions[0].signature
        == block.proposal.transactions[0].signature
    )
    assert (
        decoded.proposal.transactions[0].tx_id
        == block.proposal.transactions[0].tx_id
    )
    assert decoded.proposal.proof_manifest == block.proposal.proof_manifest
    assert len(decoded.proposal.proof_manifest.fragment_hashes) == 4
    assert tuple(vote.round for vote in decoded.prepare_votes) == ("prepare",)
    assert tuple(vote.round for vote in decoded.commit_votes) == ("commit",)
    assert decoded.checkpoint == block.checkpoint
    all_votes = (
        *decoded.prepare_votes,
        *decoded.commit_votes,
        *decoded.checkpoint.votes,
    )
    assert all(len(vote.public_key) == 1952 for vote in all_votes)
    assert all(len(vote.signature) == 3309 for vote in all_votes)
    assert all(len(vote.target_hash) == 32 for vote in all_votes)
    assert len(decoded.proposal.transactions[0].public_key) == 1952
    assert len(decoded.proposal.transactions[0].signature) == 3309

    without_checkpoint = Block(
        proposal=make_proposal(
            height=0, transactions=(), with_manifest=False
        ),
        prepare_votes=(),
        commit_votes=(),
        checkpoint=None,
    )
    encoded_without = encode_block(without_checkpoint)
    assert encoded_without.endswith(encode_u8(0))
    assert decode_block(encoded_without) == without_checkpoint

    bad_flag = b"".join(
        [
            encode_str("le-maillon:block:v1"),
            encode_block_proposal(block.proposal),
            encode_array([encode_vote(vote) for vote in block.prepare_votes]),
            encode_array([encode_vote(vote) for vote in block.commit_votes]),
            encode_u8(2),
            encode_checkpoint(block.checkpoint),
        ]
    )
    bad_payloads = [
        encoded + b"\x00",
        encoded[:-1],
        b"\x00" + encoded,
        encoded[:12],
        b"",
        bytearray(encoded),
        bad_flag,
        encode_str("le-maillon:block:v2")
        + encoded[len(encode_str("le-maillon:block:v1")) :],
    ]
    for bad in bad_payloads:
        with pytest.raises(ValueError):
            decode_block(bad)
    # Altération structurelle : round de vote imbriqué invalide.
    bad_vote = encode_vote(block.prepare_votes[0]).replace(
        encode_str("prepare"), encode_str("invalid"), 1
    )
    bad_nested = b"".join(
        [
            encode_str("le-maillon:block:v1"),
            encode_block_proposal(block.proposal),
            encode_array([bad_vote]),
            encode_array([encode_vote(vote) for vote in block.commit_votes]),
            encode_u8(1),
            encode_checkpoint(block.checkpoint),
        ]
    )
    with pytest.raises(ValueError):
        decode_block(bad_nested)


def test_compute_block_hash_covers_proposal_only_not_votes_or_checkpoint():
    block = make_full_block(height=1)
    assert compute_block_hash(block.proposal) == blake3_digest(
        encode_block_proposal(block.proposal)
    )
    stripped = replace(
        block,
        prepare_votes=(),
        commit_votes=(),
        checkpoint=None,
    )
    assert compute_block_hash(stripped.proposal) == compute_block_hash(
        block.proposal
    )
    changed_manifest = replace(
        block.proposal.proof_manifest,
        original_length=block.proposal.proof_manifest.original_length + 1,
    )
    changed = replace(
        block.proposal,
        proof_manifest=changed_manifest,
    )
    assert compute_block_hash(changed) != compute_block_hash(block.proposal)


# --- ActiveNodeStorage -------------------------------------------------------


def test_schema_initializes_required_tables(tmp_path):
    db_path = tmp_path / "node.db"
    with ActiveNodeStorage(db_path):
        pass
    connection = sqlite3.connect(db_path)
    try:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }
    finally:
        connection.close()
    assert {
        "meta",
        "headers",
        "transactions",
        "votes",
        "checkpoints",
        "accounts",
        "tranches",
        "treasury_entries",
        "prune_log",
    } <= tables


def test_append_read_iter_roundtrip_full_blocks_and_canonical_blobs(tmp_path):
    db_path = tmp_path / "node.db"
    chain = make_chain(3)
    with ActiveNodeStorage(db_path) as storage:
        for block in (chain[2], chain[0], chain[1]):
            storage.append_block(block)
        assert list(storage.iter_blocks()) == list(chain)
        for block in chain:
            height = block.proposal.header.height
            assert storage.read_block(height) == block
            decoded = storage.read_block(height)
            assert decoded.proposal == block.proposal
            assert decoded.proposal.proof_manifest == block.proposal.proof_manifest
            assert decoded.prepare_votes == block.prepare_votes
            assert decoded.commit_votes == block.commit_votes
            assert decoded.checkpoint == block.checkpoint
            assert len(decoded.proposal.header.canonical_payload()) == 105

    connection = sqlite3.connect(db_path)
    try:
        for block in chain:
            height = block.proposal.header.height
            row = connection.execute(
                "SELECT value FROM meta WHERE key = ?", (f"block:{height}",)
            ).fetchone()
            assert row is not None
            assert row[0] == encode_block(block)
            header_row = connection.execute(
                "SELECT block_hash, header FROM headers WHERE height = ?",
                (height,),
            ).fetchone()
            assert header_row == (
                compute_block_hash(block.proposal),
                block.proposal.header.canonical_payload(),
            )
            assert len(header_row[1]) == 105
            checkpoint_row = connection.execute(
                "SELECT block_hash, state_root, payload FROM checkpoints WHERE height = ?",
                (height,),
            ).fetchone()
            assert checkpoint_row == (
                block.checkpoint.block_hash,
                block.checkpoint.state_root,
                encode_checkpoint(block.checkpoint),
            )
        tx_rows = connection.execute(
            "SELECT tx_id, block_height FROM transactions ORDER BY tx_id"
        ).fetchall()
        assert tx_rows == [
            ("tx-0", 0),
            ("tx-1", 1),
            ("tx-2", 2),
        ]
        vote_counts = dict(
            connection.execute(
                "SELECT round, COUNT(*) FROM votes GROUP BY round"
            ).fetchall()
        )
        assert vote_counts == {"commit": 3, "checkpoint": 3, "prepare": 3}
    finally:
        connection.close()


def test_duplicate_height_is_refused_without_mutation(tmp_path):
    db_path = tmp_path / "node.db"
    chain = make_chain(2)
    with ActiveNodeStorage(db_path) as storage:
        storage.append_block(chain[0])
        metadata_before = list(
            storage._conn.execute(
                "SELECT key, value FROM meta ORDER BY key"
            ).fetchall()
        )
        headers_before = list(
            storage._conn.execute(
                "SELECT height, block_hash, header FROM headers ORDER BY height"
            ).fetchall()
        )
        votes_before = storage._conn.execute(
            "SELECT COUNT(*) FROM votes"
        ).fetchone()[0]
        duplicate = make_full_block(
            height=0,
            tx_id="tx-other",
            timestamp=1_700_000_123,
        )
        with pytest.raises(ValueError):
            storage.append_block(duplicate)
        assert (
            list(
                storage._conn.execute(
                    "SELECT key, value FROM meta ORDER BY key"
                ).fetchall()
            )
            == metadata_before
        )
        assert (
            list(
                storage._conn.execute(
                    "SELECT height, block_hash, header FROM headers ORDER BY height"
                ).fetchall()
            )
            == headers_before
        )
        assert storage._conn.execute("SELECT COUNT(*) FROM votes").fetchone()[0] == votes_before
        assert storage.read_block(0) == chain[0]


def test_invalid_block_rolls_back_all_index_writes(tmp_path):
    db_path = tmp_path / "node.db"
    chain = make_chain(2)
    with ActiveNodeStorage(db_path) as storage:
        storage.append_block(chain[0])
        duplicate_tx_block = make_full_block(
            height=1,
            previous_hash=compute_block_hash(chain[0].proposal),
            tx_id="tx-0",
        )
        with pytest.raises(sqlite3.IntegrityError):
            storage.append_block(duplicate_tx_block)
        assert storage.read_block(0) == chain[0]
        with pytest.raises(KeyError):
            storage.read_block(1)
        assert storage._conn.execute(
            "SELECT COUNT(*) FROM meta WHERE key = 'block:1'"
        ).fetchone()[0] == 0
        assert storage._conn.execute(
            "SELECT COUNT(*) FROM headers WHERE height = 1"
        ).fetchone()[0] == 0
        assert storage._conn.execute(
            "SELECT COUNT(*) FROM checkpoints WHERE height = 1"
        ).fetchone()[0] == 0
        assert storage._conn.execute(
            "SELECT COUNT(*) FROM votes"
        ).fetchone()[0] == 3
        assert storage._conn.execute(
            "SELECT COUNT(*) FROM transactions"
        ).fetchone()[0] == 1

        malformed = replace(
            chain[1],
            proposal=replace(
                chain[1].proposal,
                transactions=(
                    replace(
                        chain[1].proposal.transactions[0],
                        signature=b"\x00" * 10,
                    ),
                ),
            ),
        )
        with pytest.raises(ValueError):
            storage.append_block(malformed)
        assert storage._conn.execute(
            "SELECT COUNT(*) FROM headers WHERE height = 1"
        ).fetchone()[0] == 0
        storage.append_block(chain[1])
        assert storage.read_block(1) == chain[1]


def test_memory_storage_supports_append_read_iter_and_context_manager():
    block = make_full_block(height=0)
    with ActiveNodeStorage(":memory:") as storage:
        storage.append_block(block)
        assert storage.read_block(0) == block
        assert list(storage.iter_blocks()) == [block]
    storage.close()
