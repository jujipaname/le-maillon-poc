"""Tests de l'archive binaire append-only et de son index SQLite."""

from __future__ import annotations

import sqlite3
import struct
from dataclasses import replace
from pathlib import Path

import pytest

from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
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
from le_maillon.storage import archive as archive_module
from le_maillon.storage.archive import ArchiveIntegrityError, ArchiveStorage
from le_maillon.util.ids import (
    compute_block_hash,
    compute_transactions_root,
    encode_block,
)

PUBLIC_KEY = b"\x11" * 1952
SIGNATURE = b"\x22" * 3309
MAGIC = b"LMB1"
FRAME_OVERHEAD = 40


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


def make_tx(
    tx_id: str = "tx-0",
    *,
    nonce: int = 1,
    public_key: bytes = PUBLIC_KEY,
    signature: bytes = SIGNATURE,
) -> Transaction:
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
        public_key=public_key,
        signature=signature,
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


def make_full_block(
    *,
    height: int = 0,
    previous_hash: bytes | None = None,
    tx_id: str | None = None,
) -> Block:
    tx = make_tx(tx_id if tx_id is not None else f"tx-{height}", nonce=height + 1)
    header = BlockHeader(
        version=1,
        height=height,
        timestamp=1_700_000_000,
        previous_hash=b"\x00" * 32 if previous_hash is None else previous_hash,
        state_root=b"\x03" * 32,
        transactions_root=compute_transactions_root((tx,)),
    )
    proposal = BlockProposal(
        header=header,
        transactions=(tx,),
        treasury_entries=(make_entry(f"entry-{height}"),),
        proof_manifest=make_manifest(),
    )
    block_hash = compute_block_hash(proposal)
    prepare = Vote(
        height=height,
        round="prepare",
        target_hash=block_hash,
        voter_id=f"prepare-{height}",
        public_key=PUBLIC_KEY,
        signature=SIGNATURE,
    )
    commit = Vote(
        height=height,
        round="commit",
        target_hash=block_hash,
        voter_id=f"commit-{height}",
        public_key=PUBLIC_KEY,
        signature=SIGNATURE,
    )
    checkpoint_vote = Vote(
        height=height,
        round="checkpoint",
        target_hash=block_hash,
        voter_id=f"checkpoint-{height}",
        public_key=PUBLIC_KEY,
        signature=SIGNATURE,
    )
    checkpoint = Checkpoint(
        height=height,
        block_hash=block_hash,
        state_root=header.state_root,
        votes=(checkpoint_vote,),
    )
    return Block(
        proposal=proposal,
        prepare_votes=(prepare,),
        commit_votes=(commit,),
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


def build_archive(
    directory: Path, blocks: tuple[Block, ...]
) -> Path:
    with ArchiveStorage(directory) as archive:
        for block in blocks:
            archive.append_block(block)
    return directory


def test_append_read_iter_exact_offsets_lengths_and_frame_overhead(tmp_path):
    directory = tmp_path / "archive"
    chain = make_chain(3)
    with ArchiveStorage(directory) as archive:
        for block in chain:
            archive.append_block(block)
        for block in chain:
            height = block.proposal.header.height
            decoded = archive.read_block(height)
            assert decoded == block
            assert decoded.proposal.proof_manifest == block.proposal.proof_manifest
            assert decoded.prepare_votes == block.prepare_votes
            assert decoded.commit_votes == block.commit_votes
            assert decoded.checkpoint == block.checkpoint
            assert len(decoded.proposal.transactions[0].public_key) == 1952
            assert len(decoded.proposal.transactions[0].signature) == 3309
        assert list(archive.iter_blocks()) == list(chain)

    canonical_blocks = [encode_block(block) for block in chain]
    blocks_bytes = (directory / "blocks.bin").read_bytes()
    assert len(blocks_bytes) == sum(
        FRAME_OVERHEAD + len(canonical) for canonical in canonical_blocks
    )
    offset = 0
    for canonical in canonical_blocks:
        frame_header = MAGIC + struct.pack(">I", len(canonical))
        frame = blocks_bytes[offset : offset + FRAME_OVERHEAD + len(canonical)]
        assert frame[:4] == MAGIC
        assert struct.unpack(">I", frame[4:8])[0] == len(canonical)
        assert frame[8 : 8 + len(canonical)] == canonical
        assert frame[8 + len(canonical) :] == blake3_digest(
            frame_header + canonical
        )
        offset += FRAME_OVERHEAD + len(canonical)
    assert offset == len(blocks_bytes)

    connection = sqlite3.connect(directory / "index.db")
    try:
        rows = connection.execute(
            "SELECT height, offset, length, block_hash FROM blocks ORDER BY height"
        ).fetchall()
    finally:
        connection.close()
    expected_rows = []
    offset = 0
    for height, (block, canonical) in enumerate(zip(chain, canonical_blocks)):
        expected_rows.append(
            (
                height,
                offset,
                len(canonical),
                compute_block_hash(block.proposal),
            )
        )
        offset += FRAME_OVERHEAD + len(canonical)
    assert rows == expected_rows


def test_read_block_unknown_height_raises_key_error(tmp_path):
    directory = build_archive(tmp_path / "archive", make_chain(1))
    with ArchiveStorage(directory) as archive:
        with pytest.raises(KeyError):
            archive.read_block(99)


def test_append_calls_flush_and_fsync(tmp_path, monkeypatch):
    calls: list[int] = []
    original_fsync = archive_module.os.fsync

    def fsync_spy(fd: int) -> None:
        calls.append(fd)
        original_fsync(fd)

    monkeypatch.setattr(archive_module.os, "fsync", fsync_spy)
    directory = tmp_path / "archive"
    block = make_chain(1)[0]
    with ArchiveStorage(directory) as archive:
        archive.append_block(block)
        assert archive.read_block(0) == block
    assert len(calls) == 1
    assert (directory / "blocks.bin").read_bytes().startswith(MAGIC)


def test_genesis_chaining_and_contiguity_errors_leave_archive_unchanged(tmp_path):
    directory = tmp_path / "archive"
    chain = make_chain(3)
    with ArchiveStorage(directory) as archive:
        bad_genesis = make_full_block(height=0, previous_hash=b"\x01" * 32)
        with pytest.raises(ArchiveIntegrityError):
            archive.append_block(bad_genesis)
        assert (directory / "blocks.bin").stat().st_size == 0

        archive.append_block(chain[0])
        raw_before = (directory / "blocks.bin").read_bytes()
        index_before = [
            tuple(row)
            for row in archive._conn.execute(
                "SELECT height, offset, length, block_hash FROM blocks ORDER BY height"
            )
        ]

        with pytest.raises(ArchiveIntegrityError):
            archive.append_block(chain[0])
        with pytest.raises(ArchiveIntegrityError):
            archive.append_block(chain[2])
        bad_previous = make_full_block(height=1, previous_hash=b"\x99" * 32)
        with pytest.raises(ArchiveIntegrityError):
            archive.append_block(bad_previous)

        assert (directory / "blocks.bin").read_bytes() == raw_before
        assert [
            tuple(row)
            for row in archive._conn.execute(
                "SELECT height, offset, length, block_hash FROM blocks ORDER BY height"
            )
        ] == index_before
        archive.append_block(chain[1])
        assert list(archive.iter_blocks()) == list(chain[:2])


def _write_tampered_archive(
    directory: Path,
    chain: tuple[Block, ...],
    tamper,
) -> Path:
    build_archive(directory, chain)
    raw = (directory / "blocks.bin").read_bytes()
    tampered = tamper(raw, [len(encode_block(block)) for block in chain])
    (directory / "blocks.bin").write_bytes(tampered)
    return directory


@pytest.mark.parametrize(
    "tamper",
    [
        pytest.param(
            lambda raw, lengths: b"LMB2" + raw[4:],
            id="magic",
        ),
        pytest.param(
            lambda raw, lengths: raw[:12]
            + bytes((raw[12] ^ 0xFF,))
            + raw[13:],
            id="payload",
        ),
        pytest.param(
            lambda raw, lengths: raw[: FRAME_OVERHEAD - 1 + lengths[0]]
            + bytes((raw[FRAME_OVERHEAD - 1 + lengths[0]] ^ 0xFF,))
            + raw[FRAME_OVERHEAD + lengths[0] :],
            id="frame-hash",
        ),
        pytest.param(
            lambda raw, lengths: raw[:4]
            + struct.pack(">I", lengths[0] + 1)
            + raw[8:],
            id="length",
        ),
        pytest.param(
            lambda raw, lengths: raw[: FRAME_OVERHEAD + lengths[0] - 1],
            id="truncation",
        ),
    ],
)
def test_tampered_frames_are_rejected_by_read_and_iter(tmp_path, tamper):
    chain = make_chain(2)
    directory = _write_tampered_archive(tmp_path / "archive", chain, tamper)
    with ArchiveStorage(directory) as archive:
        with pytest.raises(ArchiveIntegrityError):
            archive.read_block(0)
        with pytest.raises(ArchiveIntegrityError):
            list(archive.iter_blocks())


def test_iter_blocks_ignores_index_and_read_block_verifies_it(tmp_path):
    chain = make_chain(2)
    directory = build_archive(tmp_path / "archive", chain)
    connection = sqlite3.connect(directory / "index.db")
    try:
        connection.execute(
            "UPDATE blocks SET offset = ?, length = ?, block_hash = ? WHERE height = 0",
            (999_999, 1, b"\x00" * 32),
        )
        connection.commit()
    finally:
        connection.close()
    with ArchiveStorage(directory) as archive:
        assert list(archive.iter_blocks()) == list(chain)
        with pytest.raises(ArchiveIntegrityError):
            archive.read_block(0)


def test_iter_blocks_detects_invalid_previous_hash_with_valid_frame_hash(tmp_path):
    chain = make_chain(1)
    directory = build_archive(tmp_path / "archive", chain)
    bad_block = make_full_block(height=1, previous_hash=b"\x99" * 32)
    canonical = encode_block(bad_block)
    frame_header = MAGIC + struct.pack(">I", len(canonical))
    frame = frame_header + canonical + blake3_digest(frame_header + canonical)
    with open(directory / "blocks.bin", "ab") as handle:
        handle.write(frame)
    with ArchiveStorage(directory) as archive:
        iterator = archive.iter_blocks()
        assert next(iterator) == chain[0]
        with pytest.raises(ArchiveIntegrityError):
            next(iterator)


def test_archive_files_do_not_contain_secret_key(tmp_path):
    with pytest.warns(UserWarning, match="forgeable"):
        backend = SimulatedMLDSA65Backend(seed=7)
    keypair = backend.generate_keypair()
    tx = make_tx(
        "tx-signed",
        public_key=keypair.public_key,
        signature=backend.sign(keypair, b"transaction"),
    )
    header = BlockHeader(
        version=1,
        height=0,
        timestamp=1_700_000_000,
        previous_hash=b"\x00" * 32,
        state_root=b"\x03" * 32,
        transactions_root=compute_transactions_root((tx,)),
    )
    proposal = BlockProposal(
        header=header,
        transactions=(tx,),
        treasury_entries=(),
        proof_manifest=make_manifest(),
    )
    block_hash = compute_block_hash(proposal)
    vote = Vote(
        height=0,
        round="prepare",
        target_hash=block_hash,
        voter_id="node-signed",
        public_key=keypair.public_key,
        signature=backend.sign(keypair, b"vote"),
    )
    checkpoint = Checkpoint(
        height=0,
        block_hash=block_hash,
        state_root=header.state_root,
        votes=(
            replace(
                vote,
                round="checkpoint",
                signature=backend.sign(keypair, b"checkpoint"),
            ),
        ),
    )
    block = Block(
        proposal=proposal,
        prepare_votes=(vote,),
        commit_votes=(),
        checkpoint=checkpoint,
    )
    directory = build_archive(tmp_path / "archive", (block,))
    for name in ("blocks.bin", "index.db"):
        payload = (directory / name).read_bytes()
        assert keypair.secret_key not in payload
        assert b"secret" not in payload.lower()


def test_append_rolls_back_frame_on_index_insert_failure(tmp_path):
    directory = tmp_path / "archive"
    chain = make_chain(3)
    with ArchiveStorage(directory) as archive:
        archive.append_block(chain[0])
        raw_before = (directory / "blocks.bin").read_bytes()
        index_before = [
            tuple(row)
            for row in archive._conn.execute(
                "SELECT height, offset, length, block_hash FROM blocks ORDER BY height"
            )
        ]
        archive._conn.execute(
            """
            CREATE TRIGGER fail_block_insert
            BEFORE INSERT ON blocks
            WHEN NEW.height = 1
            BEGIN
                SELECT RAISE(ABORT, 'injected index insert failure');
            END;
            """
        )
        with pytest.raises(sqlite3.IntegrityError):
            archive.append_block(chain[1])

        assert (directory / "blocks.bin").read_bytes() == raw_before
        assert list(archive.iter_blocks()) == [chain[0]]
        with pytest.raises(KeyError):
            archive.read_block(1)
        assert [
            tuple(row)
            for row in archive._conn.execute(
                "SELECT height, offset, length, block_hash FROM blocks ORDER BY height"
            )
        ] == index_before

        archive._conn.execute("DROP TRIGGER fail_block_insert")
        archive.append_block(chain[1])
        assert list(archive.iter_blocks()) == list(chain[:2])
        assert archive.read_block(1) == chain[1]
        assert len((directory / "blocks.bin").read_bytes()) == len(raw_before) + (
            FRAME_OVERHEAD + len(encode_block(chain[1]))
        )


def test_append_truncates_partial_frame_and_fsyncs_on_write_error(
    tmp_path, monkeypatch
):
    directory = tmp_path / "archive"
    chain = make_chain(2)
    with ArchiveStorage(directory) as archive:
        archive.append_block(chain[0])
        raw_before = (directory / "blocks.bin").read_bytes()
        real_open = open
        real_fsync = archive_module.os.fsync
        fsync_calls: list[int] = []

        class PartialWriteFailure(OSError):
            pass

        class PartialWriteHandle:
            def __init__(self, inner):
                self._inner = inner

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                self._inner.close()
                return False

            def seek(self, *args):
                return self._inner.seek(*args)

            def tell(self):
                return self._inner.tell()

            def flush(self):
                self._inner.flush()

            def truncate(self, *args):
                return self._inner.truncate(*args)

            def fileno(self):
                return self._inner.fileno()

            def write(self, data):
                self._inner.write(data[: max(1, len(data) // 2)])
                self._inner.flush()
                raise PartialWriteFailure("injected partial frame write")

        def fsync_spy(fd: int) -> None:
            fsync_calls.append(fd)
            real_fsync(fd)

        def fake_open(file, mode="r", *args, **kwargs):
            handle = real_open(file, mode, *args, **kwargs)
            if Path(file) == directory / "blocks.bin" and mode in ("ab", "r+b"):
                return PartialWriteHandle(handle)
            return handle

        monkeypatch.setattr(archive_module.os, "fsync", fsync_spy)
        monkeypatch.setattr(archive_module, "open", fake_open, raising=False)
        fsync_calls.clear()
        with pytest.raises(PartialWriteFailure):
            archive.append_block(chain[1])

        assert (directory / "blocks.bin").read_bytes() == raw_before
        assert len(fsync_calls) >= 1
        assert list(archive.iter_blocks()) == [chain[0]]
        with pytest.raises(KeyError):
            archive.read_block(1)

        monkeypatch.setattr(archive_module, "open", real_open, raising=False)
        archive.append_block(chain[1])
        assert list(archive.iter_blocks()) == list(chain)
        assert archive.read_block(1) == chain[1]
