"""Tests des mesures disque, canoniques et crypto brutes du stockage."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from le_maillon.crypto import create_backend
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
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
from le_maillon.storage import metrics as metrics_module
from le_maillon.storage.active_node import ActiveNodeStorage
from le_maillon.storage.archive import ArchiveIntegrityError, ArchiveStorage
from le_maillon.storage.metrics import StorageMetrics
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
    compute_transactions_root,
    compute_tx_id,
    encode_block,
)

PUBLIC_KEY = b"\x11" * 1952
SIGNATURE = b"\x22" * 3309
FRAME_OVERHEAD = 40
HEADER_HASHES = 3 * 32
TX_CRYPTO = 1952 + 3309
VOTE_CRYPTO = 32 + 1952 + 3309
CHECKPOINT_HASHES = 2 * 32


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


def make_full_block(height: int = 0, previous_hash: bytes | None = None) -> Block:
    tx = make_tx(f"tx-{height}", nonce=height + 1)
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
        proof_manifest=make_manifest(fragments=4),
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


def make_signed_block(backend) -> tuple[Block, object]:
    keypair = backend.generate_keypair()
    unsigned_tx = make_tx(
        "tx-same",
        nonce=1,
        public_key=keypair.public_key,
        signature=b"\x00" * 3309,
    )
    tx = Transaction(
        tx_id=compute_tx_id(unsigned_tx),
        type=unsigned_tx.type,
        sender=unsigned_tx.sender,
        recipient=unsigned_tx.recipient,
        amount=unsigned_tx.amount,
        memo=unsigned_tx.memo,
        created_at_ms=unsigned_tx.created_at_ms,
        lock_duration_ms=unsigned_tx.lock_duration_ms,
        nonce=unsigned_tx.nonce,
        public_key=unsigned_tx.public_key,
        signature=backend.sign(keypair, unsigned_tx.canonical_payload()),
        fee_amount=unsigned_tx.fee_amount,
        net_amount=unsigned_tx.net_amount,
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
        treasury_entries=(make_entry("entry-0"),),
        proof_manifest=make_manifest(fragments=4),
    )
    block_hash = compute_block_hash(proposal)
    prepare = Vote(
        height=0,
        round="prepare",
        target_hash=block_hash,
        voter_id="voter-1",
        public_key=keypair.public_key,
        signature=backend.sign(keypair, b"prepare"),
    )
    commit = Vote(
        height=0,
        round="commit",
        target_hash=block_hash,
        voter_id="voter-1",
        public_key=keypair.public_key,
        signature=backend.sign(keypair, b"commit"),
    )
    checkpoint_target = compute_checkpoint_target_hash(
        0, block_hash, header.state_root
    )
    checkpoint_vote = Vote(
        height=0,
        round="checkpoint",
        target_hash=checkpoint_target,
        voter_id="voter-1",
        public_key=keypair.public_key,
        signature=backend.sign(keypair, b"checkpoint"),
    )
    checkpoint = Checkpoint(
        height=0,
        block_hash=block_hash,
        state_root=header.state_root,
        votes=(checkpoint_vote,),
    )
    return (
        Block(
            proposal=proposal,
            prepare_votes=(prepare,),
            commit_votes=(commit,),
            checkpoint=checkpoint,
        ),
        keypair,
    )


def _sqlite_files(path: Path) -> list[Path]:
    return [
        path,
        Path(f"{path}-wal"),
        Path(f"{path}-shm"),
    ]


def _expected_disk_bytes(paths: list[Path]) -> int:
    return sum(path.stat().st_size for path in paths if path.is_file())


def _snapshot_files(root: Path) -> dict[str, tuple[int, str]]:
    return {
        str(path.relative_to(root)): (
            path.stat().st_size,
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


def test_collect_missing_paths_creates_nothing_and_reports_zero(tmp_path):
    db_path = tmp_path / "missing" / "node.db"
    archive_dir = tmp_path / "missing_archive"
    before = sorted(str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*"))

    metrics = StorageMetrics(db_path, archive_dir).collect()

    after = sorted(str(path.relative_to(tmp_path)) for path in tmp_path.rglob("*"))
    assert after == before == []
    assert not db_path.exists()
    assert not db_path.parent.exists()
    assert not archive_dir.exists()
    assert metrics == {
        "block_count": 0,
        "canonical_bytes": 0,
        "crypto_raw_bytes": 0,
        "disk_bytes": 0,
        "container_overhead_bytes": 0,
        "archive_frame_overhead_bytes": 0,
        "active": {
            "block_count": 0,
            "canonical_bytes": 0,
            "crypto_raw_bytes": 0,
            "disk_bytes": 0,
            "container_overhead_bytes": 0,
        },
        "archive": {
            "block_count": 0,
            "canonical_bytes": 0,
            "crypto_raw_bytes": 0,
            "disk_bytes": 0,
            "container_overhead_bytes": 0,
            "archive_frame_overhead_bytes": 0,
        },
    }


def test_collect_existing_storages_is_strictly_read_only(tmp_path):
    chain = make_chain(2)
    db_path = tmp_path / "node.db"
    archive_dir = tmp_path / "archive"
    with ActiveNodeStorage(db_path) as active:
        for block in chain:
            active.append_block(block)
    with ArchiveStorage(archive_dir) as archive:
        for block in chain:
            archive.append_block(block)
    files_before = _snapshot_files(tmp_path)
    dirs_before = sorted(
        str(path.relative_to(tmp_path))
        for path in tmp_path.rglob("*")
        if path.is_dir()
    )

    metrics = StorageMetrics(db_path, archive_dir).collect()

    assert _snapshot_files(tmp_path) == files_before
    assert (
        sorted(
            str(path.relative_to(tmp_path))
            for path in tmp_path.rglob("*")
            if path.is_dir()
        )
        == dirs_before
    )
    assert metrics["block_count"] == 4
    assert metrics["active"]["canonical_bytes"] > 0
    assert metrics["archive"]["canonical_bytes"] > 0


def test_collect_active_and_archive_are_public_and_match_combined_collect(tmp_path):
    chain = make_chain(2)
    db_path = tmp_path / "node.db"
    archive_dir = tmp_path / "archive"
    with ActiveNodeStorage(db_path) as active:
        for block in chain:
            active.append_block(block)
    with ArchiveStorage(archive_dir) as archive:
        for block in chain:
            archive.append_block(block)
    metrics = StorageMetrics(db_path, archive_dir)
    combined = metrics.collect()
    files_before = _snapshot_files(tmp_path)

    assert metrics.collect_active() == combined["active"]
    assert metrics.collect_archive() == combined["archive"]
    assert metrics.collect() == combined
    assert _snapshot_files(tmp_path) == files_before


def test_collect_active_and_archive_preserve_missing_path_guarantees(tmp_path):
    db_path = tmp_path / "missing" / "node.db"
    archive_dir = tmp_path / "missing_archive"
    metrics = StorageMetrics(db_path, archive_dir)

    assert metrics.collect_active() == {
        "block_count": 0,
        "canonical_bytes": 0,
        "crypto_raw_bytes": 0,
        "disk_bytes": 0,
        "container_overhead_bytes": 0,
    }
    assert metrics.collect_archive() == {
        "block_count": 0,
        "canonical_bytes": 0,
        "crypto_raw_bytes": 0,
        "disk_bytes": 0,
        "container_overhead_bytes": 0,
        "archive_frame_overhead_bytes": 0,
    }
    assert list(tmp_path.iterdir()) == []


def test_collect_rejects_archive_with_only_blocks_file(tmp_path):
    db_path = tmp_path / "missing" / "node.db"
    archive_dir = tmp_path / "archive"
    archive_dir.mkdir()
    blocks_path = archive_dir / "blocks.bin"
    blocks_path.write_bytes(b"")
    before = _snapshot_files(tmp_path)

    with pytest.raises(ArchiveIntegrityError):
        StorageMetrics(db_path, archive_dir).collect()

    assert _snapshot_files(tmp_path) == before
    assert not (archive_dir / "index.db").exists()
    assert not db_path.exists()


def test_collect_rejects_archive_with_only_index_file(tmp_path):
    db_path = tmp_path / "missing" / "node.db"
    archive_dir = tmp_path / "archive"
    archive_dir.mkdir()
    index_path = archive_dir / "index.db"
    index_path.write_bytes(b"")
    before = _snapshot_files(tmp_path)

    with pytest.raises(ArchiveIntegrityError):
        StorageMetrics(db_path, archive_dir).collect()

    assert _snapshot_files(tmp_path) == before
    assert not (archive_dir / "blocks.bin").exists()
    assert not db_path.exists()


def test_file_size_returns_zero_only_for_missing_and_propagates_permission_error(
    tmp_path, monkeypatch
):
    missing = tmp_path / "missing.db"
    assert metrics_module._file_size(missing) == 0

    path = tmp_path / "node.db"
    path.write_bytes(b"x")
    original_stat = Path.stat

    def denied(self, *args, **kwargs):
        if self == path:
            raise PermissionError("denied")
        return original_stat(self, *args, **kwargs)

    monkeypatch.setattr(Path, "stat", denied)
    with pytest.raises(PermissionError):
        metrics_module._file_size(path)


def test_collect_exact_formula_disk_stat_and_duplication(tmp_path):
    chain = make_chain(2)
    db_path = tmp_path / "node.db"
    archive_dir = tmp_path / "archive"
    with ActiveNodeStorage(db_path) as active:
        for block in chain:
            active.append_block(block)
    with ArchiveStorage(archive_dir) as archive:
        for block in chain:
            archive.append_block(block)

    metrics = StorageMetrics(db_path, archive_dir).collect()

    canonical_per_store = sum(len(encode_block(block)) for block in chain)
    crypto_per_block = (
        HEADER_HASHES
        + TX_CRYPTO
        + (2 + len(chain[0].proposal.proof_manifest.fragment_hashes)) * 32
        + VOTE_CRYPTO * 3
        + CHECKPOINT_HASHES
    )
    assert crypto_per_block == 21492
    active_disk = _expected_disk_bytes(_sqlite_files(db_path))
    archive_disk = _expected_disk_bytes(
        [
            archive_dir / "blocks.bin",
            archive_dir / "index.db",
            archive_dir / "index.db-wal",
            archive_dir / "index.db-shm",
        ]
    )

    active = metrics["active"]
    archive = metrics["archive"]
    assert active["block_count"] == 2
    assert archive["block_count"] == 2
    assert metrics["block_count"] == 4

    assert active["canonical_bytes"] == canonical_per_store
    assert archive["canonical_bytes"] == canonical_per_store
    assert metrics["canonical_bytes"] == 2 * canonical_per_store

    assert active["crypto_raw_bytes"] == 2 * crypto_per_block
    assert archive["crypto_raw_bytes"] == 2 * crypto_per_block
    assert metrics["crypto_raw_bytes"] == 4 * crypto_per_block

    assert active["disk_bytes"] == active_disk
    assert archive["disk_bytes"] == archive_disk
    assert metrics["disk_bytes"] == active_disk + archive_disk
    assert active["container_overhead_bytes"] == active_disk - canonical_per_store
    assert archive["container_overhead_bytes"] == archive_disk - canonical_per_store
    assert metrics["container_overhead_bytes"] == (
        metrics["disk_bytes"] - metrics["canonical_bytes"]
    )

    assert metrics["archive_frame_overhead_bytes"] == FRAME_OVERHEAD * 2
    assert archive["archive_frame_overhead_bytes"] == FRAME_OVERHEAD * 2
    assert (archive_dir / "blocks.bin").stat().st_size == (
        canonical_per_store + FRAME_OVERHEAD * 2
    )
    assert metrics["container_overhead_bytes"] > 0


def test_collect_empty_storage_reports_zero_objects_and_real_files(tmp_path):
    db_path = tmp_path / "node.db"
    archive_dir = tmp_path / "archive"
    with ActiveNodeStorage(db_path):
        pass
    with ArchiveStorage(archive_dir):
        pass
    metrics = StorageMetrics(db_path, archive_dir).collect()
    assert metrics["block_count"] == 0
    assert metrics["canonical_bytes"] == 0
    assert metrics["crypto_raw_bytes"] == 0
    assert metrics["archive_frame_overhead_bytes"] == 0
    assert metrics["active"]["block_count"] == 0
    assert metrics["archive"]["block_count"] == 0
    disk = _expected_disk_bytes(_sqlite_files(db_path)) + _expected_disk_bytes(
        [
            archive_dir / "blocks.bin",
            archive_dir / "index.db",
            archive_dir / "index.db-wal",
            archive_dir / "index.db-shm",
        ]
    )
    assert metrics["disk_bytes"] == disk
    assert metrics["container_overhead_bytes"] == disk


def test_metrics_identical_for_real_and_fallback_signed_blocks(tmp_path):
    real_backend = create_backend("pqcrypto")
    with pytest.warns(UserWarning, match="forgeable"):
        fallback_backend = SimulatedMLDSA65Backend(seed=11)

    measured = []
    for label, backend in (
        ("real", real_backend),
        ("simulated", fallback_backend),
    ):
        block, keypair = make_signed_block(backend)
        root = tmp_path / label
        db_path = root / "node.db"
        archive_dir = root / "archive"
        with ActiveNodeStorage(db_path) as active:
            active.append_block(block)
        with ArchiveStorage(archive_dir) as archive:
            archive.append_block(block)
        metrics = StorageMetrics(db_path, archive_dir).collect()
        for path in (db_path, archive_dir / "blocks.bin", archive_dir / "index.db"):
            assert keypair.secret_key not in path.read_bytes()
        measured.append(metrics)

    real, simulated = measured
    assert real["crypto_raw_bytes"] == simulated["crypto_raw_bytes"]
    assert real["canonical_bytes"] == simulated["canonical_bytes"]
    assert real["block_count"] == simulated["block_count"] == 2
    assert (
        real["active"]["canonical_bytes"]
        == simulated["active"]["canonical_bytes"]
    )
    assert (
        real["archive"]["canonical_bytes"]
        == simulated["archive"]["canonical_bytes"]
    )
    assert (
        real["active"]["crypto_raw_bytes"]
        == simulated["active"]["crypto_raw_bytes"]
    )
    assert (
        real["archive"]["crypto_raw_bytes"]
        == simulated["archive"]["crypto_raw_bytes"]
    )
    expected_block_crypto = (
        HEADER_HASHES
        + TX_CRYPTO
        + (2 + 4) * 32
        + VOTE_CRYPTO * 3
        + CHECKPOINT_HASHES
    )
    assert expected_block_crypto == 21492
    assert real["crypto_raw_bytes"] == 2 * expected_block_crypto
    assert simulated["crypto_raw_bytes"] == 2 * expected_block_crypto
    assert real["active"]["crypto_raw_bytes"] == expected_block_crypto
    assert real["archive"]["crypto_raw_bytes"] == expected_block_crypto
