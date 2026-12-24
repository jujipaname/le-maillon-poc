"""Mesures disque et compteurs canoniques/crypto depuis les objets relus."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from le_maillon.crypto.hashing import HASH_BYTES
from le_maillon.domain.models import PUBLIC_KEY_BYTES, SIGNATURE_BYTES, Block
from le_maillon.storage.active_node import ActiveNodeStorage
from le_maillon.storage.archive import ArchiveStorage, FRAME_OVERHEAD_BYTES
from le_maillon.util.ids import encode_block

VOTE_CRYPTO_BYTES = HASH_BYTES + PUBLIC_KEY_BYTES + SIGNATURE_BYTES
TX_CRYPTO_BYTES = PUBLIC_KEY_BYTES + SIGNATURE_BYTES
HEADER_HASH_BYTES = 3 * HASH_BYTES
CHECKPOINT_HASH_BYTES = 2 * HASH_BYTES


def block_crypto_raw_bytes(block: Block) -> int:
    """Somme des champs crypto fixes présents dans un bloc relu.

    Compte les hashes d'en-tête, les clés publiques et signatures des
    transactions et de tous les votes, les target_hash des votes, les hashes
    du manifeste et de ses fragments, et les hashes du checkpoint. Exclut les
    identifiants texte comme ``tx_id`` et toute clé secrète.
    """
    total = HEADER_HASH_BYTES
    total += len(block.proposal.transactions) * TX_CRYPTO_BYTES
    manifest = block.proposal.proof_manifest
    if manifest is not None:
        total += (2 + len(manifest.fragment_hashes)) * HASH_BYTES
    total += len(block.prepare_votes) * VOTE_CRYPTO_BYTES
    total += len(block.commit_votes) * VOTE_CRYPTO_BYTES
    if block.checkpoint is not None:
        total += CHECKPOINT_HASH_BYTES
        total += len(block.checkpoint.votes) * VOTE_CRYPTO_BYTES
    return total


def _file_size(path: Path) -> int:
    try:
        if path.is_file():
            return path.stat().st_size
    except OSError:
        return 0
    return 0


def _sqlite_file_paths(path: Path) -> tuple[Path, ...]:
    return (
        path,
        Path(f"{path}-wal"),
        Path(f"{path}-shm"),
    )


class StorageMetrics:
    """Collecte les métriques réelles du stockage actif et de l'archive."""

    def __init__(self, active_db: str | Path, archive_dir: str | Path) -> None:
        self.active_db = active_db
        self.archive_dir = Path(archive_dir)

    def _active_paths(self) -> tuple[Path, ...]:
        if str(self.active_db) == ":memory:":
            return ()
        return _sqlite_file_paths(Path(self.active_db))

    def _archive_paths(self) -> tuple[Path, ...]:
        return (
            self.archive_dir / "blocks.bin",
            *_sqlite_file_paths(self.archive_dir / "index.db"),
        )

    def collect(self) -> dict[str, Any]:
        active_store = ActiveNodeStorage(self.active_db)
        try:
            active_blocks = list(active_store.iter_blocks())
        finally:
            active_store.close()
        archive_store = ArchiveStorage(self.archive_dir)
        try:
            archive_blocks = list(archive_store.iter_blocks())
        finally:
            archive_store.close()

        active_canonical = sum(
            len(encode_block(block)) for block in active_blocks
        )
        archive_canonical = sum(
            len(encode_block(block)) for block in archive_blocks
        )
        active_crypto = sum(
            block_crypto_raw_bytes(block) for block in active_blocks
        )
        archive_crypto = sum(
            block_crypto_raw_bytes(block) for block in archive_blocks
        )

        active_files = self._active_paths()
        archive_files = self._archive_paths()
        active_disk = sum(_file_size(path) for path in active_files)
        archive_disk = sum(_file_size(path) for path in archive_files)
        archive_frame_overhead = (
            FRAME_OVERHEAD_BYTES * len(archive_blocks)
        )

        active = {
            "block_count": len(active_blocks),
            "canonical_bytes": active_canonical,
            "crypto_raw_bytes": active_crypto,
            "disk_bytes": active_disk,
            "container_overhead_bytes": active_disk - active_canonical,
        }
        archive = {
            "block_count": len(archive_blocks),
            "canonical_bytes": archive_canonical,
            "crypto_raw_bytes": archive_crypto,
            "disk_bytes": archive_disk,
            "container_overhead_bytes": archive_disk - archive_canonical,
            "archive_frame_overhead_bytes": archive_frame_overhead,
        }
        canonical_total = active_canonical + archive_canonical
        disk_total = active_disk + archive_disk
        return {
            "block_count": len(active_blocks) + len(archive_blocks),
            "canonical_bytes": canonical_total,
            "crypto_raw_bytes": active_crypto + archive_crypto,
            "disk_bytes": disk_total,
            "container_overhead_bytes": disk_total - canonical_total,
            "archive_frame_overhead_bytes": archive_frame_overhead,
            "active": active,
            "archive": archive,
        }
