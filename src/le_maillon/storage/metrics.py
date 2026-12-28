"""Mesures disque et compteurs canoniques/crypto en lecture strictement seule."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from le_maillon.crypto.hashing import HASH_BYTES
from le_maillon.domain.models import PUBLIC_KEY_BYTES, SIGNATURE_BYTES, Block
from le_maillon.storage.archive import (
    ArchiveIntegrityError,
    FRAME_OVERHEAD_BYTES,
    iter_archive_blocks,
)
from le_maillon.util.ids import decode_block, encode_block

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
        return path.stat().st_size
    except FileNotFoundError:
        return 0


def _path_exists(path: Path) -> bool:
    try:
        path.stat()
    except FileNotFoundError:
        return False
    return True


def _sqlite_file_paths(path: Path) -> tuple[Path, ...]:
    return (
        path,
        Path(f"{path}-wal"),
        Path(f"{path}-shm"),
    )


def _blob_bytes(value: object) -> bytes:
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, bytes):
        return value
    raise ValueError("BLOB canonique attendu")


def _read_active_blocks(db_path: Path) -> list[Block]:
    """Relit les blocs actifs via une connexion SQLite URI strictement RO."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    connection = sqlite3.connect(uri, uri=True, isolation_level=None)
    try:
        connection.execute("PRAGMA query_only = ON")
        rows = connection.execute(
            "SELECT key, value FROM meta WHERE key LIKE 'block:%'"
        ).fetchall()
    finally:
        connection.close()
    ordered: list[tuple[int, bytes]] = []
    for key, value in rows:
        height = int(key[len("block:") :])
        ordered.append((height, _blob_bytes(value)))
    ordered.sort(key=lambda item: item[0])
    return [decode_block(value) for _, value in ordered]


class StorageMetrics:
    """Collecte les métriques réelles du stockage actif et de l'archive."""

    def __init__(self, active_db: str | Path, archive_dir: str | Path) -> None:
        self.active_db = active_db
        self.archive_dir = Path(archive_dir)

    def _active_db_path(self) -> Path | None:
        if str(self.active_db) == ":memory:":
            return None
        return Path(self.active_db)

    def _active_paths(self) -> tuple[Path, ...]:
        path = self._active_db_path()
        if path is None:
            return ()
        return _sqlite_file_paths(path)

    def _archive_paths(self) -> tuple[Path, ...]:
        return (
            self.archive_dir / "blocks.bin",
            *_sqlite_file_paths(self.archive_dir / "index.db"),
        )

    def collect_active(self) -> dict[str, Any]:
        """Collecte uniquement la base active, sans toucher à l'archive."""
        active_db = self._active_db_path()
        active_sizes = {
            path: _file_size(path) for path in self._active_paths()
        }
        active_exists = active_db is not None and _path_exists(active_db)
        active_blocks = (
            _read_active_blocks(active_db) if active_exists else []
        )
        active_canonical = sum(
            len(encode_block(block)) for block in active_blocks
        )
        active_crypto = sum(
            block_crypto_raw_bytes(block) for block in active_blocks
        )
        active_disk = sum(active_sizes.values())
        return {
            "block_count": len(active_blocks),
            "canonical_bytes": active_canonical,
            "crypto_raw_bytes": active_crypto,
            "disk_bytes": active_disk,
            "container_overhead_bytes": active_disk - active_canonical,
        }

    def collect_archive(self) -> dict[str, Any]:
        """Lit et décode une seule fois l'archive, sans base active."""
        archive_blocks_path = self.archive_dir / "blocks.bin"
        archive_index_path = self.archive_dir / "index.db"
        archive_sizes = {
            path: _file_size(path) for path in self._archive_paths()
        }
        blocks_exists = _path_exists(archive_blocks_path)
        index_exists = _path_exists(archive_index_path)
        if blocks_exists != index_exists:
            raise ArchiveIntegrityError(
                "archive incohérente : blocks.bin et index.db doivent être "
                "présents ensemble"
            )
        archive_blocks = (
            list(iter_archive_blocks(archive_blocks_path))
            if blocks_exists
            else []
        )
        archive_canonical = sum(
            len(encode_block(block)) for block in archive_blocks
        )
        archive_crypto = sum(
            block_crypto_raw_bytes(block) for block in archive_blocks
        )
        archive_disk = sum(archive_sizes.values())
        return {
            "block_count": len(archive_blocks),
            "canonical_bytes": archive_canonical,
            "crypto_raw_bytes": archive_crypto,
            "disk_bytes": archive_disk,
            "container_overhead_bytes": archive_disk - archive_canonical,
            "archive_frame_overhead_bytes": (
                FRAME_OVERHEAD_BYTES * len(archive_blocks)
            ),
        }

    def collect(self) -> dict[str, Any]:
        """Combine les deux lectures publiques sans changer leur format."""
        active = self.collect_active()
        archive = self.collect_archive()
        canonical_total = active["canonical_bytes"] + archive["canonical_bytes"]
        disk_total = active["disk_bytes"] + archive["disk_bytes"]
        return {
            "block_count": active["block_count"] + archive["block_count"],
            "canonical_bytes": canonical_total,
            "crypto_raw_bytes": (
                active["crypto_raw_bytes"] + archive["crypto_raw_bytes"]
            ),
            "disk_bytes": disk_total,
            "container_overhead_bytes": disk_total - canonical_total,
            "archive_frame_overhead_bytes": archive[
                "archive_frame_overhead_bytes"
            ],
            "active": active,
            "archive": archive,
        }
