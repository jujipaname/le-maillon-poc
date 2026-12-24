"""Archive binaire append-only de blocs canoniques avec index SQLite."""

from __future__ import annotations

import hmac
import os
import sqlite3
import struct
from pathlib import Path
from typing import Iterator

from le_maillon.crypto.hashing import blake3_digest
from le_maillon.domain.models import Block
from le_maillon.util.ids import (
    compute_block_hash,
    decode_block,
    encode_block,
)

ARCHIVE_MAGIC = b"LMB1"
FRAME_OVERHEAD_BYTES = 40
INDEX_SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    height INTEGER PRIMARY KEY,
    offset INTEGER NOT NULL,
    length INTEGER NOT NULL,
    block_hash BLOB NOT NULL
);
"""


class ArchiveIntegrityError(ValueError):
    """Trame d'archive invalide : magie, longueur, hash, hauteur ou chaînage."""


def iter_archive_blocks(blocks_path: str | Path) -> Iterator[Block]:
    """Parcourt séquentiellement les trames de ``blocks.bin`` sans index.

    N'ouvre que le fichier binaire en lecture et ne crée ni répertoire ni
    index. Vérifie chaque trame, les hauteurs contiguës depuis 0 et le
    chaînage des hashes.
    """
    path = Path(blocks_path)
    expected_height = 0
    expected_previous = b"\x00" * 32
    with open(path, "rb") as handle:
        size = os.fstat(handle.fileno()).st_size
        position = 0
        while position < size:
            if size - position < 8:
                raise ArchiveIntegrityError("troncature d'en-tête de trame")
            handle.seek(position)
            frame_header = handle.read(8)
            if len(frame_header) != 8:
                raise ArchiveIntegrityError("troncature d'en-tête de trame")
            magic = frame_header[:4]
            length_bytes = frame_header[4:8]
            if magic != ARCHIVE_MAGIC:
                raise ArchiveIntegrityError("magie de trame invalide")
            length = struct.unpack(">I", length_bytes)[0]
            frame_length = FRAME_OVERHEAD_BYTES + length
            if position + frame_length > size:
                raise ArchiveIntegrityError("troncature de trame")
            body = handle.read(length + 32)
            if len(body) != length + 32:
                raise ArchiveIntegrityError("troncature de trame")
            canonical = body[:length]
            digest = body[length:]
            expected_digest = blake3_digest(magic + length_bytes + canonical)
            if not hmac.compare_digest(digest, expected_digest):
                raise ArchiveIntegrityError("hash de trame invalide")
            try:
                block = decode_block(canonical)
            except ValueError as exc:
                raise ArchiveIntegrityError("bloc canonique invalide") from exc
            height = block.proposal.header.height
            if height != expected_height:
                raise ArchiveIntegrityError(
                    "hauteur hors séquence: "
                    f"attendu {expected_height}, reçu {height}"
                )
            if block.proposal.header.previous_hash != expected_previous:
                raise ArchiveIntegrityError(
                    f"chaînage invalide à la hauteur {height}"
                )
            expected_previous = compute_block_hash(block.proposal)
            expected_height += 1
            position += frame_length
            yield block


class ArchiveStorage:
    """Répertoire ``blocks.bin`` + ``index.db`` pour l'historique intégral."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.blocks_path = self.directory / "blocks.bin"
        self.index_path = self.directory / "index.db"
        if not self.blocks_path.exists():
            self.blocks_path.touch()
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            self.index_path, isolation_level=None
        )
        self._conn.executescript(INDEX_SCHEMA)

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("archive fermée")
        return self._conn

    def append_block(self, block: Block) -> None:
        """Ajoute un bloc contigu, écrit la trame avec fsync puis l'index."""
        if not isinstance(block, Block):
            raise ValueError("Block attendu")
        canonical = encode_block(block)
        height = block.proposal.header.height
        block_hash = compute_block_hash(block.proposal)
        conn = self._require_conn()

        last_row = conn.execute(
            "SELECT height, block_hash FROM blocks ORDER BY height DESC LIMIT 1"
        ).fetchone()
        if last_row is None:
            if height != 0:
                raise ArchiveIntegrityError(
                    "l'archive vide doit commencer à la hauteur 0"
                )
            expected_previous = b"\x00" * 32
        else:
            last_height, _ = last_row
            if height != last_height + 1:
                raise ArchiveIntegrityError(
                    "hauteur non contiguë : "
                    f"attendu {last_height + 1}, reçu {height}"
                )
            previous_block = self.read_block(last_height)
            expected_previous = compute_block_hash(previous_block.proposal)
        if block.proposal.header.previous_hash != expected_previous:
            raise ArchiveIntegrityError("previous_hash ne chaîne pas le bloc")

        length = len(canonical)
        length_bytes = struct.pack(">I", length)
        frame_header = ARCHIVE_MAGIC + length_bytes
        digest = blake3_digest(frame_header + canonical)
        frame = frame_header + canonical + digest

        with open(self.blocks_path, "r+b") as handle:
            handle.seek(0, os.SEEK_END)
            offset = handle.tell()
            try:
                handle.write(frame)
                handle.flush()
                os.fsync(handle.fileno())

                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "INSERT INTO blocks (height, offset, length, block_hash) "
                    "VALUES (?, ?, ?, ?)",
                    (height, offset, length, block_hash),
                )
                conn.execute("COMMIT")
            except Exception as exc:
                rollback_errors: list[Exception] = []
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                except Exception as rollback_exc:
                    rollback_errors.append(rollback_exc)
                try:
                    handle.seek(offset)
                    handle.truncate()
                    handle.flush()
                    os.fsync(handle.fileno())
                except Exception as physical_exc:
                    rollback_errors.append(physical_exc)
                if rollback_errors:
                    details = "; ".join(
                        repr(error) for error in rollback_errors
                    )
                    raise ArchiveIntegrityError(
                        "échec du rollback de l'archive après "
                        f"{exc!r}: {details}"
                    ) from exc
                raise

    def read_block(self, height: int) -> Block:
        """Relit une trame via l'index et vérifie toute son intégrité."""
        conn = self._require_conn()
        row = conn.execute(
            "SELECT offset, length, block_hash FROM blocks WHERE height = ?",
            (height,),
        ).fetchone()
        if row is None:
            raise KeyError(f"bloc inconnu dans l'archive: {height}")
        offset, length, indexed_hash = row
        if (
            type(offset) is not int
            or type(length) is not int
            or offset < 0
            or length < 0
            or type(indexed_hash) is not bytes
            or len(indexed_hash) != 32
        ):
            raise ArchiveIntegrityError("entrée d'index invalide")

        with open(self.blocks_path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            if offset + FRAME_OVERHEAD_BYTES + length > size:
                raise ArchiveIntegrityError("troncature de trame")
            handle.seek(offset)
            frame = handle.read(FRAME_OVERHEAD_BYTES + length)
        if len(frame) != FRAME_OVERHEAD_BYTES + length:
            raise ArchiveIntegrityError("troncature de trame")
        magic = frame[:4]
        length_bytes = frame[4:8]
        if magic != ARCHIVE_MAGIC:
            raise ArchiveIntegrityError("magie de trame invalide")
        frame_length = struct.unpack(">I", length_bytes)[0]
        if frame_length != length:
            raise ArchiveIntegrityError("longueur de trame incohérente")
        canonical = frame[8 : 8 + length]
        digest = frame[8 + length :]
        expected_digest = blake3_digest(magic + length_bytes + canonical)
        if not hmac.compare_digest(digest, expected_digest):
            raise ArchiveIntegrityError("hash de trame invalide")
        try:
            block = decode_block(canonical)
        except ValueError as exc:
            raise ArchiveIntegrityError("bloc canonique invalide") from exc
        if block.proposal.header.height != height:
            raise ArchiveIntegrityError("hauteur de bloc incohérente")
        if compute_block_hash(block.proposal) != indexed_hash:
            raise ArchiveIntegrityError("hash de bloc indexé incohérent")
        return block

    def iter_blocks(self) -> Iterator[Block]:
        """Parcourt les trames depuis 0 sans faire confiance à l'index."""
        self._require_conn()
        yield from iter_archive_blocks(self.blocks_path)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    def __enter__(self) -> ArchiveStorage:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
