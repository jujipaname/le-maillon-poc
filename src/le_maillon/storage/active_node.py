"""Stockage SQLite du nœud actif, autoritaire par BLOB canonique complet."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Iterator

from le_maillon.domain.models import Block
from le_maillon.util.ids import (
    compute_block_hash,
    decode_block,
    encode_block,
    encode_checkpoint,
    encode_vote,
)

HEADER_BYTES = 105


class DuplicateBlockError(ValueError):
    """Hauteur déjà présente dans le stockage actif."""


def _as_bytes(value: object) -> bytes:
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, bytes):
        return value
    raise ValueError("BLOB canonique attendu")


class ActiveNodeStorage:
    """Base SQLite d'un nœud actif avec transactions atomiques."""

    def __init__(self, path: str | Path) -> None:
        if str(path) == ":memory:":
            db_target = ":memory:"
        else:
            db_path = Path(path)
            db_path.parent.mkdir(parents=True, exist_ok=True)
            db_target = str(db_path)
        self._conn: sqlite3.Connection | None = sqlite3.connect(
            db_target, isolation_level=None
        )
        schema_path = Path(__file__).with_name("schema.sql")
        self._conn.executescript(schema_path.read_text(encoding="utf-8"))
        self._closed = False

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("stockage actif fermé")
        return self._conn

    def append_block(self, block: Block) -> None:
        """Ajoute un bloc complet dans une transaction SQLite atomique."""
        if not isinstance(block, Block):
            raise ValueError("Block attendu")
        canonical = encode_block(block)
        height = block.proposal.header.height
        block_hash = compute_block_hash(block.proposal)
        header_bytes = block.proposal.header.canonical_payload()
        if len(header_bytes) != HEADER_BYTES:
            raise ValueError("en-tête canonique de 105 octets attendu")

        conn = self._require_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            if (
                conn.execute(
                    "SELECT 1 FROM meta WHERE key = ?",
                    (f"block:{height}",),
                ).fetchone()
                is not None
            ):
                raise DuplicateBlockError(
                    f"bloc déjà présent à la hauteur {height}"
                )
            conn.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?)",
                (f"block:{height}", canonical),
            )
            conn.execute(
                "INSERT INTO headers (height, block_hash, header) VALUES (?, ?, ?)",
                (height, block_hash, header_bytes),
            )
            for transaction in block.proposal.transactions:
                conn.execute(
                    "INSERT INTO transactions (tx_id, block_height, payload) "
                    "VALUES (?, ?, ?)",
                    (
                        transaction.tx_id,
                        height,
                        transaction.canonical_payload(),
                    ),
                )
            for entry in block.proposal.treasury_entries:
                conn.execute(
                    "INSERT INTO treasury_entries ("
                    "entry_id, block_height, month_index, kind, amount, "
                    "related_tx_id, created_at_ms, payload"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        entry.entry_id,
                        entry.block_height,
                        entry.month_index,
                        entry.kind,
                        entry.amount,
                        entry.related_tx_id,
                        entry.created_at_ms,
                        entry.canonical_payload(),
                    ),
                )
            for vote in (*block.prepare_votes, *block.commit_votes):
                conn.execute(
                    "INSERT INTO votes ("
                    "block_height, round, voter_id, target_hash, payload"
                    ") VALUES (?, ?, ?, ?, ?)",
                    (
                        height,
                        vote.round,
                        vote.voter_id,
                        vote.target_hash,
                        encode_vote(vote),
                    ),
                )
            if block.checkpoint is not None:
                checkpoint = block.checkpoint
                conn.execute(
                    "INSERT INTO checkpoints ("
                    "height, block_hash, state_root, payload"
                    ") VALUES (?, ?, ?, ?)",
                    (
                        checkpoint.height,
                        checkpoint.block_hash,
                        checkpoint.state_root,
                        encode_checkpoint(checkpoint),
                    ),
                )
                for vote in checkpoint.votes:
                    conn.execute(
                        "INSERT INTO votes ("
                        "block_height, round, voter_id, target_hash, payload"
                        ") VALUES (?, ?, ?, ?, ?)",
                        (
                            height,
                            vote.round,
                            vote.voter_id,
                            vote.target_hash,
                            encode_vote(vote),
                        ),
                    )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    def read_block(self, height: int) -> Block:
        """Relit le BLOB canonique complet depuis meta, sans reconstruire."""
        conn = self._require_conn()
        row = conn.execute(
            "SELECT value FROM meta WHERE key = ?",
            (f"block:{height}",),
        ).fetchone()
        if row is None:
            raise KeyError(f"bloc inconnu à la hauteur {height}")
        return decode_block(_as_bytes(row[0]))

    def iter_blocks(self) -> Iterator[Block]:
        """Parcourt les blocs relus depuis meta, triés par hauteur."""
        conn = self._require_conn()
        rows = conn.execute(
            "SELECT key, value FROM meta WHERE key LIKE 'block:%'"
        ).fetchall()
        ordered: list[tuple[int, bytes]] = []
        for key, value in rows:
            height = int(key[len("block:") :])
            ordered.append((height, _as_bytes(value)))
        ordered.sort(key=lambda item: item[0])
        for _, value in ordered:
            yield decode_block(value)

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None
            self._closed = True

    def __enter__(self) -> ActiveNodeStorage:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
