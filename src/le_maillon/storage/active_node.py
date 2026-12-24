"""Stockage SQLite du nœud actif, autoritaire par BLOB canonique complet."""

from __future__ import annotations

import json
import sqlite3
import struct
from dataclasses import replace
from pathlib import Path
from typing import Iterator

from le_maillon.domain.models import (
    Block,
    BlockHeader,
    Checkpoint,
    Committee,
    LedgerState,
    PruneResult,
    Vote,
)
from le_maillon.network.committee import (
    MAX_NODE_COUNT,
    MIN_NODE_COUNT,
    required_quorum,
)
from le_maillon.util.ids import (
    compute_block_hash,
    compute_checkpoint_target_hash,
    compute_state_root,
    decode_block,
    decode_checkpoint,
    decode_vote,
    encode_block,
    encode_checkpoint,
    encode_vote,
)

HEADER_BYTES = 105
# Instantané canonique complet, commité avec le bloc et les index du ledger.
LEDGER_STATE_META_KEY = "ledger_state"
_U32_MAX = 2**32 - 1


class DuplicateBlockError(ValueError):
    """Hauteur déjà présente dans le stockage actif."""


class PrunedBlockError(KeyError):
    """Full BLOB purgé : seul le header local et l'archive restent disponibles."""


class PruneCompactionError(RuntimeError):
    """Suppression commitée, mais VACUUM ou journal de compactage en échec."""

    def __init__(self, prune_log_id: int, cause: Exception) -> None:
        self.prune_log_id = prune_log_id
        super().__init__(
            f"prune_log_id={prune_log_id}: suppression commitée, "
            f"compactage à terminer ({cause})"
        )


def _as_bytes(value: object) -> bytes:
    if isinstance(value, memoryview):
        return value.tobytes()
    if isinstance(value, bytes):
        return value
    raise ValueError("BLOB canonique attendu")


def _decode_header(payload: bytes) -> BlockHeader:
    if len(payload) != HEADER_BYTES:
        raise ValueError("en-tête canonique de 105 octets attendu")
    height, timestamp = struct.unpack(">II", payload[1:9])
    header = BlockHeader(
        version=payload[0],
        height=height,
        timestamp=timestamp,
        previous_hash=payload[9:41],
        state_root=payload[41:73],
        transactions_root=payload[73:105],
    )
    if header.canonical_payload() != payload:
        raise ValueError("en-tête non canonique")
    return header


def _file_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except FileNotFoundError:
        return 0


class ActiveNodeStorage:
    """Base SQLite d'un nœud actif avec transactions atomiques."""

    def __init__(
        self,
        path: str | Path,
        *,
        retention_blocks: int = 20,
    ) -> None:
        self._path: Path | None = None if str(path) == ":memory:" else Path(path)
        self._db_target = ":memory:" if self._path is None else str(self._path)
        self._conn: sqlite3.Connection | None = None
        self._closed = False
        self._retention_blocks = 20
        self._defer_block_commit = False
        self._staged_block_height: int | None = None
        self.retention_blocks = retention_blocks
        self._open()

    def _open(self) -> None:
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self._db_target, isolation_level=None)
        try:
            schema_path = Path(__file__).with_name("schema.sql")
            conn.executescript(schema_path.read_text(encoding="utf-8"))
            columns = {
                row[1] for row in conn.execute("PRAGMA table_info(prune_log)")
            }
            if "disk_bytes_before" not in columns:
                conn.execute(
                    "ALTER TABLE prune_log ADD COLUMN disk_bytes_before INTEGER"
                )
            if "disk_bytes_after" not in columns:
                conn.execute(
                    "ALTER TABLE prune_log ADD COLUMN disk_bytes_after INTEGER"
                )
        except Exception:
            conn.close()
            raise
        self._conn = conn
        self._closed = False

    def reopen(self) -> None:
        """Rouvre le même objet après un rollback de swap de resynchronisation."""
        if self._conn is not None:
            return
        if self._path is None:
            raise RuntimeError("une base :memory: fermée ne peut pas être rouverte")
        self._open()

    @property
    def retention_blocks(self) -> int:
        return self._retention_blocks

    @retention_blocks.setter
    def retention_blocks(self, value: int) -> None:
        if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
            raise ValueError("retention_blocks doit être un entier strictement positif")
        self._retention_blocks = value

    @property
    def path(self) -> Path | None:
        return self._path

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RuntimeError("stockage actif fermé")
        return self._conn

    def _disk_bytes(self) -> int:
        conn = self._require_conn()
        if self._path is None:
            return 0
        journal_mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
        if str(journal_mode).lower() == "wal":
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        return sum(
            _file_size(path)
            for path in (
                self._path,
                Path(f"{self._path}-wal"),
                Path(f"{self._path}-shm"),
            )
        )

    def disk_bytes(self) -> int:
        """Mesure les fichiers réels après checkpoint WAL éventuel."""
        return self._disk_bytes()

    def _append_block_in_transaction(
        self, conn: sqlite3.Connection, block: Block
    ) -> None:
        """Écrit un bloc dans la transaction déjà ouverte par l'appelant."""
        if not isinstance(block, Block):
            raise ValueError("Block attendu")
        canonical = encode_block(block)
        height = block.proposal.header.height
        block_hash = compute_block_hash(block.proposal)
        checkpoint = block.checkpoint
        if checkpoint is not None:
            if checkpoint.height != height:
                raise ValueError("hauteur du checkpoint incohérente avec le bloc")
            if checkpoint.block_hash != block_hash:
                raise ValueError("block_hash du checkpoint incohérent avec le bloc")
            if checkpoint.state_root != block.proposal.header.state_root:
                raise ValueError("state_root du checkpoint incohérent avec le bloc")
        header_bytes = block.proposal.header.canonical_payload()
        if len(header_bytes) != HEADER_BYTES:
            raise ValueError("en-tête canonique de 105 octets attendu")
        if (
            conn.execute(
                "SELECT 1 FROM meta WHERE key = ?",
                (f"block:{height}",),
            ).fetchone()
            is not None
        ):
            raise DuplicateBlockError(f"bloc déjà présent à la hauteur {height}")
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
            self._insert_vote(conn, height, vote)
        if block.checkpoint is not None:
            self._insert_checkpoint(conn, height, block.checkpoint)

    def append_block(self, block: Block) -> None:
        """Ajoute un bloc complet dans une transaction SQLite atomique."""
        if self._defer_block_commit:
            raise RuntimeError(
                "écriture différée : append_block_with_state est requis"
            )
        conn = self._require_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._append_block_in_transaction(conn, block)
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    def _replace_ledger_state_in_transaction(
        self, conn: sqlite3.Connection, state: LedgerState
    ) -> None:
        if not isinstance(state, LedgerState):
            raise ValueError("LedgerState attendu")
        conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (LEDGER_STATE_META_KEY, state.canonical_payload()),
        )
        conn.execute("DELETE FROM tranches")
        conn.execute("DELETE FROM accounts")
        for account in state.accounts:
            conn.execute(
                "INSERT INTO accounts (account_id, role, payload) "
                "VALUES (?, ?, ?)",
                (account.account_id, account.role, account.canonical_payload()),
            )
            for tranche in account.tranches:
                conn.execute(
                    "INSERT INTO tranches ("
                    "tranche_id, account_id, amount, minted_at_ms, "
                    "unlock_at_ms, origin_tx_id) VALUES (?, ?, ?, ?, ?, ?)",
                    (
                        tranche.tranche_id,
                        account.account_id,
                        tranche.amount,
                        tranche.minted_at_ms,
                        tranche.unlock_at_ms,
                        tranche.origin_tx_id,
                    ),
                )

    def append_block_with_state(self, block: Block, state: LedgerState) -> None:
        """Persiste le bloc et le LedgerState complet en une transaction.

        Le scénario coordonne plusieurs nœuds en laissant cette transaction
        ouverte après la validation du quorum. Elle est alors seulement staged
        et sera commitée ou rollbackée explicitement par le coordinateur.
        """
        if not isinstance(state, LedgerState):
            raise ValueError("LedgerState attendu")
        if compute_state_root(state) != block.proposal.header.state_root:
            raise ValueError("state_root du LedgerState incohérent avec le bloc")
        conn = self._require_conn()
        staged = self._defer_block_commit
        if staged and self._staged_block_height is not None:
            raise RuntimeError("une écriture de bloc est déjà staged")
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._append_block_in_transaction(conn, block)
            self._replace_ledger_state_in_transaction(conn, state)
            if staged:
                self._staged_block_height = block.proposal.header.height
            else:
                conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            self._staged_block_height = None
            raise

    def defer_block_commits(self) -> None:
        """Arme la coordination des écritures bloc+état sur ce stockage."""
        conn = self._require_conn()
        if conn.in_transaction or self._staged_block_height is not None:
            raise RuntimeError("transaction active incompatible avec le staging")
        self._defer_block_commit = True

    def commit_staged_block(self, height: int) -> None:
        conn = self._require_conn()
        if (
            not self._defer_block_commit
            or self._staged_block_height != height
            or not conn.in_transaction
        ):
            raise RuntimeError(f"aucun bloc stagé à la hauteur {height}")
        try:
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            self._staged_block_height = None
            raise
        self._staged_block_height = None

    def rollback_staged_block(self, height: int) -> None:
        conn = self._require_conn()
        if self._staged_block_height != height:
            return
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        self._staged_block_height = None

    def end_deferred_block_commits(self) -> None:
        conn = self._require_conn()
        if self._staged_block_height is not None or conn.in_transaction:
            raise RuntimeError(
                "impossible de terminer avec un bloc ou une transaction encore ouverte"
            )
        self._defer_block_commit = False

    @staticmethod
    def _insert_vote(
        conn: sqlite3.Connection, height: int, vote: Vote
    ) -> None:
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

    @staticmethod
    def _insert_checkpoint(
        conn: sqlite3.Connection, height: int, checkpoint: Checkpoint
    ) -> None:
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
            ActiveNodeStorage._insert_vote(conn, height, vote)

    def read_block(self, height: int) -> Block:
        """Relit le BLOB canonique complet depuis meta, sans reconstruire."""
        conn = self._require_conn()
        row = conn.execute(
            "SELECT value FROM meta WHERE key = ?",
            (f"block:{height}",),
        ).fetchone()
        if row is None:
            header = conn.execute(
                "SELECT 1 FROM headers WHERE height = ?", (height,)
            ).fetchone()
            if header is not None:
                raise PrunedBlockError(
                    f"bloc {height} purgé du stockage actif ; "
                    "il est disponible dans l'archive"
                )
            raise KeyError(f"bloc inconnu à la hauteur {height}")
        return decode_block(_as_bytes(row[0]))

    def has_block(self, height: int) -> bool:
        return (
            self._require_conn()
            .execute(
                "SELECT 1 FROM meta WHERE key = ?", (f"block:{height}",)
            )
            .fetchone()
            is not None
        )

    def iter_blocks(self) -> Iterator[Block]:
        """Parcourt uniquement les full BLOBs restants, triés par hauteur."""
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

    def read_header(self, height: int) -> BlockHeader:
        row = self._require_conn().execute(
            "SELECT header FROM headers WHERE height = ?", (height,)
        ).fetchone()
        if row is None:
            raise KeyError(f"en-tête inconnu à la hauteur {height}")
        return _decode_header(_as_bytes(row[0]))

    def iter_headers(self) -> Iterator[BlockHeader]:
        """Audit de toute la chaîne sans reconstruire de faux blocs purgés."""
        rows = self._require_conn().execute(
            "SELECT header FROM headers ORDER BY height"
        ).fetchall()
        for row in rows:
            yield _decode_header(_as_bytes(row[0]))

    def read_checkpoint(self, height: int) -> Checkpoint:
        row = self._require_conn().execute(
            "SELECT payload FROM checkpoints WHERE height = ?", (height,)
        ).fetchone()
        if row is None:
            raise KeyError(f"checkpoint inconnu à la hauteur {height}")
        return decode_checkpoint(_as_bytes(row[0]))

    def iter_checkpoints(self) -> Iterator[Checkpoint]:
        rows = self._require_conn().execute(
            "SELECT payload FROM checkpoints ORDER BY height"
        ).fetchall()
        for row in rows:
            yield decode_checkpoint(_as_bytes(row[0]))

    @staticmethod
    def _validate_committee(committee: Committee) -> None:
        if not isinstance(committee, Committee):
            raise ValueError("Committee attendu")
        height = committee.height
        if (
            isinstance(height, bool)
            or not isinstance(height, int)
            or not 0 <= height <= _U32_MAX
        ):
            raise ValueError("height de comité invalide")
        members = committee.member_ids
        if not isinstance(members, tuple) or not all(
            type(member) is str and member for member in members
        ):
            raise ValueError("member_ids du comité invalides")
        if not MIN_NODE_COUNT <= len(members) <= MAX_NODE_COUNT:
            raise ValueError("taille de comité invalide")
        if len(set(members)) != len(members):
            raise ValueError("member_ids doit être unique")
        if committee.proposer_id not in members:
            raise ValueError("proposer_id doit être membre du comité")
        if isinstance(committee.seed, bool) or not isinstance(committee.seed, int):
            raise ValueError("seed de comité invalide")
        if type(committee.quorum) is not int or committee.quorum != required_quorum(
            len(members)
        ):
            raise ValueError("quorum invalide pour la taille du comité")

    def register_committee(self, committee: Committee) -> None:
        """Enregistre un comité immuable à sa hauteur, idempotemment."""
        self._validate_committee(committee)
        member_ids = json.dumps(
            committee.member_ids, ensure_ascii=False, separators=(",", ":")
        )
        conn = self._require_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT member_ids, quorum, seed FROM committees WHERE height = ?",
                (committee.height,),
            ).fetchone()
            expected = (member_ids, committee.quorum, committee.seed)
            if row is not None:
                if tuple(row) != expected:
                    raise ValueError(
                        f"comité différent déjà enregistré à {committee.height}"
                    )
            else:
                conn.execute(
                    "INSERT INTO committees (height, member_ids, quorum, seed) "
                    "VALUES (?, ?, ?, ?)",
                    (committee.height, *expected),
                )
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    def _read_committee(
        self, conn: sqlite3.Connection, height: int
    ) -> Committee:
        row = conn.execute(
            "SELECT member_ids, quorum, seed FROM committees WHERE height = ?",
            (height,),
        ).fetchone()
        if row is None:
            raise ValueError(f"comité absent à la hauteur {height}")
        try:
            raw_members = json.loads(row[0])
        except (TypeError, json.JSONDecodeError) as exc:
            raise ValueError("member_ids du comité non canoniques") from exc
        if not isinstance(raw_members, list):
            raise ValueError("member_ids du comité invalides")
        committee = Committee(
            height=height,
            member_ids=tuple(raw_members),
            proposer_id=raw_members[0] if raw_members else "",
            quorum=row[1],
            seed=row[2],
        )
        self._validate_committee(committee)
        canonical = json.dumps(
            committee.member_ids, ensure_ascii=False, separators=(",", ":")
        )
        if canonical != row[0]:
            raise ValueError("member_ids du comité non canoniques")
        return committee

    def replace_ledger_state(self, state: LedgerState) -> None:
        """Persiste l'état complet sans toucher aux headers ni à l'archive."""
        if self._defer_block_commit:
            raise RuntimeError("remplacement d'état incompatible avec le staging")
        conn = self._require_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            self._replace_ledger_state_in_transaction(conn, state)
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    @staticmethod
    def _validate_checkpoint_vote_fields(
        vote: Vote, height: int, target: bytes | None
    ) -> None:
        if not isinstance(vote, Vote):
            raise ValueError("Vote de checkpoint attendu")
        if vote.height != height or vote.round != "checkpoint":
            raise ValueError("vote de checkpoint invalide")
        if target is not None and vote.target_hash != target:
            raise ValueError("cible de vote de checkpoint incorrecte")
        # Le re-encodage strict valide aussi les longueurs et les types canoniques.
        if decode_vote(encode_vote(vote)) != vote:
            raise ValueError("vote de checkpoint non canonique")

    def _validate_prune_checkpoint(
        self, conn: sqlite3.Connection, height: int
    ) -> tuple[Checkpoint, Committee]:
        row = conn.execute(
            "SELECT payload FROM checkpoints WHERE height = ?", (height,)
        ).fetchone()
        header_row = conn.execute(
            "SELECT block_hash, header FROM headers WHERE height = ?", (height,)
        ).fetchone()
        if row is None or header_row is None:
            raise ValueError(f"checkpoint canonique absent à la hauteur {height}")
        checkpoint = decode_checkpoint(_as_bytes(row[0]))
        header_payload = _as_bytes(header_row[1])
        header = _decode_header(header_payload)
        indexed_hash = _as_bytes(header_row[0])
        if (
            checkpoint.height != height
            or header.height != height
            or checkpoint.block_hash != indexed_hash
            or checkpoint.state_root != header.state_root
        ):
            raise ValueError("checkpoint incohérent avec le header canonique")
        blob_row = conn.execute(
            "SELECT value FROM meta WHERE key = ?", (f"block:{height}",)
        ).fetchone()
        if blob_row is not None:
            block = decode_block(_as_bytes(blob_row[0]))
            if (
                compute_block_hash(block.proposal) != indexed_hash
                or block.proposal.header.canonical_payload() != header_payload
                or block.checkpoint != checkpoint
            ):
                raise ValueError(
                    "full BLOB incohérent avec le header ou le checkpoint indexé"
                )
        committee = self._read_committee(conn, height)
        target = compute_checkpoint_target_hash(
            height, checkpoint.block_hash, checkpoint.state_root
        )
        voters_by_target: dict[bytes, set[str]] = {}
        for vote in checkpoint.votes:
            # Les autres cibles sont des preuves d'équivocation conservées ;
            # seule la cible du checkpoint stocké participe au quorum.
            self._validate_checkpoint_vote_fields(vote, height, None)
            if vote.voter_id not in committee.member_ids:
                raise ValueError("votant de checkpoint hors comité")
            voters = voters_by_target.setdefault(vote.target_hash, set())
            if vote.voter_id in voters:
                raise ValueError(
                    "vote de checkpoint dupliqué dans une même cible"
                )
            voters.add(vote.voter_id)

        vote_rows = conn.execute(
            "SELECT block_height, round, voter_id, target_hash, payload "
            "FROM votes WHERE block_height = ? AND round = 'checkpoint'",
            (height,),
        ).fetchall()
        table_votes: list[Vote] = []
        for vote_height, round_name, voter_id, target_hash, payload in vote_rows:
            vote = decode_vote(_as_bytes(payload))
            if (
                vote_height != height
                or round_name != "checkpoint"
                or voter_id != vote.voter_id
                or _as_bytes(target_hash) != vote.target_hash
            ):
                raise ValueError("index de vote de checkpoint incohérent")
            table_votes.append(vote)
        if sorted(encode_vote(vote) for vote in table_votes) != sorted(
            encode_vote(vote) for vote in checkpoint.votes
        ):
            raise ValueError("votes de checkpoint distincts du checkpoint canonique")
        canonical_voters = voters_by_target.get(target, set())
        if len(canonical_voters) < committee.quorum:
            raise ValueError("quorum de checkpoint insuffisant sur la cible canonique")
        return checkpoint, committee

    def prune_through_checkpoint(self, height: int) -> PruneResult:
        """Purge les full BLOBs et votes prepare/commit sous quorum checkpoint."""
        if (
            isinstance(height, bool)
            or not isinstance(height, int)
            or not 0 <= height <= _U32_MAX
        ):
            raise ValueError("height de purge invalide")
        conn = self._require_conn()
        # Toutes les validations précèdent toute écriture, y compris le VACUUM.
        self._validate_prune_checkpoint(conn, height)
        disk_bytes_before = self._disk_bytes()
        purged_through = height - self.retention_blocks
        if purged_through < 0:
            return PruneResult(
                checkpoint_height=height,
                purged_through_height=purged_through,
                removed_transactions=0,
                removed_votes=0,
                removed_bytes=0,
                disk_bytes_before=disk_bytes_before,
                disk_bytes_after=disk_bytes_before,
            )

        prune_log_id: int | None = None
        try:
            conn.execute("BEGIN IMMEDIATE")
            # Revérification dans le verrou d'écriture pour fermer le TOCTOU.
            self._validate_prune_checkpoint(conn, height)
            meta_rows = conn.execute(
                "SELECT key, value FROM meta WHERE key LIKE 'block:%'"
            ).fetchall()
            purged_keys: list[str] = []
            removed_bytes = 0
            for key, value in meta_rows:
                suffix = key[len("block:") :]
                try:
                    block_height = int(suffix)
                except ValueError:
                    continue
                if str(block_height) != suffix:
                    continue
                if 0 <= block_height <= purged_through:
                    purged_keys.append(key)
                    removed_bytes += len(_as_bytes(value))
            transaction_rows = conn.execute(
                "SELECT payload FROM transactions "
                "WHERE block_height BETWEEN 0 AND ?",
                (purged_through,),
            ).fetchall()
            vote_rows = conn.execute(
                "SELECT payload FROM votes "
                "WHERE block_height BETWEEN 0 AND ? "
                "AND round IN ('prepare', 'commit')",
                (purged_through,),
            ).fetchall()
            removed_bytes += sum(
                len(_as_bytes(row[0])) for row in (*transaction_rows, *vote_rows)
            )
            conn.executemany(
                "DELETE FROM meta WHERE key = ?",
                ((key,) for key in purged_keys),
            )
            conn.execute(
                "DELETE FROM transactions WHERE block_height BETWEEN 0 AND ?",
                (purged_through,),
            )
            conn.execute(
                "DELETE FROM votes WHERE block_height BETWEEN 0 AND ? "
                "AND round IN ('prepare', 'commit')",
                (purged_through,),
            )
            cursor = conn.execute(
                "INSERT INTO prune_log ("
                "checkpoint_height, purged_through_height, removed_transactions, "
                "removed_votes, removed_bytes, disk_bytes_before, disk_bytes_after"
                ") VALUES (?, ?, ?, ?, ?, ?, NULL)",
                (
                    height,
                    purged_through,
                    len(transaction_rows),
                    len(vote_rows),
                    removed_bytes,
                    disk_bytes_before,
                ),
            )
            prune_log_id = int(cursor.lastrowid)
            conn.execute("COMMIT")
        except Exception:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

        assert prune_log_id is not None
        disk_bytes_after = disk_bytes_before
        try:
            # VACUUM ne peut pas s'exécuter dans la transaction de suppression.
            conn.execute("VACUUM")
            disk_bytes_after = self._disk_bytes()
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute(
                "UPDATE prune_log SET disk_bytes_before = ?, disk_bytes_after = ? "
                "WHERE id = ?",
                (disk_bytes_before, disk_bytes_after, prune_log_id),
            )
            if cursor.rowcount != 1:
                raise RuntimeError("ligne prune_log absente après VACUUM")
            conn.execute("COMMIT")
        except Exception as exc:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise PruneCompactionError(prune_log_id, exc) from exc

        return PruneResult(
            checkpoint_height=height,
            purged_through_height=purged_through,
            removed_transactions=len(transaction_rows),
            removed_votes=len(vote_rows),
            removed_bytes=removed_bytes,
            disk_bytes_before=disk_bytes_before,
            disk_bytes_after=disk_bytes_after,
            prune_log_id=prune_log_id,
        )

    def attach_checkpoint(self, height: int, checkpoint: Checkpoint) -> bool:
        """Attache checkpoint + votes au full BLOB dans une transaction atomique.

        Retourne ``False`` si le bloc n'est pas encore finalisé : le consensus
        conservera alors le checkpoint en mémoire jusqu'à ``append_block``.
        """
        if not isinstance(checkpoint, Checkpoint) or checkpoint.height != height:
            raise ValueError("Checkpoint et hauteur incohérents")
        canonical_checkpoint = encode_checkpoint(checkpoint)
        checkpoint = decode_checkpoint(canonical_checkpoint)
        conn = self._require_conn()
        nested = self._defer_block_commit and conn.in_transaction
        savepoint = "le_maillon_attach_checkpoint"
        try:
            if nested:
                conn.execute(f"SAVEPOINT {savepoint}")
            else:
                conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT value FROM meta WHERE key = ?", (f"block:{height}",)
            ).fetchone()
            if row is None:
                if nested:
                    conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                else:
                    conn.execute("ROLLBACK")
                return False
            block = decode_block(_as_bytes(row[0]))
            if (
                checkpoint.height != height
                or block.proposal.header.height != height
            ):
                raise ValueError("Checkpoint, bloc et hauteur incohérents")
            if checkpoint.block_hash != compute_block_hash(block.proposal):
                raise ValueError("block_hash du checkpoint incorrect")
            if checkpoint.state_root != block.proposal.header.state_root:
                raise ValueError("state_root du checkpoint incorrect")
            existing_row = conn.execute(
                "SELECT payload FROM checkpoints WHERE height = ?", (height,)
            ).fetchone()
            if existing_row is not None:
                existing = decode_checkpoint(_as_bytes(existing_row[0]))
                if existing != checkpoint or block.checkpoint != checkpoint:
                    raise ValueError(
                        "checkpoint différent déjà attaché à cette hauteur"
                    )
                if nested:
                    conn.execute(f"RELEASE SAVEPOINT {savepoint}")
                else:
                    conn.execute("ROLLBACK")
                return True
            if block.checkpoint is not None:
                raise ValueError("full BLOB et table checkpoints incohérents")
            target = compute_checkpoint_target_hash(
                height, checkpoint.block_hash, checkpoint.state_root
            )
            seen: set[str] = set()
            committee_row = conn.execute(
                "SELECT 1 FROM committees WHERE height = ?", (height,)
            ).fetchone()
            committee = (
                self._read_committee(conn, height)
                if committee_row is not None
                else None
            )
            for vote in checkpoint.votes:
                self._validate_checkpoint_vote_fields(vote, height, target)
                if committee is not None and vote.voter_id not in committee.member_ids:
                    raise ValueError("votant de checkpoint hors comité")
                if vote.voter_id in seen:
                    raise ValueError("votant de checkpoint dupliqué")
                seen.add(vote.voter_id)
            attached = replace(block, checkpoint=checkpoint)
            conn.execute(
                "UPDATE meta SET value = ? WHERE key = ?",
                (encode_block(attached), f"block:{height}"),
            )
            self._insert_checkpoint(conn, height, checkpoint)
            if nested:
                conn.execute(f"RELEASE SAVEPOINT {savepoint}")
            else:
                conn.execute("COMMIT")
            return True
        except Exception:
            if nested and conn.in_transaction:
                conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                conn.execute(f"RELEASE SAVEPOINT {savepoint}")
            elif conn.in_transaction:
                conn.execute("ROLLBACK")
            raise

    def close(self) -> None:
        if self._conn is not None:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            self._conn.close()
            self._conn = None
            self._closed = True
        self._staged_block_height = None
        self._defer_block_commit = False

    def __enter__(self) -> ActiveNodeStorage:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()
