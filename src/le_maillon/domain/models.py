"""Modèles métier du domaine Le Maillon."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from le_maillon.crypto.merkle import MerkleProof

from le_maillon.domain.serialization import (
    encode_array,
    encode_fixed_bytes,
    encode_i64,
    encode_str,
    encode_u32,
    encode_u64,
    encode_u8,
)

Role = Literal["citizen", "merchant", "association"]
TransactionType = Literal["mint", "B2C", "B2B", "reconversion"]
VoteRound = Literal["prepare", "commit", "checkpoint"]
TreasuryEntryKind = Literal["exit_fee", "b2b_bonus"]
TxAcceptanceStatus = Literal["accepted", "rejected"]
ScenarioStatus = Literal["running", "completed", "failed"]

PUBLIC_KEY_BYTES = 1952
SIGNATURE_BYTES = 3309
HASH_BYTES = 32


@dataclass(frozen=True)
class LockTranche:
    tranche_id: str
    amount: int
    minted_at_ms: int
    unlock_at_ms: int
    origin_tx_id: str

    def canonical_payload(self) -> bytes:
        return b"".join(
            [
                encode_str(self.tranche_id),
                encode_i64(self.amount),
                encode_i64(self.minted_at_ms),
                encode_i64(self.unlock_at_ms),
                encode_str(self.origin_tx_id),
            ]
        )


@dataclass(frozen=True)
class Account:
    account_id: str
    role: Role
    tranches: tuple[LockTranche, ...] = ()

    @property
    def balance(self) -> int:
        return sum(tranche.amount for tranche in self.tranches)

    def canonical_payload(self) -> bytes:
        ordered = sorted(
            self.tranches,
            key=lambda tranche: (
                tranche.unlock_at_ms,
                tranche.minted_at_ms,
                tranche.tranche_id,
            ),
        )
        return b"".join(
            [
                encode_str(self.account_id),
                encode_str(self.role),
                encode_array([tranche.canonical_payload() for tranche in ordered]),
            ]
        )


@dataclass(frozen=True)
class Transaction:
    tx_id: str
    type: TransactionType
    sender: str
    recipient: str
    amount: int
    memo: str
    created_at_ms: int
    lock_duration_ms: int
    nonce: int
    public_key: bytes
    signature: bytes
    fee_amount: int
    net_amount: int

    def canonical_payload(self) -> bytes:
        return b"".join(
            [
                encode_str(self.type),
                encode_str(self.sender),
                encode_str(self.recipient),
                encode_i64(self.amount),
                encode_str(self.memo),
                encode_i64(self.created_at_ms),
                encode_i64(self.lock_duration_ms),
                encode_u64(self.nonce),
                encode_fixed_bytes(self.public_key, PUBLIC_KEY_BYTES),
                encode_i64(self.fee_amount),
                encode_i64(self.net_amount),
            ]
        )


@dataclass(frozen=True)
class BlockHeader:
    version: int
    height: int
    timestamp: int
    previous_hash: bytes
    state_root: bytes
    transactions_root: bytes

    def canonical_payload(self) -> bytes:
        return b"".join(
            [
                encode_u8(self.version),
                encode_u32(self.height),
                encode_u32(self.timestamp),
                encode_fixed_bytes(self.previous_hash, HASH_BYTES),
                encode_fixed_bytes(self.state_root, HASH_BYTES),
                encode_fixed_bytes(self.transactions_root, HASH_BYTES),
            ]
        )


@dataclass(frozen=True)
class MonthlyUsage:
    account_id: str
    month_index: int
    eligible_revenue: int = 0
    reconverted_gross: int = 0
    b2c_volume: int = 0
    b2b_volume: int = 0

    def canonical_payload(self) -> bytes:
        return b"".join(
            [
                encode_str(self.account_id),
                encode_u32(self.month_index),
                encode_i64(self.eligible_revenue),
                encode_i64(self.reconverted_gross),
                encode_i64(self.b2c_volume),
                encode_i64(self.b2b_volume),
            ]
        )


@dataclass(frozen=True)
class TreasuryEntry:
    entry_id: str
    block_height: int
    month_index: int
    kind: TreasuryEntryKind
    amount: int
    related_tx_id: str
    created_at_ms: int

    def canonical_payload(self) -> bytes:
        return b"".join(
            [
                encode_str(self.entry_id),
                encode_u32(self.block_height),
                encode_u32(self.month_index),
                encode_str(self.kind),
                encode_i64(self.amount),
                encode_str(self.related_tx_id),
                encode_i64(self.created_at_ms),
            ]
        )


@dataclass(frozen=True)
class LedgerEffect:
    state_root: bytes
    spent_tranche_ids: tuple[str, ...]
    treasury_entries: tuple[TreasuryEntry, ...]
    fee_amount: int
    net_amount: int
    burned_amount: int


@dataclass(frozen=True)
class LedgerState:
    accounts: tuple[Account, ...] = ()
    treasury_entries: tuple[TreasuryEntry, ...] = ()
    monthly_usage: tuple[MonthlyUsage, ...] = ()
    nonces: tuple[tuple[str, int], ...] = ()
    minted_total: int = 0
    burned_total: int = 0

    def canonical_payload(self) -> bytes:
        accounts = sorted(self.accounts, key=lambda account: account.account_id)
        entries = sorted(
            self.treasury_entries,
            key=lambda entry: (
                entry.block_height,
                entry.month_index,
                entry.kind,
                entry.entry_id,
            ),
        )
        usage = sorted(
            self.monthly_usage,
            key=lambda item: (item.account_id, item.month_index),
        )
        nonces = sorted(self.nonces, key=lambda item: item[0])
        return b"".join(
            [
                encode_str("le-maillon:state:v1"),
                encode_array([account.canonical_payload() for account in accounts]),
                encode_array([entry.canonical_payload() for entry in entries]),
                encode_array([item.canonical_payload() for item in usage]),
                encode_array(
                    [
                        encode_str(account_id) + encode_u64(nonce)
                        for account_id, nonce in nonces
                    ]
                ),
                encode_i64(self.minted_total),
                encode_i64(self.burned_total),
            ]
        )


@dataclass(frozen=True)
class Vote:
    height: int
    round: VoteRound
    target_hash: bytes
    voter_id: str
    public_key: bytes
    signature: bytes


@dataclass(frozen=True)
class Checkpoint:
    height: int
    block_hash: bytes
    state_root: bytes
    votes: tuple[Vote, ...]


@dataclass(frozen=True)
class ProofManifest:
    original_proof_hash: bytes
    original_length: int
    k: int
    m: int
    chunk_size: int
    fragment_hashes: tuple[bytes, ...]
    merkle_root: bytes


@dataclass(frozen=True)
class ProofFragment:
    proof_id: bytes
    index: int
    k: int
    m: int
    payload: bytes
    fragment_hash: bytes


@dataclass(frozen=True)
class ProofBundle:
    manifest: ProofManifest
    fragments: tuple[ProofFragment, ...]


@dataclass(frozen=True)
class BlockProposal:
    header: BlockHeader
    transactions: tuple[Transaction, ...]
    treasury_entries: tuple[TreasuryEntry, ...]
    proof_manifest: ProofManifest | None = None


@dataclass(frozen=True)
class Block:
    proposal: BlockProposal
    prepare_votes: tuple[Vote, ...]
    commit_votes: tuple[Vote, ...]
    checkpoint: Checkpoint | None = None


@dataclass(frozen=True)
class Committee:
    height: int
    member_ids: tuple[str, ...]
    proposer_id: str
    quorum: int
    seed: int


@dataclass(frozen=True)
class RoundState:
    height: int
    round: VoteRound
    target_hash: bytes
    valid_votes: int
    quorum: int
    prepared: bool
    finalized: bool
    equivocators: tuple[str, ...]


@dataclass(frozen=True)
class LightProof:
    header: BlockHeader
    target_tx: Transaction
    tx_merkle_proof: MerkleProof
    state_merkle_proof: MerkleProof


@dataclass(frozen=True)
class PruneResult:
    checkpoint_height: int
    purged_through_height: int
    removed_transactions: int
    removed_votes: int
    removed_bytes: int
    disk_bytes_before: int = 0
    disk_bytes_after: int = 0
    prune_log_id: int | None = None


@dataclass(frozen=True)
class ResyncResult:
    node_id: str
    restored_blocks: int
    restored_transactions: int
    checkpoint_height: int | None
    purged_through_height: int
    active_window_start: int
    active_window_end: int
    state_root: bytes
    disk_bytes_before: int
    disk_bytes_after: int


@dataclass(frozen=True)
class TxAcceptance:
    tx_id: str
    status: TxAcceptanceStatus
    reason: str | None = None
    block_height: int | None = None


@dataclass(frozen=True)
class ScenarioResult:
    scenario_id: str
    requested_name: str
    canonical_name: str
    status: ScenarioStatus
    result: dict[str, Any]
    error: str | None = None
