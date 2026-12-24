"""Identifiants canoniques, hash de blocs/checkpoints et racine d'état."""

from __future__ import annotations

from typing import Sequence

from le_maillon.crypto.hashing import HASH_BYTES, blake3_digest
from le_maillon.crypto.merkle import merkle_root
from le_maillon.domain.models import (
    BlockProposal,
    LedgerState,
    ProofManifest,
    Transaction,
)
from le_maillon.domain.serialization import (
    encode_array,
    encode_fixed_bytes,
    encode_i64,
    encode_str,
    encode_u32,
    encode_u64,
    encode_u8,
)


def compute_tx_id(tx: Transaction) -> str:
    """Calcule ``tx_id`` comme hex BLAKE3 du payload canonique signé."""
    return blake3_digest(tx.canonical_payload()).hex()


def compute_transactions_root(
    transactions: Sequence[Transaction] | tuple[Transaction, ...],
) -> bytes:
    """Racine Merkle des payloads canoniques, dans l'ordre du bloc."""
    return merkle_root(
        tuple(transaction.canonical_payload() for transaction in transactions)
    )


def _manifest_payload(manifest: ProofManifest) -> bytes:
    return b"".join(
        [
            encode_str("le-maillon:proof-manifest:v1"),
            encode_fixed_bytes(manifest.original_proof_hash, HASH_BYTES),
            encode_u32(manifest.original_length),
            encode_u32(manifest.k),
            encode_u32(manifest.m),
            encode_u32(manifest.chunk_size),
            encode_array(
                [
                    encode_fixed_bytes(fragment_hash, HASH_BYTES)
                    for fragment_hash in manifest.fragment_hashes
                ]
            ),
            encode_fixed_bytes(manifest.merkle_root, HASH_BYTES),
        ]
    )


def _block_proposal_payload(proposal: BlockProposal) -> bytes:
    entries = sorted(
        proposal.treasury_entries,
        key=lambda entry: (
            entry.block_height,
            entry.month_index,
            entry.kind,
            entry.entry_id,
        ),
    )
    parts = [
        encode_str("le-maillon:block-proposal:v1"),
        proposal.header.canonical_payload(),
        encode_array(
            [
                transaction.canonical_payload()
                for transaction in proposal.transactions
            ]
        ),
        encode_array([entry.canonical_payload() for entry in entries]),
    ]
    if proposal.proof_manifest is None:
        parts.append(encode_u8(0))
    else:
        parts.append(encode_u8(1))
        parts.append(_manifest_payload(proposal.proof_manifest))
    return b"".join(parts)


def compute_block_hash(proposal: BlockProposal) -> bytes:
    """Hash BLAKE3 de la canonicalisation de ``BlockProposal``."""
    return blake3_digest(_block_proposal_payload(proposal))


def compute_checkpoint_target_hash(
    height: int,
    block_hash: bytes,
    state_root: bytes,
) -> bytes:
    """Hash cible d'un checkpoint, votes exclus."""
    return blake3_digest(
        b"".join(
            [
                encode_u32(height),
                encode_fixed_bytes(block_hash, HASH_BYTES),
                encode_fixed_bytes(state_root, HASH_BYTES),
            ]
        )
    )


def state_leaves(state: LedgerState) -> tuple[bytes, ...]:
    """Feuilles canoniques ordonnées couvrant tout ``LedgerState``."""
    leaves: list[bytes] = []
    leaves.extend(
        b"le-maillon:state-account:v1\x00" + account.canonical_payload()
        for account in sorted(
            state.accounts, key=lambda account: account.account_id
        )
    )
    leaves.extend(
        b"le-maillon:state-treasury:v1\x00" + entry.canonical_payload()
        for entry in sorted(
            state.treasury_entries,
            key=lambda entry: (
                entry.block_height,
                entry.month_index,
                entry.kind,
                entry.entry_id,
            ),
        )
    )
    leaves.extend(
        b"le-maillon:state-usage:v1\x00" + usage.canonical_payload()
        for usage in sorted(
            state.monthly_usage,
            key=lambda usage: (usage.account_id, usage.month_index),
        )
    )
    leaves.extend(
        b"le-maillon:state-nonce:v1\x00"
        + encode_str(account_id)
        + encode_u64(nonce)
        for account_id, nonce in sorted(
            state.nonces, key=lambda item: item[0]
        )
    )
    leaves.append(
        b"le-maillon:state-totals:v1\x00"
        + encode_i64(state.minted_total)
        + encode_i64(state.burned_total)
    )
    return tuple(leaves)


def compute_state_root(state: LedgerState) -> bytes:
    """Racine Merkle de l'état complet du ledger."""
    return merkle_root(state_leaves(state))
