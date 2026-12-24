"""Identifiants canoniques, hash de blocs/checkpoints et racine d'état."""

from __future__ import annotations

import hmac
import struct
from typing import Sequence

from le_maillon.crypto.hashing import HASH_BYTES, blake3_digest
from le_maillon.crypto.merkle import (
    MerkleProof,
    MerkleStep,
    merkle_root,
    verify_merkle_proof,
)
from le_maillon.domain.models import (
    PUBLIC_KEY_BYTES,
    SIGNATURE_BYTES,
    Account,
    BlockHeader,
    BlockProposal,
    LedgerState,
    LightProof,
    LockTranche,
    ProofManifest,
    Transaction,
)
from le_maillon.domain.serialization import (
    encode_array,
    encode_bytes,
    encode_fixed_bytes,
    encode_i64,
    encode_str,
    encode_u32,
    encode_u64,
    encode_u8,
)

STATE_ACCOUNT_DOMAIN = b"le-maillon:state-account:v1\x00"
_ALLOWED_ROLES = frozenset(("citizen", "merchant", "association"))
_ALLOWED_TX_TYPES = frozenset(("mint", "B2C", "B2B", "reconversion"))
_MERKLE_PROOF_DOMAIN = "le-maillon:merkle-proof:v1"
_LIGHT_PROOF_DOMAIN = "le-maillon:light-proof:v1"
_STEP_CODES = {"left": 0, "right": 1, "promoted": 2}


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


class _Reader:
    """Lecteur binaire strict et borné pour les formats canoniques."""

    __slots__ = ("data", "offset")

    def __init__(self, data: bytes) -> None:
        if type(data) is not bytes:
            raise ValueError("données binaires attendues")
        self.data = data
        self.offset = 0

    def remaining(self) -> int:
        return len(self.data) - self.offset

    def take(self, length: int) -> bytes:
        if length < 0 or self.offset + length > len(self.data):
            raise ValueError("lecture binaire hors limites")
        start = self.offset
        self.offset += length
        return self.data[start : self.offset]

    def read_u8(self) -> int:
        return self.take(1)[0]

    def read_u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def read_u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]

    def read_i64(self) -> int:
        return struct.unpack(">q", self.take(8))[0]

    def read_fixed(self, length: int) -> bytes:
        return self.take(length)

    def read_bytes(self) -> bytes:
        return self.take(self.read_u32())

    def read_str(self) -> str:
        try:
            return self.read_bytes().decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("chaîne UTF-8 invalide") from exc

    def require_eof(self) -> None:
        if self.offset != len(self.data):
            raise ValueError("octets trailing refusés")


def _encode_merkle_step(step: MerkleStep) -> bytes:
    if not isinstance(step, MerkleStep):
        raise ValueError("étape Merkle invalide")
    position = step.position
    if position not in _STEP_CODES:
        raise ValueError("direction Merkle invalide")
    encoded = encode_u8(_STEP_CODES[position])
    if position == "promoted":
        if step.sibling is not None:
            raise ValueError("sibling interdit pour promoted")
        return encoded
    return encoded + encode_fixed_bytes(step.sibling, HASH_BYTES)


def encode_merkle_proof(proof: MerkleProof) -> bytes:
    """Encodage canonique d'une preuve Merkle avec codes de direction."""
    if not isinstance(proof, MerkleProof):
        raise ValueError("preuve Merkle attendue")
    if type(proof.steps) is not tuple:
        raise ValueError("steps doit être un tuple")
    steps_payload = tuple(_encode_merkle_step(step) for step in proof.steps)
    return b"".join(
        [
            encode_str(_MERKLE_PROOF_DOMAIN),
            encode_bytes(proof.canonical_leaf),
            encode_u32(proof.index),
            encode_u32(proof.leaf_count),
            encode_fixed_bytes(proof.root, HASH_BYTES),
            encode_array(steps_payload),
        ]
    )


def _read_merkle_proof(reader: _Reader) -> MerkleProof:
    start = reader.offset
    if reader.read_str() != _MERKLE_PROOF_DOMAIN:
        raise ValueError("domaine MerkleProof invalide")
    canonical_leaf = reader.read_bytes()
    index = reader.read_u32()
    leaf_count = reader.read_u32()
    root = reader.read_fixed(HASH_BYTES)
    steps_count = reader.read_u32()
    if steps_count > reader.remaining():
        raise ValueError("nombre d'étapes Merkle invalide")
    steps: list[MerkleStep] = []
    for _ in range(steps_count):
        code = reader.read_u8()
        if code == 0:
            steps.append(MerkleStep("left", reader.read_fixed(HASH_BYTES)))
        elif code == 1:
            steps.append(MerkleStep("right", reader.read_fixed(HASH_BYTES)))
        elif code == 2:
            steps.append(MerkleStep("promoted", None))
        else:
            raise ValueError("code de direction Merkle invalide")
    proof = MerkleProof(
        canonical_leaf=canonical_leaf,
        index=index,
        leaf_count=leaf_count,
        steps=tuple(steps),
        root=root,
    )
    if encode_merkle_proof(proof) != reader.data[start : reader.offset]:
        raise ValueError("encodage MerkleProof non canonique")
    if not verify_merkle_proof(proof):
        raise ValueError("preuve Merkle invalide")
    return proof


def decode_merkle_proof(data: bytes) -> MerkleProof:
    """Décode strictement une preuve Merkle canonique et la vérifie."""
    reader = _Reader(data)
    proof = _read_merkle_proof(reader)
    reader.require_eof()
    if encode_merkle_proof(proof) != data:
        raise ValueError("re-encodage MerkleProof non identique")
    return proof


def _read_header(reader: _Reader) -> BlockHeader:
    start = reader.offset
    version = reader.read_u8()
    height = reader.read_u32()
    timestamp = reader.read_u32()
    previous_hash = reader.read_fixed(HASH_BYTES)
    state_root = reader.read_fixed(HASH_BYTES)
    transactions_root = reader.read_fixed(HASH_BYTES)
    header = BlockHeader(
        version=version,
        height=height,
        timestamp=timestamp,
        previous_hash=previous_hash,
        state_root=state_root,
        transactions_root=transactions_root,
    )
    if header.canonical_payload() != reader.data[start : reader.offset]:
        raise ValueError("BlockHeader non canonique")
    return header


def _encode_transaction(tx: Transaction) -> bytes:
    return b"".join(
        [
            encode_str(tx.tx_id),
            encode_fixed_bytes(tx.signature, SIGNATURE_BYTES),
            tx.canonical_payload(),
        ]
    )


def _read_transaction(reader: _Reader) -> Transaction:
    start = reader.offset
    tx_id = reader.read_str()
    signature = reader.read_fixed(SIGNATURE_BYTES)
    payload_start = reader.offset
    tx_type = reader.read_str()
    sender = reader.read_str()
    recipient = reader.read_str()
    amount = reader.read_i64()
    memo = reader.read_str()
    created_at_ms = reader.read_i64()
    lock_duration_ms = reader.read_i64()
    nonce = reader.read_u64()
    public_key = reader.read_fixed(PUBLIC_KEY_BYTES)
    fee_amount = reader.read_i64()
    net_amount = reader.read_i64()
    if tx_type not in _ALLOWED_TX_TYPES:
        raise ValueError("type de transaction invalide")
    transaction = Transaction(
        tx_id=tx_id,
        type=tx_type,
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=memo,
        created_at_ms=created_at_ms,
        lock_duration_ms=lock_duration_ms,
        nonce=nonce,
        public_key=public_key,
        signature=signature,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )
    if transaction.canonical_payload() != reader.data[payload_start : reader.offset]:
        raise ValueError("payload de transaction non canonique")
    if _encode_transaction(transaction) != reader.data[start : reader.offset]:
        raise ValueError("transaction non canonique")
    return transaction


def encode_account_leaf(account: Account) -> bytes:
    """Feuille canonique d'un compte dans l'arbre d'état."""
    if not isinstance(account, Account):
        raise ValueError("compte attendu")
    return STATE_ACCOUNT_DOMAIN + account.canonical_payload()


def decode_account_leaf(leaf: bytes) -> Account:
    """Parse strictement une feuille de compte d'état et exige son re-encodage."""
    if type(leaf) is not bytes or not leaf.startswith(STATE_ACCOUNT_DOMAIN):
        raise ValueError("domaine de compte d'état invalide")
    reader = _Reader(leaf[len(STATE_ACCOUNT_DOMAIN) :])
    account_id = reader.read_str()
    role = reader.read_str()
    if role not in _ALLOWED_ROLES:
        raise ValueError("rôle de compte invalide")
    tranches_count = reader.read_u32()
    if tranches_count > reader.remaining():
        raise ValueError("nombre de tranches invalide")
    tranches: list[LockTranche] = []
    for _ in range(tranches_count):
        tranche_id = reader.read_str()
        amount = reader.read_i64()
        minted_at_ms = reader.read_i64()
        unlock_at_ms = reader.read_i64()
        origin_tx_id = reader.read_str()
        tranches.append(
            LockTranche(
                tranche_id=tranche_id,
                amount=amount,
                minted_at_ms=minted_at_ms,
                unlock_at_ms=unlock_at_ms,
                origin_tx_id=origin_tx_id,
            )
        )
    reader.require_eof()
    account = Account(
        account_id=account_id,
        role=role,
        tranches=tuple(tranches),
    )
    if encode_account_leaf(account) != leaf:
        raise ValueError("feuille de compte non canonique")
    return account


def encode_light_proof(proof: LightProof) -> bytes:
    """Encodage canonique complet d'une LightProof."""
    if not isinstance(proof, LightProof):
        raise ValueError("LightProof attendue")
    return b"".join(
        [
            encode_str(_LIGHT_PROOF_DOMAIN),
            proof.header.canonical_payload(),
            _encode_transaction(proof.target_tx),
            encode_merkle_proof(proof.tx_merkle_proof),
            encode_merkle_proof(proof.state_merkle_proof),
        ]
    )


def decode_light_proof(data: bytes) -> LightProof:
    """Décode strictement une LightProof canonique sans octet trailing."""
    reader = _Reader(data)
    if reader.read_str() != _LIGHT_PROOF_DOMAIN:
        raise ValueError("domaine LightProof invalide")
    header = _read_header(reader)
    target_tx = _read_transaction(reader)
    tx_merkle_proof = _read_merkle_proof(reader)
    state_merkle_proof = _read_merkle_proof(reader)
    reader.require_eof()
    proof = LightProof(
        header=header,
        target_tx=target_tx,
        tx_merkle_proof=tx_merkle_proof,
        state_merkle_proof=state_merkle_proof,
    )
    if encode_light_proof(proof) != data:
        raise ValueError("re-encodage LightProof non identique")
    return proof
