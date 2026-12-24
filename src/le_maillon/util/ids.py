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
    Block,
    BlockHeader,
    BlockProposal,
    Checkpoint,
    LedgerState,
    LightProof,
    LockTranche,
    ProofManifest,
    Transaction,
    TreasuryEntry,
    Vote,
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
_ALLOWED_VOTE_ROUNDS = frozenset(("prepare", "commit", "checkpoint"))
_ALLOWED_TREASURY_KINDS = frozenset(("exit_fee", "b2b_bonus"))
_PROOF_MANIFEST_DOMAIN = "le-maillon:proof-manifest:v1"
_VOTE_DOMAIN = "le-maillon:vote:v1"
_CHECKPOINT_DOMAIN = "le-maillon:checkpoint:v1"
_BLOCK_PROPOSAL_DOMAIN = "le-maillon:block-proposal:v1"
_BLOCK_DOMAIN = "le-maillon:block:v1"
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


def encode_proof_manifest(manifest: ProofManifest) -> bytes:
    """Encodage canonique complet d'un ``ProofManifest``."""
    if not isinstance(manifest, ProofManifest):
        raise ValueError("ProofManifest attendu")
    if type(manifest.fragment_hashes) is not tuple:
        raise ValueError("fragment_hashes doit être un tuple")
    return b"".join(
        [
            encode_str(_PROOF_MANIFEST_DOMAIN),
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


def _read_proof_manifest(reader: _Reader) -> ProofManifest:
    start = reader.offset
    if reader.read_str() != _PROOF_MANIFEST_DOMAIN:
        raise ValueError("domaine ProofManifest invalide")
    original_proof_hash = reader.read_fixed(HASH_BYTES)
    original_length = reader.read_u32()
    k = reader.read_u32()
    m = reader.read_u32()
    chunk_size = reader.read_u32()
    fragments_count = reader.read_u32()
    if fragments_count > reader.remaining() // HASH_BYTES:
        raise ValueError("nombre de fragments invalide")
    fragment_hashes = tuple(
        reader.read_fixed(HASH_BYTES) for _ in range(fragments_count)
    )
    merkle_root = reader.read_fixed(HASH_BYTES)
    manifest = ProofManifest(
        original_proof_hash=original_proof_hash,
        original_length=original_length,
        k=k,
        m=m,
        chunk_size=chunk_size,
        fragment_hashes=fragment_hashes,
        merkle_root=merkle_root,
    )
    if encode_proof_manifest(manifest) != reader.data[start : reader.offset]:
        raise ValueError("ProofManifest non canonique")
    return manifest


def decode_proof_manifest(data: bytes) -> ProofManifest:
    """Décode strictement un ``ProofManifest`` canonique."""
    reader = _Reader(data)
    manifest = _read_proof_manifest(reader)
    reader.require_eof()
    if encode_proof_manifest(manifest) != data:
        raise ValueError("re-encodage ProofManifest non identique")
    return manifest


def _manifest_payload(manifest: ProofManifest) -> bytes:
    return encode_proof_manifest(manifest)


def encode_vote(vote: Vote) -> bytes:
    """Encodage canonique complet d'un vote signé."""
    if not isinstance(vote, Vote):
        raise ValueError("Vote attendu")
    if vote.round not in _ALLOWED_VOTE_ROUNDS:
        raise ValueError("tour de vote invalide")
    return b"".join(
        [
            encode_str(_VOTE_DOMAIN),
            encode_u32(vote.height),
            encode_str(vote.round),
            encode_fixed_bytes(vote.target_hash, HASH_BYTES),
            encode_str(vote.voter_id),
            encode_fixed_bytes(vote.public_key, PUBLIC_KEY_BYTES),
            encode_fixed_bytes(vote.signature, SIGNATURE_BYTES),
        ]
    )


def _read_vote(reader: _Reader) -> Vote:
    start = reader.offset
    if reader.read_str() != _VOTE_DOMAIN:
        raise ValueError("domaine Vote invalide")
    height = reader.read_u32()
    round_name = reader.read_str()
    if round_name not in _ALLOWED_VOTE_ROUNDS:
        raise ValueError("tour de vote invalide")
    target_hash = reader.read_fixed(HASH_BYTES)
    voter_id = reader.read_str()
    public_key = reader.read_fixed(PUBLIC_KEY_BYTES)
    signature = reader.read_fixed(SIGNATURE_BYTES)
    vote = Vote(
        height=height,
        round=round_name,
        target_hash=target_hash,
        voter_id=voter_id,
        public_key=public_key,
        signature=signature,
    )
    if encode_vote(vote) != reader.data[start : reader.offset]:
        raise ValueError("Vote non canonique")
    return vote


def decode_vote(data: bytes) -> Vote:
    """Décode strictement un vote canonique."""
    reader = _Reader(data)
    vote = _read_vote(reader)
    reader.require_eof()
    if encode_vote(vote) != data:
        raise ValueError("re-encodage Vote non identique")
    return vote


def encode_checkpoint(checkpoint: Checkpoint) -> bytes:
    """Encodage canonique complet d'un checkpoint et de ses votes ordonnés."""
    if not isinstance(checkpoint, Checkpoint):
        raise ValueError("Checkpoint attendu")
    if type(checkpoint.votes) is not tuple:
        raise ValueError("votes doit être un tuple")
    return b"".join(
        [
            encode_str(_CHECKPOINT_DOMAIN),
            encode_u32(checkpoint.height),
            encode_fixed_bytes(checkpoint.block_hash, HASH_BYTES),
            encode_fixed_bytes(checkpoint.state_root, HASH_BYTES),
            encode_array([encode_vote(vote) for vote in checkpoint.votes]),
        ]
    )


def _read_checkpoint(reader: _Reader) -> Checkpoint:
    start = reader.offset
    if reader.read_str() != _CHECKPOINT_DOMAIN:
        raise ValueError("domaine Checkpoint invalide")
    height = reader.read_u32()
    block_hash = reader.read_fixed(HASH_BYTES)
    state_root = reader.read_fixed(HASH_BYTES)
    votes_count = reader.read_u32()
    if votes_count > reader.remaining():
        raise ValueError("nombre de votes de checkpoint invalide")
    votes = tuple(_read_vote(reader) for _ in range(votes_count))
    checkpoint = Checkpoint(
        height=height,
        block_hash=block_hash,
        state_root=state_root,
        votes=votes,
    )
    if encode_checkpoint(checkpoint) != reader.data[start : reader.offset]:
        raise ValueError("Checkpoint non canonique")
    return checkpoint


def decode_checkpoint(data: bytes) -> Checkpoint:
    """Décode strictement un checkpoint canonique."""
    reader = _Reader(data)
    checkpoint = _read_checkpoint(reader)
    reader.require_eof()
    if encode_checkpoint(checkpoint) != data:
        raise ValueError("re-encodage Checkpoint non identique")
    return checkpoint


def _read_transaction_canonical(reader: _Reader) -> Transaction:
    """Lit le payload canonique d'une transaction de proposition.

    Le payload de proposition ne contient ni ``tx_id`` ni ``signature``
    (contrat Task 7/8). Le décodeur place donc un identifiant dérivé et une
    signature nulle de longueur 3309 ; ``encode_block`` transporte les
    enveloppes complètes pour restituer les valeurs d'origine.
    """
    start = reader.offset
    tx_type = reader.read_str()
    if tx_type not in _ALLOWED_TX_TYPES:
        raise ValueError("type de transaction invalide")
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
    placeholder = Transaction(
        tx_id="",
        type=tx_type,
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=memo,
        created_at_ms=created_at_ms,
        lock_duration_ms=lock_duration_ms,
        nonce=nonce,
        public_key=public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )
    if placeholder.canonical_payload() != reader.data[start : reader.offset]:
        raise ValueError("payload de transaction non canonique")
    return Transaction(
        tx_id=blake3_digest(placeholder.canonical_payload()).hex(),
        type=tx_type,
        sender=sender,
        recipient=recipient,
        amount=amount,
        memo=memo,
        created_at_ms=created_at_ms,
        lock_duration_ms=lock_duration_ms,
        nonce=nonce,
        public_key=public_key,
        signature=b"\x00" * SIGNATURE_BYTES,
        fee_amount=fee_amount,
        net_amount=net_amount,
    )


def encode_block_proposal(proposal: BlockProposal) -> bytes:
    """Encodage canonique complet d'une proposition de bloc."""
    if not isinstance(proposal, BlockProposal):
        raise ValueError("BlockProposal attendue")
    if type(proposal.transactions) is not tuple:
        raise ValueError("transactions doit être un tuple")
    if type(proposal.treasury_entries) is not tuple:
        raise ValueError("treasury_entries doit être un tuple")
    if not isinstance(proposal.header, BlockHeader):
        raise ValueError("BlockHeader attendu")
    if not all(
        isinstance(transaction, Transaction)
        for transaction in proposal.transactions
    ):
        raise ValueError("Transaction attendue")
    if not all(
        isinstance(entry, TreasuryEntry)
        for entry in proposal.treasury_entries
    ):
        raise ValueError("TreasuryEntry attendue")
    if proposal.proof_manifest is not None and not isinstance(
        proposal.proof_manifest, ProofManifest
    ):
        raise ValueError("ProofManifest attendu")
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
        encode_str(_BLOCK_PROPOSAL_DOMAIN),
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
        parts.append(encode_proof_manifest(proposal.proof_manifest))
    return b"".join(parts)


def _block_proposal_payload(proposal: BlockProposal) -> bytes:
    return encode_block_proposal(proposal)


def _read_block_proposal(reader: _Reader) -> BlockProposal:
    start = reader.offset
    if reader.read_str() != _BLOCK_PROPOSAL_DOMAIN:
        raise ValueError("domaine BlockProposal invalide")
    header = _read_header(reader)
    transactions_count = reader.read_u32()
    if transactions_count > reader.remaining():
        raise ValueError("nombre de transactions invalide")
    transactions = tuple(
        _read_transaction_canonical(reader)
        for _ in range(transactions_count)
    )
    entries_count = reader.read_u32()
    if entries_count > reader.remaining():
        raise ValueError("nombre d'entrées de trésorerie invalide")
    entries: list[TreasuryEntry] = []
    for _ in range(entries_count):
        entry_start = reader.offset
        entry_id = reader.read_str()
        block_height = reader.read_u32()
        month_index = reader.read_u32()
        kind = reader.read_str()
        if kind not in _ALLOWED_TREASURY_KINDS:
            raise ValueError("type d'entrée de trésorerie invalide")
        amount = reader.read_i64()
        related_tx_id = reader.read_str()
        created_at_ms = reader.read_i64()
        entry = TreasuryEntry(
            entry_id=entry_id,
            block_height=block_height,
            month_index=month_index,
            kind=kind,
            amount=amount,
            related_tx_id=related_tx_id,
            created_at_ms=created_at_ms,
        )
        if entry.canonical_payload() != reader.data[entry_start : reader.offset]:
            raise ValueError("TreasuryEntry non canonique")
        entries.append(entry)
    has_manifest = reader.read_u8()
    if has_manifest == 0:
        proof_manifest = None
    elif has_manifest == 1:
        proof_manifest = _read_proof_manifest(reader)
    else:
        raise ValueError("drapeau de manifeste invalide")
    proposal = BlockProposal(
        header=header,
        transactions=transactions,
        treasury_entries=tuple(entries),
        proof_manifest=proof_manifest,
    )
    if encode_block_proposal(proposal) != reader.data[start : reader.offset]:
        raise ValueError("BlockProposal non canonique")
    return proposal


def decode_block_proposal(data: bytes) -> BlockProposal:
    """Décode strictement une proposition de bloc canonique."""
    reader = _Reader(data)
    proposal = _read_block_proposal(reader)
    reader.require_eof()
    if encode_block_proposal(proposal) != data:
        raise ValueError("re-encodage BlockProposal non identique")
    return proposal


def encode_block(block: Block) -> bytes:
    """Encodage canonique complet d'un bloc, votes et checkpoint inclus."""
    if not isinstance(block, Block):
        raise ValueError("Block attendu")
    if type(block.prepare_votes) is not tuple:
        raise ValueError("prepare_votes doit être un tuple")
    if type(block.commit_votes) is not tuple:
        raise ValueError("commit_votes doit être un tuple")
    parts = [
        encode_str(_BLOCK_DOMAIN),
        encode_block_proposal(block.proposal),
        encode_array([encode_vote(vote) for vote in block.prepare_votes]),
        encode_array([encode_vote(vote) for vote in block.commit_votes]),
    ]
    if block.checkpoint is None:
        parts.append(encode_u8(0))
    else:
        parts.append(encode_u8(1))
        parts.append(encode_checkpoint(block.checkpoint))
    if block.proposal.transactions:
        parts.append(
            encode_array(
                [
                    _encode_transaction(transaction)
                    for transaction in block.proposal.transactions
                ]
            )
        )
    return b"".join(parts)


def _read_block(reader: _Reader) -> Block:
    start = reader.offset
    if reader.read_str() != _BLOCK_DOMAIN:
        raise ValueError("domaine Block invalide")
    proposal = _read_block_proposal(reader)
    prepare_count = reader.read_u32()
    if prepare_count > reader.remaining():
        raise ValueError("nombre de votes prepare invalide")
    prepare_votes = tuple(_read_vote(reader) for _ in range(prepare_count))
    commit_count = reader.read_u32()
    if commit_count > reader.remaining():
        raise ValueError("nombre de votes commit invalide")
    commit_votes = tuple(_read_vote(reader) for _ in range(commit_count))
    has_checkpoint = reader.read_u8()
    if has_checkpoint == 0:
        checkpoint = None
    elif has_checkpoint == 1:
        checkpoint = _read_checkpoint(reader)
    else:
        raise ValueError("drapeau de checkpoint invalide")
    if proposal.transactions:
        envelopes_count = reader.read_u32()
        if envelopes_count != len(proposal.transactions):
            raise ValueError("nombre d'enveloppes de transaction invalide")
        if envelopes_count > reader.remaining():
            raise ValueError("nombre d'enveloppes de transaction invalide")
        envelopes = []
        for expected in proposal.transactions:
            envelope = _read_transaction(reader)
            if envelope.canonical_payload() != expected.canonical_payload():
                raise ValueError("enveloppe de transaction incohérente")
            envelopes.append(envelope)
        proposal = BlockProposal(
            header=proposal.header,
            transactions=tuple(envelopes),
            treasury_entries=proposal.treasury_entries,
            proof_manifest=proposal.proof_manifest,
        )
    block = Block(
        proposal=proposal,
        prepare_votes=prepare_votes,
        commit_votes=commit_votes,
        checkpoint=checkpoint,
    )
    if encode_block(block) != reader.data[start : reader.offset]:
        raise ValueError("Block non canonique")
    return block


def decode_block(data: bytes) -> Block:
    """Décode strictement un bloc canonique complet."""
    reader = _Reader(data)
    block = _read_block(reader)
    reader.require_eof()
    if encode_block(block) != data:
        raise ValueError("re-encodage Block non identique")
    return block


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
