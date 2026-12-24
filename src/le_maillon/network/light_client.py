"""Client léger sans état : vérifie une preuve Reed–Solomon et Merkle."""

from __future__ import annotations

import hmac
from dataclasses import dataclass
from typing import Iterable

from le_maillon.crypto.hashing import HASH_BYTES
from le_maillon.crypto.merkle import (
    merkle_proof,
    merkle_root,
    verify_merkle_proof,
)
from le_maillon.crypto.reed_solomon import (
    FraudDetectedError,
    InsufficientFragmentsError,
    decode_proof,
)
from le_maillon.domain.models import (
    Block,
    ProofFragment,
    ProofManifest,
)
from le_maillon.util.ids import (
    compute_block_hash,
    compute_transactions_root,
    compute_tx_id,
    decode_account_leaf,
    decode_light_proof,
)


@dataclass(frozen=True)
class LightVerificationResult:
    accepted: bool
    block_hash: bytes | None = None
    tx_id: str | None = None
    state_root: bytes | None = None
    event: str | None = None
    reason: str | None = None


def _same_hash(left: object, right: object) -> bool:
    return (
        type(left) is bytes
        and type(right) is bytes
        and len(left) == HASH_BYTES
        and len(right) == HASH_BYTES
        and hmac.compare_digest(left, right)
    )


def _verify_impl(
    block: Block,
    manifest: ProofManifest,
    fragments: Iterable[ProofFragment],
) -> LightVerificationResult:
    proposal = block.proposal
    if proposal.proof_manifest != manifest:
        raise FraudDetectedError("manifeste du bloc différent")
    if not isinstance(manifest, ProofManifest):
        raise FraudDetectedError("manifeste invalide")
    if type(manifest.fragment_hashes) is not tuple or not all(
        type(fragment_hash) is bytes
        and len(fragment_hash) == HASH_BYTES
        for fragment_hash in manifest.fragment_hashes
    ):
        raise FraudDetectedError("fragment_hashes du manifeste invalides")
    if not _same_hash(
        manifest.merkle_root, merkle_root(manifest.fragment_hashes)
    ):
        raise FraudDetectedError("racine Merkle du manifeste invalide")

    header = proposal.header
    transactions = proposal.transactions
    if not _same_hash(
        compute_transactions_root(transactions),
        header.transactions_root,
    ):
        raise FraudDetectedError("racine des transactions incohérente")
    for transaction in transactions:
        if compute_tx_id(transaction) != transaction.tx_id:
            raise FraudDetectedError("tx_id incohérent")

    block_hash = compute_block_hash(proposal)
    checkpoint = block.checkpoint
    if checkpoint is not None:
        if (
            type(checkpoint.height) is not int
            or checkpoint.height != header.height
        ):
            raise FraudDetectedError("hauteur de checkpoint incohérente")
        if not _same_hash(checkpoint.block_hash, block_hash):
            raise FraudDetectedError("block_hash de checkpoint incohérent")
        if not _same_hash(checkpoint.state_root, header.state_root):
            raise FraudDetectedError("state_root de checkpoint incohérent")

    proof_bytes = decode_proof(fragments, manifest)
    try:
        proof = decode_light_proof(proof_bytes)
    except (TypeError, ValueError) as exc:
        raise FraudDetectedError(
            f"LightProof canonique invalide: {exc}"
        ) from exc

    if proof.header != header:
        raise FraudDetectedError("en-tête de preuve différent du bloc")
    target_tx = proof.target_tx
    target_payload = target_tx.canonical_payload()
    target_matches = [
        index
        for index, transaction in enumerate(transactions)
        if transaction.tx_id == target_tx.tx_id
        and transaction.canonical_payload() == target_payload
    ]
    if not target_matches:
        raise FraudDetectedError("transaction cible absente du bloc")

    tx_proof = proof.tx_merkle_proof
    if not verify_merkle_proof(tx_proof):
        raise FraudDetectedError("preuve Merkle de transaction invalide")
    if not _same_hash(tx_proof.root, header.transactions_root):
        raise FraudDetectedError(
            "racine de preuve de transaction incohérente"
        )
    if tx_proof.canonical_leaf != target_payload:
        raise FraudDetectedError(
            "feuille de preuve différente du payload cible"
        )
    if tx_proof.index not in target_matches:
        raise FraudDetectedError(
            "index de preuve incohérent avec la transaction cible"
        )
    if tx_proof.leaf_count != len(transactions):
        raise FraudDetectedError("nombre de feuilles de transaction incohérent")
    expected_tx_proof = merkle_proof(
        tuple(transaction.canonical_payload() for transaction in transactions),
        tx_proof.index,
    )
    if expected_tx_proof != tx_proof:
        raise FraudDetectedError(
            "preuve de transaction différente de la preuve attendue"
        )

    state_proof = proof.state_merkle_proof
    if not verify_merkle_proof(state_proof):
        raise FraudDetectedError("preuve Merkle d'état invalide")
    if not _same_hash(state_proof.root, header.state_root):
        raise FraudDetectedError("racine de preuve d'état incohérente")
    try:
        account = decode_account_leaf(state_proof.canonical_leaf)
    except (TypeError, ValueError) as exc:
        raise FraudDetectedError("compte d'état invalide") from exc
    if account.account_id != target_tx.sender:
        raise FraudDetectedError(
            "compte prouvé différent de l'émetteur cible"
        )

    return LightVerificationResult(
        accepted=True,
        block_hash=block_hash,
        tx_id=target_tx.tx_id,
        state_root=header.state_root,
        event="PAYMENT_ACCEPTED",
        reason=None,
    )


class LightClient:
    """Client léger sans chaîne, archive, fichier ni connexion conservés."""

    @staticmethod
    def verify(
        block: Block,
        manifest: ProofManifest,
        fragments: Iterable[ProofFragment],
    ) -> LightVerificationResult:
        try:
            return _verify_impl(block, manifest, fragments)
        except InsufficientFragmentsError:
            return LightVerificationResult(
                accepted=False,
                event=None,
                reason="INSUFFICIENT_FRAGMENTS",
            )
        except FraudDetectedError as exc:
            return LightVerificationResult(
                accepted=False,
                event="FRAUD_DETECTED",
                reason=str(exc) or exc.code,
            )
        except Exception as exc:
            return LightVerificationResult(
                accepted=False,
                event="FRAUD_DETECTED",
                reason=str(exc) or "validation invalide",
            )
