"""Reed–Solomon systématique GF(256), fragments et manifestes Merkle."""

from __future__ import annotations

import hmac
from typing import Iterable

from reedsolo import RSCodec

from le_maillon.crypto.hashing import HASH_BYTES, blake3_digest
from le_maillon.crypto.merkle import merkle_root
from le_maillon.domain.models import (
    ProofBundle,
    ProofFragment,
    ProofManifest,
)
from le_maillon.domain.serialization import (
    encode_bytes,
    encode_fixed_bytes,
    encode_u32,
)

U32_MAX = 2**32 - 1
FRAGMENT_HASH_DOMAIN = b"le-maillon:fragment:v1\x00"


class ProofError(ValueError):
    """Erreur de preuve Reed–Solomon."""

    code = "PROOF_ERROR"

    def __init__(self, message: str = "") -> None:
        super().__init__(message or self.code)


class FraudDetectedError(ProofError):
    """Manifeste, fragment ou preuve reconstruite incohérent."""

    code = "FRAUD_DETECTED"


class InsufficientFragmentsError(ProofError):
    """Pas assez de fragments valides pour reconstruire la preuve."""

    code = "INSUFFICIENT_FRAGMENTS"


def _require_bytes32(value: object, label: str) -> bytes:
    if type(value) is not bytes or len(value) != HASH_BYTES:
        raise FraudDetectedError(f"{label} invalide")
    return value


def _compute_fragment_hash(
    proof_id: bytes,
    index: int,
    k: int,
    m: int,
    payload: bytes,
) -> bytes:
    return blake3_digest(
        FRAGMENT_HASH_DOMAIN
        + encode_fixed_bytes(proof_id, HASH_BYTES)
        + encode_u32(index)
        + encode_u32(k)
        + encode_u32(m)
        + encode_bytes(payload)
    )


def encode_proof(proof: bytes, k: int, m: int) -> ProofBundle:
    """Découpe ``proof`` en ``k`` chunks systématiques et produit ``m`` fragments."""
    if type(proof) is not bytes or not proof or len(proof) > U32_MAX:
        raise ProofError("proof doit être binaire non vide de longueur u32")
    if type(k) is not int or k < 1:
        raise ProofError("k doit être un entier >= 1")
    if type(m) is not int or m <= k or m > 255:
        raise ProofError("m doit être un entier tel que k < m <= 255")

    original_proof_hash = blake3_digest(proof)
    original_length = len(proof)
    chunk_size = (original_length + k - 1) // k
    padded_length = k * chunk_size
    padded = proof + b"\x00" * (padded_length - original_length)
    chunks = tuple(
        padded[index * chunk_size : (index + 1) * chunk_size]
        for index in range(k)
    )

    codec = RSCodec(m - k)
    fragment_payloads = [bytearray() for _ in range(m)]
    for column in range(chunk_size):
        message = bytes(chunk[column] for chunk in chunks)
        codeword = bytes(codec.encode(message))
        if len(codeword) != m:
            raise ProofError("sortie Reed–Solomon de longueur incorrecte")
        for index in range(m):
            fragment_payloads[index].append(codeword[index])

    fragments: list[ProofFragment] = []
    fragment_hashes: list[bytes] = []
    for index in range(m):
        payload = bytes(fragment_payloads[index])
        if len(payload) != chunk_size:
            raise ProofError("payload de fragment de longueur incorrecte")
        fragment_hash = _compute_fragment_hash(
            original_proof_hash, index, k, m, payload
        )
        fragments.append(
            ProofFragment(
                proof_id=original_proof_hash,
                index=index,
                k=k,
                m=m,
                payload=payload,
                fragment_hash=fragment_hash,
            )
        )
        fragment_hashes.append(fragment_hash)

    hashes_tuple = tuple(fragment_hashes)
    manifest = ProofManifest(
        original_proof_hash=original_proof_hash,
        original_length=original_length,
        k=k,
        m=m,
        chunk_size=chunk_size,
        fragment_hashes=hashes_tuple,
        merkle_root=merkle_root(hashes_tuple),
    )
    return ProofBundle(manifest=manifest, fragments=tuple(fragments))


def _validate_manifest(manifest: object) -> ProofManifest:
    if not isinstance(manifest, ProofManifest):
        raise FraudDetectedError("manifeste invalide")
    _require_bytes32(manifest.original_proof_hash, "original_proof_hash")
    if (
        type(manifest.original_length) is not int
        or not 1 <= manifest.original_length <= U32_MAX
    ):
        raise FraudDetectedError("original_length invalide")
    if type(manifest.k) is not int or type(manifest.m) is not int:
        raise FraudDetectedError("k/m invalides")
    if not 1 <= manifest.k < manifest.m <= 255:
        raise FraudDetectedError("paramètres k/m invalides")
    expected_chunk_size = (
        manifest.original_length + manifest.k - 1
    ) // manifest.k
    if (
        type(manifest.chunk_size) is not int
        or manifest.chunk_size != expected_chunk_size
    ):
        raise FraudDetectedError("chunk_size invalide")
    if (
        type(manifest.fragment_hashes) is not tuple
        or len(manifest.fragment_hashes) != manifest.m
    ):
        raise FraudDetectedError("fragment_hashes invalides")
    for fragment_hash in manifest.fragment_hashes:
        _require_bytes32(fragment_hash, "fragment_hash")
    root = _require_bytes32(manifest.merkle_root, "merkle_root")
    computed_root = merkle_root(manifest.fragment_hashes)
    if not hmac.compare_digest(root, computed_root):
        raise FraudDetectedError("racine Merkle du manifeste invalide")
    return manifest


def _validate_fragments(
    fragments: Iterable[ProofFragment],
    manifest: ProofManifest,
) -> tuple[ProofFragment, ...]:
    try:
        materialized = tuple(fragments)
    except TypeError as exc:
        raise FraudDetectedError("collection de fragments invalide") from exc
    seen: set[int] = set()
    for fragment in materialized:
        if not isinstance(fragment, ProofFragment):
            raise FraudDetectedError("fragment invalide")
        proof_id = _require_bytes32(fragment.proof_id, "proof_id")
        if not hmac.compare_digest(
            proof_id, manifest.original_proof_hash
        ):
            raise FraudDetectedError("proof_id divergent")
        if (
            type(fragment.index) is not int
            or not 0 <= fragment.index < manifest.m
        ):
            raise FraudDetectedError("index de fragment invalide")
        if fragment.index in seen:
            raise FraudDetectedError("index de fragment en double")
        seen.add(fragment.index)
        if type(fragment.k) is not int or fragment.k != manifest.k:
            raise FraudDetectedError("k de fragment divergent")
        if type(fragment.m) is not int or fragment.m != manifest.m:
            raise FraudDetectedError("m de fragment divergent")
        if (
            type(fragment.payload) is not bytes
            or len(fragment.payload) != manifest.chunk_size
        ):
            raise FraudDetectedError("payload de fragment invalide")
        declared_hash = _require_bytes32(
            fragment.fragment_hash, "fragment_hash"
        )
        computed_hash = _compute_fragment_hash(
            manifest.original_proof_hash,
            fragment.index,
            manifest.k,
            manifest.m,
            fragment.payload,
        )
        if not hmac.compare_digest(
            computed_hash, manifest.fragment_hashes[fragment.index]
        ):
            raise FraudDetectedError(
                "fragment_hash ne correspond pas au manifeste"
            )
        if not hmac.compare_digest(computed_hash, declared_hash):
            raise FraudDetectedError("fragment_hash déclaré incohérent")
    return materialized


def decode_proof(
    fragments: Iterable[ProofFragment],
    manifest: ProofManifest,
) -> bytes:
    """Authentifie tous les fragments fournis puis reconstruit la preuve."""
    validated_manifest = _validate_manifest(manifest)
    materialized = _validate_fragments(fragments, validated_manifest)
    if len(materialized) < validated_manifest.k:
        raise InsufficientFragmentsError("fragments valides insuffisants")

    by_index = {fragment.index: fragment for fragment in materialized}
    erase_pos = [
        index
        for index in range(validated_manifest.m)
        if index not in by_index
    ]
    codec = RSCodec(validated_manifest.m - validated_manifest.k)
    chunks = [bytearray() for _ in range(validated_manifest.k)]
    for column in range(validated_manifest.chunk_size):
        codeword = bytearray(validated_manifest.m)
        for index, fragment in by_index.items():
            codeword[index] = fragment.payload[column]
        try:
            decoded_message, _, _ = codec.decode(
                bytes(codeword), erase_pos=list(erase_pos)
            )
        except Exception as exc:
            raise FraudDetectedError(
                "décodage Reed–Solomon impossible"
            ) from exc
        message = bytes(decoded_message)
        if len(message) != validated_manifest.k:
            raise FraudDetectedError("message Reed–Solomon invalide")
        expected_codeword = bytes(codec.encode(message))
        if len(expected_codeword) != validated_manifest.m:
            raise FraudDetectedError("codeword Reed–Solomon invalide")
        for index in by_index:
            if codeword[index] != expected_codeword[index]:
                raise FraudDetectedError(
                    "fragment Reed–Solomon incohérent"
                )
        for index in range(validated_manifest.k):
            chunks[index].append(message[index])

    reconstructed = b"".join(bytes(chunk) for chunk in chunks)
    if len(reconstructed) != (
        validated_manifest.k * validated_manifest.chunk_size
    ):
        raise FraudDetectedError("longueur reconstruite invalide")
    reconstructed = reconstructed[: validated_manifest.original_length]
    if len(reconstructed) != validated_manifest.original_length:
        raise FraudDetectedError("troncature reconstruite invalide")
    digest = blake3_digest(reconstructed)
    if not hmac.compare_digest(
        digest, validated_manifest.original_proof_hash
    ):
        raise FraudDetectedError(
            "empreinte de la preuve reconstruite invalide"
        )
    return reconstructed
