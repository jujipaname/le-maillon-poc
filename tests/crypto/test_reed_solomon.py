"""Tests Reed–Solomon GF(256), manifestes et fragments."""

from __future__ import annotations

import dataclasses
from itertools import combinations

import blake3
import pytest

from le_maillon.crypto import reed_solomon as reed_solomon_module
from le_maillon.crypto.hashing import blake3_digest
from le_maillon.crypto.merkle import merkle_root
from le_maillon.crypto.reed_solomon import (
    FraudDetectedError,
    InsufficientFragmentsError,
    ProofError,
    decode_proof,
    encode_proof,
)
from le_maillon.domain.models import ProofBundle, ProofFragment, ProofManifest


def _proof(length: int) -> bytes:
    return bytes(((index * 37 + 11) % 256) for index in range(length))


def _flip(data: bytes, index: int = 0) -> bytes:
    return data[:index] + bytes((data[index] ^ 0xFF,)) + data[index + 1 :]


def _fragment_hash(
    proof_id: bytes,
    index: int,
    k: int,
    m: int,
    payload: bytes,
) -> bytes:
    return blake3.blake3(
        b"le-maillon:fragment:v1\x00"
        + bytes(proof_id)
        + index.to_bytes(4, "big")
        + k.to_bytes(4, "big")
        + m.to_bytes(4, "big")
        + len(payload).to_bytes(4, "big")
        + bytes(payload)
    ).digest()


def _forge_manifest(
    proof: bytes,
    k: int,
    m: int,
    altered_index: int,
    *,
    missing_indices: tuple[int, ...] = (),
) -> tuple[tuple[ProofFragment, ...], ProofManifest]:
    """Encode, altère un fragment puis reconstruit un manifeste cohérent en surface."""
    bundle = encode_proof(proof, k, m)
    manifest = bundle.manifest
    fragments = list(bundle.fragments)
    altered = fragments[altered_index]
    forged_payload = _flip(altered.payload)
    forged_hash = _fragment_hash(
        manifest.original_proof_hash,
        altered_index,
        manifest.k,
        manifest.m,
        forged_payload,
    )
    fragments[altered_index] = dataclasses.replace(
        altered,
        payload=forged_payload,
        fragment_hash=forged_hash,
    )
    forged_hashes = list(manifest.fragment_hashes)
    forged_hashes[altered_index] = forged_hash
    forged_manifest = dataclasses.replace(
        manifest,
        fragment_hashes=tuple(forged_hashes),
        merkle_root=merkle_root(tuple(forged_hashes)),
    )
    supplied = tuple(
        fragment
        for index, fragment in enumerate(fragments)
        if index not in missing_indices
    )
    return supplied, forged_manifest


def test_encode_proof_systematic_chunks_manifest_and_fragment_hashes():
    proof = _proof(10)
    k, m = 3, 4
    bundle = encode_proof(proof, k, m)

    assert isinstance(bundle, ProofBundle)
    assert isinstance(bundle.manifest, ProofManifest)
    manifest = bundle.manifest
    chunk_size = 4  # ceil(10 / 3)
    assert manifest.original_proof_hash == blake3_digest(proof)
    assert manifest.original_length == len(proof)
    assert manifest.k == k
    assert manifest.m == m
    assert manifest.chunk_size == chunk_size
    assert len(bundle.fragments) == m
    assert len(manifest.fragment_hashes) == m

    padded = proof + b"\x00" * (k * chunk_size - len(proof))
    chunks = tuple(
        padded[index * chunk_size : (index + 1) * chunk_size]
        for index in range(k)
    )
    for index, fragment in enumerate(bundle.fragments):
        assert isinstance(fragment, ProofFragment)
        assert fragment.proof_id == manifest.original_proof_hash
        assert fragment.index == index
        assert fragment.k == k
        assert fragment.m == m
        assert len(fragment.payload) == chunk_size
        expected_hash = _fragment_hash(
            manifest.original_proof_hash, index, k, m, fragment.payload
        )
        assert fragment.fragment_hash == expected_hash
        assert manifest.fragment_hashes[index] == expected_hash
    for index in range(k):
        assert bundle.fragments[index].payload == chunks[index]
    assert bundle.fragments[2].payload[2:] == b"\x00\x00"
    assert manifest.merkle_root == merkle_root(manifest.fragment_hashes)


def test_decode_removes_padding_using_original_length():
    proof = _proof(10)
    bundle = encode_proof(proof, 3, 4)
    decoded = decode_proof(bundle.fragments[:3], bundle.manifest)
    assert decoded == proof
    assert len(decoded) == 10
    assert len(decoded) != 3 * bundle.manifest.chunk_size


@pytest.mark.parametrize("length", [1, 31, 32, 33, 1000])
def test_decode_all_three_of_four_combinations(length):
    proof = _proof(length)
    bundle = encode_proof(proof, 3, 4)
    for combo in combinations(range(4), 3):
        fragments = tuple(bundle.fragments[index] for index in combo)
        assert decode_proof(fragments, bundle.manifest) == proof
    assert decode_proof(tuple(reversed(bundle.fragments[:3])), bundle.manifest) == proof


@pytest.mark.parametrize(
    ("k", "m", "length", "combo"),
    [
        (3, 5, 1, (0, 2, 4)),
        (3, 5, 31, (0, 2, 4)),
        (3, 5, 32, (0, 2, 4)),
        (3, 5, 33, (0, 2, 4)),
        (3, 5, 1000, (0, 2, 4)),
        (4, 7, 1, (0, 2, 4, 6)),
        (4, 7, 31, (0, 2, 4, 6)),
        (4, 7, 32, (0, 2, 4, 6)),
        (4, 7, 33, (0, 2, 4, 6)),
        (4, 7, 1000, (0, 2, 4, 6)),
    ],
)
def test_decode_three_of_five_and_four_of_seven_vectors(k, m, length, combo):
    proof = _proof(length)
    bundle = encode_proof(proof, k, m)
    assert len(bundle.fragments) == m
    fragments = tuple(bundle.fragments[index] for index in combo)
    assert decode_proof(fragments, bundle.manifest) == proof


@pytest.mark.parametrize("k,m", [(3, 5), (4, 7)])
def test_decode_all_combinations_for_five_and_seven_nodes(k, m):
    proof = _proof(33)
    bundle = encode_proof(proof, k, m)
    for combo in combinations(range(m), k):
        fragments = tuple(bundle.fragments[index] for index in combo)
        assert decode_proof(fragments, bundle.manifest) == proof


@pytest.mark.parametrize(
    ("proof", "k", "m"),
    [
        (b"", 3, 4),
        (bytearray(b"x"), 3, 4),
        ("abc", 3, 4),
        (None, 3, 4),
        (123, 3, 4),
        (b"x", 0, 4),
        (b"x", -1, 4),
        (b"x", True, 4),
        (b"x", False, 4),
        (b"x", 3, 3),
        (b"x", 3, 2),
        (b"x", 3, 0),
        (b"x", 3, 256),
        (b"x", 3, True),
        (b"x", "3", 4),
        (b"x", 3, "4"),
    ],
)
def test_encode_rejects_invalid_parameters(proof, k, m):
    with pytest.raises(ProofError):
        encode_proof(proof, k, m)


def test_decode_detects_fragment_tampering_before_reed_solomon(monkeypatch):
    bundle = encode_proof(_proof(31), 3, 4)
    fragments = bundle.fragments

    def forbidden_decode(*args, **kwargs):
        raise AssertionError("RSCodec.decode ne doit pas être appelé")

    monkeypatch.setattr(
        reed_solomon_module.RSCodec, "decode", forbidden_decode
    )

    def with_fragment(index, replacement):
        values = list(fragments)
        values[index] = replacement
        return tuple(values)

    tampered_cases = [
        with_fragment(
            0,
            dataclasses.replace(
                fragments[0], payload=_flip(fragments[0].payload)
            ),
        ),
        with_fragment(
            0,
            dataclasses.replace(
                fragments[0], proof_id=_flip(fragments[0].proof_id)
            ),
        ),
        with_fragment(
            0,
            dataclasses.replace(fragments[0], proof_id=b"\x00" * 31),
        ),
        with_fragment(
            0, dataclasses.replace(fragments[0], index=1)
        ),
        with_fragment(
            0, dataclasses.replace(fragments[0], index=4)
        ),
        with_fragment(
            0, dataclasses.replace(fragments[0], k=2)
        ),
        with_fragment(
            0, dataclasses.replace(fragments[0], m=5)
        ),
        with_fragment(
            0,
            dataclasses.replace(
                fragments[0],
                fragment_hash=_flip(fragments[0].fragment_hash),
            ),
        ),
        with_fragment(
            0,
            dataclasses.replace(
                fragments[0], payload=fragments[0].payload[:-1]
            ),
        ),
        with_fragment(
            0,
            dataclasses.replace(
                fragments[0], payload=fragments[0].payload + b"\x00"
            ),
        ),
    ]
    for case in tampered_cases:
        with pytest.raises(FraudDetectedError) as error:
            decode_proof(case, bundle.manifest)
        assert error.value.code == "FRAUD_DETECTED"


def test_decode_rejects_duplicate_fragments_even_when_enough_distinct():
    bundle = encode_proof(_proof(32), 3, 4)
    duplicate_sets = (
        (
            bundle.fragments[0],
            bundle.fragments[0],
            bundle.fragments[1],
            bundle.fragments[2],
        ),
        (
            bundle.fragments[0],
            bundle.fragments[0],
            bundle.fragments[0],
        ),
    )
    for fragments in duplicate_sets:
        with pytest.raises(FraudDetectedError) as error:
            decode_proof(fragments, bundle.manifest)
        assert error.value.code == "FRAUD_DETECTED"


@pytest.mark.parametrize(
    ("k", "m", "count"),
    [(3, 4, 0), (3, 4, 1), (3, 4, 2), (4, 7, 3)],
)
def test_decode_rejects_insufficient_valid_fragments(k, m, count):
    bundle = encode_proof(_proof(33), k, m)
    with pytest.raises(InsufficientFragmentsError) as error:
        decode_proof(bundle.fragments[:count], bundle.manifest)
    assert error.value.code == "INSUFFICIENT_FRAGMENTS"


def test_decode_rejects_invalid_or_altered_manifest():
    bundle = encode_proof(_proof(33), 3, 4)
    manifest = bundle.manifest
    fragments = bundle.fragments
    bad_manifests = [
        None,
        dataclasses.replace(
            manifest,
            original_proof_hash=_flip(manifest.original_proof_hash),
        ),
        dataclasses.replace(manifest, original_length=0),
        dataclasses.replace(manifest, original_length=2**32),
        dataclasses.replace(manifest, chunk_size=manifest.chunk_size + 1),
        dataclasses.replace(manifest, k=0),
        dataclasses.replace(manifest, k=manifest.m),
        dataclasses.replace(manifest, k=True),
        dataclasses.replace(manifest, m=256),
        dataclasses.replace(manifest, m=True),
        dataclasses.replace(
            manifest, fragment_hashes=manifest.fragment_hashes[:-1]
        ),
        dataclasses.replace(
            manifest,
            fragment_hashes=(
                *manifest.fragment_hashes[:-1],
                manifest.fragment_hashes[-1][:-1],
            ),
        ),
        dataclasses.replace(
            manifest, fragment_hashes=list(manifest.fragment_hashes)
        ),
        dataclasses.replace(manifest, merkle_root=_flip(manifest.merkle_root)),
        dataclasses.replace(manifest, merkle_root=manifest.merkle_root[:-1]),
    ]
    for bad_manifest in bad_manifests:
        with pytest.raises(FraudDetectedError) as error:
            decode_proof(fragments, bad_manifest)
        assert error.value.code == "FRAUD_DETECTED"


def test_decode_rejects_forged_manifest_root_and_inconsistent_payloads():
    bundle = encode_proof(_proof(64), 3, 4)
    manifest = bundle.manifest
    fragments = list(bundle.fragments)
    changed_index = 1
    changed_payload = _flip(fragments[changed_index].payload)
    changed_hash = _fragment_hash(
        manifest.original_proof_hash,
        changed_index,
        manifest.k,
        manifest.m,
        changed_payload,
    )
    fragments[changed_index] = dataclasses.replace(
        fragments[changed_index],
        payload=changed_payload,
        fragment_hash=changed_hash,
    )
    new_hashes = list(manifest.fragment_hashes)
    new_hashes[changed_index] = changed_hash
    forged_manifest = dataclasses.replace(
        manifest,
        fragment_hashes=tuple(new_hashes),
        merkle_root=merkle_root(tuple(new_hashes)),
    )
    assert forged_manifest.merkle_root == merkle_root(forged_manifest.fragment_hashes)
    with pytest.raises(FraudDetectedError) as error:
        decode_proof(tuple(fragments), forged_manifest)
    assert error.value.code == "FRAUD_DETECTED"


@pytest.mark.parametrize(
    ("k", "m", "altered_index"),
    [(3, 5, 0), (3, 5, 4), (4, 7, 0)],
)
def test_decode_rejects_forged_manifest_with_all_fragments_correctable(
    k, m, altered_index
):
    proof = _proof(64)
    supplied, forged_manifest = _forge_manifest(proof, k, m, altered_index)
    assert len(supplied) == m
    assert forged_manifest.merkle_root == merkle_root(
        forged_manifest.fragment_hashes
    )
    with pytest.raises(FraudDetectedError) as error:
        decode_proof(supplied, forged_manifest)
    assert error.value.code == "FRAUD_DETECTED"
    assert str(error.value) == "fragment Reed–Solomon incohérent"


def test_decode_rejects_forged_manifest_with_one_erasure_and_correctable_error():
    supplied, forged_manifest = _forge_manifest(
        _proof(64), 4, 7, 0, missing_indices=(6,)
    )
    assert len(supplied) == 6
    with pytest.raises(FraudDetectedError) as error:
        decode_proof(supplied, forged_manifest)
    assert error.value.code == "FRAUD_DETECTED"
    assert str(error.value) == "fragment Reed–Solomon incohérent"


def test_decode_rejects_forged_manifest_beyond_erasure_error_capacity():
    supplied, forged_manifest = _forge_manifest(
        _proof(64), 3, 5, 0, missing_indices=(4,)
    )
    assert len(supplied) == 4
    with pytest.raises(FraudDetectedError) as error:
        decode_proof(supplied, forged_manifest)
    assert error.value.code == "FRAUD_DETECTED"


def test_decode_rejects_non_iterable_fragments():
    bundle = encode_proof(_proof(31), 3, 4)
    for bad in (None, 123, "fragments"):
        with pytest.raises(FraudDetectedError):
            decode_proof(bad, bundle.manifest)
