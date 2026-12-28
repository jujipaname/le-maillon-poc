"""Tests du backend ML-DSA-65 simulé (fallback déterministe)."""

from __future__ import annotations

import warnings

import blake3
import pytest

from le_maillon.crypto import (
    ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_65_SECRET_KEY_BYTES,
    ML_DSA_65_SIGNATURE_BYTES,
    BackendInfo,
    CryptoBackendError,
    KeyPair,
    create_backend,
)
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend


def _make_backend(seed: int = 0) -> SimulatedMLDSA65Backend:
    with pytest.warns(UserWarning, match="forgeable"):
        return SimulatedMLDSA65Backend(seed)


def test_fallback_warns_forgeable_and_no_post_quantum_security():
    with pytest.warns(UserWarning) as record:
        backend = SimulatedMLDSA65Backend(seed=0)
    message = str(record[0].message)
    assert "forgeable" in message
    assert "no post-quantum security" in message
    assert "visual PoC metrics only" in message
    assert backend.info.mode == "simulated"


def test_fallback_info():
    backend = _make_backend()
    assert backend.info == BackendInfo(
        name="simulated-ml-dsa-65",
        mode="simulated",
        public_key_bytes=ML_DSA_65_PUBLIC_KEY_BYTES,
        secret_key_bytes=ML_DSA_65_SECRET_KEY_BYTES,
        signature_bytes=ML_DSA_65_SIGNATURE_BYTES,
    )
    assert backend.info.public_key_bytes == 1952
    assert backend.info.secret_key_bytes == 4032
    assert backend.info.signature_bytes == 3309


def test_fallback_sizes_and_verify():
    backend = _make_backend()
    keypair = backend.generate_keypair()
    assert isinstance(keypair, KeyPair)
    assert len(keypair.public_key) == 1952
    assert len(keypair.secret_key) == 4032
    signature = backend.sign(keypair, b"hello le maillon")
    assert len(signature) == 3309
    assert backend.verify(keypair.public_key, b"hello le maillon", signature) is True


def test_fallback_fixed_seed_is_deterministic():
    first = _make_backend(seed=42)
    second = _make_backend(seed=42)
    kp1 = first.generate_keypair()
    kp2 = second.generate_keypair()
    assert kp1 == kp2
    sig1 = first.sign(kp1, b"same message")
    sig2 = second.sign(kp2, b"same message")
    assert sig1 == sig2
    assert len(sig1) == 3309


def test_fallback_different_seed_changes_keys_and_signature():
    kp1 = _make_backend(seed=1).generate_keypair()
    kp2 = _make_backend(seed=2).generate_keypair()
    assert kp1.public_key != kp2.public_key
    assert kp1.secret_key != kp2.secret_key
    assert _make_backend(seed=1).sign(kp1, b"m") != _make_backend(seed=2).sign(kp2, b"m")


def test_fallback_different_message_changes_signature():
    backend = _make_backend(seed=7)
    keypair = backend.generate_keypair()
    sig_a = backend.sign(keypair, b"message A")
    sig_b = backend.sign(keypair, b"message B")
    assert sig_a != sig_b
    assert backend.verify(keypair.public_key, b"message A", sig_a) is True
    assert backend.verify(keypair.public_key, b"message B", sig_a) is False


def test_fallback_exact_formula():
    seed = 1234
    backend = _make_backend(seed=seed)
    keypair = backend.generate_keypair()
    random_32 = seed.to_bytes(32, "big")
    secret = blake3.blake3(b"le-maillon:sim-secret:v1" + random_32).digest(length=4032)
    public = blake3.blake3(b"le-maillon:sim-public:v1" + secret).digest(length=1952)
    assert keypair.secret_key == secret
    assert keypair.public_key == public
    message = b"exact formula"
    digest = blake3.blake3(b"le-maillon:sim-sig:v1" + public + message).digest(length=32)
    padding = blake3.blake3(
        b"le-maillon:sim-pad:v1" + public + message + digest
    ).digest(length=3277)
    signature = backend.sign(keypair, message)
    assert signature == digest + padding
    assert len(signature) == 3309


def test_fallback_rejects_altered_message_key_signature():
    backend = _make_backend(seed=5)
    keypair = backend.generate_keypair()
    message = b"integrity"
    signature = backend.sign(keypair, message)

    assert backend.verify(keypair.public_key, b"integritf", signature) is False

    altered_public = bytes([keypair.public_key[0] ^ 0x01]) + keypair.public_key[1:]
    assert backend.verify(altered_public, message, signature) is False

    altered_sig = bytes([signature[0] ^ 0x01]) + signature[1:]
    assert backend.verify(keypair.public_key, message, altered_sig) is False


def test_fallback_rejects_incoherent_keypair():
    backend = _make_backend(seed=9)
    good = backend.generate_keypair()
    other = _make_backend(seed=10).generate_keypair()
    incoherent = KeyPair(public_key=good.public_key, secret_key=other.secret_key)
    with pytest.raises((CryptoBackendError, ValueError)):
        backend.sign(incoherent, b"message")
    # La paire cohérente fonctionne toujours.
    assert len(backend.sign(good, b"message")) == 3309


def test_fallback_verify_wrong_lengths_and_types_return_false():
    backend = _make_backend(seed=3)
    keypair = backend.generate_keypair()
    message = b"strict"
    signature = backend.sign(keypair, message)
    assert backend.verify(keypair.public_key[:-1], message, signature) is False
    assert backend.verify(keypair.public_key, message, signature[:-1]) is False
    assert backend.verify(b"x" * 1952, message, b"y" * 3309) is False
    assert backend.verify(bytearray(keypair.public_key), message, signature) is False
    assert backend.verify(keypair.public_key, bytearray(message), signature) is False
    assert backend.verify(keypair.public_key, message, bytearray(signature)) is False
    assert backend.verify("not-bytes", message, signature) is False


def test_fallback_sign_rejects_invalid_inputs():
    backend = _make_backend(seed=4)
    keypair = backend.generate_keypair()
    with pytest.raises((CryptoBackendError, ValueError, TypeError)):
        backend.sign(keypair, bytearray(b"message"))
    with pytest.raises((CryptoBackendError, ValueError, TypeError)):
        backend.sign("not-a-keypair", b"message")
    with pytest.raises((CryptoBackendError, ValueError, TypeError)):
        backend.sign(keypair, "not-bytes")


@pytest.mark.parametrize("seed", [-1, 2**256, True, "0", 1.5])
def test_fallback_seed_bounds(seed):
    with pytest.raises((ValueError, TypeError)):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            SimulatedMLDSA65Backend(seed=seed)


def test_fallback_seed_max_is_accepted():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        backend = SimulatedMLDSA65Backend(seed=2**256 - 1)
    assert len(backend.generate_keypair().secret_key) == 4032


def test_canonical_roundtrip_keeps_keys_and_lengths():
    backend = _make_backend(seed=6)
    keypair = backend.generate_keypair()
    raw = keypair.to_canonical_bytes()
    assert raw.startswith(b"le-maillon:keypair:v1\x00")
    assert len(raw) == len(b"le-maillon:keypair:v1\x00") + 1952 + 4032
    restored = KeyPair.from_canonical_bytes(raw)
    assert restored == keypair
    assert len(restored.public_key) == 1952
    assert len(restored.secret_key) == 4032
    assert backend.verify(restored.public_key, b"roundtrip", backend.sign(restored, b"roundtrip"))


def test_repr_hides_secret_key():
    backend = _make_backend(seed=8)
    keypair = backend.generate_keypair()
    rendered = repr(keypair)
    assert keypair.secret_key.hex() not in rendered
    assert repr(keypair.secret_key) not in rendered
    assert keypair.public_key.hex() not in rendered
    assert "1952" in rendered
    assert "4032" in rendered


def test_create_backend_simulated_warns_and_returns_fallback():
    with pytest.warns(UserWarning, match="forgeable"):
        backend = create_backend("simulated")
    assert isinstance(backend, SimulatedMLDSA65Backend)
    assert backend.info.mode == "simulated"
    assert backend.info.name == "simulated-ml-dsa-65"
