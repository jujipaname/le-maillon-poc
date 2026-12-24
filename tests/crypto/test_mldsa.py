"""Tests des backends ML-DSA-65 réels (pqcrypto, liboqs optionnel) et factory."""

from __future__ import annotations

import importlib.util
import warnings

import pytest

from le_maillon.crypto import (
    ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_65_SECRET_KEY_BYTES,
    ML_DSA_65_SIGNATURE_BYTES,
    BackendInfo,
    BackendUnavailableError,
    CryptoBackendError,
    KeyPair,
    create_backend,
)
from le_maillon.crypto import mldsa as mldsa_module
from le_maillon.crypto.mldsa import LibOQSMLDSA65Backend, PQCryptoMLDSA65Backend

LIBOQS_AVAILABLE = importlib.util.find_spec("oqs") is not None


def _backend_names():
    params = [pytest.param("pqcrypto", id="pqcrypto")]
    if LIBOQS_AVAILABLE:
        params.append(pytest.param("liboqs", id="liboqs"))
    else:
        params.append(
            pytest.param(
                "liboqs",
                id="liboqs",
                marks=pytest.mark.skip(
                    reason="liboqs-python (oqs) is not installed; real backend skipped"
                ),
            )
        )
    return params


@pytest.fixture(params=_backend_names())
def real_backend(request):
    return create_backend(request.param)


def test_pqcrypto_is_real_and_not_skipped():
    backend = create_backend("pqcrypto")
    assert isinstance(backend, PQCryptoMLDSA65Backend)
    assert backend.info.name == "pqcrypto-ml-dsa-65"
    assert backend.info.mode == "real"


def test_auto_selects_pqcrypto_in_current_environment():
    backend = create_backend("auto")
    assert backend.info.name == "pqcrypto-ml-dsa-65"
    assert backend.info.mode == "real"
    assert isinstance(backend, PQCryptoMLDSA65Backend)


@pytest.mark.usefixtures("real_backend")
def test_common_backend_info_matches_measured_lengths(real_backend):
    info = real_backend.info
    assert isinstance(info, BackendInfo)
    assert info.mode == "real"
    assert info.public_key_bytes == 1952
    assert info.secret_key_bytes == 4032
    assert info.signature_bytes == 3309
    assert info.public_key_bytes == ML_DSA_65_PUBLIC_KEY_BYTES
    assert info.secret_key_bytes == ML_DSA_65_SECRET_KEY_BYTES
    assert info.signature_bytes == ML_DSA_65_SIGNATURE_BYTES


@pytest.mark.usefixtures("real_backend")
def test_common_backend_generate_sign_verify_sizes(real_backend):
    keypair = real_backend.generate_keypair()
    assert isinstance(keypair, KeyPair)
    assert len(keypair.public_key) == 1952 == real_backend.info.public_key_bytes
    assert len(keypair.secret_key) == 4032 == real_backend.info.secret_key_bytes
    signature = real_backend.sign(keypair, b"message de test")
    assert isinstance(signature, bytes)
    assert len(signature) == 3309 == real_backend.info.signature_bytes
    assert real_backend.verify(keypair.public_key, b"message de test", signature) is True


@pytest.mark.usefixtures("real_backend")
def test_common_backend_rejects_altered_message_key_signature(real_backend):
    keypair = real_backend.generate_keypair()
    message = b"message original"
    signature = real_backend.sign(keypair, message)

    assert real_backend.verify(keypair.public_key, b"message originaL", signature) is False

    altered_public = bytes([keypair.public_key[0] ^ 0x01]) + keypair.public_key[1:]
    assert real_backend.verify(altered_public, message, signature) is False

    altered_sig = bytes([signature[0] ^ 0x01]) + signature[1:]
    assert real_backend.verify(keypair.public_key, message, altered_sig) is False


@pytest.mark.usefixtures("real_backend")
def test_common_backend_rejects_wrong_lengths_and_types(real_backend):
    keypair = real_backend.generate_keypair()
    message = b"strict lengths"
    signature = real_backend.sign(keypair, message)

    assert real_backend.verify(keypair.public_key[:-1], message, signature) is False
    assert real_backend.verify(keypair.public_key, message, signature[:-1]) is False
    assert real_backend.verify(b"", message, signature) is False
    assert real_backend.verify(keypair.public_key, message, b"") is False
    assert real_backend.verify(bytearray(keypair.public_key), message, signature) is False
    assert real_backend.verify(keypair.public_key, bytearray(message), signature) is False
    assert real_backend.verify(keypair.public_key, message, bytearray(signature)) is False
    assert real_backend.verify(None, message, signature) is False
    assert real_backend.verify(keypair.public_key, message, None) is False


@pytest.mark.usefixtures("real_backend")
def test_common_backend_sign_rejects_invalid_inputs(real_backend):
    keypair = real_backend.generate_keypair()
    with pytest.raises((CryptoBackendError, ValueError, TypeError)):
        real_backend.sign(keypair, bytearray(b"message"))
    with pytest.raises((CryptoBackendError, ValueError, TypeError)):
        real_backend.sign("not-a-keypair", b"message")
    with pytest.raises((CryptoBackendError, ValueError, TypeError)):
        real_backend.sign(keypair, "not-bytes")


@pytest.mark.usefixtures("real_backend")
def test_common_backend_canonical_roundtrip(real_backend):
    keypair = real_backend.generate_keypair()
    raw = keypair.to_canonical_bytes()
    assert raw.startswith(b"le-maillon:keypair:v1\x00")
    assert len(raw) == len(b"le-maillon:keypair:v1\x00") + 1952 + 4032
    restored = KeyPair.from_canonical_bytes(raw)
    assert restored == keypair
    assert len(restored.public_key) == 1952
    assert len(restored.secret_key) == 4032
    signature = real_backend.sign(restored, b"roundtrip")
    assert real_backend.verify(restored.public_key, b"roundtrip", signature) is True


@pytest.mark.usefixtures("real_backend")
def test_common_backend_repr_hides_secret(real_backend):
    keypair = real_backend.generate_keypair()
    rendered = repr(keypair)
    assert keypair.secret_key.hex() not in rendered
    assert repr(keypair.secret_key) not in rendered
    assert keypair.public_key.hex() not in rendered
    assert "1952" in rendered
    assert "4032" in rendered


def test_pqcrypto_does_not_call_native_on_bad_lengths_and_types(monkeypatch):
    backend = create_backend("pqcrypto")
    keypair = backend.generate_keypair()
    message = b"no native call"
    signature = backend.sign(keypair, message)

    calls = {"verify": 0, "sign": 0}

    def fail_verify(*args, **kwargs):
        calls["verify"] += 1
        raise AssertionError("native verify should not be called")

    def fail_sign(*args, **kwargs):
        calls["sign"] += 1
        raise AssertionError("native sign should not be called")

    monkeypatch.setattr(backend._native, "verify", fail_verify)
    monkeypatch.setattr(backend._native, "sign", fail_sign)

    assert backend.verify(keypair.public_key[:-1], message, signature) is False
    assert backend.verify(keypair.public_key, message, signature[:-1]) is False
    assert backend.verify(bytearray(keypair.public_key), message, signature) is False
    assert backend.verify(keypair.public_key, bytearray(message), signature) is False
    with pytest.raises((CryptoBackendError, ValueError, TypeError)):
        backend.sign(keypair, bytearray(message))
    with pytest.raises((CryptoBackendError, ValueError, TypeError)):
        backend.sign(object(), message)
    assert calls == {"verify": 0, "sign": 0}


def test_pqcrypto_checks_native_output_lengths(monkeypatch):
    backend = create_backend("pqcrypto")

    class FakeNative:
        @staticmethod
        def generate_keypair():
            return b"short", b"short"

        @staticmethod
        def sign(secret_key, message):
            return b"short"

        @staticmethod
        def verify(public_key, message, signature):
            return True

    monkeypatch.setattr(backend, "_native", FakeNative)
    with pytest.raises(CryptoBackendError):
        backend.generate_keypair()

    real = create_backend("pqcrypto").generate_keypair()
    with pytest.raises(CryptoBackendError):
        backend.sign(real, b"message")


def test_pqcrypto_two_signatures_are_not_assumed_equal():
    backend = create_backend("pqcrypto")
    keypair = backend.generate_keypair()
    sig1 = backend.sign(keypair, b"same message")
    sig2 = backend.sign(keypair, b"same message")
    assert backend.verify(keypair.public_key, b"same message", sig1) is True
    assert backend.verify(keypair.public_key, b"same message", sig2) is True
    assert len(sig1) == 3309
    assert len(sig2) == 3309


def test_liboqs_info_when_available_or_absent():
    if not LIBOQS_AVAILABLE:
        pytest.skip("liboqs-python (oqs) is not installed; real backend skipped")
    backend = create_backend("liboqs")
    assert isinstance(backend, LibOQSMLDSA65Backend)
    assert backend.info.name == "liboqs-ml-dsa-65"
    assert backend.info.mode == "real"


def test_liboqs_unavailable_raises_explicit_error_when_missing(monkeypatch):
    def unavailable():
        raise BackendUnavailableError("liboqs-python is not installed")

    monkeypatch.setattr(mldsa_module, "_load_oqs", unavailable)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(BackendUnavailableError):
            create_backend("liboqs")
    assert caught == []


def test_explicit_pqcrypto_unavailable_never_falls_back(monkeypatch):
    def unavailable():
        raise BackendUnavailableError("pqcrypto is not available")

    monkeypatch.setattr(mldsa_module, "_load_pqcrypto", unavailable)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(BackendUnavailableError):
            create_backend("pqcrypto")
    assert caught == []


def test_auto_falls_back_with_warning_when_no_real_backend(monkeypatch):
    def unavailable_liboqs():
        raise BackendUnavailableError("liboqs-python is not installed")

    def unavailable_pqcrypto():
        raise BackendUnavailableError("pqcrypto is not available")

    monkeypatch.setattr(mldsa_module, "_load_oqs", unavailable_liboqs)
    monkeypatch.setattr(mldsa_module, "_load_pqcrypto", unavailable_pqcrypto)
    with pytest.warns(UserWarning, match="forgeable"):
        backend = create_backend("auto")
    assert backend.info.mode == "simulated"
    assert backend.info.name == "simulated-ml-dsa-65"


def test_auto_skips_failed_real_initialization_to_next_real(monkeypatch):
    def unavailable_liboqs():
        raise BackendUnavailableError("liboqs-python is not installed")

    monkeypatch.setattr(mldsa_module, "_load_oqs", unavailable_liboqs)
    backend = create_backend("auto")
    assert backend.info.name == "pqcrypto-ml-dsa-65"
    assert backend.info.mode == "real"


def test_create_backend_rejects_unknown_mode():
    with pytest.raises(ValueError):
        create_backend("unknown")


def test_keypair_and_canonical_validation():
    with pytest.raises((ValueError, TypeError)):
        KeyPair(public_key=b"short", secret_key=b"x" * 4032)
    with pytest.raises((ValueError, TypeError)):
        KeyPair(public_key=b"x" * 1952, secret_key=b"short")
    with pytest.raises((ValueError, TypeError)):
        KeyPair(public_key=bytearray(1952), secret_key=b"x" * 4032)
    with pytest.raises((ValueError, TypeError)):
        KeyPair(public_key="x" * 1952, secret_key=b"x" * 4032)

    prefix = b"le-maillon:keypair:v1\x00"
    valid = prefix + b"a" * 1952 + b"b" * 4032
    restored = KeyPair.from_canonical_bytes(valid)
    assert len(restored.public_key) == 1952
    assert len(restored.secret_key) == 4032

    with pytest.raises((ValueError, TypeError)):
        KeyPair.from_canonical_bytes(b"bad" + valid[len(b"bad"):])
    with pytest.raises((ValueError, TypeError)):
        KeyPair.from_canonical_bytes(valid[:-1])
    with pytest.raises((ValueError, TypeError)):
        KeyPair.from_canonical_bytes(valid + b"x")
    with pytest.raises((ValueError, TypeError)):
        KeyPair.from_canonical_bytes(bytearray(valid))
    with pytest.raises((ValueError, TypeError)):
        KeyPair.from_canonical_bytes("not-bytes")


def test_backend_info_validation():
    assert BackendInfo(name="x", mode="real").public_key_bytes == 1952
    with pytest.raises(ValueError):
        BackendInfo(name="x", mode="invalid")
    with pytest.raises(ValueError):
        BackendInfo(name="x", mode="real", public_key_bytes=1)
    with pytest.raises(ValueError):
        BackendInfo(name="x", mode="real", secret_key_bytes=1)
    with pytest.raises(ValueError):
        BackendInfo(name="x", mode="real", signature_bytes=1)
