"""Fallback ML-DSA-65 simulé, déterministe et volontairement non sécurisé.

Ce backend est forgeable and provides no post-quantum security; for visual PoC
metrics only. Il ne doit jamais être présenté comme une preuve de sécurité.
"""

from __future__ import annotations

import hmac
import warnings

import blake3

from .base import (
    ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_65_SECRET_KEY_BYTES,
    ML_DSA_65_SIGNATURE_BYTES,
    BackendInfo,
    CryptoBackendError,
    KeyPair,
    is_valid_public_key,
    is_valid_signature,
    validate_keypair,
    validate_message,
    validate_public_key,
)

SIMULATED_BACKEND_WARNING = (
    "Simulated ML-DSA-65 backend is forgeable and provides no post-quantum "
    "security; for visual PoC metrics only."
)

_SECRET_LABEL = b"le-maillon:sim-secret:v1"
_PUBLIC_LABEL = b"le-maillon:sim-public:v1"
_SIG_LABEL = b"le-maillon:sim-sig:v1"
_PAD_LABEL = b"le-maillon:sim-pad:v1"
_DIGEST_BYTES = 32
_PADDING_BYTES = ML_DSA_65_SIGNATURE_BYTES - _DIGEST_BYTES  # 3277


def _xof(data: bytes, length: int) -> bytes:
    return blake3.blake3(data).digest(length=length)


def _derive_secret(random_32: bytes) -> bytes:
    return _xof(_SECRET_LABEL + random_32, ML_DSA_65_SECRET_KEY_BYTES)


def _derive_public(secret_key: bytes) -> bytes:
    return _xof(_PUBLIC_LABEL + secret_key, ML_DSA_65_PUBLIC_KEY_BYTES)


def _derive_signature(public_key: bytes, message: bytes) -> bytes:
    digest = _xof(_SIG_LABEL + public_key + message, _DIGEST_BYTES)
    padding = _xof(
        _PAD_LABEL + public_key + message + digest, _PADDING_BYTES
    )
    return digest + padding


class SimulatedMLDSA65Backend:
    """Backend ML-DSA-65 simulé — forgeable, aucune sécurité post-quantique.

    À utiliser uniquement pour les métriques visuelles du PoC. Les tailles
    imitent ML-DSA-65 mais aucune primitive cryptographique réelle n'est
    employée.
    """

    def __init__(self, seed: int = 0) -> None:
        if isinstance(seed, bool) or not isinstance(seed, int):
            raise ValueError("seed doit être un entier")
        if not 0 <= seed < 2**256:
            raise ValueError("seed doit être dans [0, 2**256)")
        self._seed = seed
        self._random_32 = seed.to_bytes(32, "big")
        self.info = BackendInfo(name="simulated-ml-dsa-65", mode="simulated")
        warnings.warn(SIMULATED_BACKEND_WARNING, UserWarning, stacklevel=2)

    def generate_keypair(self) -> KeyPair:
        secret_key = _derive_secret(self._random_32)
        public_key = _derive_public(secret_key)
        return KeyPair(public_key=public_key, secret_key=secret_key)

    def sign(self, keypair: KeyPair, message: bytes) -> bytes:
        validate_keypair(keypair)
        validate_message(message)
        validate_public_key(keypair.public_key)
        expected_public = _derive_public(keypair.secret_key)
        if not hmac.compare_digest(expected_public, keypair.public_key):
            raise CryptoBackendError("paire de clés incohérente pour le backend simulé")
        signature = _derive_signature(expected_public, message)
        if len(signature) != ML_DSA_65_SIGNATURE_BYTES:
            raise CryptoBackendError("longueur de signature simulée incorrecte")
        return signature

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if not is_valid_public_key(public_key):
            return False
        if type(message) is not bytes:
            return False
        if not is_valid_signature(signature):
            return False
        expected = _derive_signature(public_key, message)
        return hmac.compare_digest(expected, signature)
