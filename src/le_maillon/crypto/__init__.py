"""Primitives cryptographiques ML-DSA-65 (backends réels et fallback simulé)."""

from .base import (
    ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_65_SECRET_KEY_BYTES,
    ML_DSA_65_SIGNATURE_BYTES,
    BackendInfo,
    BackendUnavailableError,
    CryptoBackendError,
    KeyPair,
    SignatureBackend,
)
from .fallback import SIMULATED_BACKEND_WARNING, SimulatedMLDSA65Backend
from .mldsa import (
    LibOQSMLDSA65Backend,
    PQCryptoMLDSA65Backend,
    create_backend,
)

__all__ = [
    "ML_DSA_65_PUBLIC_KEY_BYTES",
    "ML_DSA_65_SECRET_KEY_BYTES",
    "ML_DSA_65_SIGNATURE_BYTES",
    "BackendInfo",
    "BackendUnavailableError",
    "CryptoBackendError",
    "KeyPair",
    "SignatureBackend",
    "SIMULATED_BACKEND_WARNING",
    "SimulatedMLDSA65Backend",
    "PQCryptoMLDSA65Backend",
    "LibOQSMLDSA65Backend",
    "create_backend",
]
