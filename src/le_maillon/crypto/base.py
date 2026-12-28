"""Contrats communs des backends ML-DSA-65 (tailles exactes, sérialisation)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

ML_DSA_65_PUBLIC_KEY_BYTES = 1952
ML_DSA_65_SECRET_KEY_BYTES = 4032
ML_DSA_65_SIGNATURE_BYTES = 3309

KEYPAIR_CANONICAL_PREFIX = b"le-maillon:keypair:v1\x00"

BackendMode = Literal["real", "simulated"]


class CryptoBackendError(Exception):
    """Erreur d'un backend cryptographique ML-DSA-65."""


class BackendUnavailableError(CryptoBackendError):
    """Backend réel demandé mais indisponible (aucun fallback silencieux)."""


def _require_exact_bytes(value: object, length: int, label: str) -> bytes:
    if type(value) is not bytes:
        raise ValueError(f"{label} doit être de type bytes")
    if len(value) != length:
        raise ValueError(f"{label} doit avoir exactement {length} octets")
    return value


def validate_public_key(value: object) -> bytes:
    return _require_exact_bytes(value, ML_DSA_65_PUBLIC_KEY_BYTES, "public_key")


def validate_secret_key(value: object) -> bytes:
    return _require_exact_bytes(value, ML_DSA_65_SECRET_KEY_BYTES, "secret_key")


def validate_signature(value: object) -> bytes:
    return _require_exact_bytes(value, ML_DSA_65_SIGNATURE_BYTES, "signature")


def validate_message(value: object) -> bytes:
    if type(value) is not bytes:
        raise ValueError("message doit être de type bytes")
    return value


def validate_keypair(value: object) -> KeyPair:
    if not isinstance(value, KeyPair):
        raise ValueError("keypair doit être une instance de KeyPair")
    return value


def is_valid_public_key(value: object) -> bool:
    return type(value) is bytes and len(value) == ML_DSA_65_PUBLIC_KEY_BYTES


def is_valid_signature(value: object) -> bool:
    return type(value) is bytes and len(value) == ML_DSA_65_SIGNATURE_BYTES


@dataclass(frozen=True, repr=False)
class KeyPair:
    public_key: bytes
    secret_key: bytes

    def __post_init__(self) -> None:
        validate_public_key(self.public_key)
        validate_secret_key(self.secret_key)

    def __repr__(self) -> str:
        return (
            "KeyPair("
            f"public_key_bytes={len(self.public_key)}, "
            f"secret_key_bytes={len(self.secret_key)})"
        )

    def to_canonical_bytes(self) -> bytes:
        return KEYPAIR_CANONICAL_PREFIX + self.public_key + self.secret_key

    @classmethod
    def from_canonical_bytes(cls, data: bytes) -> KeyPair:
        if type(data) is not bytes:
            raise ValueError("sérialisation canonique invalide: bytes attendus")
        expected_length = (
            len(KEYPAIR_CANONICAL_PREFIX)
            + ML_DSA_65_PUBLIC_KEY_BYTES
            + ML_DSA_65_SECRET_KEY_BYTES
        )
        if len(data) != expected_length:
            raise ValueError("sérialisation canonique invalide: longueur incorrecte")
        if not data.startswith(KEYPAIR_CANONICAL_PREFIX):
            raise ValueError("sérialisation canonique invalide: préfixe incorrect")
        offset = len(KEYPAIR_CANONICAL_PREFIX)
        public_key = data[offset : offset + ML_DSA_65_PUBLIC_KEY_BYTES]
        secret_key = data[offset + ML_DSA_65_PUBLIC_KEY_BYTES :]
        return cls(public_key=public_key, secret_key=secret_key)


@dataclass(frozen=True)
class BackendInfo:
    name: str
    mode: BackendMode
    public_key_bytes: int = ML_DSA_65_PUBLIC_KEY_BYTES
    secret_key_bytes: int = ML_DSA_65_SECRET_KEY_BYTES
    signature_bytes: int = ML_DSA_65_SIGNATURE_BYTES

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("BackendInfo.name doit être une chaîne non vide")
        if self.mode not in ("real", "simulated"):
            raise ValueError("BackendInfo.mode doit être 'real' ou 'simulated'")
        if self.public_key_bytes != ML_DSA_65_PUBLIC_KEY_BYTES:
            raise ValueError(
                f"BackendInfo.public_key_bytes doit valoir {ML_DSA_65_PUBLIC_KEY_BYTES}"
            )
        if self.secret_key_bytes != ML_DSA_65_SECRET_KEY_BYTES:
            raise ValueError(
                f"BackendInfo.secret_key_bytes doit valoir {ML_DSA_65_SECRET_KEY_BYTES}"
            )
        if self.signature_bytes != ML_DSA_65_SIGNATURE_BYTES:
            raise ValueError(
                f"BackendInfo.signature_bytes doit valoir {ML_DSA_65_SIGNATURE_BYTES}"
            )


class SignatureBackend(Protocol):
    info: BackendInfo

    def generate_keypair(self) -> KeyPair: ...

    def sign(self, keypair: KeyPair, message: bytes) -> bytes: ...

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool: ...
