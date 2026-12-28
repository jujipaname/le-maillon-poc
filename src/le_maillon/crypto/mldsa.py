"""Adaptateurs ML-DSA-65 réels (pqcrypto, liboqs optionnel) et factory."""

from __future__ import annotations

from .base import (
    ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_65_SECRET_KEY_BYTES,
    ML_DSA_65_SIGNATURE_BYTES,
    BackendInfo,
    BackendUnavailableError,
    CryptoBackendError,
    KeyPair,
    validate_keypair,
    validate_message,
)
from .fallback import SimulatedMLDSA65Backend


def _load_pqcrypto():
    try:
        from pqcrypto.sign import ml_dsa_65
    except Exception as exc:  # noqa: BLE001 - toute panne d'import = indisponible
        raise BackendUnavailableError("pqcrypto ML-DSA-65 indisponible") from exc
    for attr in ("generate_keypair", "sign", "verify"):
        if not callable(getattr(ml_dsa_65, attr, None)):
            raise BackendUnavailableError(
                f"pqcrypto ML-DSA-65: API attendue absente ({attr})"
            )
    return ml_dsa_65


def _load_oqs():
    try:
        import oqs
    except Exception as exc:  # noqa: BLE001 - toute panne d'import = indisponible
        raise BackendUnavailableError("liboqs-python (oqs) indisponible") from exc
    if not callable(getattr(oqs, "Signature", None)):
        raise BackendUnavailableError("liboqs-python: API Signature absente")
    return oqs


def _checked_keypair(public_key: object, secret_key: object) -> KeyPair:
    if (
        type(public_key) is not bytes
        or type(secret_key) is not bytes
        or len(public_key) != ML_DSA_65_PUBLIC_KEY_BYTES
        or len(secret_key) != ML_DSA_65_SECRET_KEY_BYTES
    ):
        raise CryptoBackendError(
            "le backend natif a produit des clés de longueur ou de type incorrects"
        )
    return KeyPair(public_key=public_key, secret_key=secret_key)


def _checked_signature(signature: object) -> bytes:
    if type(signature) is not bytes or len(signature) != ML_DSA_65_SIGNATURE_BYTES:
        raise CryptoBackendError(
            "le backend natif a produit une signature de longueur ou de type incorrects"
        )
    return signature


def _valid_verify_inputs(
    public_key: object, message: object, signature: object
) -> bool:
    return (
        type(public_key) is bytes
        and len(public_key) == ML_DSA_65_PUBLIC_KEY_BYTES
        and type(message) is bytes
        and type(signature) is bytes
        and len(signature) == ML_DSA_65_SIGNATURE_BYTES
    )


class PQCryptoMLDSA65Backend:
    """Backend réel ML-DSA-65 via le paquet pqcrypto."""

    def __init__(self) -> None:
        self._native = _load_pqcrypto()
        self.info = BackendInfo(name="pqcrypto-ml-dsa-65", mode="real")

    def generate_keypair(self) -> KeyPair:
        try:
            result = self._native.generate_keypair()
        except Exception as exc:  # noqa: BLE001
            raise CryptoBackendError("échec natif pqcrypto generate_keypair") from exc
        try:
            public_key, secret_key = result
        except (TypeError, ValueError) as exc:
            raise CryptoBackendError(
                "pqcrypto generate_keypair n'a pas retourné un couple de clés"
            ) from exc
        return _checked_keypair(public_key, secret_key)

    def sign(self, keypair: KeyPair, message: bytes) -> bytes:
        validate_keypair(keypair)
        validate_message(message)
        try:
            signature = self._native.sign(keypair.secret_key, message)
        except Exception as exc:  # noqa: BLE001
            raise CryptoBackendError("échec natif pqcrypto sign") from exc
        return _checked_signature(signature)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if not _valid_verify_inputs(public_key, message, signature):
            return False
        try:
            return bool(self._native.verify(public_key, message, signature))
        except Exception as exc:  # noqa: BLE001
            raise CryptoBackendError("échec natif pqcrypto verify") from exc


class LibOQSMLDSA65Backend:
    """Backend réel ML-DSA-65 via liboqs-python (optionnel)."""

    def __init__(self) -> None:
        self._oqs = _load_oqs()
        try:
            self._oqs.Signature("ML-DSA-65")
        except Exception as exc:  # noqa: BLE001
            raise BackendUnavailableError(
                "liboqs-python: initialisation ML-DSA-65 impossible"
            ) from exc
        self.info = BackendInfo(name="liboqs-ml-dsa-65", mode="real")

    def generate_keypair(self) -> KeyPair:
        try:
            signer = self._oqs.Signature("ML-DSA-65")
            result = signer.generate_keypair()
        except Exception as exc:  # noqa: BLE001
            raise CryptoBackendError("échec natif liboqs generate_keypair") from exc
        try:
            public_key, secret_key = result
        except (TypeError, ValueError) as exc:
            raise CryptoBackendError(
                "liboqs generate_keypair n'a pas retourné un couple de clés"
            ) from exc
        return _checked_keypair(public_key, secret_key)

    def sign(self, keypair: KeyPair, message: bytes) -> bytes:
        validate_keypair(keypair)
        validate_message(message)
        try:
            signer = self._oqs.Signature("ML-DSA-65")
            signature = signer.sign(message, keypair.secret_key)
        except Exception as exc:  # noqa: BLE001
            raise CryptoBackendError("échec natif liboqs sign") from exc
        return _checked_signature(signature)

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> bool:
        if not _valid_verify_inputs(public_key, message, signature):
            return False
        try:
            verifier = self._oqs.Signature("ML-DSA-65")
            return bool(verifier.verify(message, signature, public_key))
        except Exception as exc:  # noqa: BLE001
            raise CryptoBackendError("échec natif liboqs verify") from exc


# Alias de commodité pour les noms de classes alternatifs.
PQcryptoMLDSA65Backend = PQCryptoMLDSA65Backend
LiboqsMLDSA65Backend = LibOQSMLDSA65Backend


def create_backend(mode: str = "auto"):
    """Crée un backend ML-DSA-65 selon ``mode``.

    Ordre ``auto`` : liboqs-python, puis pqcrypto, puis fallback simulé
    (avec avertissement explicite). Les modes explicites ``liboqs`` et
    ``pqcrypto`` lèvent ``BackendUnavailableError`` sans fallback silencieux.
    """
    if mode not in ("auto", "liboqs", "pqcrypto", "simulated"):
        raise ValueError(f"mode de backend inconnu: {mode!r}")

    if mode == "liboqs":
        return LibOQSMLDSA65Backend()
    if mode == "pqcrypto":
        return PQCryptoMLDSA65Backend()
    if mode == "simulated":
        return SimulatedMLDSA65Backend()

    for backend_cls in (LibOQSMLDSA65Backend, PQCryptoMLDSA65Backend):
        try:
            return backend_cls()
        except BackendUnavailableError:
            continue
    return SimulatedMLDSA65Backend()
