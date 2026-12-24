"""Hachage BLAKE3 et séparateurs de domaine du Merkle."""

from __future__ import annotations

import blake3

HASH_BYTES = 32
EMPTY_MERKLE_DOMAIN = b"le-maillon:empty:v1"


def _require_bytes(value: object, label: str) -> bytes:
    if type(value) is not bytes:
        raise ValueError(f"{label} doit être de type bytes")
    return value


def blake3_digest(data: bytes) -> bytes:
    """Retourne le digest BLAKE3 de 32 octets de ``data``."""
    payload = _require_bytes(data, "data")
    return blake3.blake3(payload).digest()


def hash_leaf(canonical_leaf: bytes) -> bytes:
    """Hache une feuille canonique avec le séparateur ``0x00``."""
    leaf = _require_bytes(canonical_leaf, "canonical_leaf")
    return blake3.blake3(b"\x00" + leaf).digest()


def hash_node(left: bytes, right: bytes) -> bytes:
    """Hache un nœud Merkle à partir de deux enfants de 32 octets."""
    left_bytes = _require_bytes(left, "left")
    right_bytes = _require_bytes(right, "right")
    if len(left_bytes) != HASH_BYTES:
        raise ValueError(f"left doit avoir exactement {HASH_BYTES} octets")
    if len(right_bytes) != HASH_BYTES:
        raise ValueError(f"right doit avoir exactement {HASH_BYTES} octets")
    return blake3.blake3(b"\x01" + left_bytes + right_bytes).digest()


def empty_merkle_root() -> bytes:
    """Retourne la racine Merkle convenue pour un arbre vide."""
    return blake3.blake3(EMPTY_MERKLE_DOMAIN).digest()
