"""Sérialisation canonique binaire, version 0x01."""

from __future__ import annotations

import struct
from typing import Protocol, Sequence

FORMAT_VERSION = 0x01

_U8_MAX = 2**8 - 1
_U32_MAX = 2**32 - 1
_U64_MAX = 2**64 - 1
_I64_MIN = -(2**63)
_I64_MAX = 2**63 - 1


class CanonicalSerializable(Protocol):
    def canonical_payload(self) -> bytes: ...


def _require_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} doit être un entier")
    return value


def encode_u8(value: int) -> bytes:
    value = _require_int(value, "u8")
    if not 0 <= value <= _U8_MAX:
        raise ValueError("valeur u8 hors plage")
    return struct.pack(">B", value)


def encode_u32(value: int) -> bytes:
    value = _require_int(value, "u32")
    if not 0 <= value <= _U32_MAX:
        raise ValueError("valeur u32 hors plage")
    return struct.pack(">I", value)


def encode_u64(value: int) -> bytes:
    value = _require_int(value, "u64")
    if not 0 <= value <= _U64_MAX:
        raise ValueError("valeur u64 hors plage")
    return struct.pack(">Q", value)


def encode_i64(value: int) -> bytes:
    value = _require_int(value, "i64")
    if not _I64_MIN <= value <= _I64_MAX:
        raise ValueError("valeur i64 hors plage")
    return struct.pack(">q", value)


def encode_bytes(value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise ValueError("valeur binaire attendue")
    return encode_u32(len(value)) + value


def encode_fixed_bytes(value: bytes, length: int) -> bytes:
    if not isinstance(value, bytes):
        raise ValueError("valeur binaire attendue")
    length = _require_int(length, "length")
    if length < 0:
        raise ValueError("longueur négative refusée")
    if len(value) != length:
        raise ValueError("longueur binaire incorrecte")
    return value


def encode_str(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("chaîne attendue")
    return encode_bytes(value.encode("utf-8"))


def encode_array(items: Sequence[bytes]) -> bytes:
    try:
        entries = tuple(items)
    except TypeError as exc:
        raise ValueError("séquence attendue") from exc
    for item in entries:
        if not isinstance(item, bytes):
            raise ValueError("élément binaire attendu")
    if len(entries) > _U32_MAX:
        raise ValueError("tableau trop long")
    return encode_u32(len(entries)) + b"".join(entries)


def canonical_bytes(obj: CanonicalSerializable) -> bytes:
    payload = obj.canonical_payload()
    if not isinstance(payload, bytes):
        raise ValueError("payload canonique binaire attendu")
    return bytes((FORMAT_VERSION,)) + payload
