"""Tests de la sérialisation canonique et des horloges."""

from dataclasses import dataclass

import pytest

from le_maillon.domain.serialization import (
    FORMAT_VERSION,
    canonical_bytes,
    encode_array,
    encode_bytes,
    encode_fixed_bytes,
    encode_i64,
    encode_str,
    encode_u8,
    encode_u32,
    encode_u64,
)
from le_maillon.util.clock import MonotonicClock, SimulatedClock


@dataclass(frozen=True)
class SampleRecord:
    kind: int
    amount: int
    memo: str
    nonce: int

    def canonical_payload(self) -> bytes:
        return b"".join(
            [
                encode_u8(self.kind),
                encode_i64(self.amount),
                encode_str(self.memo),
                encode_u64(self.nonce),
            ]
        )


def test_format_version_is_one_byte():
    assert FORMAT_VERSION == 0x01


def test_canonical_bytes_starts_with_version_byte():
    record = SampleRecord(kind=1, amount=12_500_000, memo="ok", nonce=42)
    data = canonical_bytes(record)
    assert data[0] == 0x01
    assert data == b"\x01" + record.canonical_payload()


def test_canonical_serialization_is_stable():
    record = SampleRecord(kind=2, amount=1_000_000, memo="stable", nonce=7)
    first = canonical_bytes(record)
    second = canonical_bytes(record)
    assert first == second


@pytest.mark.parametrize(
    "modified",
    [
        SampleRecord(kind=3, amount=1_000_000, memo="stable", nonce=7),
        SampleRecord(kind=2, amount=1_000_001, memo="stable", nonce=7),
        SampleRecord(kind=2, amount=1_000_000, memo="stablf", nonce=7),
        SampleRecord(kind=2, amount=1_000_000, memo="stable", nonce=8),
    ],
)
def test_any_field_modification_changes_bytes(modified):
    original = SampleRecord(kind=2, amount=1_000_000, memo="stable", nonce=7)
    assert canonical_bytes(modified) != canonical_bytes(original)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, b"\x00"),
        (1, b"\x01"),
        (255, b"\xff"),
    ],
)
def test_encode_u8(value, expected):
    assert encode_u8(value) == expected


@pytest.mark.parametrize("value", [-1, 256, True, False, 1.0, "1", None])
def test_encode_u8_rejects_invalid(value):
    with pytest.raises(ValueError):
        encode_u8(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, b"\x00\x00\x00\x00"),
        (1, b"\x00\x00\x00\x01"),
        (0x01020304, b"\x01\x02\x03\x04"),
        (2**32 - 1, b"\xff\xff\xff\xff"),
    ],
)
def test_encode_u32(value, expected):
    assert encode_u32(value) == expected


@pytest.mark.parametrize(
    "value", [-1, 2**32, True, False, 1.0, "1", None]
)
def test_encode_u32_rejects_invalid(value):
    with pytest.raises(ValueError):
        encode_u32(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, b"\x00\x00\x00\x00\x00\x00\x00\x00"),
        (1, b"\x00\x00\x00\x00\x00\x00\x00\x01"),
        (
            0x0102030405060708,
            b"\x01\x02\x03\x04\x05\x06\x07\x08",
        ),
        (2**64 - 1, b"\xff" * 8),
    ],
)
def test_encode_u64(value, expected):
    assert encode_u64(value) == expected


@pytest.mark.parametrize(
    "value", [-1, 2**64, True, False, 1.0, "1", None]
)
def test_encode_u64_rejects_invalid(value):
    with pytest.raises(ValueError):
        encode_u64(value)


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, b"\x00" * 8),
        (1, b"\x00\x00\x00\x00\x00\x00\x00\x01"),
        (-1, b"\xff" * 8),
        (-(2**63), b"\x80\x00\x00\x00\x00\x00\x00\x00"),
        (2**63 - 1, b"\x7f" + b"\xff" * 7),
    ],
)
def test_encode_i64(value, expected):
    assert encode_i64(value) == expected


@pytest.mark.parametrize(
    "value",
    [-(2**63) - 1, 2**63, True, False, 1.0, "1", None],
)
def test_encode_i64_rejects_invalid(value):
    with pytest.raises(ValueError):
        encode_i64(value)


def test_encode_bytes_length_prefix():
    assert encode_bytes(b"") == b"\x00\x00\x00\x00"
    assert encode_bytes(b"abc") == b"\x00\x00\x00\x03abc"


@pytest.mark.parametrize("value", ["abc", bytearray(b"abc"), 123, None])
def test_encode_bytes_rejects_non_bytes(value):
    with pytest.raises(ValueError):
        encode_bytes(value)


def test_encode_fixed_bytes_has_no_prefix():
    assert encode_fixed_bytes(b"abc", 3) == b"abc"
    assert encode_fixed_bytes(b"", 0) == b""


@pytest.mark.parametrize(
    ("value", "length"),
    [
        (b"abc", 2),
        (b"abc", 4),
        (b"abc", -1),
        (b"abc", True),
        (b"abc", False),
        (b"abc", 3.0),
        ("abc", 3),
    ],
)
def test_encode_fixed_bytes_rejects_bad_length_or_type(value, length):
    with pytest.raises(ValueError):
        encode_fixed_bytes(value, length)


def test_encode_str_uses_utf8_byte_length():
    assert encode_str("") == b"\x00\x00\x00\x00"
    assert encode_str("abc") == b"\x00\x00\x00\x03abc"
    assert encode_str("é") == b"\x00\x00\x00\x02\xc3\xa9"


@pytest.mark.parametrize("value", [b"abc", 123, None])
def test_encode_str_rejects_non_str(value):
    with pytest.raises(ValueError):
        encode_str(value)


def test_encode_array_empty_and_items():
    assert encode_array([]) == b"\x00\x00\x00\x00"
    assert encode_array([encode_u8(1), encode_u8(2)]) == (
        b"\x00\x00\x00\x02\x01\x02"
    )
    assert encode_array((encode_bytes(b"a"),)) == (
        b"\x00\x00\x00\x01\x00\x00\x00\x01a"
    )


@pytest.mark.parametrize(
    "items",
    [
        [b"ok", "not-bytes"],
        [1],
        "ab",
        [bytearray(b"x")],
    ],
)
def test_encode_array_rejects_invalid_items(items):
    with pytest.raises(ValueError):
        encode_array(items)


def test_simulated_clock_defaults_and_advance():
    clock = SimulatedClock()
    assert clock.now_ms() == 0
    assert clock.advance_ms(1000) == 1000
    assert clock.now_ms() == 1000
    assert clock.advance_ms(250) == 1250
    assert clock.now_ms() == 1250


def test_simulated_clock_start_value():
    clock = SimulatedClock(start_ms=500)
    assert clock.now_ms() == 500
    assert clock.advance_ms(0) == 500


@pytest.mark.parametrize(
    "bad",
    [-1, -100, True, False, 1.0, "1", None],
)
def test_simulated_clock_rejects_invalid_start(bad):
    with pytest.raises(ValueError):
        SimulatedClock(start_ms=bad)


@pytest.mark.parametrize(
    "bad",
    [-1, -100, True, False, 1.0, "1", None],
)
def test_simulated_clock_rejects_invalid_advance(bad):
    clock = SimulatedClock(start_ms=10)
    with pytest.raises(ValueError):
        clock.advance_ms(bad)
    assert clock.now_ms() == 10


def test_monotonic_clock_never_goes_backwards(monkeypatch):
    ticks = iter([100, 100, 120, 120])
    monkeypatch.setattr(
        "le_maillon.util.clock.time.monotonic_ns", lambda: next(ticks)
    )
    clock = MonotonicClock()
    values = [clock.monotonic_ns() for _ in range(4)]
    assert isinstance(values[0], int)
    assert values == sorted(values)
    assert values == [100, 100, 120, 120]


def test_monotonic_clock_does_not_regress_on_clock_anomaly(monkeypatch):
    ticks = iter([100, 50, 120])
    monkeypatch.setattr(
        "le_maillon.util.clock.time.monotonic_ns", lambda: next(ticks)
    )
    clock = MonotonicClock()
    values = [clock.monotonic_ns() for _ in range(3)]
    assert values == [100, 100, 120]
