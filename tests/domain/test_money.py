"""Tests des montants exacts en unités de base."""

from decimal import Decimal

import pytest

from le_maillon.domain.money import (
    BASE_UNITS_PER_MDS,
    INT64_MAX,
    decimal_to_base_units,
    format_base_units,
    mul_bps,
)


def test_constants():
    assert BASE_UNITS_PER_MDS == 1_000_000
    assert INT64_MAX == 9_223_372_036_854_775_807


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("12.50", 12_500_000),
        (12.5, 12_500_000),
        (Decimal("12.50"), 12_500_000),
        ("0.000001", 1),
        (0.000001, 1),
        (Decimal("0.000001"), 1),
        ("1e-6", 1),
        ("20000", 20_000_000_000),
        (20000, 20_000_000_000),
        (20000.0, 20_000_000_000),
        (Decimal("20000"), 20_000_000_000),
        ("1.25e1", 12_500_000),
        (1, 1_000_000),
        ("1.0000000", 1_000_000),
        ("9223372036854.775807", INT64_MAX),
    ],
)
def test_decimal_to_base_units_vectors(value, expected):
    assert decimal_to_base_units(value) == expected


@pytest.mark.parametrize("value", [True, False])
def test_decimal_to_base_units_rejects_booleans(value):
    with pytest.raises(ValueError):
        decimal_to_base_units(value)


@pytest.mark.parametrize(
    "value",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
        Decimal("NaN"),
        Decimal("Infinity"),
        Decimal("-Infinity"),
        "NaN",
        "Infinity",
        "-Infinity",
    ],
)
def test_decimal_to_base_units_rejects_non_finite(value):
    with pytest.raises(ValueError):
        decimal_to_base_units(value)


@pytest.mark.parametrize(
    "value",
    [
        "",
        " ",
        " 1",
        "1 ",
        "\t1",
        "1\n",
        "0.0000001",
        "1e-7",
        0.0000001,
        "0.1234567",
        Decimal("0.0000001"),
    ],
)
def test_decimal_to_base_units_rejects_bad_strings_and_precision(value):
    with pytest.raises(ValueError):
        decimal_to_base_units(value)


@pytest.mark.parametrize(
    "value",
    [
        "0",
        "0.0",
        0,
        0.0,
        Decimal("0"),
        "0.0000000",
    ],
)
def test_decimal_to_base_units_rejects_zero_by_default(value):
    with pytest.raises(ValueError):
        decimal_to_base_units(value)


@pytest.mark.parametrize(
    "value",
    ["0", "0.0", 0, 0.0, Decimal("0"), "0.0000000"],
)
def test_decimal_to_base_units_allows_zero_when_requested(value):
    assert decimal_to_base_units(value, allow_zero=True) == 0


@pytest.mark.parametrize(
    "value",
    [
        "-1",
        "-0.000001",
        -1,
        -0.000001,
        Decimal("-0.000001"),
        "-1e-6",
    ],
)
@pytest.mark.parametrize("allow_zero", [False, True])
def test_decimal_to_base_units_rejects_negative(value, allow_zero):
    with pytest.raises(ValueError):
        decimal_to_base_units(value, allow_zero=allow_zero)


@pytest.mark.parametrize(
    "value",
    [
        "9223372036854.775808",
        Decimal("9223372036854.775808"),
        "10000000000000",
        "100000000000000000000",
        10**30,
        10.0**30,
        "1e30",
    ],
)
def test_decimal_to_base_units_rejects_int64_overflow(value):
    with pytest.raises(ValueError):
        decimal_to_base_units(value)


@pytest.mark.parametrize("value", [None, [], {}, object()])
def test_decimal_to_base_units_rejects_unsupported_types(value):
    with pytest.raises(ValueError):
        decimal_to_base_units(value)


@pytest.mark.parametrize(
    ("amount", "expected"),
    [
        (12_500_000, "12.500000"),
        (1, "0.000001"),
        (20_000_000_000, "20000.000000"),
        (0, "0.000000"),
        (INT64_MAX, "9223372036854.775807"),
    ],
)
def test_format_base_units_vectors(amount, expected):
    assert format_base_units(amount) == expected


@pytest.mark.parametrize(
    "amount",
    [0, 1, 999_999, 1_000_000, 12_500_000, 20_000_000_000, INT64_MAX],
)
def test_format_and_parse_round_trip(amount):
    assert decimal_to_base_units(
        format_base_units(amount), allow_zero=True
    ) == amount


@pytest.mark.parametrize(
    "amount",
    [True, False, -1, INT64_MAX + 1, 1.5, "100", Decimal("100"), None],
)
def test_format_base_units_rejects_invalid(amount):
    with pytest.raises(ValueError):
        format_base_units(amount)


def test_mul_bps_mandatory_vector():
    assert mul_bps(12_500_000, 300) == 375_000


@pytest.mark.parametrize(
    ("amount", "bps", "expected"),
    [
        (0, 0, 0),
        (1, 1, 0),
        (9999, 1, 0),
        (10_000, 1, 1),
        (333, 3333, 110),
        (12_500_000, 300, 375_000),
        (INT64_MAX, 1, INT64_MAX // 10_000),
        (INT64_MAX, 10_000, INT64_MAX),
        (1, 10**10, 10**6),
    ],
)
def test_mul_bps_floor_and_bounds(amount, bps, expected):
    assert mul_bps(amount, bps) == expected


@pytest.mark.parametrize(
    ("amount", "bps"),
    [
        (True, 1),
        (1, True),
        (False, 1),
        (1, False),
        (-1, 1),
        (1, -1),
        (1.5, 1),
        (1, 1.5),
        ("1", 1),
        (1, "1"),
        (Decimal("1"), 1),
        (1, Decimal("1")),
        (INT64_MAX, 10_001),
        (INT64_MAX + 1, 10_000),
    ],
)
def test_mul_bps_rejects_invalid_and_overflow(amount, bps):
    with pytest.raises(ValueError):
        mul_bps(amount, bps)
