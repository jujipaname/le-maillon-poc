"""Montants exacts en unités de base (six décimales)."""

from __future__ import annotations

import math
from decimal import Decimal, InvalidOperation

BASE_UNITS_PER_MDS = 1_000_000
INT64_MAX = 9_223_372_036_854_775_807

_DECIMAL_PLACES = 6


def _require_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} doit être un entier")
    return value


def decimal_to_base_units(
    value: str | int | float | Decimal,
    *,
    allow_zero: bool = False,
) -> int:
    """Convertit un montant en MDS vers des unités de base entières."""
    if isinstance(value, bool):
        raise ValueError("valeur booléenne refusée")

    if isinstance(value, str):
        if not value or value != value.strip():
            raise ValueError("chaîne de montant vide ou entourée d'espaces")
        try:
            decimal_value = Decimal(value)
        except InvalidOperation as exc:
            raise ValueError("montant invalide") from exc
    elif isinstance(value, Decimal):
        decimal_value = value
    elif isinstance(value, int):
        decimal_value = Decimal(value)
    elif isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("montant non fini")
        decimal_value = Decimal(str(value))
    else:
        raise ValueError("type de montant refusé")

    if not decimal_value.is_finite():
        raise ValueError("montant non fini")
    if decimal_value < 0:
        raise ValueError("montant négatif refusé")
    if decimal_value == 0:
        if not allow_zero:
            raise ValueError("montant nul refusé")
        return 0

    sign, digits, exponent = decimal_value.as_tuple()
    digits = list(digits)
    while exponent < 0 and digits and digits[-1] == 0:
        digits.pop()
        exponent += 1
    if exponent < -_DECIMAL_PLACES:
        raise ValueError("plus de six décimales")
    adjusted = exponent + len(digits) - 1
    if adjusted >= 13:
        raise ValueError("dépassement de INT64_MAX")

    scaled = Decimal((sign, tuple(digits), exponent + _DECIMAL_PLACES))
    amount = int(scaled)
    if amount > INT64_MAX:
        raise ValueError("dépassement de INT64_MAX")
    return amount


def format_base_units(amount: int) -> str:
    """Formate un montant en unités de base avec six décimales exactes."""
    amount = _require_int(amount, "amount")
    if amount < 0:
        raise ValueError("montant négatif refusé")
    if amount > INT64_MAX:
        raise ValueError("dépassement de INT64_MAX")
    whole, fraction = divmod(amount, BASE_UNITS_PER_MDS)
    return f"{whole}.{fraction:06d}"


def mul_bps(amount: int, bps: int) -> int:
    """Calcule floor(amount * bps / 10_000) avec contrôle de dépassement."""
    amount = _require_int(amount, "amount")
    bps = _require_int(bps, "bps")
    if amount < 0 or bps < 0:
        raise ValueError("arguments négatifs refusés")
    result = (amount * bps) // 10_000
    if result > INT64_MAX:
        raise ValueError("dépassement de INT64_MAX")
    return result
