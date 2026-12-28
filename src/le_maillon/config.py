"""Configuration validée du PoC Le Maillon."""

from __future__ import annotations

import math
import re
import uuid
from decimal import Decimal, InvalidOperation
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

_UUID4_HEX_RE = re.compile(r"^[0-9a-f]{32}$")

_ECONOMY_BOUNDS: dict[str, tuple[int, int]] = {
    "monthly_injection_eurc": (5000, 100000),
    "exit_fee_pct": (0, 10),
    "monthly_reconversion_quota_pct": (10, 100),
    "lock_duration_days": (0, 90),
    "b2b_bonus_pct": (0, 3),
    "local_density_pct": (10, 80),
    "simulation_months": (6, 36),
}

_NETWORK_BOUNDS: dict[str, tuple[int, int]] = {
    "users": (500, 100000),
    "merchant_rpi": (4, 1000),
    "citizen_rpi": (0, 5000),
    "availability_pct": (50, 99),
    "malicious_pct": (0, 45),
    "sybil_bond_pct": (0, 100),
    "committee_size": (20, 300),
}

_PERCENTAGE_FIELDS = frozenset({"exit_fee_pct", "b2b_bonus_pct"})


def percentage_to_bps(value: Any, field_name: str) -> int:
    """Convertit un pourcentage en points de base exacts, sans arrondi."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} doit être un nombre")
    try:
        scaled = Decimal(str(value)) * 100
    except (InvalidOperation, ValueError) as exc:
        raise ValueError(f"{field_name} doit être un nombre fini") from exc
    if not scaled.is_finite():
        raise ValueError(f"{field_name} doit être fini")
    if scaled != scaled.to_integral_value():
        raise ValueError(
            f"{field_name} : fraction de point de base interdite ; "
            "un nombre entier de points de base est requis"
        )
    return int(scaled)


def validate_run_id(value: Any) -> str:
    """Valide l'identifiant même après une mutation post-construction."""
    if not isinstance(value, str) or not _UUID4_HEX_RE.fullmatch(value):
        raise ValueError(
            "run_id doit être un UUID4 hexadécimal minuscule de 32 caractères"
        )
    parsed = uuid.UUID(hex=value)
    if parsed.version != 4 or parsed.variant != uuid.RFC_4122:
        raise ValueError("run_id doit être un UUID4 valide")
    return value


def _require_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} doit être un entier")
    return value


def _validate_bounded_value(
    value: Any,
    field_name: str,
    minimum: int,
    maximum: int,
    *,
    allow_float: bool,
) -> int | float:
    if isinstance(value, bool):
        raise ValueError(f"{field_name} ne peut pas être un booléen")
    if allow_float:
        if not isinstance(value, (int, float)):
            raise ValueError(f"{field_name} doit être un nombre")
        if isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"{field_name} doit être fini")
    elif not isinstance(value, int):
        raise ValueError(f"{field_name} doit être un entier")
    if not minimum <= value <= maximum:
        raise ValueError(
            f"{field_name} doit être compris entre {minimum} et {maximum}"
        )
    return value


class EconomyConfig(BaseModel):
    """Paramètres économiques du simulateur, bornés comme les curseurs HTML."""

    model_config = ConfigDict(extra="forbid")

    monthly_injection_eurc: int = 20000
    exit_fee_pct: int | float = 3
    monthly_reconversion_quota_pct: int = 100
    lock_duration_days: int = 0
    b2b_bonus_pct: int | float = 0
    local_density_pct: int = 35
    simulation_months: int = 24

    @field_validator(*_ECONOMY_BOUNDS, mode="before")
    @classmethod
    def _validate_economy_bounds(cls, value: Any, info: ValidationInfo) -> int | float:
        field_name = info.field_name
        minimum, maximum = _ECONOMY_BOUNDS[field_name]
        return _validate_bounded_value(
            value,
            field_name,
            minimum,
            maximum,
            allow_float=field_name in _PERCENTAGE_FIELDS,
        )


class NetworkConfig(BaseModel):
    """Paramètres réseau du simulateur, bornés comme les curseurs HTML."""

    model_config = ConfigDict(extra="forbid")

    users: int = 15000
    merchant_rpi: int = 80
    citizen_rpi: int = 250
    availability_pct: int = 85
    malicious_pct: int = 12
    sybil_bond_pct: int = 70
    committee_size: int = 70

    @field_validator(*_NETWORK_BOUNDS, mode="before")
    @classmethod
    def _validate_network_bounds(cls, value: Any, info: ValidationInfo) -> int:
        field_name = info.field_name
        minimum, maximum = _NETWORK_BOUNDS[field_name]
        result = _validate_bounded_value(
            value,
            field_name,
            minimum,
            maximum,
            allow_float=False,
        )
        assert isinstance(result, int)
        return result


class PruningConfig(BaseModel):
    """Fenêtre de rétention et intervalle de checkpoint, strictement positifs."""

    model_config = ConfigDict(extra="forbid")

    retention_blocks: int = 20
    checkpoint_interval: int = 5

    @field_validator("retention_blocks", "checkpoint_interval", mode="before")
    @classmethod
    def _validate_positive_integer(cls, value: Any, info: ValidationInfo) -> int:
        field_name = info.field_name
        result = _require_int(value, field_name)
        if result <= 0:
            raise ValueError(f"{field_name} doit être strictement positif")
        return result


class SimulatorConfig(BaseModel):
    """Configuration complète d'une exécution du simulateur P0."""

    model_config = ConfigDict(extra="forbid")

    economy: EconomyConfig
    network: NetworkConfig
    node_count: int = 4
    pruning: PruningConfig = Field(
        default_factory=lambda: PruningConfig(
            retention_blocks=20,
            checkpoint_interval=5,
        )
    )
    seed: int = 0
    crypto_backend: Literal["auto", "liboqs", "pqcrypto", "simulated"] = "auto"
    run_id: str = Field(default_factory=lambda: uuid.uuid4().hex)

    @field_validator("node_count", mode="before")
    @classmethod
    def _validate_node_count(cls, value: Any, info: ValidationInfo) -> int:
        field_name = info.field_name
        result = _require_int(value, field_name)
        if not 4 <= result <= 50:
            raise ValueError(f"{field_name} doit être compris entre 4 et 50")
        return result

    @field_validator("seed", mode="before")
    @classmethod
    def _validate_seed(cls, value: Any, info: ValidationInfo) -> int:
        field_name = info.field_name
        result = _require_int(value, field_name)
        if result < 0:
            raise ValueError(f"{field_name} doit être positif ou nul")
        return result

    @field_validator("run_id", mode="before")
    @classmethod
    def _validate_run_id(cls, value: Any, info: ValidationInfo) -> str:
        return validate_run_id(value)
