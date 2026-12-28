"""Schémas Pydantic des corps JSON compatibles avec le HTML P0."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from le_maillon.config import SimulatorConfig
from le_maillon.domain.money import BASE_UNITS_PER_MDS, INT64_MAX


class ConfigRequest(SimulatorConfig):
    """Configuration complète acceptant aussi le corps HTML minimal."""

    def to_simulator_config(self) -> SimulatorConfig:
        """Copie les valeurs dans le modèle métier, sans partage mutable."""
        return SimulatorConfig.model_validate(self.model_dump())


class ScenarioRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario: str = Field(min_length=1)
    config: ConfigRequest


class ResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_count: int
    config: ConfigRequest

    @field_validator("node_count", mode="before")
    @classmethod
    def _validate_node_count(cls, value: Any) -> int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError("node_count doit être un entier")
        if not 4 <= value <= 50:
            raise ValueError("node_count doit être compris entre 4 et 50")
        return value


class ManualTxRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    amount_eurc: Decimal
    from_: str = Field(alias="from", min_length=1)
    to: str = Field(alias="to", min_length=1)
    memo: str

    @field_validator("amount_eurc", mode="before")
    @classmethod
    def _validate_exact_amount(cls, value: Any) -> Decimal:
        # Les chaînes sont refusées même si Decimal sait les parser : le
        # contrat JSON n'accepte que les nombres, jamais les booléens.
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError("amount_eurc doit être un nombre JSON")
        try:
            amount = Decimal(str(value))
        except (InvalidOperation, ValueError) as exc:
            raise ValueError("amount_eurc invalide") from exc
        if not amount.is_finite():
            raise ValueError("amount_eurc doit être fini")
        if amount.as_tuple().exponent < -6:
            raise ValueError("amount_eurc accepte au maximum six décimales")
        base_units = amount * BASE_UNITS_PER_MDS
        if base_units != base_units.to_integral_value():
            raise ValueError("amount_eurc doit être exact en unités de base")
        if not 0 < base_units <= INT64_MAX:
            raise ValueError("amount_eurc hors plage strictement positive int64")
        return amount

    @property
    def amount_base_units(self) -> int:
        """Montant entier authoritative, sans passer par un flottant."""
        return int(self.amount_eurc * BASE_UNITS_PER_MDS)


__all__ = [
    "ConfigRequest",
    "ManualTxRequest",
    "ResetRequest",
    "ScenarioRequest",
]
