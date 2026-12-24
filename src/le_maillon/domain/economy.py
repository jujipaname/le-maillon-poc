"""Économie réelle du ledger et modèle agrégé pédagogique du HTML."""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from le_maillon.config import EconomyConfig
from le_maillon.domain.models import LedgerState
from le_maillon.domain.money import mul_bps


@dataclass(frozen=True)
class EconomyTelemetry:
    """Instantané économique dérivé de la comptabilité réelle du ledger."""

    multiplier: float
    activity_eurc: int
    b2b_share_pct: float
    vault_eurc: int
    burn_eurc: int
    treasury_eurc: int
    b2b_bonus_eurc: int


@dataclass(frozen=True)
class EconomyModelRow:
    """Ligne mensuelle du modèle agrégé du HTML."""

    month: int
    injection: int
    activity: float
    burn: float
    supply: float
    treasury: float


@dataclass(frozen=True)
class EconomyModelResult:
    """Résultat du modèle agrégé pédagogique, jamais utilisé par le ledger."""

    rows: tuple[EconomyModelRow, ...]
    supply: float
    treasury: float
    sumInjected: float
    sumB2B: float
    sumBurn: float
    multiplier: float
    b2bShare: float
    totalActivity: float
    propensity: float
    exitIntent: float

    def to_dict(self) -> dict[str, Any]:
        """Produit la structure exacte des vecteurs du fixture."""
        return {
            "rows": [
                {
                    "month": row.month,
                    "injection": row.injection,
                    "activity": row.activity,
                    "burn": row.burn,
                    "supply": row.supply,
                    "treasury": row.treasury,
                }
                for row in self.rows
            ],
            "supply": self.supply,
            "treasury": self.treasury,
            "sumInjected": self.sumInjected,
            "sumB2B": self.sumB2B,
            "sumBurn": self.sumBurn,
            "multiplier": self.multiplier,
            "b2bShare": self.b2bShare,
            "totalActivity": self.totalActivity,
            "propensity": self.propensity,
            "exitIntent": self.exitIntent,
        }


def _bonus_basis_points(config: EconomyConfig) -> int:
    basis_points = Decimal(str(config.b2b_bonus_pct)) * 100
    if basis_points != basis_points.to_integral_value():
        raise ValueError(
            "b2b_bonus_pct doit correspondre à un nombre entier de points de base"
        )
    return int(basis_points)


def actual_economy_snapshot(
    state: LedgerState, config: EconomyConfig
) -> EconomyTelemetry:
    """Calcule l'économie réelle à partir du seul état du ledger."""
    b2c_total = sum(usage.b2c_volume for usage in state.monthly_usage)
    b2b_total = sum(usage.b2b_volume for usage in state.monthly_usage)
    activity = b2c_total + b2b_total
    multiplier = (
        activity / state.minted_total if state.minted_total > 0 else 0.0
    )
    b2b_share = (
        100.0 * b2b_total / activity if activity != 0 else 0.0
    )
    vault = state.minted_total - state.burned_total
    burn = state.burned_total

    bonus_bps = _bonus_basis_points(config)
    b2b_by_month: dict[int, int] = {}
    fee_income_by_month: dict[int, int] = {}
    recorded_bonus_by_month: dict[int, int] = {}
    for usage in state.monthly_usage:
        b2b_by_month[usage.month_index] = (
            b2b_by_month.get(usage.month_index, 0) + usage.b2b_volume
        )
    for entry in state.treasury_entries:
        if entry.kind == "exit_fee":
            fee_income_by_month[entry.month_index] = (
                fee_income_by_month.get(entry.month_index, 0) + entry.amount
            )
        elif entry.kind == "b2b_bonus":
            recorded_bonus_by_month[entry.month_index] = (
                recorded_bonus_by_month.get(entry.month_index, 0)
                + entry.amount
            )

    months = (
        set(b2b_by_month)
        | set(fee_income_by_month)
        | set(recorded_bonus_by_month)
    )
    bonus_total = 0
    for month_index in sorted(months):
        b2b_volume = b2b_by_month.get(month_index, 0)
        fee_income = fee_income_by_month.get(month_index, 0)
        recorded_bonus = recorded_bonus_by_month.get(month_index, 0)
        calculated_bonus = mul_bps(b2b_volume, bonus_bps)
        derived_bonus = min(
            calculated_bonus, max(0, fee_income - recorded_bonus)
        )
        bonus_total += recorded_bonus + derived_bonus
    total_fee_income = sum(fee_income_by_month.values())
    treasury = total_fee_income - bonus_total

    return EconomyTelemetry(
        multiplier=multiplier,
        activity_eurc=activity,
        b2b_share_pct=b2b_share,
        vault_eurc=vault,
        burn_eurc=burn,
        treasury_eurc=treasury,
        b2b_bonus_eurc=bonus_total,
    )


def simulate_html_model(config: EconomyConfig) -> EconomyModelResult:
    """Reproduit fidèlement simulateEconomy() du HTML à titre d'estimation."""
    injection = config.monthly_injection_eurc
    fee_pct = config.exit_fee_pct
    fee = fee_pct / 100
    quota = config.monthly_reconversion_quota_pct / 100
    delay = config.lock_duration_days
    bonus_rate = config.b2b_bonus_pct / 100
    density = config.local_density_pct / 100
    months = config.simulation_months

    propensity = max(
        0.12,
        min(
            0.82,
            0.08
            + 0.75 * density
            + 0.022 * fee_pct
            + 2 * bonus_rate,
        ),
    )
    exit_intent = max(0.06, 0.42 - 0.065 * fee_pct)

    inventory: list[tuple[float, int]] = []
    supply = 0.0
    treasury = 0.0
    sum_injected = 0.0
    sum_b2b = 0.0
    sum_burn = 0.0
    rows: list[EconomyModelRow] = []

    for month in range(1, months + 1):
        sum_injected += injection
        supply += injection
        queue: list[tuple[float, int]] = [
            (amount, age + 30) for amount, age in inventory
        ]
        inventory = []
        queue.append((float(injection), 0))
        b2b_month = 0.0
        burn_month = 0.0
        eligible_total = 0.0
        quota_used = 0.0

        for round_index in range(6):
            if not queue:
                break
            current = queue
            queue = []
            next_queue: list[tuple[float, int]] = []
            for amount, age in current:
                eligible = age >= delay
                if eligible:
                    eligible_total += amount
                max_burn = max(
                    0.0, quota * eligible_total - quota_used
                )
                if eligible:
                    burned = min(amount * exit_intent, max_burn)
                else:
                    burned = 0.0
                burn_month += burned
                quota_used += burned
                after = amount - burned
                local_spend = after * propensity
                b2b_month += local_spend
                retained = after - local_spend
                if retained > 0.005:
                    inventory.append((retained, age))
                if round_index < 5 and local_spend > 0.005:
                    next_queue.append((local_spend, 0))
                elif round_index == 5 and local_spend > 0.005:
                    inventory.append((local_spend, 0))
            queue.extend(next_queue)

        burn_month = min(burn_month, supply)
        supply = max(0.0, supply - burn_month)
        fee_income = burn_month * fee
        bonus_paid = min(b2b_month * bonus_rate, fee_income)
        treasury += fee_income - bonus_paid
        sum_b2b += b2b_month
        sum_burn += burn_month

        age_buckets: dict[int, float] = {}
        for amount, age in inventory:
            age_buckets[age] = age_buckets.get(age, 0.0) + amount
        inventory = [
            (amount, age) for age, amount in age_buckets.items()
        ]

        rows.append(
            EconomyModelRow(
                month=month,
                injection=injection,
                activity=injection + b2b_month,
                burn=burn_month,
                supply=supply,
                treasury=treasury,
            )
        )

    total_activity = sum_injected + sum_b2b
    multiplier = total_activity / (sum_injected or 1)
    b2b_share = sum_b2b / (total_activity or 1) * 100
    return EconomyModelResult(
        rows=tuple(rows),
        supply=supply,
        treasury=treasury,
        sumInjected=sum_injected,
        sumB2B=sum_b2b,
        sumBurn=sum_burn,
        multiplier=multiplier,
        b2bShare=b2b_share,
        totalActivity=total_activity,
        propensity=propensity,
        exitIntent=exit_intent,
    )
