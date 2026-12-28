"""Tests de l'économie réelle du ledger et du modèle agrégé du HTML."""

from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import math
from pathlib import Path
from typing import Any

import pytest

from le_maillon.config import EconomyConfig
from le_maillon.domain.economy import (
    EconomyModelResult,
    EconomyModelRow,
    EconomyTelemetry,
    actual_economy_snapshot,
    simulate_html_model,
)
from le_maillon.domain.ledger import Ledger
from le_maillon.domain.models import (
    LedgerState,
    MonthlyUsage,
    Transaction,
    TreasuryEntry,
)
from le_maillon.domain.money import mul_bps
from le_maillon.util.clock import SimulatedClock

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "economy_model.json"
FIXTURE_SHA256 = (
    "288c737239267d4ae8613c556472529c88656bdd2dbd2e95fdefe1f293bb6f8e"
)
HTML_ARTIFACT_SHA256 = (
    "a494075f60a9958e09e8a15da39ee971af719f1cd17a2e42567afc473c8dd975"
)
MONTH_MS = 30 * 24 * 60 * 60 * 1000
PUBLIC_KEY = b"\x11" * 1952
SIGNATURE = b"\x22" * 3309
SCENARIOS = (
    "default",
    "sortie_libre",
    "taxe_sortie",
    "quota_delai",
    "cercle_vertueux",
)


def load_fixture() -> dict[str, Any]:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def config_from_case(case: dict[str, Any]) -> EconomyConfig:
    return EconomyConfig(
        monthly_injection_eurc=case["injection"],
        exit_fee_pct=case["fee"],
        monthly_reconversion_quota_pct=case["quota"],
        lock_duration_days=case["delay"],
        b2b_bonus_pct=case["bonus"],
        local_density_pct=case["density"],
        simulation_months=case["months"],
    )


def make_config(**overrides: Any) -> EconomyConfig:
    data: dict[str, Any] = {
        "monthly_injection_eurc": 20_000,
        "exit_fee_pct": 3,
        "monthly_reconversion_quota_pct": 100,
        "lock_duration_days": 0,
        "b2b_bonus_pct": 0,
        "local_density_pct": 35,
        "simulation_months": 24,
    }
    data.update(overrides)
    return EconomyConfig(**data)


def assert_close(actual: float, expected: float, label: str = "") -> None:
    assert math.isclose(
        actual, expected, rel_tol=1e-12, abs_tol=1e-9
    ), f"{label}: {actual!r} != {expected!r}"


def build_ledger_state() -> LedgerState:
    """Construit un état réel avec mints, B2C, B2B et reconversions."""
    clock = SimulatedClock()
    ledger = Ledger(clock, exit_fee_bps=300, quota_bps=10_000)
    ledger.register_account("alice", "citizen")
    ledger.register_account("bob", "merchant")
    ledger.register_account("carol", "merchant")
    nonces = {"alice": 0, "bob": 0, "carol": 0, "treasury": 0}
    block = 0
    tx_counter = 0

    def apply(
        tx_type: str,
        sender: str,
        recipient: str,
        amount: int,
        *,
        lock_duration_ms: int = 0,
    ) -> None:
        nonlocal block, tx_counter
        tx_counter += 1
        nonces[sender] += 1
        fee_amount = 0
        net_amount = 0
        if tx_type == "reconversion":
            fee_amount = mul_bps(amount, 300)
            net_amount = amount - fee_amount
        tx = Transaction(
            tx_id=f"tx-{tx_counter}",
            type=tx_type,  # type: ignore[arg-type]
            sender=sender,
            recipient=recipient,
            amount=amount,
            memo="",
            created_at_ms=clock.now_ms(),
            lock_duration_ms=lock_duration_ms,
            nonce=nonces[sender],
            public_key=PUBLIC_KEY,
            signature=SIGNATURE,
            fee_amount=fee_amount,
            net_amount=net_amount,
        )
        ledger.apply(tx, block_height=block)
        block += 1

    # Mois 0 : mints, B2C, B2B puis reconversion avec prime plafonnée.
    apply("mint", "treasury", "alice", 100_000_000)
    apply("mint", "treasury", "bob", 50_000_000)
    apply("B2C", "alice", "bob", 20_000_000)
    apply("B2B", "bob", "carol", 30_000_000)
    apply("reconversion", "carol", "treasury", 10_000_000)

    # Mois 1 : petit B2B et reconversion où la prime reste sous les frais.
    clock.advance_ms(MONTH_MS)
    apply("mint", "treasury", "bob", 2_000_000)
    apply("B2B", "bob", "carol", 1_000_000)
    apply("reconversion", "carol", "treasury", 1_000_000)
    return ledger.snapshot()


def test_fixture_hash_and_source_match_versioned_constants() -> None:
    fixture_bytes = FIXTURE.read_bytes()
    assert hashlib.sha256(fixture_bytes).hexdigest() == FIXTURE_SHA256
    fixture = json.loads(fixture_bytes.decode("utf-8"))
    assert fixture["source"]["sha256"] == HTML_ARTIFACT_SHA256


@pytest.mark.parametrize("scenario", SCENARIOS)
def test_html_model_matches_fixture_vectors(scenario: str) -> None:
    fixture = load_fixture()
    case = fixture["scenarios"][scenario]
    config = config_from_case(case["config"])
    result = simulate_html_model(config)
    expected = case["expected"]
    payload = result.to_dict()

    assert isinstance(result, EconomyModelResult)
    assert set(payload) == set(expected)
    assert len(payload["rows"]) == len(expected["rows"])
    assert len(result.rows) == len(expected["rows"])

    for index, (row_object, row_payload, expected_row) in enumerate(
        zip(result.rows, payload["rows"], expected["rows"], strict=True)
    ):
        assert isinstance(row_object, EconomyModelRow)
        assert set(row_payload) == set(expected_row)
        assert row_object.month == row_payload["month"] == expected_row["month"]
        assert (
            row_object.injection
            == row_payload["injection"]
            == expected_row["injection"]
        )
        for field in ("activity", "burn", "supply", "treasury"):
            assert_close(
                getattr(row_object, field),
                expected_row[field],
                f"{scenario} ligne {index} {field}",
            )
            assert_close(
                row_payload[field],
                expected_row[field],
                f"{scenario} dict ligne {index} {field}",
            )

    for metric in (
        "supply",
        "treasury",
        "sumInjected",
        "sumB2B",
        "sumBurn",
        "multiplier",
        "b2bShare",
        "totalActivity",
        "propensity",
        "exitIntent",
    ):
        assert_close(
            getattr(result, metric),
            expected[metric],
            f"{scenario} métrique {metric}",
        )
        assert_close(
            payload[metric],
            expected[metric],
            f"{scenario} dict métrique {metric}",
        )


@pytest.mark.parametrize(
    ("overrides", "expected_propensity", "expected_exit_intent"),
    [
        ({}, 0.4085, 0.225),
        (
            {
                "local_density_pct": 10,
                "exit_fee_pct": 0,
                "b2b_bonus_pct": 0,
            },
            0.155,
            0.42,
        ),
        (
            {
                "local_density_pct": 80,
                "exit_fee_pct": 10,
                "b2b_bonus_pct": 3,
            },
            0.82,
            0.06,
        ),
        (
            {
                "local_density_pct": 50,
                "exit_fee_pct": 2,
                "b2b_bonus_pct": 1.5,
            },
            0.529,
            0.29,
        ),
    ],
)
def test_html_model_propensity_and_exit_intent_formulas(
    overrides: dict[str, Any],
    expected_propensity: float,
    expected_exit_intent: float,
) -> None:
    result = simulate_html_model(make_config(**overrides))
    assert_close(result.propensity, expected_propensity, "propensity")
    assert_close(result.exitIntent, expected_exit_intent, "exitIntent")


def test_html_model_limits_b2b_to_six_passes() -> None:
    config = make_config(
        monthly_injection_eurc=20_000,
        exit_fee_pct=0,
        monthly_reconversion_quota_pct=100,
        lock_duration_days=0,
        b2b_bonus_pct=0,
        local_density_pct=35,
        simulation_months=6,
    )
    result = simulate_html_model(config)
    injection = 20_000
    propensity = 0.3425
    exit_intent = 0.42
    ratio = (1 - exit_intent) * propensity
    expected_burn = exit_intent * injection * sum(
        ratio**power for power in range(6)
    )
    expected_b2b = injection * sum(ratio**power for power in range(1, 7))
    five_pass_burn = exit_intent * injection * sum(
        ratio**power for power in range(5)
    )

    row = result.rows[0]
    assert_close(row.burn, expected_burn, "burn six passages")
    assert_close(row.activity, injection + expected_b2b, "activité six passages")
    assert not math.isclose(
        row.burn, five_pass_burn, rel_tol=1e-12, abs_tol=1e-9
    )


def test_html_model_ages_inventory_by_30_days_per_month() -> None:
    immediate = simulate_html_model(
        make_config(
            lock_duration_days=0,
            exit_fee_pct=0,
            monthly_reconversion_quota_pct=100,
            b2b_bonus_pct=0,
            local_density_pct=35,
            simulation_months=6,
        )
    )
    delayed_30 = simulate_html_model(
        make_config(
            lock_duration_days=30,
            exit_fee_pct=0,
            monthly_reconversion_quota_pct=100,
            b2b_bonus_pct=0,
            local_density_pct=35,
            simulation_months=6,
        )
    )
    delayed_31 = simulate_html_model(
        make_config(
            lock_duration_days=31,
            exit_fee_pct=0,
            monthly_reconversion_quota_pct=100,
            b2b_bonus_pct=0,
            local_density_pct=35,
            simulation_months=6,
        )
    )

    assert immediate.rows[0].burn > 0
    assert delayed_30.rows[0].burn == 0
    assert delayed_30.rows[1].burn > 0
    assert delayed_31.rows[0].burn == 0
    assert delayed_31.rows[1].burn == 0
    assert delayed_31.rows[2].burn > 0


def test_html_model_quota_caps_burn_per_pass() -> None:
    result = simulate_html_model(
        make_config(
            monthly_injection_eurc=20_000,
            exit_fee_pct=0,
            monthly_reconversion_quota_pct=10,
            lock_duration_days=0,
            b2b_bonus_pct=0,
            local_density_pct=35,
            simulation_months=6,
        )
    )
    injection = 20_000
    propensity = 0.3425
    ratio = 0.9 * propensity
    expected_burn = 0.1 * injection * sum(
        ratio**power for power in range(6)
    )

    row = result.rows[0]
    assert_close(row.burn, expected_burn, "burn plafonné par quota")
    assert row.burn < injection * 0.42


def test_html_model_fee_income_and_treasury_accumulation() -> None:
    fee_pct = 2.5
    result = simulate_html_model(
        make_config(
            exit_fee_pct=fee_pct,
            b2b_bonus_pct=0,
            monthly_reconversion_quota_pct=100,
            lock_duration_days=0,
            local_density_pct=35,
            simulation_months=6,
        )
    )
    previous_treasury = 0.0
    fee_rate = fee_pct / 100
    for index, row in enumerate(result.rows):
        expected_treasury = previous_treasury + row.burn * fee_rate
        assert_close(
            row.treasury, expected_treasury, f"trésorerie ligne {index}"
        )
        previous_treasury = expected_treasury
    assert_close(result.treasury, previous_treasury, "trésorerie finale")


def test_html_model_bonus_is_capped_by_fee_income_in_both_directions() -> None:
    uncapped = simulate_html_model(
        make_config(
            exit_fee_pct=3,
            b2b_bonus_pct=1,
            monthly_reconversion_quota_pct=100,
            lock_duration_days=0,
            local_density_pct=35,
            simulation_months=6,
        )
    )
    uncapped_row = uncapped.rows[0]
    uncapped_b2b = uncapped_row.activity - uncapped_row.injection
    uncapped_fee = uncapped_row.burn * (3 / 100)
    uncapped_bonus = uncapped_b2b * (1 / 100)
    assert uncapped_bonus < uncapped_fee
    assert_close(
        uncapped_row.treasury,
        uncapped_fee - uncapped_bonus,
        "prime sous les frais",
    )

    capped = simulate_html_model(
        make_config(
            exit_fee_pct=3,
            b2b_bonus_pct=3,
            monthly_reconversion_quota_pct=100,
            lock_duration_days=0,
            local_density_pct=35,
            simulation_months=6,
        )
    )
    capped_row = capped.rows[0]
    capped_b2b = capped_row.activity - capped_row.injection
    capped_fee = capped_row.burn * (3 / 100)
    capped_bonus = capped_b2b * (3 / 100)
    assert capped_bonus > capped_fee
    assert_close(capped_row.treasury, 0.0, "prime plafonnée aux frais")


def test_html_model_multiplier_and_share_follow_design_formulas() -> None:
    fixture = load_fixture()
    case = fixture["scenarios"]["default"]
    result = simulate_html_model(config_from_case(case["config"]))

    assert_close(
        result.totalActivity,
        result.sumInjected + result.sumB2B,
        "totalActivity",
    )
    assert_close(
        result.multiplier,
        (result.sumInjected + result.sumB2B) / result.sumInjected,
        "multiplicateur design",
    )
    assert_close(
        result.b2bShare,
        result.sumB2B / result.totalActivity * 100,
        "part B2B",
    )
    assert_close(
        result.multiplier,
        case["expected"]["multiplier"],
        "multiplicateur fixture",
    )


def test_actual_economy_snapshot_uses_real_ledger_volumes_and_conservation() -> None:
    state = build_ledger_state()
    b2c_total = sum(usage.b2c_volume for usage in state.monthly_usage)
    b2b_total = sum(usage.b2b_volume for usage in state.monthly_usage)
    assert b2c_total == 20_000_000
    assert b2b_total == 31_000_000

    snapshot = actual_economy_snapshot(
        state, make_config(b2b_bonus_pct=1.5)
    )
    assert isinstance(snapshot, EconomyTelemetry)
    assert snapshot.activity_eurc == b2c_total + b2b_total == 51_000_000
    assert snapshot.vault_eurc == 141_000_000
    assert snapshot.vault_eurc == state.minted_total - state.burned_total
    assert snapshot.vault_eurc == sum(
        account.balance for account in state.accounts
    )
    assert snapshot.burn_eurc == state.burned_total == 11_000_000
    assert snapshot.b2b_bonus_eurc == 315_000
    assert snapshot.treasury_eurc == 15_000
    assert math.isclose(
        snapshot.multiplier,
        51_000_000 / 152_000_000,
        rel_tol=1e-12,
        abs_tol=1e-9,
    )
    assert math.isclose(
        snapshot.b2b_share_pct,
        31_000_000 / 51_000_000 * 100,
        rel_tol=1e-12,
        abs_tol=1e-9,
    )


def test_actual_economy_multiplier_excludes_mint_from_numerator() -> None:
    state = build_ledger_state()
    snapshot = actual_economy_snapshot(
        state, make_config(b2b_bonus_pct=1.5)
    )
    assert_close(
        snapshot.multiplier,
        snapshot.activity_eurc / state.minted_total,
        "multiplicateur réel",
    )
    assert not math.isclose(
        snapshot.multiplier,
        (snapshot.activity_eurc + state.minted_total)
        / state.minted_total,
        rel_tol=1e-12,
        abs_tol=1e-9,
    )


def test_actual_economy_bonus_cap_month_by_month_both_directions() -> None:
    state = build_ledger_state()
    config = make_config(b2b_bonus_pct=1.5)
    fee_by_month: dict[int, int] = {}
    b2b_by_month: dict[int, int] = {}
    for usage in state.monthly_usage:
        b2b_by_month[usage.month_index] = (
            b2b_by_month.get(usage.month_index, 0) + usage.b2b_volume
        )
    for entry in state.treasury_entries:
        if entry.kind == "exit_fee":
            fee_by_month[entry.month_index] = (
                fee_by_month.get(entry.month_index, 0) + entry.amount
            )

    assert b2b_by_month[0] == 30_000_000
    assert fee_by_month[0] == 300_000
    raw_bonus_month_0 = mul_bps(b2b_by_month[0], 150)
    assert raw_bonus_month_0 == 450_000
    assert raw_bonus_month_0 > fee_by_month[0]

    assert b2b_by_month[1] == 1_000_000
    assert fee_by_month[1] == 30_000
    raw_bonus_month_1 = mul_bps(b2b_by_month[1], 150)
    assert raw_bonus_month_1 == 15_000
    assert raw_bonus_month_1 < fee_by_month[1]

    expected_bonus = min(raw_bonus_month_0, fee_by_month[0]) + min(
        raw_bonus_month_1, fee_by_month[1]
    )
    expected_treasury = sum(fee_by_month.values()) - expected_bonus
    assert expected_bonus == 315_000
    assert expected_treasury == 15_000

    snapshot = actual_economy_snapshot(state, config)
    assert snapshot.b2b_bonus_eurc == expected_bonus
    assert snapshot.treasury_eurc == expected_treasury


@pytest.mark.parametrize(
    (
        "b2b_volume",
        "bonus_pct",
        "fee_amount",
        "recorded_bonuses",
        "expected_bonus",
        "expected_treasury",
    ),
    [
        (3000, 1, 100, (40,), 40, 60),
        (2500, 2, 100, (40,), 50, 50),
        (2500, 2, 100, (50,), 50, 50),
        (0, 2, 100, (40,), 40, 60),
        (2500, 2, 100, (30, 20), 50, 50),
    ],
)
def test_actual_economy_accounts_recorded_b2b_bonuses(
    b2b_volume: int,
    bonus_pct: int,
    fee_amount: int,
    recorded_bonuses: tuple[int, ...],
    expected_bonus: int,
    expected_treasury: int,
) -> None:
    entries: list[TreasuryEntry] = [
        TreasuryEntry(
            entry_id="fee-0",
            block_height=1,
            month_index=0,
            kind="exit_fee",
            amount=fee_amount,
            related_tx_id="tx-fee",
            created_at_ms=0,
        )
    ]
    for index, amount in enumerate(recorded_bonuses):
        entries.append(
            TreasuryEntry(
                entry_id=f"bonus-{index}",
                block_height=2 + index,
                month_index=0,
                kind="b2b_bonus",
                amount=amount,
                related_tx_id=f"tx-bonus-{index}",
                created_at_ms=0,
            )
        )
    state = LedgerState(
        monthly_usage=(
            MonthlyUsage(
                account_id="bob",
                month_index=0,
                b2b_volume=b2b_volume,
            ),
        ),
        treasury_entries=tuple(entries),
    )
    config = make_config(b2b_bonus_pct=bonus_pct)
    snapshot = actual_economy_snapshot(state, config)
    assert (snapshot.b2b_bonus_eurc, snapshot.treasury_eurc) == (
        expected_bonus,
        expected_treasury,
    )


def test_actual_economy_includes_months_with_fees_only() -> None:
    state = LedgerState(
        treasury_entries=(
            TreasuryEntry(
                entry_id="fee-3",
                block_height=1,
                month_index=3,
                kind="exit_fee",
                amount=77,
                related_tx_id="tx-fee",
                created_at_ms=0,
            ),
        ),
    )
    snapshot = actual_economy_snapshot(
        state, make_config(b2b_bonus_pct=2)
    )
    assert (snapshot.b2b_bonus_eurc, snapshot.treasury_eurc) == (0, 77)


def test_actual_economy_empty_state_ratios_are_zero() -> None:
    snapshot = actual_economy_snapshot(LedgerState(), make_config())
    assert snapshot == EconomyTelemetry(
        multiplier=0.0,
        activity_eurc=0,
        b2b_share_pct=0.0,
        vault_eurc=0,
        burn_eurc=0,
        treasury_eurc=0,
        b2b_bonus_eurc=0,
    )


def test_actual_economy_requires_integral_basis_points() -> None:
    config = EconomyConfig(b2b_bonus_pct=0.001)
    with pytest.raises(ValueError):
        actual_economy_snapshot(LedgerState(), config)


def test_actual_economy_is_distinct_from_html_model_estimate() -> None:
    state = build_ledger_state()
    config = make_config(b2b_bonus_pct=1.5)
    snapshot = actual_economy_snapshot(state, config)
    model = simulate_html_model(config)

    assert snapshot.activity_eurc == 51_000_000
    assert not math.isclose(
        snapshot.activity_eurc,
        model.totalActivity,
        rel_tol=1e-12,
        abs_tol=1e-9,
    )
    assert not math.isclose(
        snapshot.multiplier,
        model.multiplier,
        rel_tol=1e-12,
        abs_tol=1e-9,
    )
    assert snapshot.treasury_eurc == 15_000
    assert not math.isclose(
        snapshot.treasury_eurc,
        model.treasury,
        rel_tol=1e-12,
        abs_tol=1e-9,
    )


def test_html_model_and_actual_snapshot_do_not_share_mutable_state() -> None:
    state = build_ledger_state()
    state_before = copy.deepcopy(state)
    config = make_config(b2b_bonus_pct=1.5)
    config_before = config.model_dump()

    first_model = simulate_html_model(config)
    second_actual = actual_economy_snapshot(state, config)
    first_actual = actual_economy_snapshot(state, config)
    second_model = simulate_html_model(config)

    assert first_model == second_model
    assert first_model.to_dict() == second_model.to_dict()
    assert first_actual == second_actual
    assert state == state_before
    assert config.model_dump() == config_before

    mutated = first_model.to_dict()
    mutated["rows"][0]["activity"] = -1.0
    mutated["supply"] = -1.0
    assert first_model.to_dict() == second_model.to_dict()

    assert isinstance(first_model.rows, tuple)
    with pytest.raises(dataclasses.FrozenInstanceError):
        first_model.supply = 0.0  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        first_model.rows[0].month = 0  # type: ignore[misc]
    with pytest.raises(dataclasses.FrozenInstanceError):
        first_actual.multiplier = 0.0  # type: ignore[misc]
