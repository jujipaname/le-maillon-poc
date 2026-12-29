"""Tests TDD scénario P0 8 : ``supply_chain_loop``.

Boucle locale réelle : 10 habitants → 2 épiceries → 1 maraîcher →
1 fournisseur hors boucle, avec carence datée, paiements locaux non bloqués
et reconversion plafonnée.
"""

from __future__ import annotations

import pytest

from le_maillon.network.committee import required_quorum

from p0_scenarios_helpers import (
    assert_no_secret_leak,
    make_config,
    running_simulator,
)

RECONVERSIONS_EXPECTED = (
    # (montant, statut attendu, indice de raison)
    (2_000_000, "refused", "éligibles"),
    (2_000_000, "refused", "quota"),
)

SUPPLY_ECONOMY = {
    "lock_duration_days": 30,
    "monthly_reconversion_quota_pct": 50,
    "exit_fee_pct": 3,
}


@pytest.mark.asyncio
async def test_supply_chain_loop_full_loop_invariants(tmp_path):
    async with running_simulator(tmp_path, economy=SUPPLY_ECONOMY) as (
        simulator,
        backend,
    ):
        result = await simulator.run_scenario("supply_chain_loop")

        assert result.status == "completed", result.error
        assert (
            result.requested_name == result.canonical_name == "supply_chain_loop"
        )
        summary = result.result
        assert_no_secret_leak(simulator, repr(summary))

        # Acteurs exacts du brief.
        assert summary["node_count"] == 4
        assert summary["quorum"] == required_quorum(4) == 3
        assert summary["actors"]["habitants"] == 10
        assert summary["actors"]["epiceries"] == 2
        assert summary["actors"]["maraicher"] == 1
        assert summary["actors"]["fournisseur"] == 1
        assert summary["actors"]["hors_boucle"] == "fournisseur-01"

        # Aucun paiement local bloqué par la carence : les 13 paiements
        # (10 B2C + 2 B2B épiceries→maraîcher + 1 B2B maraîcher→fournisseur)
        # sont finalisés avant la fin de la carence.
        carence = summary["carence"]
        assert carence["lock_duration_days"] == 30
        payments = summary["payments_during_carence"]
        assert payments["count"] == 13
        assert payments["all_accepted"] is True
        assert payments["all_before_carence_end"] is True

        # Re conversions : refus réel avant fin de carence, refus réel au-delà
        # du quota, acceptation ensuite — via le chemin réel de finalisation.
        reconversions = summary["reconversions"]
        assert [item["status"] for item in reconversions] == [
            "refused",
            "refused",
            "accepted",
        ]
        assert "éligibles" in reconversions[0]["reason"]
        assert "quota" in reconversions[1]["reason"]
        assert reconversions[0]["before_carence_end"] is True
        assert reconversions[1]["before_carence_end"] is False
        assert reconversions[0]["state_unchanged"] is True
        assert reconversions[1]["state_unchanged"] is True
        accepted = reconversions[2]
        assert accepted["amount"] == summary["quota"]["quota_amount"] == 1_800_000
        assert accepted["fee_amount"] == 54_000
        assert accepted["net_amount"] == 1_746_000
        assert accepted["height"] == 4

        # Conservation stricte : sum(soldes) == émis - brûlé.
        conservation = summary["conservation"]
        assert conservation["ok"] is True
        assert conservation["sum_soldes"] == (
            conservation["emitted_total"] - conservation["burned_total"]
        )
        assert conservation["emitted_total"] == 10 * 1_000_000
        assert conservation["burned_total"] == 1_800_000

        # Chaîne réelle contiguë et métriques exploitables.
        blocks = summary["blocks"]
        assert blocks["heights"] == [0, 1, 2, 3, 4]
        assert blocks["count"] == 5
        assert all(size > 0 for size in blocks["sizes_bytes"])
        metrics = summary["metrics"]
        assert metrics["tps"] > 0
        assert metrics["transactions"] == 24
        assert metrics["duration_ns"] > 0
        assert len(metrics["finalization_latencies_ns"]) == 5
        assert all(latency > 0 for latency in metrics["finalization_latencies_ns"])
        assert summary["crypto_mode"] == "simulated"


@pytest.mark.asyncio
async def test_supply_chain_loop_quorum_dynamique_sept_noeuds(tmp_path):
    """Compatibilité 7 nœuds : quorum floor(2*7/3)+1 = 5, jamais codé en dur."""
    async with running_simulator(
        tmp_path, node_count=7, economy=SUPPLY_ECONOMY
    ) as (simulator, backend):
        result = await simulator.run_scenario("supply_chain_loop")
        assert result.status == "completed", result.error
        summary = result.result
        assert summary["node_count"] == 7
        assert summary["quorum"] == required_quorum(7) == 5
        assert summary["conservation"]["ok"] is True
        assert [item["status"] for item in summary["reconversions"]] == [
            "refused",
            "refused",
            "accepted",
        ]


@pytest.mark.asyncio
async def test_supply_chain_loop_refuses_config_sans_carence(tmp_path):
    async with running_simulator(tmp_path) as (simulator, backend):
        result = await simulator.run_scenario("supply_chain_loop")
        assert result.status == "failed"
        assert "lock_duration_days" in (result.error or "")


@pytest.mark.asyncio
async def test_supply_chain_loop_refuses_config_sans_plafond(tmp_path):
    """Quota 100 % : le plafond ne peut pas être éprouvé, config refusée."""
    economy = {"lock_duration_days": 30, "monthly_reconversion_quota_pct": 100}
    async with running_simulator(tmp_path, economy=economy) as (
        simulator,
        backend,
    ):
        result = await simulator.run_scenario("supply_chain_loop")
        assert result.status == "failed"
        assert "quota" in (result.error or "")
