"""Tests TDD scénario P0 10 : ``energy_microgrid``.

12 compteurs (6 producteurs, 6 consommateurs), 2 passerelles locales,
relevés signés en entiers, agrégation Merkle BLAKE3, une transaction batchée
par pas, coupure de 2 pas puis resynchronisation avec réémission idempotente.
"""

from __future__ import annotations

import pytest

from p0_scenarios_helpers import (
    assert_no_secret_leak,
    running_simulator,
)

PRODUCERS = [f"producteur-{index:02d}" for index in range(1, 7)]
CONSUMERS = [f"consommateur-{index:02d}" for index in range(1, 7)]
GATEWAYS = ("passerelle-01", "passerelle-02")


@pytest.mark.asyncio
async def test_energy_microgrid_batching_conservation_et_idempotence(tmp_path):
    async with running_simulator(tmp_path) as (simulator, backend):
        result = await simulator.run_scenario("energy_microgrid")

        assert result.status == "completed", result.error
        assert (
            result.requested_name == result.canonical_name == "energy_microgrid"
        )
        summary = result.result
        assert_no_secret_leak(simulator, repr(summary))

        assert summary["node_count"] == 4
        assert summary["meters"]["producers"] == PRODUCERS
        assert summary["meters"]["consumers"] == CONSUMERS
        assert summary["gateways"] == list(GATEWAYS)
        assert summary["steps"] == 24
        assert summary["step_minutes"] == 15
        assert summary["readings"]["total"] == 288

        # Rejets réels : signature invalide, séquence non monotone, doublon.
        rejections = {item["reason"]: item for item in summary["rejections"]}
        assert set(rejections) == {
            "INVALID_SIGNATURE",
            "NON_MONOTONIC_SEQ",
            "DUPLICATE_READING",
        }
        assert rejections["INVALID_SIGNATURE"]["count"] >= 1
        assert rejections["NON_MONOTONIC_SEQ"]["count"] >= 1
        assert rejections["DUPLICATE_READING"]["count"] >= 1
        # Les 288 relevés physiques sont acceptés ; les rejets portent sur des
        # copies altérées / rejouées injectées volontairement.
        assert summary["readings"]["accepted"] == summary["readings"]["total"]
        assert summary["readings"]["rejected"] == sum(
            item["count"] for item in summary["rejections"]
        )

        # Site isolé : passerelle-02 coupe 2 pas, journal signé, resynchronisation.
        outage = summary["outage"]
        assert outage["gateway"] == "passerelle-02"
        assert outage["steps"] == [12, 13]
        assert outage["buffered_readings"] == 12
        assert outage["journal_signatures_verified"] == 2
        assert outage["late_batch_steps"] == [12, 13]
        assert outage["reemission_rejected"] is True
        assert outage["reemission_reason"] == "DUPLICATE_BATCH"

        # Réduction on-chain ≥ 80 % vs non-batché.
        batching = summary["batching"]
        assert batching["min_required_pct"] == 80
        assert batching["reduction_pct"] >= 80
        assert batching["ok"] is True
        assert batching["batched_transactions"] > 0
        assert batching["batched_on_chain_bytes"] > 0
        assert batching["non_batched_bytes_estimate"] > batching[
            "batched_on_chain_bytes"
        ]

        # Conservation stricte de l'énergie, crédits Wh non négatifs.
        energy = summary["energy"]
        assert energy["conservation_ok"] is True
        assert energy["wh_in_total"] == (
            energy["wh_out_total"] + energy["stored_total"]
        )
        assert energy["wh_in_total"] > 0
        assert energy["credits_non_negative"] is True
        assert energy["credits_by_gateway"]["passerelle-01"]["stored_wh"] > 0

        # Racines Merkle BLAKE3 : une par pas et par passerelle, les pas
        # resynchronisés portant la racine tardive de la passerelle isolée.
        roots = summary["merkle"]["roots_by_step"]
        assert len(roots) == 24
        assert sum(len(entries) for entries in roots.values()) == 48
        assert len(roots["12"]) == 2
        assert len(roots["13"]) == 2
        for entries in roots.values():
            for root in entries:
                assert len(root) == 64

        # Chaîne contiguë et métriques. 26 blocs : genèse, dotation,
        # 24 pas (les pas 12-13 ne portent que la passerelle en ligne, les
        # lots tardifs du site isolé voyagent dans le bloc du pas 14).
        blocks = summary["blocks"]
        assert blocks["heights"] == list(range(blocks["count"]))
        assert blocks["count"] == 26
        assert all(size > 0 for size in blocks["sizes_bytes"])
        metrics = summary["metrics"]
        assert metrics["tps"] > 0
        assert metrics["transactions"] == batching["batched_transactions"] + 2
        assert metrics["duration_ns"] > 0


@pytest.mark.asyncio
async def test_energy_microgrid_compat_sept_noeuds(tmp_path):
    """Compatibilité 7 nœuds : quorum dynamique, mêmes invariants énergie."""
    async with running_simulator(tmp_path, node_count=7) as (simulator, backend):
        result = await simulator.run_scenario("energy_microgrid")
        assert result.status == "completed", result.error
        summary = result.result
        assert summary["node_count"] == 7
        assert summary["quorum"] == 5
        assert summary["energy"]["conservation_ok"] is True
        assert summary["batching"]["reduction_pct"] >= 80
