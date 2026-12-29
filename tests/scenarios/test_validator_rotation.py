"""Tests TDD scénario P0 9 : ``validator_rotation``.

7 validateurs (quorum 5), 5 blocs avec transactions, compromission de V7,
transaction d'administration multisig, epoch suivante {V1..V6, V8},
rejet des votes tardifs de V7 et mesure du temps de rotation.
"""

from __future__ import annotations

import pytest

from le_maillon.network.committee import required_quorum

from p0_scenarios_helpers import (
    assert_no_secret_leak,
    running_simulator,
)

INITIAL_VALIDATORS = [f"rpi-{index:02d}" for index in range(1, 8)]
ROTATED_VALIDATORS = [f"rpi-{index:02d}" for index in range(1, 7)] + ["rpi-08"]


@pytest.mark.asyncio
async def test_validator_rotation_retraits_ajouts_et_continuite(tmp_path):
    async with running_simulator(tmp_path, node_count=7) as (simulator, backend):
        result = await simulator.run_scenario("validator_rotation")

        assert result.status == "completed", result.error
        assert (
            result.requested_name == result.canonical_name == "validator_rotation"
        )
        summary = result.result
        assert_no_secret_leak(simulator, repr(summary))

        validators = summary["validators"]
        assert validators["initial"] == INITIAL_VALIDATORS
        assert validators["quorum_before"] == required_quorum(7) == 5
        assert validators["quorum_after"] == 5

        # 5 blocs avec transactions avant la rotation, V7 y participe.
        pre = summary["pre_rotation"]
        assert pre["heights"] == [0, 1, 2, 3, 4]
        assert pre["transactions"] == 5
        assert pre["v7_participated"] is True

        # Compromission de V7 enregistrée côté réseau.
        assert summary["compromise"] == {
            "node_id": "rpi-07",
            "status": "compromised",
        }

        # Transaction d'administration multisig : 5 signatures vérifiées.
        multisig = summary["multisig"]
        assert multisig["threshold"] == 5
        assert multisig["signatures_verified"] == 5
        assert len(multisig["signers"]) == 5
        assert set(multisig["signers"]) <= set(INITIAL_VALIDATORS) - {"rpi-07"}
        assert multisig["decision"] == ["remove:rpi-07", "add:rpi-08"]
        assert len(multisig["payload_sha256"]) == 64

        rotation = summary["rotation"]
        assert rotation["epoch_height"] == 5
        assert rotation["removed"] == "rpi-07"
        assert rotation["added"] == "rpi-08"
        assert sorted(rotation["committee_before"]) == INITIAL_VALIDATORS
        assert sorted(rotation["committee_after"]) == ROTATED_VALIDATORS
        assert "rpi-07" not in rotation["committee_after"]
        assert "rpi-08" in rotation["committee_after"]
        assert len(rotation["new_public_key_sha256"]) == 64
        assert rotation["rotation_time_ms"] > 0

        # Tout vote tardif signé par V7 à la nouvelle epoch est rejeté.
        rejections = summary["late_vote_rejections"]
        assert [item["accepted"] for item in rejections] == [False, False]
        assert rejections[0]["voter_id"] == "rpi-07"
        assert rejections[0]["reason"] == "voter non membre du comité figé"
        assert rejections[1]["reason"] == (
            "clé publique non enregistrée pour ce votant"
        )
        assert summary["network_level_rejection"]["dropped"] is True

        # 5 nouveaux blocs finalisés avec {V1..V6, V8} ; V8 signe chaque bloc.
        post = summary["post_rotation"]
        assert post["heights"] == [5, 6, 7, 8, 9]
        assert post["transactions"] == 5
        assert post["quorum"] == 5
        assert sorted(post["v8_vote_heights"]) == [5, 6, 7, 8, 9]

        # Continuité de la chaîne, aucun bloc orphelin.
        chain = summary["chain"]
        assert chain["heights"] == list(range(10))
        assert chain["contiguous"] is True
        assert chain["no_orphan"] is True
        assert chain["archive_block_count"] == 10

        # Aucune perte de solde et state_root cohérent.
        state = summary["state"]
        assert state["balances_unchanged_by_rotation"] is True
        assert state["conservation_ok"] is True
        assert state["state_root_coherent"] is True
        assert state["conservation"]["sum_soldes"] == (
            state["conservation"]["emitted_total"]
            - state["conservation"]["burned_total"]
        )

        metrics = summary["metrics"]
        assert metrics["tps"] > 0
        assert metrics["blocks"] == 10
        assert metrics["transactions"] == 10
        assert all(size > 0 for size in metrics["block_sizes_bytes"])


@pytest.mark.asyncio
async def test_validator_rotation_exige_sept_validateurs(tmp_path):
    async with running_simulator(tmp_path, node_count=4) as (simulator, backend):
        result = await simulator.run_scenario("validator_rotation")
        assert result.status == "failed"
        assert "node_count=7" in (result.error or "")
