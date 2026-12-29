"""Tests TDD du testbed cycle de vie / chaos (Gemma 4)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from le_maillon.ai_tester.testbed import (
    ActionRejectedError,
    LifecycleTestbed,
    QuorumInsuffisantError,
    TestbedConfig,
)
from le_maillon.network.committee import required_quorum


async def _started(tmp_path: Path, **kwargs) -> LifecycleTestbed:
    config = TestbedConfig(**kwargs)
    testbed = LifecycleTestbed(config, var_root=tmp_path / "var")
    await testbed.start()
    return testbed


@pytest.mark.asyncio
@pytest.mark.parametrize("nodes", [4, 5, 7, 10])
async def test_healthy_run_at_4_5_7_10_nodes_and_default_quorum(
    tmp_path, nodes
):
    testbed = await _started(
        tmp_path,
        node_count=nodes,
        users=100,
        profile="realistic",
        seed=3,
    )
    try:
        state = testbed.get_network_state()
        assert state["height"] == 2
        assert state["committee"]["size"] == nodes
        assert state["committee"]["quorum"] == required_quorum(nodes)
        assert len(state["nodes"]) == nodes
        assert state["crypto"]["mode"] == "simulated"
        assert state["crypto"]["public_key_bytes"] == 1952
        assert state["crypto"]["signature_bytes"] == 3309
        assert state["host"]["scope"] == "host_not_per_node"
        assert state["host"]["host"] == "WSL2"

        result = await testbed.spawn_users(10, "normal")
        assert result["status"] == "ok"
        assert result["total_users"] == 10
        assert result["block_height"] == 3
        assert testbed.height == 3
        assert testbed.verify_integrity()["ok"] is True
        state = testbed.get_network_state()
        assert state["height"] == 3
        assert state["virtual_users"]["total"] == 10
        assert state["virtual_users"]["merchants"] >= 1
        assert state["storage"]["archive_bytes"] > 0
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_realistic_mode_rejects_absurd_jump_before_execution(tmp_path):
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="realistic", seed=1
    )
    try:
        height_before = testbed.height
        with pytest.raises(ActionRejectedError, match="crédible|palier|saut"):
            await testbed.spawn_users(1000, "burst")
        assert testbed.virtual_users == 0
        assert testbed.height == height_before
        assert testbed.verify_integrity()["ok"] is True

        # 0 -> 25 est le premier palier autorisé, puis croissance bornée.
        await testbed.spawn_users(25, "normal")
        assert testbed.virtual_users == 25
        with pytest.raises(ActionRejectedError):
            await testbed.spawn_users(500, "normal")
        await testbed.spawn_users(25, "micro")
        assert testbed.virtual_users == 50
        await testbed.spawn_users(50, "lock_reconversion")
        assert testbed.virtual_users == 100
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_chaos_mode_accepts_1000_users_and_flow_is_really_finalized(
    tmp_path,
):
    testbed = await _started(
        tmp_path, node_count=4, users=1000, profile="chaos", seed=2
    )
    try:
        result = await testbed.spawn_users(1000, "burst")
        assert result["total_users"] == 1000
        assert result["block_height"] == 3
        state = testbed.get_network_state()
        assert state["virtual_users"]["total"] == 1000
        assert state["virtual_users"]["merchants"] >= 1
        assert state["fraud_alerts"] == []
        assert testbed.verify_integrity()["ok"] is True
        # Le flux réel a bien transité par consensus + archive.
        heights = [block.proposal.header.height for block in testbed.archive_blocks()]
        assert heights == [0, 1, 2, 3]
        assert any(
            len(block.proposal.transactions) > 0
            for block in testbed.archive_blocks()[3:]
        )
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_latency_and_partition_heal_restore_normal_state(tmp_path):
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="realistic", seed=4
    )
    try:
        await testbed.spawn_users(5, "normal")
        non_proposer = next(
            node_id
            for node_id in testbed.node_ids
            if node_id != testbed.get_network_state()["committee"]["proposer_id"]
        )
        result = await testbed.mutate_network(
            "inject_latency", non_proposer, latency_ms=250
        )
        assert result["latency_ms"] == 250
        state = testbed.get_network_state()
        assert state["latency"]["injected_ms"][non_proposer] == 250

        await testbed.trigger_transition("checkpoint_during_burst")
        assert testbed.coverage["checkpoint_during_burst"] is True
        assert testbed.checkpoints, "un checkpoint réel doit être attaché"

        await testbed.mutate_network("partition", non_proposer)
        state = testbed.get_network_state()
        assert state["partition"] is not None
        assert testbed.coverage["partition"] is True

        await testbed.mutate_network("heal_partition", non_proposer)
        assert testbed.coverage["heal_partition"] is True
        assert testbed.get_network_state()["partition"] is None
        assert testbed.verify_integrity()["ok"] is True
        # Après guérison le nœud isolé est resynchronisé sur la tête d'archive.
        ledger_root = testbed.simulator.ledger_for(non_proposer).state_root()
        assert ledger_root == testbed.simulator.ledger_for(
            testbed.get_network_state()["committee"]["proposer_id"]
        ).state_root()

        await testbed.mutate_network("clear_latency", non_proposer)
        assert (
            testbed.get_network_state()["latency"]["injected_ms"][non_proposer]
            == 0
        )
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_proposer_drop_prepare_and_commit_are_clean_and_recover(
    tmp_path,
):
    testbed = await _started(
        tmp_path, node_count=5, users=100, profile="realistic", seed=5
    )
    try:
        await testbed.spawn_users(5, "normal")
        before_height = testbed.height
        prepare = await testbed.trigger_transition("drop_proposer_prepare")
        assert prepare["stage"] == "prepare"
        assert prepare["proposer_offline_error"]
        assert prepare["archive_unchanged"] is True
        assert prepare["ledgers_unchanged"] is True
        assert prepare["no_invalid_finality"] is True
        assert prepare["recovered_height"] > before_height
        assert testbed.coverage["drop_proposer_prepare"] is True
        assert testbed.verify_integrity()["ok"] is True

        commit = await testbed.trigger_transition("drop_proposer_commit")
        assert commit["stage"] == "commit"
        assert commit["prepared_before_drop"] is True
        assert commit["no_invalid_finality"] is True
        assert commit["archive_unchanged"] is True
        assert commit["recovered_height"] > prepare["recovered_height"]
        assert testbed.coverage["drop_proposer_commit"] is True
        assert testbed.verify_integrity()["ok"] is True
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_equivocation_is_real_fraud_detected_and_never_finalized(tmp_path):
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="chaos", seed=6
    )
    try:
        await testbed.spawn_users(5, "burst")
        height_before = testbed.height
        result = await testbed.mutate_network("equivocation", "rpi-01")
        assert result["fraud_event"] == "FRAUD_DETECTED"
        assert result["equivocation_detected"] is True
        assert result["concurrent_hashes_finalized"] is False
        assert testbed.coverage["equivocation"] is True
        assert testbed.height == height_before
        alerts = testbed.get_network_state()["fraud_alerts"]
        assert any(alert["event"] == "FRAUD_DETECTED" for alert in alerts)
        assert testbed.verify_integrity()["ok"] is True

        rotation = await testbed.recovery_finalize()
        assert rotation["committee_rotated"] is True
        assert testbed.coverage["equivocation_before_rotation"] is True
        assert testbed.verify_integrity()["ok"] is True
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_resync_after_long_outage_restores_node_from_archive(tmp_path):
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="realistic", seed=7
    )
    try:
        await testbed.spawn_users(5, "normal")
        proposer = testbed.get_network_state()["committee"]["proposer_id"]
        target = next(node_id for node_id in testbed.node_ids if node_id != proposer)
        await testbed.mutate_network("stop_node", target)
        height_stop = testbed.height
        for _ in range(3):
            await testbed.spawn_users(5, "micro")
        assert testbed.height == height_stop + 3
        assert (
            testbed.simulator.ledger_for(target).state_root()
            != testbed.simulator.ledger_for(proposer).state_root()
        )
        result = await testbed.mutate_network("start_node", target)
        assert result["resync"]["blocks_missed"] >= 3
        assert testbed.coverage["resync"] is True
        assert testbed.simulator.ledger_for(target).state_root() == (
            testbed.simulator.ledger_for(proposer).state_root()
        )
        assert testbed.verify_integrity()["ok"] is True
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_progressive_quorum_loss_never_finalizes_invalid_block(tmp_path):
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="realistic", seed=8
    )
    try:
        await testbed.spawn_users(5, "normal")
        state = testbed.get_network_state()
        proposer = state["committee"]["proposer_id"]
        quorum = state["committee"]["quorum"]
        stopped = []
        for node_id in testbed.node_ids:
            if node_id == proposer:
                continue
            if 4 - len(stopped) < quorum:
                break
            await testbed.mutate_network("stop_node", node_id)
            stopped.append(node_id)
        assert 4 - len(stopped) < quorum
        assert testbed.coverage["quorum_loss_no_invalid_finality"] is True
        evidence = testbed.evidence["quorum_loss_no_invalid_finality"]
        assert evidence["finality_not_reached"] is True
        assert "quorum impossible" in evidence["error"]
        assert evidence["archive_unchanged"] is True
        assert evidence["ledgers_unchanged"] is True
        assert testbed.verify_integrity()["ok"] is True

        for node_id in stopped:
            await testbed.mutate_network("start_node", node_id)
        assert testbed.coverage["quorum_restored"] is True
        assert testbed.verify_integrity()["ok"] is True
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_pruning_during_burst_and_cold_restart_preserve_integrity(
    tmp_path,
):
    testbed = await _started(
        tmp_path,
        node_count=4,
        users=100,
        profile="realistic",
        seed=9,
        checkpoint_interval=3,
        retention_blocks=2,
    )
    try:
        await testbed.spawn_users(5, "normal")
        prune = await testbed.trigger_transition("pruning_during_burst")
        assert prune["pruning_performed"] is True
        assert prune["removed_blocks"] >= 1
        assert testbed.prunings
        assert testbed.coverage["pruning_during_burst"] is True
        assert testbed.verify_integrity()["ok"] is True

        height_before = testbed.height
        hashes_before = [
            block.proposal.header.height for block in testbed.archive_blocks()
        ]
        for node_id in testbed.node_ids:
            await testbed.mutate_network("stop_node", node_id)
        assert testbed.coverage["shutdown_complete"] is True
        assert testbed.all_nodes_offline() is True

        restart = await testbed.cold_restart()
        assert restart["restored_blocks"] == len(hashes_before)
        assert restart["height_before"] == height_before
        assert restart["height_after"] == height_before
        assert testbed.height == height_before
        assert testbed.all_nodes_offline() is False
        assert testbed.coverage["cold_restart"] is True
        assert testbed.coverage["integrity_verified"] is True
        integrity = testbed.verify_integrity()
        assert integrity["ok"] is True
        assert integrity["height"] == height_before
        roots = {
            testbed.simulator.ledger_for(node_id).state_root()
            for node_id in testbed.node_ids
        }
        assert len(roots) == 1

        rollback = await testbed.verify_atomic_rollback()
        assert rollback["atomic_rollback"] is True
        assert rollback["archive_unchanged"] is True
        assert rollback["ledgers_unchanged"] is True
        assert rollback["no_invalid_finality"] is True
        assert testbed.coverage["atomic_rollback"] is True
        assert testbed.verify_integrity()["ok"] is True
        assert len(asyncio.all_tasks()) >= 1
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_verify_integrity_tolerates_offline_node_pending_resync(tmp_path):
    """Mission A : un nœud offline ne fait pas échouer l'intégrité finale."""
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="realistic", seed=14
    )
    try:
        await testbed.spawn_users(5, "normal")
        state = testbed.get_network_state()
        target = next(
            node_id
            for node_id in testbed.node_ids
            if node_id != state["committee"]["proposer_id"]
        )
        await testbed.mutate_network("stop_node", target)
        for _ in range(2):
            # La hauteur avance pendant l'arrêt : le ledger du nœud diverge.
            await testbed.spawn_users(3, "micro")

        integrity = testbed.verify_integrity()
        assert integrity["ok"] is True
        assert target in integrity["offline_nodes"]
        assert integrity["offline_pending_resync"] is True
        assert integrity["nodes_checked"] == 3
        assert integrity["snapshots_identical"] is True

        # Au retour du nœud : resync puis plus aucune marque hors ligne.
        await testbed.mutate_network("start_node", target)
        integrity = testbed.verify_integrity()
        assert integrity["ok"] is True
        assert integrity["offline_nodes"] == []
        assert integrity["offline_pending_resync"] is False
        assert integrity["nodes_checked"] == 4
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_round_robin_12_blocks_4_validators_each_proposes_three(tmp_path):
    """Mission B : rotation déterministe, round 0 partout, 3 blocs chacun."""
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="realistic", seed=15
    )
    try:
        for _ in range(12):
            await testbed.forger_bloc_round_robin()
        blocs = testbed.blocs_proposes()
        assert [bloc["round"] for bloc in blocs] == [0] * 12
        assert [bloc["height"] for bloc in blocs] == list(range(3, 15))
        par_validateur: dict[str, int] = {}
        for bloc in blocs:
            par_validateur[bloc["proposer_id"]] = (
                par_validateur.get(bloc["proposer_id"], 0) + 1
            )
        assert set(par_validateur.values()) == {3}
        assert testbed.proposer_metrics()["rounds_skipped"] == 0
        assert testbed.verify_integrity()["ok"] is True
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_round_robin_offline_proposer_skipped_round_1(tmp_path):
    """Un nœud sur 4 hors ligne : forge au round 1 par le suivant."""
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="realistic", seed=16
    )
    try:
        await testbed.spawn_users(5, "normal")
        # Proposeur attendu au round 0 pour la prochaine hauteur :
        # validateurs[(height + round) % len(validateurs)].
        prochaine_hauteur = testbed.height + 1
        designate = testbed.node_ids[prochaine_hauteur % len(testbed.node_ids)]
        await testbed.mutate_network("stop_node", designate)
        bloc = await testbed.forger_bloc_round_robin()
        assert bloc["round"] == 1
        assert bloc["proposer_id"] != designate
        assert bloc["proposer_id"] == (
            testbed.node_ids[(prochaine_hauteur + 1) % len(testbed.node_ids)]
        )
        sauts = testbed.proposer_metrics()["rounds_skipped_events"]
        assert any(
            saut["node_id"] == designate and saut["round"] == 0 for saut in sauts
        )
        assert testbed.proposer_metrics()["rounds_skipped"] >= 1
        assert testbed.verify_integrity()["ok"] is True
    finally:
        await testbed.close()


@pytest.mark.asyncio
async def test_round_robin_two_offline_no_block_bounded_loop(tmp_path):
    """2 nœuds sur 4 hors ligne : aucun bloc, boucle bornée, ledger intact."""
    testbed = await _started(
        tmp_path, node_count=4, users=100, profile="realistic", seed=17
    )
    try:
        await testbed.spawn_users(5, "normal")
        avant = testbed.height
        archive_avant = testbed._archive_snapshot()["hash"]
        etat = testbed.get_network_state()
        proposeur = etat["committee"]["proposer_id"]
        arretes = [
            node_id
            for node_id in testbed.node_ids
            if node_id != proposeur
        ][:2]
        for node_id in arretes:
            await testbed.mutate_network("stop_node", node_id)
        with pytest.raises(QuorumInsuffisantError):
            await testbed.forger_bloc_round_robin()
        assert testbed.height == avant
        assert testbed._archive_snapshot()["hash"] == archive_avant
        # Boucle bornée : jamais plus de len(validateurs) tours tentés.
        assert (
            len(testbed.proposer_metrics()["rounds_skipped_events"])
            <= len(testbed.node_ids)
        )
        assert testbed.verify_integrity()["ok"] is True
    finally:
        await testbed.close()
