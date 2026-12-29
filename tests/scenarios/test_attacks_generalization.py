"""Tests de généralisation des attaques au-delà de 4 nœuds (sans casser 4)."""

from __future__ import annotations

from contextlib import asynccontextmanager

import pytest

from le_maillon.config import EconomyConfig, NetworkConfig, PruningConfig, SimulatorConfig
from le_maillon.network.committee import required_quorum
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.registry import register_scenarios
from le_maillon.util.clock import SimulatedClock

START_MS = 1_700_000_000_000


@asynccontextmanager
async def _simulator(tmp_path, nodes: int):
    config = SimulatorConfig(
        economy=EconomyConfig(lock_duration_days=0),
        network=NetworkConfig(),
        node_count=nodes,
        pruning=PruningConfig(retention_blocks=20, checkpoint_interval=5),
        seed=17,
        crypto_backend="simulated",
    )
    simulator = NetworkSimulator(
        var_root=tmp_path,
        clock=SimulatedClock(start_ms=START_MS),
    )
    await simulator.configure(config)
    await register_scenarios(simulator)
    try:
        yield simulator
    finally:
        await simulator.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("nodes", [4, 5, 7, 10])
async def test_sybil_flood_loses_quorum_generically_without_invalid_finality(
    tmp_path, nodes
):
    quorum = required_quorum(nodes)
    needed_compromised = nodes - quorum + 1
    async with _simulator(tmp_path, nodes) as simulator:
        result = await simulator.run_scenario("attack_sybil_flood")
        assert result.status == "completed", result.error
        summary = result.result
        assert summary["quorum_required"] == quorum
        assert summary["quorum_lost"] is True
        assert "quorum impossible" in summary["quorum_error"]
        assert summary["committee_rotated"] is False
        assert summary["archive_intact"] is True
        assert summary["ledger_unchanged"] is True
        assert len(summary["compromised_nodes"]) == needed_compromised
        assert len(summary["healthy_nodes"]) == nodes - needed_compromised
        assert summary["quorum_valid_votes"] == len(summary["healthy_nodes"])
        assert len(summary["advance_attempts_rejected"]) == nodes
        if nodes == 4:
            assert summary["quorum_required"] == 3
            assert len(summary["healthy_nodes"]) == 2
            assert len(summary["compromised_nodes"]) == 2


@pytest.mark.asyncio
@pytest.mark.parametrize("nodes", [5, 7])
async def test_byzantine_attack_combines_corruption_and_quorum_loss_generically(
    tmp_path, nodes
):
    quorum = required_quorum(nodes)
    needed_compromised = nodes - quorum + 1
    async with _simulator(tmp_path, nodes) as simulator:
        result = await simulator.run_scenario("byzantine_attack")
        assert result.status == "completed", result.error
        summary = result.result
        assert summary["archive_intact"] is True
        assert summary["ledger_unchanged"] is True
        assert summary["sybil"]["quorum_required"] == quorum
        assert summary["sybil"]["quorum_lost"] is True
        assert len(summary["compromised_nodes"]) == needed_compromised
        assert len(summary["healthy_nodes"]) == nodes - needed_compromised
