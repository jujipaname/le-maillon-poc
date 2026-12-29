"""Enregistrement des noms publics de scénarios, sans alias implicite."""

from __future__ import annotations
from le_maillon.network.simulator import NetworkSimulator, ScenarioRunner
from le_maillon.scenarios.attacks import (
    AttackCorruptNodeScenario,
    AttackSybilFloodScenario,
    ByzantineAttackScenario,
)
from le_maillon.scenarios.energy_microgrid import EnergyMicrogridScenario
from le_maillon.scenarios.first_payment import FirstPaymentScenario
from le_maillon.scenarios.load_test import LoadTestScenario
from le_maillon.scenarios.partition import NetworkPartitionScenario
from le_maillon.scenarios.supply_chain_loop import SupplyChainLoopScenario
from le_maillon.scenarios.validator_rotation import ValidatorRotationScenario

PUBLIC_SCENARIO_NAMES = (
    "first_payment",
    "load_test",
    "attack_corrupt_node",
    "attack_sybil_flood",
    "load_ramp",
    "byzantine_attack",
    "network_partition",
    "supply_chain_loop",
    "validator_rotation",
    "energy_microgrid",
)


async def register_scenarios(simulator: NetworkSimulator) -> ScenarioRunner:
    """Enregistre les scénarios publics et l'alias explicite ``load_ramp``."""
    first_payment = FirstPaymentScenario()
    runner = first_payment.run
    await simulator.register_scenario(first_payment.name, runner)

    load_test = LoadTestScenario()
    load_runner = load_test.run
    await simulator.register_scenario(load_test.name, load_runner)
    await simulator.register_scenario("load_ramp", load_runner)

    corrupt = AttackCorruptNodeScenario()
    await simulator.register_scenario(corrupt.name, corrupt.run)
    sybil = AttackSybilFloodScenario()
    await simulator.register_scenario(sybil.name, sybil.run)
    byzantine = ByzantineAttackScenario()
    await simulator.register_scenario(byzantine.name, byzantine.run)
    partition = NetworkPartitionScenario()
    await simulator.register_scenario(partition.name, partition.run)

    supply_chain = SupplyChainLoopScenario()
    await simulator.register_scenario(
        supply_chain.name, supply_chain.run
    )
    rotation = ValidatorRotationScenario()
    await simulator.register_scenario(rotation.name, rotation.run)
    microgrid = EnergyMicrogridScenario()
    await simulator.register_scenario(microgrid.name, microgrid.run)
    return runner


__all__ = ["PUBLIC_SCENARIO_NAMES", "register_scenarios"]
