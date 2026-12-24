"""Enregistrement des noms publics de scénarios, sans alias implicite."""

from __future__ import annotations

from le_maillon.network.simulator import NetworkSimulator, ScenarioRunner
from le_maillon.scenarios.first_payment import FirstPaymentScenario
from le_maillon.scenarios.load_test import LoadTestScenario


async def register_scenarios(simulator: NetworkSimulator) -> ScenarioRunner:
    """Enregistre ``first_payment`` puis ``load_test`` et son alias ``load_ramp``."""
    first_payment = FirstPaymentScenario()
    runner = first_payment.run
    await simulator.register_scenario(first_payment.name, runner)

    load_test = LoadTestScenario()
    load_runner = load_test.run
    await simulator.register_scenario(load_test.name, load_runner)
    await simulator.register_scenario("load_ramp", load_runner)
    return runner


__all__ = ["register_scenarios"]
