"""Enregistrement des noms publics de scénarios, sans alias implicite."""

from __future__ import annotations

from le_maillon.network.simulator import NetworkSimulator, ScenarioRunner
from le_maillon.scenarios.first_payment import FirstPaymentScenario


async def register_scenarios(simulator: NetworkSimulator) -> ScenarioRunner:
    """Enregistre et retourne le runner du seul scénario ``first_payment``."""
    scenario = FirstPaymentScenario()
    runner = scenario.run
    await simulator.register_scenario(scenario.name, runner)
    return runner


__all__ = ["register_scenarios"]
