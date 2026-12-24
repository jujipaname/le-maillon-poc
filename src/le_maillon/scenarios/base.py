"""Contrat commun des scénarios exécutés par ``ScenarioRunner``."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Protocol

from le_maillon.config import SimulatorConfig
from le_maillon.domain.models import ScenarioResult
from le_maillon.network.simulator import NetworkSimulator


class Scenario(Protocol):
    """Scénario nommé, asynchrone et compatible avec le runner existant."""

    name: str

    async def run(
        self,
        simulator: NetworkSimulator,
        config: SimulatorConfig,
    ) -> ScenarioResult | Mapping[str, Any]: ...


__all__ = ["Scenario"]
