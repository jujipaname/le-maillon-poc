"""Aides partagées des tests TDD des scénarios P0 additionnels (8, 9, 10).

Module volontairement hors collecte pytest (nom sans ``test_``) pour être
importable depuis ``tests/scenarios`` sans collision de ``conftest``.
"""

from __future__ import annotations

import warnings
from contextlib import asynccontextmanager
from pathlib import Path

from le_maillon.config import (
    EconomyConfig,
    NetworkConfig,
    PruningConfig,
    SimulatorConfig,
)
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.registry import register_scenarios
from le_maillon.util.clock import SimulatedClock

START_MS = 1_700_000_000_000
SIMULATED_SEED = 16


def simulated_backend() -> SimulatedMLDSA65Backend:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return SimulatedMLDSA65Backend(seed=SIMULATED_SEED)


def make_config(
    *,
    node_count: int = 4,
    economy: dict | None = None,
    seed: int = SIMULATED_SEED,
) -> SimulatorConfig:
    """Config P0 par défaut : quorum dynamique, checkpoint 5, retention 20."""
    economy_values = {
        "lock_duration_days": 0,
        "monthly_reconversion_quota_pct": 100,
        "exit_fee_pct": 3,
    }
    economy_values.update(economy or {})
    return SimulatorConfig(
        economy=EconomyConfig(**economy_values),
        network=NetworkConfig(),
        node_count=node_count,
        pruning=PruningConfig(retention_blocks=20, checkpoint_interval=5),
        seed=seed,
        crypto_backend="simulated",
    )


@asynccontextmanager
async def running_simulator(
    tmp_path: Path,
    *,
    node_count: int = 4,
    economy: dict | None = None,
    seed: int = SIMULATED_SEED,
):
    """Simulateur neuf avec registre de scénarios P0 complet et horloge pilotée."""
    backend = simulated_backend()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend,
        clock=SimulatedClock(start_ms=START_MS),
    )
    await simulator.configure(
        make_config(node_count=node_count, economy=economy, seed=seed)
    )
    await register_scenarios(simulator)
    try:
        yield simulator, backend
    finally:
        await simulator.close()


def secret_material(simulator: NetworkSimulator) -> list[bytes]:
    return [
        keypair.secret_key
        for keypair in (
            *simulator.account_keypairs.values(),
            *simulator.validator_keypairs.values(),
        )
    ]


def assert_no_secret_leak(simulator: NetworkSimulator, rendered: str) -> None:
    for secret in secret_material(simulator):
        assert secret.hex() not in rendered
        assert repr(secret) not in rendered
