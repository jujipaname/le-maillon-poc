"""Fixtures partagées des tests de contrat de la Task 18."""

from __future__ import annotations

import asyncio
import time
import warnings
from collections.abc import Iterable
from contextlib import asynccontextmanager, contextmanager
from copy import deepcopy
from pathlib import Path
from typing import Any, AsyncIterator, Iterator

import httpx

with warnings.catch_warnings():
    # Dépréciation externe de Starlette : httpx2 n'est pas installé et aucune
    # installation n'est autorisée dans cette tâche.
    warnings.filterwarnings(
        "ignore",
        message="Using `httpx` with `starlette.testclient` is deprecated.*",
    )
    from fastapi.testclient import TestClient

from le_maillon.api.app import create_app
from le_maillon.config import SimulatorConfig


DEFAULT_CONFIG: dict[str, Any] = {
    "economy": {
        "monthly_injection_eurc": 20000,
        "exit_fee_pct": 3,
        "monthly_reconversion_quota_pct": 100,
        "lock_duration_days": 0,
        "b2b_bonus_pct": 0,
        "local_density_pct": 35,
        "simulation_months": 24,
    },
    "network": {
        "users": 15000,
        "merchant_rpi": 80,
        "citizen_rpi": 250,
        "availability_pct": 85,
        "malicious_pct": 12,
        "sybil_bond_pct": 70,
        "committee_size": 70,
    },
    "node_count": 4,
}

PUBLIC_SCENARIOS = (
    "first_payment",
    "load_test",
    "attack_corrupt_node",
    "attack_sybil_flood",
    "load_ramp",
    "byzantine_attack",
    "network_partition",
)


def config_payload(**changes: Any) -> dict[str, Any]:
    payload = deepcopy(DEFAULT_CONFIG)
    economy = changes.pop("economy", None)
    network = changes.pop("network", None)
    payload.update(changes)
    if economy is not None:
        payload["economy"].update(economy)
    if network is not None:
        payload["network"].update(network)
    return payload


def simulator_config(
    backend: str = "simulated", **changes: Any
) -> SimulatorConfig:
    payload = config_payload(**changes)
    payload["crypto_backend"] = backend
    return SimulatorConfig(**payload)


def scenario_payload(name: str, backend: str = "simulated") -> dict[str, Any]:
    config = config_payload(crypto_backend=backend)
    return {"scenario": name, "config": config}


def _ignore_simulated_warning(backend: str) -> None:
    if backend == "simulated":
        warnings.filterwarnings(
            "ignore",
            message="Simulated ML-DSA-65 backend.*",
            category=UserWarning,
        )


@asynccontextmanager
async def running_api(
    tmp_path: Path,
    *,
    backend: str = "simulated",
    config: SimulatorConfig | None = None,
    simulator: Any | None = None,
    raise_app_exceptions: bool = True,
    cors_origins: Iterable[str] | None = None,
) -> AsyncIterator[tuple[Any, httpx.AsyncClient]]:
    if simulator is None and config is None:
        config = simulator_config(backend)
    app_kwargs: dict[str, Any] = {}
    if cors_origins is not None:
        app_kwargs["cors_origins"] = cors_origins
    app = create_app(
        var_root=tmp_path,
        config=config,
        simulator=simulator,
        **app_kwargs,
    )
    with warnings.catch_warnings():
        _ignore_simulated_warning(backend)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(
                app=app, raise_app_exceptions=raise_app_exceptions
            )
            async with httpx.AsyncClient(
                transport=transport, base_url="http://testserver"
            ) as client:
                yield app, client


@contextmanager
def sync_api(
    tmp_path: Path,
    *,
    backend: str = "simulated",
    config: SimulatorConfig | None = None,
) -> Iterator[tuple[Any, TestClient]]:
    if config is None:
        config = simulator_config(backend)
    app = create_app(var_root=tmp_path, config=config)
    with warnings.catch_warnings():
        _ignore_simulated_warning(backend)
        with TestClient(app) as client:
            yield app, client


async def wait_for_watcher(app: Any, scenario_id: str) -> None:
    deadline = asyncio.get_running_loop().time() + 30
    while any(
        tracked_scenario_id == scenario_id
        for _, tracked_scenario_id in app.state.waiter_runs.values()
    ):
        assert asyncio.get_running_loop().time() < deadline, (
            f"watcher encore actif pour {scenario_id}"
        )
        await asyncio.sleep(0.01)
    assert not app.state.instrumentation.errors


async def run_scenario(
    app: Any,
    client: httpx.AsyncClient,
    name: str,
    *,
    backend: str = "simulated",
    timeout: float = 90,
) -> tuple[httpx.Response, Any]:
    response = await client.post(f"/scenario/{name}", json=scenario_payload(name, backend))
    assert response.status_code == 202, response.text
    body = response.json()
    scenario_id = body["scenario_id"]
    handle = app.state.simulator.scenario_tasks.get(scenario_id)
    if handle is not None:
        result = await asyncio.wait_for(handle, timeout)
    else:
        deadline = asyncio.get_running_loop().time() + timeout
        while True:
            matches = [
                item
                for item in app.state.simulator.scenario_results
                if item.scenario_id == scenario_id
            ]
            if matches:
                result = matches[-1]
                break
            assert asyncio.get_running_loop().time() < deadline
            await asyncio.sleep(0.01)
    await wait_for_watcher(app, scenario_id)
    return response, result


def run_scenario_sync(
    app: Any,
    client: TestClient,
    name: str,
    *,
    backend: str = "simulated",
    timeout: float = 90,
) -> tuple[dict[str, Any], Any]:
    response = client.post(f"/scenario/{name}", json=scenario_payload(name, backend))
    assert response.status_code == 202, response.text
    body = response.json()
    scenario_id = body["scenario_id"]
    deadline = time.monotonic() + timeout
    while True:
        matches = [
            item
            for item in app.state.simulator.scenario_results
            if item.scenario_id == scenario_id
        ]
        watcher_active = any(
            tracked_scenario_id == scenario_id
            for _, tracked_scenario_id in app.state.waiter_runs.values()
        )
        if matches and not watcher_active:
            assert not app.state.instrumentation.errors
            return body, matches[-1]
        assert time.monotonic() < deadline, f"scénario {name} encore actif"
        time.sleep(0.01)
