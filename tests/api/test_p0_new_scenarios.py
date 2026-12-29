"""Contrat REST des trois nouveaux scénarios P0 via l'API existante.

Chaque scénario doit rester exécutable via ``POST /scenario/{name}`` avec la
configuration adaptée, sans casser les 7 scénarios déjà publiés.
"""

from __future__ import annotations

import asyncio

import pytest

from api import (
    running_api,
    scenario_payload,
    simulator_config,
)

NEW_SCENARIO_CONFIGS = {
    "supply_chain_loop": {"economy": {"lock_duration_days": 30,
                                      "monthly_reconversion_quota_pct": 50}},
    "validator_rotation": {"node_count": 7},
    "energy_microgrid": {},
}


def payload_for(name: str, config: dict) -> dict:
    return {"scenario": name, "config": config}


async def run_scenario_with_config(app, client, name, config, *, timeout=300):
    response = await client.post(
        f"/scenario/{name}", json=payload_for(name, config)
    )
    assert response.status_code == 202, response.text
    body = response.json()
    scenario_id = body["scenario_id"]
    deadline = asyncio.get_running_loop().time() + timeout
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
        assert asyncio.get_running_loop().time() < deadline, (
            f"scénario {name} encore actif"
        )
        await asyncio.sleep(0.01)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", sorted(NEW_SCENARIO_CONFIGS))
async def test_new_p0_scenarios_run_through_the_existing_api(tmp_path, name):
    config = simulator_config(**NEW_SCENARIO_CONFIGS[name])
    async with running_api(tmp_path, config=config) as (app, client):
        body, result = await run_scenario_with_config(
            app,
            client,
            name,
            config.model_dump(exclude={"run_id"}),
        )

        assert body["name"] == name
        assert body["status"] == "running"
        assert body["scenario_id"] == result.scenario_id
        assert result.status == "completed", result.error
        assert result.canonical_name == name
        snapshot = await app.state.telemetry_collector.snapshot_async()
        emitted = app.state.instrumentation.emitted_events(snapshot.run_id)
        completion = [
            event
            for event in emitted
            if event.type == "SCENARIO_COMPLETED"
        ]
        assert len(completion) == 1
        assert completion[0].event_id == (
            f"{snapshot.run_id}:{result.scenario_id}:completed"
        )

    if name == "supply_chain_loop":
        assert result.result["conservation"]["ok"] is True
    elif name == "validator_rotation":
        assert result.result["chain"]["contiguous"] is True
        assert result.result["rotation"]["added"] == "rpi-08"
    else:
        assert result.result["energy"]["conservation_ok"] is True
        assert result.result["batching"]["reduction_pct"] >= 80


@pytest.mark.asyncio
async def test_unknown_new_scenario_name_stays_404(tmp_path):
    async with running_api(tmp_path) as (app, client):
        response = await client.post(
            "/scenario/supply_chain_loop_typo",
            json=scenario_payload("supply_chain_loop_typo"),
        )
        assert response.status_code == 404
        assert "scénario inconnu" in response.json()["detail"]
