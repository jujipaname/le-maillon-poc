"""Contrat REST HTML, erreurs, paiements signés et instrumentation réelle."""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
import warnings
from dataclasses import replace
from pathlib import Path

import pytest

from le_maillon.api.app import create_app, default_simulator_config
from le_maillon.api.schemas import ManualTxRequest
from le_maillon.config import SimulatorConfig
from le_maillon.crypto.base import BackendUnavailableError
from le_maillon.crypto.mldsa import PQCryptoMLDSA65Backend
from le_maillon.domain.money import INT64_MAX
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.scenarios.registry import PUBLIC_SCENARIO_NAMES
from le_maillon.util.ids import compute_tx_id
from api import (
    DEFAULT_CONFIG,
    PUBLIC_SCENARIOS,
    config_payload,
    running_api,
    run_scenario,
    scenario_payload,
    simulator_config,
    wait_for_watcher,
)


def manual_payload(**changes):
    payload = {
        "amount_eurc": 12.5,
        "from": "citizen-demo",
        "to": "merchant-demo",
        "memo": "manuel HTML",
    }
    payload.update(changes)
    return payload


def archive_digest(app) -> str:
    archive = app.state.simulator.archive_storage
    digest = hashlib.sha256()
    for path in (archive.blocks_path, archive.index_path):
        digest.update(path.read_bytes())
    return digest.hexdigest()


@pytest.mark.asyncio
async def test_lifespan_default_factory_state_and_clean_shutdown(tmp_path):
    first = default_simulator_config()
    second = default_simulator_config()
    assert first is not second
    assert first.economy is not second.economy
    assert first.run_id != second.run_id
    assert first.model_dump(exclude={"run_id"}) == second.model_dump(
        exclude={"run_id"}
    )

    app = create_app(var_root=tmp_path, config=simulator_config())
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message="Simulated ML-DSA-65 backend.*",
            category=UserWarning,
        )
        async with app.router.lifespan_context(app):
            simulator = app.state.simulator
            assert app.state.telemetry_collector.simulator is simulator
            assert app.state.telemetry_hub.collector is app.state.telemetry_collector
            assert isinstance(app.state.config_lock, asyncio.Lock)
            assert simulator.run_id is not None
            assert len(simulator.nodes) == 4
            assert all(node.status == "healthy" for node in simulator.nodes)
            assert set(PUBLIC_SCENARIO_NAMES) <= set(simulator._scenario_runners)
            assert app.state.telemetry_hub._periodic_task is not None
            snapshot = await app.state.telemetry_collector.snapshot_async()
            assert snapshot.run_id == simulator.run_id
            assert len(snapshot.nodes) == 4
            assert snapshot.consensus["committee_size_requested"] == 70
            assert snapshot.consensus["committee_size_effective"] == 4
            assert snapshot.consensus["quorum"] == 3
            assert (tmp_path / "current").read_text().strip() == simulator.run_id
            assert app.state.waiters == set()

    assert simulator._closed is True
    assert app.state.telemetry_hub._closed is True
    assert app.state.waiters == set()


@pytest.mark.asyncio
async def test_lifespan_does_not_reconfigure_injected_simulator(tmp_path):
    config = simulator_config()
    simulator = NetworkSimulator(var_root=tmp_path)
    with warnings.catch_warnings():
        warnings.filterwarnings(
            "ignore",
            message="Simulated ML-DSA-65 backend.*",
            category=UserWarning,
        )
        await simulator.configure(config)
        configured_run_id = simulator.run_id
        app = create_app(simulator=simulator)
        try:
            async with app.router.lifespan_context(app):
                assert simulator.run_id == configured_run_id
                assert app.state.simulator is simulator
        finally:
            if not simulator._closed:
                await simulator.close()


@pytest.mark.asyncio
async def test_config_html_body_and_current_then_new_run_ids(tmp_path):
    initial_run_id = uuid.uuid4().hex
    initial = simulator_config(run_id=initial_run_id)
    async with running_api(tmp_path, config=initial) as (app, client):
        simulator = app.state.simulator
        assert simulator.run_id == initial_run_id
        old_root = simulator.run_root

        response = await client.post("/config", json=config_payload())
        assert response.status_code == 200, response.text
        body = response.json()
        new_run_id = body["telemetry"]["run_id"]
        assert new_run_id != initial_run_id
        assert uuid.UUID(new_run_id).version == 4
        assert simulator.run_id == new_run_id
        assert old_root.exists()
        assert body["telemetry"]["nodes"]

        supplied = uuid.uuid4().hex
        response = await client.post(
            "/config", json=config_payload(run_id=supplied)
        )
        assert response.status_code == 200, response.text
        assert response.json()["telemetry"]["run_id"] not in {
            initial_run_id,
            new_run_id,
            supplied,
        }

        response = await client.post(
            "/config", json=config_payload(run_id="not-a-uuid")
        )
        assert response.status_code == 422
        assert "detail" in response.json()


@pytest.mark.asyncio
async def test_reset_root_node_count_is_authoritative_and_always_fresh(tmp_path):
    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        payload = {
            "node_count": 4,
            "config": config_payload(node_count=8, run_id=old_run_id),
        }
        response = await client.post("/reset", json=payload)
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["telemetry"]["run_id"] != old_run_id
        assert uuid.UUID(body["telemetry"]["run_id"]).version == 4
        assert simulator.config.node_count == 4
        assert len(simulator.nodes) == 4
        assert len(body["telemetry"]["nodes"]) == 4
        assert old_root.exists()
        assert simulator.run_root != old_root


@pytest.mark.asyncio
async def test_scenario_schema_route_mismatch_unknown_and_stale_run(tmp_path):
    async with running_api(tmp_path) as (app, client):
        current_run_id = app.state.simulator.run_id

        response = await client.post(
            "/scenario/not_public", json=scenario_payload("not_public")
        )
        assert response.status_code == 404
        assert "detail" in response.json()

        payload = scenario_payload("first_payment")
        payload["scenario"] = "load_test"
        response = await client.post("/scenario/first_payment", json=payload)
        assert response.status_code == 400

        payload = scenario_payload("first_payment")
        payload["config"]["run_id"] = uuid.uuid4().hex
        response = await client.post("/scenario/first_payment", json=payload)
        assert response.status_code == 409
        assert app.state.simulator.run_id == current_run_id
        assert app.state.simulator.scenario_tasks == {}

        response = await client.post(
            "/scenario/first_payment", json={"scenario": "first_payment"}
        )
        assert response.status_code == 422

        payload = scenario_payload("first_payment")
        payload["config"]["run_id"] = current_run_id
        response = await client.post("/scenario/first_payment", json=payload)
        assert response.status_code == 202, response.text
        scenario_id = response.json()["scenario_id"]
        handle = app.state.simulator.scenario_tasks[scenario_id]
        assert handle.scenario_id == scenario_id
        result = await handle
        assert result.scenario_id == scenario_id
        await wait_for_watcher(app, scenario_id)


@pytest.mark.asyncio
@pytest.mark.parametrize("name", PUBLIC_SCENARIOS)
async def test_all_seven_public_scenarios_return_their_real_id_and_result(
    tmp_path, name
):
    async with running_api(tmp_path) as (app, client):
        response, result = await run_scenario(app, client, name)
        body = response.json()
        assert body["name"] == name
        assert body["status"] == "running"
        assert body["scenario_id"] == result.scenario_id
        assert uuid.UUID(body["scenario_id"]).version == 4
        assert body["telemetry"]["run_id"] == app.state.simulator.run_id
        assert result.status == "completed", result.error
        assert result.requested_name == name
        expected_canonical = "load_test" if name == "load_ramp" else name
        assert result.canonical_name == expected_canonical
        snapshot = await app.state.telemetry_collector.snapshot_async()
        assert snapshot.audit["finalized_samples_total"] > 0
        assert snapshot.audit["signature_samples_total"] > 0
        emitted = app.state.instrumentation.emitted_events(snapshot.run_id)
        assert any(event.type == "SCENARIO_COMPLETED" for event in emitted)
        completion = [
            event for event in emitted if event.type == "SCENARIO_COMPLETED"
        ]
        assert len(completion) == 1
        assert completion[0].event_id == (
            f"{snapshot.run_id}:{result.scenario_id}:completed"
        )


@pytest.mark.asyncio
async def test_manual_tx_before_and_after_first_payment_uses_finalized_archive(
    tmp_path, monkeypatch
):
    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        before_ledger = simulator.ledger_for("rpi-01").snapshot()
        before_archive = archive_digest(app)
        response = await client.post("/tx", json=manual_payload())
        assert response.status_code == 409, response.text
        assert simulator.ledger_for("rpi-01").snapshot() == before_ledger
        assert archive_digest(app) == before_archive

        _, first_result = await run_scenario(app, client, "first_payment")
        assert first_result.status == "completed"

        async def forbidden_submit(*args, **kwargs):
            raise AssertionError("submit_transaction est interdit pour /tx")

        monkeypatch.setattr(simulator, "submit_transaction", forbidden_submit)
        response = await client.post("/tx", json=manual_payload())
        assert response.status_code == 201, response.text
        body = response.json()
        assert body["status"] == "accepted"
        assert body["tx_id"]
        assert body["telemetry"]["metrics"]["block_height"] == 3
        assert body["telemetry"]["audit"]["finalized_samples_total"] >= 4
        assert body["telemetry"]["audit"]["signature_samples_total"] > 0
        assert body["telemetry"]["metrics"]["block_latency_ms"] > 0
        assert body["telemetry"]["metrics"]["tps"] > 0

        archived = list(simulator.archive_storage.iter_blocks())
        assert [block.proposal.header.height for block in archived] == [0, 1, 2, 3]
        tx = archived[-1].proposal.transactions[0]
        assert tx.tx_id == body["tx_id"] == compute_tx_id(tx)
        assert tx.type == "B2C"
        assert tx.amount == 12_500_000
        assert tx.sender == "citizen-demo"
        assert tx.recipient == "merchant-demo"
        assert tx.memo == "manuel HTML"
        assert tx.nonce == 2
        assert simulator.backend.verify(
            tx.public_key, tx.canonical_payload(), tx.signature
        ) is True
        assert dict(simulator.ledger_for("rpi-01").snapshot().nonces)[
            "citizen-demo"
        ] == 2
        secret_hex = simulator.account_keypairs["citizen-demo"].secret_key.hex()
        assert secret_hex not in response.text
        assert '"secret_key":' not in response.text

        emitted = app.state.instrumentation.emitted_events(simulator.run_id)
        assert {"PAYMENT_ACCEPTED", "BLOCK_FINALIZED", "PQC_VERIFIED"} <= {
            event.type for event in emitted
        }
        event_ids = [event.event_id for event in emitted]
        assert len(event_ids) == len(set(event_ids))


@pytest.mark.asyncio
async def test_manual_tx_infers_b2b_then_reconversion_with_exact_fee_and_nonce(
    tmp_path,
):
    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        await run_scenario(app, client, "first_payment")

        response = await client.post(
            "/tx",
            json=manual_payload(
                amount_eurc=1,
                to="supplier-demo",
                memo="B2B manuel",
                **{"from": "merchant-demo"},
            ),
        )
        assert response.status_code == 201, response.text
        b2b_id = response.json()["tx_id"]

        response = await client.post(
            "/tx",
            json=manual_payload(
                amount_eurc=1,
                to="association-demo",
                memo="sortie manuelle",
                **{"from": "merchant-demo"},
            ),
        )
        assert response.status_code == 201, response.text
        reconversion_id = response.json()["tx_id"]

        blocks = list(simulator.archive_storage.iter_blocks())
        b2b = next(
            tx
            for block in blocks
            for tx in block.proposal.transactions
            if tx.tx_id == b2b_id
        )
        reconversion = next(
            tx
            for block in blocks
            for tx in block.proposal.transactions
            if tx.tx_id == reconversion_id
        )
        assert (b2b.type, b2b.nonce, b2b.fee_amount, b2b.net_amount) == (
            "B2B",
            2,
            0,
            0,
        )
        assert (
            reconversion.type,
            reconversion.nonce,
            reconversion.amount,
            reconversion.fee_amount,
            reconversion.net_amount,
        ) == ("reconversion", 3, 1_000_000, 30_000, 970_000)
        fee_entries = [
            entry
            for entry in blocks[-1].proposal.treasury_entries
            if entry.related_tx_id == reconversion_id
        ]
        assert len(fee_entries) == 1
        assert fee_entries[0].kind == "exit_fee"
        assert fee_entries[0].amount == 30_000


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "amount",
    [
        True,
        False,
        None,
        "12.5",
        [],
        0,
        -0.000001,
        0.0000001,
        1.2345678,
        float("nan"),
        float("inf"),
        float("-inf"),
        INT64_MAX,
        INT64_MAX + 1,
    ],
)
async def test_hostile_amounts_are_422_without_any_business_mutation(
    tmp_path, amount
):
    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        before_ledger = simulator.ledger_for("rpi-01").snapshot()
        before_archive = archive_digest(app)
        before_run = simulator.run_id
        before_height = simulator.committee.height
        before_signatures = app.state.telemetry_collector.signature_sample_count

        response = await client.post(
            "/tx",
            content=json.dumps(
                manual_payload(amount_eurc=amount), allow_nan=True
            ),
            headers={"content-type": "application/json"},
        )
        assert response.status_code == 422, response.text
        assert "detail" in response.json()
        assert simulator.run_id == before_run
        assert simulator.committee.height == before_height
        assert simulator.ledger_for("rpi-01").snapshot() == before_ledger
        assert archive_digest(app) == before_archive
        assert app.state.telemetry_collector.signature_sample_count == before_signatures


@pytest.mark.asyncio
async def test_manual_schema_aliases_extra_fields_and_invalid_role_combinations(
    tmp_path,
):
    request = ManualTxRequest.model_validate(manual_payload())
    assert request.from_ == "citizen-demo"
    assert request.to == "merchant-demo"
    assert request.model_dump(by_alias=True)["from"] == "citizen-demo"
    assert request.model_dump(by_alias=True)["to"] == "merchant-demo"

    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        before = simulator.ledger_for("rpi-01").snapshot()
        for payload in (
            manual_payload(extra="interdit"),
            manual_payload(**{"from": "unknown-demo"}),
            manual_payload(to="unknown-demo"),
            manual_payload(
                to="citizen-demo", **{"from": "association-demo"}
            ),
            manual_payload(to="citizen-demo", **{"from": "citizen-demo"}),
        ):
            response = await client.post("/tx", json=payload)
            expected = 422 if "extra" in payload else 400
            assert response.status_code == expected, response.text
            assert simulator.ledger_for("rpi-01").snapshot() == before


@pytest.mark.asyncio
async def test_quorum_conflict_is_409_after_sybil_scenario(tmp_path):
    async with running_api(tmp_path) as (app, client):
        _, result = await run_scenario(app, client, "attack_sybil_flood")
        assert result.status == "completed"
        before = archive_digest(app)
        response = await client.post("/tx", json=manual_payload(amount_eurc=1))
        assert response.status_code == 409, response.text
        assert archive_digest(app) == before


@pytest.mark.asyncio
@pytest.mark.parametrize("name", ["first_payment", "load_test"])
async def test_real_pqcrypto_backend_metrics_are_measured_not_facade_zeros(
    tmp_path, name
):
    try:
        PQCryptoMLDSA65Backend()
    except BackendUnavailableError as exc:
        pytest.skip(f"backend réel indisponible: {exc}")

    config = simulator_config("pqcrypto")
    async with running_api(tmp_path, backend="pqcrypto", config=config) as (
        app,
        client,
    ):
        _, result = await run_scenario(
            app, client, name, backend="pqcrypto", timeout=180
        )
        assert result.status == "completed", result.error
        simulator = app.state.simulator
        snapshot = await app.state.telemetry_collector.snapshot_async()
        assert snapshot.crypto == {
            "mode": "real",
            "name": "pqcrypto-ml-dsa-65",
            "backend": "pqcrypto-ml-dsa-65",
            "public_key_bytes": 1952,
            "secret_key_bytes": 4032,
            "signature_bytes": 3309,
        }
        assert snapshot.metrics["block_height"] > 0
        assert snapshot.metrics["tps"] > 0
        assert snapshot.metrics["block_latency_ms"] > 0
        assert snapshot.metrics["pqc_signing_ms"] > 0
        assert snapshot.audit["finalized_samples_total"] > 0
        assert snapshot.audit["finalized_samples_window"] > 0
        assert snapshot.audit["signature_samples_total"] > 0
        assert snapshot.audit["signature_samples_window"] > 0
        assert len(list(simulator.archive_storage.iter_blocks())) > 1
        emitted = app.state.instrumentation.emitted_events(simulator.run_id)
        types = {event.type for event in emitted}
        assert {"PAYMENT_ACCEPTED", "BLOCK_FINALIZED"} <= types
        if name == "load_test":
            assert "CHECKPOINT_FINALIZED" in types
            assert "PRUNING_COMPLETED" in types


@pytest.mark.asyncio
@pytest.mark.parametrize("origin", ["http://localhost:3000", "null"])
async def test_cors_preflight_and_simple_post_for_local_and_null(tmp_path, origin):
    async with running_api(tmp_path) as (app, client):
        response = await client.options(
            "/config",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        assert response.status_code == 200, response.text
        assert response.headers["access-control-allow-origin"] == origin
        assert response.headers.get("access-control-allow-credentials") != "true"
        assert "POST" in response.headers["access-control-allow-methods"]

        response = await client.post(
            "/reset",
            json={"node_count": 4, "config": config_payload(node_count=8)},
            headers={"Origin": origin},
        )
        assert response.status_code == 200, response.text
        assert response.headers["access-control-allow-origin"] == origin
        assert response.headers.get("access-control-allow-credentials") != "true"
        assert len(response.json()["telemetry"]["nodes"]) == 4


@pytest.mark.asyncio
async def test_cors_rejects_non_local_origin(tmp_path):
    async with running_api(tmp_path) as (_, client):
        response = await client.options(
            "/config",
            headers={
                "Origin": "https://example.invalid",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 400
        assert "access-control-allow-origin" not in response.headers


@pytest.mark.asyncio
async def test_reset_during_blocking_scenario_cancels_and_waits_no_orphan(
    tmp_path,
):
    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        started = asyncio.Event()
        cancelled = asyncio.Event()

        async def blocking_runner(sim, config):
            started.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                cancelled.set()
                raise
            raise AssertionError("unreachable")

        await simulator.register_scenario("first_payment", blocking_runner)
        old_run_id = simulator.run_id
        old_root = simulator.run_root
        response = await client.post(
            "/scenario/first_payment", json=scenario_payload("first_payment")
        )
        assert response.status_code == 202, response.text
        scenario_id = response.json()["scenario_id"]
        await asyncio.wait_for(started.wait(), 2)
        old_handle = simulator.scenario_tasks[scenario_id]

        response = await client.post(
            "/tx", json=manual_payload(amount_eurc=1)
        )
        assert response.status_code == 409

        response = await client.post(
            "/reset",
            json={"node_count": 4, "config": config_payload(node_count=8)},
        )
        assert response.status_code == 200, response.text
        assert simulator.run_id != old_run_id
        assert len(simulator.nodes) == 4
        assert old_root.exists()
        await asyncio.wait_for(cancelled.wait(), 2)
        assert old_handle.done()
        assert old_handle.cancelled()
        assert not any(
            tracked_run == old_run_id
            for tracked_run, _ in app.state.waiter_runs.values()
        )
        current = asyncio.current_task()
        leftovers = [
            task
            for task in asyncio.all_tasks()
            if task is not current
            and not task.done()
            and (
                task.get_name().startswith(f"le-maillon:scenario:{old_run_id}:")
                or task.get_name().startswith(f"le-maillon:api-watcher:{old_run_id}:")
            )
        ]
        assert leftovers == []
        assert await app.state.telemetry_hub.publish() == 0
        snapshot = await app.state.telemetry_collector.snapshot_async()
        assert snapshot.run_id == simulator.run_id
        assert snapshot.audit["finalized_samples_total"] == 0
        assert snapshot.audit["signature_samples_total"] == 0
