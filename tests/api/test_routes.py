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
async def test_lifespan_owns_injected_simulator_without_reconfiguring_it(tmp_path):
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
        async with app.router.lifespan_context(app):
            assert simulator.run_id == configured_run_id
            assert app.state.simulator is simulator

    assert simulator._closed is True
    assert not hasattr(app.state, "owned_simulator")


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
        assert "CRYPTO_FALLBACK_ACTIVE" not in types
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


async def _wait_for_condition(predicate, *, timeout: float = 4.0) -> None:
    deadline = asyncio.get_running_loop().time() + timeout
    while not predicate():
        if asyncio.get_running_loop().time() >= deadline:
            raise AssertionError("condition non satisfaite avant le délai")
        await asyncio.sleep(0.01)


async def _wait_for_watcher_exit(app, scenario_id: str) -> None:
    await _wait_for_condition(
        lambda: all(
            tracked_scenario_id != scenario_id
            for _, tracked_scenario_id in app.state.waiter_runs.values()
        )
    )


async def _scenario_result_from_history(app, scenario_id: str):
    await _wait_for_condition(
        lambda: any(
            result.scenario_id == scenario_id
            for result in app.state.simulator.scenario_results
        )
    )
    return next(
        result
        for result in app.state.simulator.scenario_results
        if result.scenario_id == scenario_id
    )


def _telemetry_block(height: int = 0):
    from le_maillon.domain.models import (
        Block,
        BlockHeader,
        BlockProposal,
    )

    header = BlockHeader(
        version=1,
        height=height,
        timestamp=0,
        previous_hash=b"\x00" * 32,
        state_root=b"\x01" * 32,
        transactions_root=b"\x02" * 32,
    )
    return Block(
        proposal=BlockProposal(
            header=header,
            transactions=(),
            treasury_entries=(),
            proof_manifest=None,
        ),
        prepare_votes=(),
        commit_votes=(),
        checkpoint=None,
    )


def _finalized_total(app, run_id: str) -> int:
    collector = app.state.telemetry_collector
    with collector._lock:
        state = collector._states.get(run_id)
        return state.total_finalized_samples if state is not None else 0


@pytest.mark.asyncio
async def test_finalization_retries_transient_errors_before_success_marker(
    tmp_path, monkeypatch
):
    import time

    async with running_api(tmp_path) as (app, _client):
        simulator = app.state.simulator
        run_id = simulator.run_id
        collector = app.state.telemetry_collector
        instrumentation = app.state.instrumentation
        original = collector.record_finalized
        calls = 0

        def fail_twice(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls <= 2:
                raise RuntimeError("panne transient de mesure injectée")
            return original(*args, **kwargs)

        monkeypatch.setattr(collector, "record_finalized", fail_twice)
        block = _telemetry_block()
        commit_ns = time.monotonic_ns()
        instrumentation.finalization_succeeded(
            run_id,
            block,
            commit_ns - 1_000,
            commit_ns,
            ("BLOCK_FINALIZED",),
        )

        await _wait_for_condition(
            lambda: calls == 3 and _finalized_total(app, run_id) == 1
        )
        key = (run_id, 0)
        assert key in instrumentation._finalized_heights
        assert not instrumentation.errors
        pending = instrumentation._pending[
            (run_id, f"{run_id}:0:BLOCK_FINALIZED")
        ]
        assert not pending.ready
        assert not [
            event
            for event in instrumentation.emitted_events(run_id)
            if event.type == "BLOCK_FINALIZED"
        ]
        instrumentation.archive_synchronized(run_id, (block,))
        assert pending.ready
        settled = await instrumentation.wait_for_flush(run_id)
        assert settled.completed
        block_events = [
            event
            for event in instrumentation.emitted_events(run_id)
            if event.type == "BLOCK_FINALIZED"
        ]
        assert len(block_events) == 1
        assert _finalized_total(app, run_id) == 1


@pytest.mark.asyncio
async def test_real_finalize_archive_before_retry_orders_events_before_completion(
    tmp_path, monkeypatch
):
    from le_maillon.domain.models import ScenarioResult
    from le_maillon.scenarios.first_payment import (
        _demo_transaction,
        finalize_proposal,
        synchronize_archive,
    )

    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        run_id = simulator.run_id
        collector = app.state.telemetry_collector
        instrumentation = app.state.instrumentation
        original_record = collector.record_finalized
        original_archive = instrumentation.archive_synchronized
        calls = 0
        archive_call_counts = []

        def fail_twice(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls <= 2:
                raise RuntimeError("panne transient du vrai chemin injectée")
            return original_record(*args, **kwargs)

        def archive_spy(archive_run_id, blocks):
            archive_call_counts.append(calls)
            return original_archive(archive_run_id, blocks)

        monkeypatch.setattr(collector, "record_finalized", fail_twice)
        monkeypatch.setattr(instrumentation, "archive_synchronized", archive_spy)

        async def one_payment(sim, config):
            transaction = _demo_transaction(
                sim,
                sender="association-demo",
                recipient="citizen-demo",
                tx_type="mint",
                amount=100_000_000,
            )
            finalized = await finalize_proposal(
                sim,
                (transaction,),
                run_id=run_id,
            )
            # Seul le vrai hook du chemin finalize → archive est appelé, avant
            # que la boucle ne laisse le retry naturel s'exécuter.
            synchronize_archive(sim, (finalized.block,), run_id=run_id)
            return ScenarioResult(
                scenario_id="",
                requested_name="first_payment",
                canonical_name="first_payment",
                status="completed",
                result={},
            )

        await simulator.register_scenario("first_payment", one_payment)
        response = await client.post(
            "/scenario/first_payment",
            json=scenario_payload("first_payment"),
        )
        assert response.status_code == 202, response.text
        scenario_id = response.json()["scenario_id"]
        result = await _scenario_result_from_history(app, scenario_id)
        assert result.status == "completed", result.error
        await _wait_for_watcher_exit(app, scenario_id)
        settled = await instrumentation.wait_for_flush(run_id)

        assert settled.completed
        assert calls == 3
        assert archive_call_counts == [1]
        assert _finalized_total(app, run_id) == 1
        events = instrumentation.emitted_events(run_id)
        block_events = [
            event
            for event in events
            if event.type in {"BLOCK_FINALIZED", "PAYMENT_ACCEPTED"}
        ]
        assert len(block_events) == 2
        assert len({event.event_id for event in block_events}) == 2
        completion_indexes = [
            index
            for index, event in enumerate(events)
            if event.type == "SCENARIO_COMPLETED"
        ]
        assert completion_indexes == [len(events) - 1]
        assert all(
            events.index(event) < completion_indexes[0]
            for event in block_events
        )
        assert not any(
            pending.ready
            for (pending_run_id, _), pending in instrumentation._pending.items()
            if pending_run_id == run_id
        )
        assert not instrumentation.errors


@pytest.mark.asyncio
async def test_scenario_completion_waits_for_blocked_finalization_retry(
    tmp_path, monkeypatch
):
    import threading
    import time

    from le_maillon.domain.models import ScenarioResult

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        collector = app.state.telemetry_collector
        instrumentation = app.state.instrumentation
        original_record = collector.record_finalized
        original_retry = instrumentation._retry_finalization
        retry_entered = threading.Event()
        release_retry = threading.Event()
        calls = 0

        async def gated_retry(key):
            retry_entered.set()
            await asyncio.to_thread(release_retry.wait)
            await original_retry(key)

        def fail_once(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise RuntimeError("premier échec avant retry bloqué")
            return original_record(*args, **kwargs)

        monkeypatch.setattr(instrumentation, "_retry_finalization", gated_retry)
        monkeypatch.setattr(collector, "record_finalized", fail_once)
        block = _telemetry_block()
        commit_ns = time.monotonic_ns()
        instrumentation.finalization_succeeded(
            run_id,
            block,
            commit_ns - 1_000,
            commit_ns,
            ("BLOCK_FINALIZED",),
        )
        instrumentation.archive_synchronized(run_id, (block,))
        result = ScenarioResult(
            scenario_id="scenario-concurrent",
            requested_name="first_payment",
            canonical_name="first_payment",
            status="completed",
            result={},
        )
        completion = asyncio.create_task(
            instrumentation.emit_scenario_result(
                run_id,
                "scenario-concurrent",
                result,
            )
        )
        try:
            entered = await asyncio.wait_for(
                asyncio.to_thread(retry_entered.wait, 2),
                timeout=3,
            )
            assert entered
            await asyncio.sleep(0.05)
            assert not completion.done()
            assert "SCENARIO_COMPLETED" not in {
                event.type
                for event in instrumentation.emitted_events(run_id)
            }
        finally:
            release_retry.set()

        await asyncio.wait_for(completion, timeout=2)
        settled = await instrumentation.wait_for_flush(run_id)
        assert settled.completed
        assert calls == 2
        events = instrumentation.emitted_events(run_id)
        block_indexes = [
            index
            for index, event in enumerate(events)
            if event.type == "BLOCK_FINALIZED"
        ]
        completion_indexes = [
            index
            for index, event in enumerate(events)
            if event.type == "SCENARIO_COMPLETED"
        ]
        assert len(block_indexes) == 1
        assert completion_indexes == [len(events) - 1]
        assert block_indexes[0] < completion_indexes[0]
        assert not instrumentation.errors


@pytest.mark.asyncio
async def test_finalization_mark_is_atomic_for_concurrent_wait_for_flush(
    tmp_path, monkeypatch
):
    import threading
    import time

    from le_maillon.api.app import _FinalizationRetry

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        collector = app.state.telemetry_collector
        instrumentation = app.state.instrumentation
        original_record = collector.record_finalized
        original_queue = instrumentation._queue_event_locked
        original_bind = instrumentation.bind_loop
        block = _telemetry_block()
        key = (run_id, 0)
        commit_ns = time.monotonic_ns()
        waiter_at_bind = threading.Event()
        waiter_done = threading.Event()
        waiter_thread = None
        observations = []
        waiter_errors = []

        def record_and_seed_retry_state(*args, **kwargs):
            # État représentatif du retry au moment où son enregistrement
            # vient de réussir : le succès doit nettoyer le tout atomiquement.
            with instrumentation._lock:
                instrumentation._finalization_retries[key] = _FinalizationRetry(
                    run_id=run_id,
                    block=block,
                    proposition_ns=commit_ns - 1_000,
                    commit_ns=commit_ns,
                    events=("BLOCK_FINALIZED",),
                )
                instrumentation.failed_finalizations[key] = RuntimeError(
                    "ancien échec à nettoyer"
                )
            return original_record(*args, **kwargs)

        def concurrent_waiter():
            try:
                result = asyncio.run(instrumentation.wait_for_flush(run_id))
                with instrumentation._lock:
                    observations.append(
                        (
                            result.completed,
                            key in instrumentation._finalized_heights,
                            key in instrumentation._finalization_retries,
                            key in instrumentation._finalization_inflight,
                            key in instrumentation.failed_finalizations,
                            sum(
                                pending_run_id == run_id
                                for pending_run_id, _ in instrumentation._pending
                            ),
                        )
                    )
            except BaseException as exc:  # noqa: BLE001 - assertion du thread
                waiter_errors.append(exc)
            finally:
                waiter_done.set()

        def bind_spy():
            if threading.current_thread().name == "a1-atomic-waiter":
                waiter_at_bind.set()
            return original_bind()

        def queue_spy(*args, **kwargs):
            nonlocal waiter_thread
            if (
                args[1] == f"{run_id}:0:BLOCK_FINALIZED"
                and waiter_thread is None
            ):
                waiter_thread = threading.Thread(
                    target=concurrent_waiter,
                    name="a1-atomic-waiter",
                    daemon=True,
                )
                waiter_thread.start()
                assert waiter_at_bind.wait(timeout=1)
                assert not waiter_done.wait(timeout=0.05), (
                    "wait_for_flush est rendu pendant le marquage atomique"
                )
            return original_queue(*args, **kwargs)

        monkeypatch.setattr(collector, "record_finalized", record_and_seed_retry_state)
        monkeypatch.setattr(instrumentation, "bind_loop", bind_spy)
        monkeypatch.setattr(instrumentation, "_queue_event_locked", queue_spy)
        try:
            await asyncio.to_thread(
                instrumentation.finalization_succeeded,
                run_id,
                block,
                commit_ns - 1_000,
                commit_ns,
                ("BLOCK_FINALIZED",),
            )
            assert waiter_thread is not None
            assert await asyncio.to_thread(waiter_done.wait, 2)
        finally:
            if waiter_thread is not None:
                await asyncio.to_thread(waiter_thread.join, 2)

        assert not waiter_thread.is_alive()
        assert not waiter_errors
        assert observations == [(True, True, False, False, False, 1)]
        instrumentation.bind_loop()
        instrumentation.archive_synchronized(run_id, (block,))
        settled = await instrumentation.wait_for_flush(run_id)
        assert settled.completed
        assert not instrumentation.errors


@pytest.mark.asyncio
async def test_wait_for_flush_from_emission_task_does_not_self_await(
    tmp_path, monkeypatch
):
    import time

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        instrumentation = app.state.instrumentation
        hub = app.state.telemetry_hub
        original_emit = hub.emit_event
        reentered = False
        calls = 0

        async def reentrant_emit(run_id, event_id, event_type, message):
            nonlocal reentered, calls
            calls += 1
            if event_type == "BLOCK_FINALIZED" and not reentered:
                reentered = True
                nested = await instrumentation.wait_for_flush(run_id)
                assert not nested.completed
            return await original_emit(run_id, event_id, event_type, message)

        monkeypatch.setattr(hub, "emit_event", reentrant_emit)
        block = _telemetry_block()
        commit_ns = time.monotonic_ns()
        instrumentation.finalization_succeeded(
            run_id,
            block,
            commit_ns - 1_000,
            commit_ns,
            ("BLOCK_FINALIZED",),
        )
        instrumentation.archive_synchronized(run_id, (block,))

        settled = await asyncio.wait_for(
            instrumentation.wait_for_flush(run_id),
            timeout=2,
        )
        assert settled.completed
        assert reentered
        assert calls == 1
        assert not instrumentation.errors


@pytest.mark.asyncio
async def test_finalization_permanent_failure_is_visible_and_bounded(
    tmp_path, monkeypatch
):
    import time

    from le_maillon.domain.models import ScenarioResult

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        collector = app.state.telemetry_collector
        instrumentation = app.state.instrumentation
        calls = 0

        def always_fail(*args, **kwargs):
            nonlocal calls
            calls += 1
            raise RuntimeError("panne permanente de mesure injectée")

        monkeypatch.setattr(collector, "record_finalized", always_fail)
        commit_ns = time.monotonic_ns()
        instrumentation.finalization_succeeded(
            run_id,
            _telemetry_block(),
            commit_ns - 1_000,
            commit_ns,
            ("BLOCK_FINALIZED",),
        )
        key = (run_id, 0)
        await _wait_for_condition(
            lambda: calls == 12
            and key in getattr(instrumentation, "failed_finalizations", {})
            and not getattr(instrumentation, "_retry_tasks", {None})
        )

        assert calls == 12
        assert key not in instrumentation._finalized_heights
        assert key in instrumentation.failed_finalizations
        assert instrumentation.errors
        assert key not in instrumentation._finalization_inflight
        await instrumentation.emit_scenario_result(
            run_id,
            "scenario-permanent",
            ScenarioResult(
                scenario_id="scenario-permanent",
                requested_name="first_payment",
                canonical_name="first_payment",
                status="completed",
                result={},
            ),
        )
        assert "SCENARIO_COMPLETED" not in {
            event.type for event in instrumentation.emitted_events(run_id)
        }
        assert key in instrumentation.failed_finalizations
        assert instrumentation.errors
        await instrumentation.aclose()
        assert instrumentation._retry_tasks == set()


@pytest.mark.asyncio
async def test_finalization_concurrent_calls_record_only_once(
    tmp_path, monkeypatch
):
    import threading
    import time

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        collector = app.state.telemetry_collector
        instrumentation = app.state.instrumentation
        original = collector.record_finalized
        entered = threading.Event()
        release = threading.Event()
        calls = 0

        def blocking_record(*args, **kwargs):
            nonlocal calls
            calls += 1
            entered.set()
            assert release.wait(timeout=2)
            return original(*args, **kwargs)

        monkeypatch.setattr(collector, "record_finalized", blocking_record)
        block = _telemetry_block()
        commit_ns = time.monotonic_ns()

        def record():
            instrumentation.finalization_succeeded(
                run_id,
                block,
                commit_ns - 1_000,
                commit_ns,
                ("BLOCK_FINALIZED",),
            )

        first = asyncio.create_task(asyncio.to_thread(record))
        await asyncio.to_thread(entered.wait)
        second = asyncio.create_task(asyncio.to_thread(record))
        await asyncio.sleep(0.05)
        release.set()
        await asyncio.gather(first, second)
        assert calls == 1
        assert _finalized_total(app, run_id) == 1


@pytest.mark.asyncio
async def test_failed_scenario_emits_real_id_when_current_run_is_suspended(
    tmp_path,
):
    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        started = asyncio.Event()
        fail = asyncio.Event()

        async def fail_after_commit(sim, config):
            started.set()
            await fail.wait()
            sim._current.accepting = False
            raise RuntimeError("échec après commit injecté")

        await simulator.register_scenario("first_payment", fail_after_commit)
        response = await client.post(
            "/scenario/first_payment",
            json=scenario_payload("first_payment"),
        )
        assert response.status_code == 202, response.text
        scenario_id = response.json()["scenario_id"]
        await asyncio.wait_for(started.wait(), 2)
        await asyncio.sleep(0.05)
        fail.set()
        result = await _scenario_result_from_history(app, scenario_id)
        assert result.status == "failed"
        assert simulator._current.accepting is False
        await _wait_for_watcher_exit(app, scenario_id)

        run_id = simulator.run_id
        failures = [
            event
            for event in app.state.instrumentation.emitted_events(run_id)
            if event.type == "SCENARIO_FAILED"
        ]
        assert len(failures) == 1
        assert failures[0].event_id == f"{run_id}:{scenario_id}:failed"
        assert scenario_id in failures[0].message


@pytest.mark.asyncio
async def test_load_test_emits_exactly_24_correctly_dated_prunings(tmp_path):
    async with running_api(tmp_path) as (app, client):
        response, result = await run_scenario(app, client, "load_test")
        assert response.status_code == 202
        assert result.status == "completed", result.error
        simulator = app.state.simulator
        run_id = simulator.run_id
        prunings = [
            event
            for event in app.state.instrumentation.emitted_events(run_id)
            if event.type == "PRUNING_COMPLETED"
        ]
        expected_ids = {
            f"{run_id}:{height}:PRUNING_COMPLETED:{node.node_id}"
            for height in (5, 10, 15, 20, 25, 30)
            for node in simulator.nodes
        }
        assert len(prunings) == 24
        assert {event.event_id for event in prunings} == expected_ids
        assert all(":event:" not in event.event_id for event in prunings)
        for event in prunings:
            height = int(event.event_id.split(":")[1])
            assert event.message.endswith(f"au bloc {height}")


@pytest.mark.asyncio
async def test_scenario_completion_waits_for_transient_business_event_retry(
    tmp_path, monkeypatch
):
    from le_maillon.domain.models import ScenarioResult

    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator

        async def business_scenario(sim, config):
            return ScenarioResult(
                scenario_id="",
                requested_name="first_payment",
                canonical_name="first_payment",
                status="completed",
                result={"events": ["BUSINESS_EVENT"]},
            )

        await simulator.register_scenario("first_payment", business_scenario)
        collector = app.state.telemetry_collector
        original_snapshot = collector.snapshot_async
        started = asyncio.Event()
        release = asyncio.Event()
        calls = 0

        async def fail_first_business_snapshot(event=None):
            nonlocal calls
            if event is not None and event.type == "BUSINESS_EVENT":
                calls += 1
                if calls == 1:
                    started.set()
                    await release.wait()
                    raise RuntimeError("échec avant broadcast injecté")
            return await original_snapshot(event)

        monkeypatch.setattr(
            collector, "snapshot_async", fail_first_business_snapshot
        )
        response = await client.post(
            "/scenario/first_payment",
            json=scenario_payload("first_payment"),
        )
        assert response.status_code == 202, response.text
        scenario_id = response.json()["scenario_id"]
        await asyncio.wait_for(started.wait(), 2)
        release.set()
        await _scenario_result_from_history(app, scenario_id)
        await _wait_for_watcher_exit(app, scenario_id)

        run_id = simulator.run_id
        events = app.state.instrumentation.emitted_events(run_id)
        types = [event.type for event in events]
        assert calls == 2
        assert "BUSINESS_EVENT" in types
        assert types[-1] == "SCENARIO_COMPLETED"
        assert not app.state.instrumentation.errors


@pytest.mark.asyncio
async def test_permanent_business_event_failure_never_emits_completion(
    tmp_path, monkeypatch
):
    from le_maillon.domain.models import ScenarioResult

    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator

        async def business_scenario(sim, config):
            return ScenarioResult(
                scenario_id="",
                requested_name="first_payment",
                canonical_name="first_payment",
                status="completed",
                result={"events": ["BUSINESS_EVENT"]},
            )

        await simulator.register_scenario("first_payment", business_scenario)
        collector = app.state.telemetry_collector
        original_snapshot = collector.snapshot_async
        calls = 0

        async def always_fail_business_snapshot(event=None):
            nonlocal calls
            if event is not None and event.type == "BUSINESS_EVENT":
                calls += 1
                raise RuntimeError("échec permanent avant broadcast injecté")
            return await original_snapshot(event)

        monkeypatch.setattr(
            collector, "snapshot_async", always_fail_business_snapshot
        )
        response = await client.post(
            "/scenario/first_payment",
            json=scenario_payload("first_payment"),
        )
        assert response.status_code == 202, response.text
        scenario_id = response.json()["scenario_id"]
        await _scenario_result_from_history(app, scenario_id)
        await _wait_for_watcher_exit(app, scenario_id)

        run_id = simulator.run_id
        instrumentation = app.state.instrumentation
        events = instrumentation.emitted_events(run_id)
        assert calls == 12
        assert "SCENARIO_COMPLETED" not in {event.type for event in events}
        assert instrumentation.errors
        assert any(
            pending.event.type == "BUSINESS_EVENT"
            for pending in instrumentation._pending.values()
        )


@pytest.mark.asyncio
async def test_concurrent_flushes_share_failure_then_retry_one_broadcast(
    tmp_path, monkeypatch
):
    import time

    async with running_api(tmp_path) as (app, _client):
        simulator = app.state.simulator
        run_id = simulator.run_id
        collector = app.state.telemetry_collector
        hub = app.state.telemetry_hub
        instrumentation = app.state.instrumentation
        block = _telemetry_block()
        commit_ns = time.monotonic_ns()
        instrumentation.finalization_succeeded(
            run_id,
            block,
            commit_ns - 1_000,
            commit_ns,
            ("BLOCK_FINALIZED",),
        )
        instrumentation.archive_synchronized(run_id, (block,))
        event_id = f"{run_id}:0:BLOCK_FINALIZED"
        original_snapshot = collector.snapshot_async
        started = asyncio.Event()
        release = asyncio.Event()
        calls = 0

        async def fail_first_snapshot(event=None):
            nonlocal calls
            if event is not None and event.event_id == event_id:
                calls += 1
                if calls == 1:
                    started.set()
                    await release.wait()
                    raise RuntimeError("course avant broadcast injectée")
            return await original_snapshot(event)

        broadcasts = []
        original_broadcast = hub._broadcast

        def broadcast_spy(frame):
            event = frame.get("event")
            if event is not None and event.get("event_id") == event_id:
                broadcasts.append(event["event_id"])
            return original_broadcast(frame)

        monkeypatch.setattr(collector, "snapshot_async", fail_first_snapshot)
        monkeypatch.setattr(hub, "_broadcast", broadcast_spy)
        first = asyncio.create_task(instrumentation.flush_ready(run_id))
        await asyncio.wait_for(started.wait(), 2)
        second = asyncio.create_task(instrumentation.flush_ready(run_id))
        try:
            await asyncio.sleep(0.05)
            assert not second.done(), "le second flush a faussement terminé en doublon"
        finally:
            release.set()
            await asyncio.gather(first, second)

        settled = await instrumentation.wait_for_flush(run_id)
        assert settled.completed
        assert calls == 2
        assert broadcasts == [event_id]
        assert len(
            [
                event
                for event in instrumentation.emitted_events(run_id)
                if event.event_id == event_id
            ]
        ) == 1
        assert not instrumentation.errors


@pytest.mark.asyncio
async def test_archive_hook_marks_each_confirmed_block_before_later_failure(
    tmp_path, monkeypatch
):
    from le_maillon.scenarios.first_payment import ensure_demo_funds

    async with running_api(tmp_path) as (app, _client):
        simulator = app.state.simulator
        run_id = simulator.run_id
        instrumentation = app.state.instrumentation
        archive = simulator.archive_storage
        original_append = archive.append_block
        failed = False

        def fail_second_append(block):
            nonlocal failed
            if block.proposal.header.height == 1 and not failed:
                failed = True
                raise OSError("panne du deuxième append injectée")
            return original_append(block)

        monkeypatch.setattr(archive, "append_block", fail_second_append)
        with pytest.raises(OSError, match="deuxième append"):
            await ensure_demo_funds(simulator)
        assert failed
        await instrumentation.wait_for_flush(run_id)
        emitted = instrumentation.emitted_events(run_id)
        assert [
            int(event.event_id.split(":")[1])
            for event in emitted
            if event.type == "BLOCK_FINALIZED"
        ] == [0]

        monkeypatch.setattr(archive, "append_block", original_append)
        await ensure_demo_funds(simulator)
        settled = await instrumentation.wait_for_flush(run_id)
        assert settled.completed
        block_events = [
            event
            for event in instrumentation.emitted_events(run_id)
            if event.type == "BLOCK_FINALIZED"
        ]
        assert [int(event.event_id.split(":")[1]) for event in block_events] == [
            0,
            1,
            2,
        ]
        assert len({event.event_id for event in block_events}) == 3


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "message",
    [
        "vote prepare refusé sans marqueur",
        "blocs stagés divergents sans marqueur",
    ],
)
async def test_consensus_conflict_status_does_not_depend_on_text(
    tmp_path, monkeypatch, message
):
    from le_maillon.network.consensus import ConsensusConflictError

    async with running_api(
        tmp_path, raise_app_exceptions=False
    ) as (app, client):
        async def refuse(*args, **kwargs):
            raise ConsensusConflictError(message)

        monkeypatch.setattr("le_maillon.api.routes.finalize_proposal", refuse)
        response = await client.post("/tx", json=manual_payload())
        assert response.status_code == 409, response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "kind",
    [
        "ledger",
        "archive",
        "duplicate",
        "equivocation",
        "proof",
        "run",
    ],
)
async def test_domain_conflicts_have_stable_409_mapping(
    tmp_path, monkeypatch, kind
):
    if kind == "ledger":
        from le_maillon.domain.ledger import LedgerError

        error = LedgerError("solde refusé")
    elif kind == "archive":
        from le_maillon.storage.archive import ArchiveIntegrityError

        error = ArchiveIntegrityError("conflit sans marqueur")
    elif kind == "duplicate":
        from le_maillon.storage.active_node import DuplicateBlockError

        error = DuplicateBlockError("doublon sans marqueur")
    elif kind == "equivocation":
        from le_maillon.network.consensus import EquivocationError

        error = EquivocationError("rpi-01")
    elif kind == "proof":
        from le_maillon.crypto.reed_solomon import ProofError

        error = ProofError("preuve refusée")
    else:
        from le_maillon.network.simulator import RunStateError

        error = RunStateError("transition sans marqueur")

    async with running_api(
        tmp_path, raise_app_exceptions=False
    ) as (app, client):
        async def refuse(*args, **kwargs):
            raise error

        monkeypatch.setattr("le_maillon.api.routes.finalize_proposal", refuse)
        response = await client.post("/tx", json=manual_payload())
        assert response.status_code == 409, response.text


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("kind", "expected"),
    [("validation", 400), ("unexpected", 500)],
)
async def test_validation_and_unexpected_errors_have_distinct_statuses(
    tmp_path, monkeypatch, caplog, kind, expected
):
    import logging

    async with running_api(
        tmp_path, raise_app_exceptions=False
    ) as (app, client):
        async def fail(*args, **kwargs):
            if kind == "validation":
                raise ValueError("validation métier manuelle")
            raise RuntimeError("panne inattendue sans marqueur")

        monkeypatch.setattr("le_maillon.api.routes.finalize_proposal", fail)
        with caplog.at_level(logging.ERROR, logger="le_maillon.api.app"):
            response = await client.post("/tx", json=manual_payload())
        assert response.status_code == expected, response.text
        if kind == "unexpected":
            assert "panne inattendue sans marqueur" in caplog.text


@pytest.mark.asyncio
async def test_scenario_202_declares_pre_start_telemetry_capture(tmp_path):
    async with running_api(tmp_path) as (app, client):
        response = await client.post(
            "/scenario/first_payment",
            json=scenario_payload("first_payment"),
        )
        assert response.status_code == 202, response.text
        body = response.json()
        assert body["telemetry_capture"] == "pre_start"
        assert body["telemetry"]["scenario"]["active_count"] == 0
        await wait_for_watcher(app, body["scenario_id"])


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "origin",
    [
        "http://localhost:8080",
        "http://127.0.0.1:8080",
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
)
async def test_cors_defaults_cover_8080_and_5173(tmp_path, origin):
    async with running_api(tmp_path) as (_, client):
        response = await client.options(
            "/config",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 200, response.text
        assert response.headers["access-control-allow-origin"] == origin


@pytest.mark.asyncio
async def test_cors_accepts_explicit_custom_origins_only(tmp_path):
    custom = "https://panel.invalid"
    async with running_api(tmp_path, cors_origins=[custom]) as (_, client):
        response = await client.options(
            "/config",
            headers={
                "Origin": custom,
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 200, response.text
        assert response.headers["access-control-allow-origin"] == custom

        response = await client.options(
            "/config",
            headers={
                "Origin": "https://example.com",
                "Access-Control-Request-Method": "POST",
            },
        )
        assert response.status_code == 400
        assert "access-control-allow-origin" not in response.headers


@pytest.mark.asyncio
async def test_simulated_backend_emits_fallback_exactly_once_per_run(tmp_path):
    async with running_api(tmp_path) as (app, client):
        simulator = app.state.simulator
        instrumentation = app.state.instrumentation
        old_run_id = simulator.run_id

        def fallback_ids(run_id: str) -> list[str]:
            return [
                event.event_id
                for event in instrumentation.emitted_events(run_id)
                if event.type == "CRYPTO_FALLBACK_ACTIVE"
            ]

        assert fallback_ids(old_run_id) == [
            f"{old_run_id}:CRYPTO_FALLBACK_ACTIVE"
        ]
        await instrumentation.crypto_backend_changed(
            old_run_id, simulator.backend
        )
        await instrumentation.crypto_backend_changed(
            old_run_id, simulator.backend
        )
        assert fallback_ids(old_run_id) == [
            f"{old_run_id}:CRYPTO_FALLBACK_ACTIVE"
        ]

        response = await client.post(
            "/reset",
            json={
                "node_count": 4,
                "config": config_payload(crypto_backend="simulated"),
            },
        )
        assert response.status_code == 200, response.text
        new_run_id = simulator.run_id
        assert new_run_id != old_run_id
        assert fallback_ids(new_run_id) == [
            f"{new_run_id}:CRYPTO_FALLBACK_ACTIVE"
        ]
        assert fallback_ids(old_run_id) == [
            f"{old_run_id}:CRYPTO_FALLBACK_ACTIVE"
        ]
        assert not instrumentation.errors


@pytest.mark.asyncio
async def test_lifecycle_shutdown_retry_active_cleans_and_is_terminal(
    tmp_path, monkeypatch
):
    import time

    from le_maillon.domain.models import ScenarioResult

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        collector = app.state.telemetry_collector
        instrumentation = app.state.instrumentation
        retry_started = asyncio.Event()
        retry_release = asyncio.Event()

        async def blocked_retry(key):
            retry_started.set()
            await retry_release.wait()

        def fail_record(*args, **kwargs):
            raise RuntimeError("retry bloqué pour le shutdown")

        monkeypatch.setattr(instrumentation, "_retry_finalization", blocked_retry)
        monkeypatch.setattr(collector, "record_finalized", fail_record)
        commit_ns = time.monotonic_ns()
        instrumentation.finalization_succeeded(
            run_id,
            _telemetry_block(),
            commit_ns - 1_000,
            commit_ns,
            ("BLOCK_FINALIZED",),
        )
        await asyncio.wait_for(retry_started.wait(), timeout=1)
        key = (run_id, 0)
        assert key in instrumentation._finalization_retries

        try:
            await asyncio.wait_for(instrumentation.aclose(), timeout=1)
            assert instrumentation._finalization_retries == {}
            assert instrumentation._finalization_retry_tasks == {}
            assert instrumentation._finalization_inflight == set()
            assert instrumentation._retry_tasks == set()
            assert instrumentation._emission_inflight == {}

            settled = await asyncio.wait_for(
                instrumentation.wait_for_flush(run_id), timeout=1
            )
            assert not settled.completed
            await asyncio.wait_for(instrumentation.aclose(), timeout=1)

            pending_before = dict(instrumentation._pending)
            flushed = await asyncio.wait_for(
                instrumentation.flush_ready(run_id), timeout=1
            )
            assert not flushed.completed
            await instrumentation.emit_scenario_result(
                run_id,
                "scenario-after-close",
                ScenarioResult(
                    scenario_id="scenario-after-close",
                    requested_name="first_payment",
                    canonical_name="first_payment",
                    status="completed",
                    result={"events": ["BUSINESS_EVENT"]},
                ),
            )
            assert instrumentation._pending == pending_before
            assert instrumentation._emission_inflight == {}
        finally:
            retry_release.set()
            with instrumentation._lock:
                instrumentation._finalization_retries.clear()
                instrumentation._finalization_inflight.clear()
            await instrumentation.aclose()


@pytest.mark.asyncio
async def test_lifecycle_active_key_without_task_is_retryable(
    tmp_path, monkeypatch
):
    import time

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        collector = app.state.telemetry_collector
        instrumentation = app.state.instrumentation

        def fail_record(*args, **kwargs):
            raise RuntimeError("retry sans tâche planifiée")

        monkeypatch.setattr(collector, "record_finalized", fail_record)
        monkeypatch.setattr(
            instrumentation, "_schedule_finalization_retry", lambda key: None
        )
        commit_ns = time.monotonic_ns()
        instrumentation.finalization_succeeded(
            run_id,
            _telemetry_block(),
            commit_ns - 1_000,
            commit_ns,
            ("BLOCK_FINALIZED",),
        )
        key = (run_id, 0)
        assert key in instrumentation._finalization_retries
        assert key not in instrumentation._finalization_retry_tasks

        try:
            settled = await asyncio.wait_for(
                instrumentation.wait_for_flush(run_id), timeout=0.25
            )
            assert not settled.completed
            assert settled.retryable
        finally:
            with instrumentation._lock:
                instrumentation._finalization_retries.clear()
                instrumentation._finalization_inflight.clear()
            await instrumentation.aclose()


@pytest.mark.asyncio
async def test_lifecycle_waiter_cancellation_preserves_shared_emission(
    tmp_path, monkeypatch
):
    import time

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        collector = app.state.telemetry_collector
        hub = app.state.telemetry_hub
        instrumentation = app.state.instrumentation
        block = _telemetry_block()
        commit_ns = time.monotonic_ns()
        instrumentation.finalization_succeeded(
            run_id,
            block,
            commit_ns - 1_000,
            commit_ns,
            ("BLOCK_FINALIZED",),
        )
        instrumentation.archive_synchronized(run_id, (block,))
        event_id = f"{run_id}:0:BLOCK_FINALIZED"
        original_snapshot = collector.snapshot_async
        started = asyncio.Event()
        release = asyncio.Event()

        async def gated_snapshot(event=None):
            if event is not None and event.event_id == event_id:
                started.set()
                await release.wait()
            return await original_snapshot(event)

        broadcasts = []
        original_broadcast = hub._broadcast

        def broadcast_spy(frame):
            event = frame.get("event")
            if event is not None and event.get("event_id") == event_id:
                broadcasts.append(event["event_id"])
            return original_broadcast(frame)

        monkeypatch.setattr(collector, "snapshot_async", gated_snapshot)
        monkeypatch.setattr(hub, "_broadcast", broadcast_spy)
        first = asyncio.create_task(instrumentation.wait_for_flush(run_id))
        second = None
        try:
            await asyncio.wait_for(started.wait(), timeout=1)
            second = asyncio.create_task(instrumentation.wait_for_flush(run_id))
            await asyncio.sleep(0.05)
            assert not second.done()
            second.cancel()
            cancelled = await asyncio.wait_for(
                asyncio.gather(second, return_exceptions=True), timeout=1
            )
            assert isinstance(cancelled[0], asyncio.CancelledError)
            release.set()
            settled = await asyncio.wait_for(first, timeout=2)
            assert settled.completed
            assert broadcasts == [event_id]
            assert len(
                [
                    event
                    for event in instrumentation.emitted_events(run_id)
                    if event.event_id == event_id
                ]
            ) == 1
            await _wait_for_condition(
                lambda: not instrumentation._emission_inflight,
                timeout=1,
            )
            assert not [
                task
                for task in instrumentation._retry_tasks
                if not task.done()
            ]
        finally:
            release.set()
            for waiter in (first, second):
                if waiter is not None and not waiter.done():
                    waiter.cancel()
            await asyncio.gather(
                *(waiter for waiter in (first, second) if waiter is not None),
                return_exceptions=True,
            )
            await instrumentation.aclose()


@pytest.mark.asyncio
async def test_lifecycle_closed_flush_and_scenario_start_no_work(
    tmp_path, monkeypatch
):
    from le_maillon.domain.models import ScenarioResult

    async with running_api(tmp_path) as (app, _client):
        run_id = app.state.simulator.run_id
        instrumentation = app.state.instrumentation
        event_id = f"{run_id}:closed:BLOCK_FINALIZED"
        with instrumentation._lock:
            instrumentation._queue_event_locked(
                run_id,
                event_id,
                "BLOCK_FINALIZED",
                "Événement prêt avant close",
                0,
                ready=True,
            )
        await instrumentation.aclose()

        def forbidden_bind():
            raise AssertionError("bind_loop ne doit pas être appelé après close")

        monkeypatch.setattr(instrumentation, "bind_loop", forbidden_bind)
        pending_before = dict(instrumentation._pending)

        flushed = await asyncio.wait_for(
            instrumentation.flush_ready(run_id), timeout=1
        )
        assert not flushed.completed
        assert instrumentation._pending == pending_before
        assert instrumentation._emission_inflight == {}

        await instrumentation.emit_scenario_result(
            run_id,
            "scenario-closed",
            ScenarioResult(
                scenario_id="scenario-closed",
                requested_name="first_payment",
                canonical_name="first_payment",
                status="completed",
                result={"events": ["BUSINESS_EVENT"]},
            ),
        )
        assert instrumentation._pending == pending_before
        assert instrumentation._emission_inflight == {}


def test_lifecycle_testclient_shutdown_with_retry_and_watcher(
    tmp_path, monkeypatch
):
    import threading
    import time

    from fastapi.testclient import TestClient

    app = create_app(var_root=tmp_path, config=simulator_config())
    collector = app.state.telemetry_collector
    instrumentation = app.state.instrumentation
    retry_started = threading.Event()

    async def blocked_retry(key):
        retry_started.set()
        await asyncio.Event().wait()

    def fail_record(*args, **kwargs):
        raise RuntimeError("retry bloqué pendant le lifespan")

    monkeypatch.setattr(instrumentation, "_retry_finalization", blocked_retry)
    monkeypatch.setattr(collector, "record_finalized", fail_record)
    ready = threading.Event()
    close_requested = threading.Event()
    close_done = threading.Event()
    state = {}

    def client_worker():
        try:
            with warnings.catch_warnings():
                warnings.filterwarnings(
                    "ignore",
                    message="Using `httpx` with `starlette.testclient` is deprecated.*",
                    category=UserWarning,
                )
                warnings.filterwarnings(
                    "ignore",
                    message="Simulated ML-DSA-65 backend.*",
                    category=UserWarning,
                )
                with TestClient(app):
                    state["run_id"] = app.state.simulator.run_id
                    state["loop"] = instrumentation._loop
                    ready.set()
                    close_requested.wait(timeout=5)
        except BaseException as exc:  # noqa: BLE001 - rapport du thread de test
            state["error"] = exc
        finally:
            ready.set()
            close_done.set()

    worker = threading.Thread(
        target=client_worker, name="task18-testclient-lifespan", daemon=True
    )
    worker.start()
    assert ready.wait(timeout=2)
    assert "error" not in state, state.get("error")
    run_id = state["run_id"]
    loop = state["loop"]
    assert loop is not None
    commit_ns = time.monotonic_ns()
    instrumentation.finalization_succeeded(
        run_id,
        _telemetry_block(),
        commit_ns - 1_000,
        commit_ns,
        ("BLOCK_FINALIZED",),
    )
    assert retry_started.wait(timeout=2)
    waiter_started = threading.Event()
    waiter_holder = {}

    async def tracked_waiter():
        waiter_started.set()
        return await instrumentation.wait_for_flush(run_id)

    def start_waiter():
        task = asyncio.create_task(
            tracked_waiter(),
            name=f"le-maillon:api-watcher:{run_id}:scenario-lifecycle",
        )
        waiter_holder["task"] = task
        app.state.waiters.add(task)
        app.state.waiter_runs[task] = (run_id, "scenario-lifecycle")

        def consume(done):
            if not done.cancelled():
                try:
                    done.exception()
                except asyncio.CancelledError:
                    pass

        task.add_done_callback(consume)

    loop.call_soon_threadsafe(start_waiter)
    assert waiter_started.wait(timeout=2)
    time.sleep(0.05)
    close_requested.set()
    closed = close_done.wait(timeout=0.5)
    try:
        assert closed, "le shutdown TestClient dépasse son timeout"
        assert "error" not in state, state.get("error")
        assert waiter_holder["task"].done()
        assert app.state.waiters == set()
        assert app.state.waiter_runs == {}
        assert instrumentation._finalization_retries == {}
        assert instrumentation._finalization_retry_tasks == {}
        assert instrumentation._finalization_inflight == set()
        assert instrumentation._retry_tasks == set()
        assert instrumentation._emission_inflight == {}
    finally:
        close_requested.set()
        # Ce nettoyage permet aussi au RED fautif de sortir de sa boucle active.
        with instrumentation._lock:
            instrumentation._finalization_retries.clear()
            instrumentation._finalization_inflight.clear()
        close_done.wait(timeout=2)
        worker.join(timeout=2)
    assert not worker.is_alive()
