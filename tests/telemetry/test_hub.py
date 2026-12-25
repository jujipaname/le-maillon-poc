"""Tests TDD Task 17 : hub WebSocket, déduplication et clients lents."""

from __future__ import annotations

import asyncio
import logging
import threading
import time
import warnings
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace

import pytest
from starlette.applications import Starlette
from starlette.routing import WebSocketRoute

from le_maillon.config import (
    EconomyConfig,
    NetworkConfig,
    PruningConfig,
    SimulatorConfig,
)
from le_maillon.crypto.base import BackendUnavailableError
from le_maillon.crypto.fallback import SimulatedMLDSA65Backend
from le_maillon.crypto.mldsa import PQCryptoMLDSA65Backend
from le_maillon.network.simulator import NetworkSimulator
from le_maillon.telemetry.collector import (
    ConcurrentSnapshotError,
    TelemetryCollector,
)
from le_maillon.telemetry.hub import BroadcastPartialError, TelemetryHub
from le_maillon.telemetry.models import TelemetryEvent
from le_maillon.util.clock import SimulatedClock

START_MS = 1_700_000_000_000
GIB = 1024**3


class FakeMonotonic:
    def __init__(self, start_ns: int = 0) -> None:
        self.now_ns = start_ns

    def __call__(self) -> int:
        return self.now_ns

    def advance_ns(self, delta_ns: int) -> None:
        self.now_ns += delta_ns


class FakePsutil:
    def cpu_percent(self, interval: float | None = None) -> float:
        return 12.5

    def cpu_count(self, logical: bool = True) -> int:
        return 4

    def virtual_memory(self) -> SimpleNamespace:
        total = 8 * GIB
        available = 4 * GIB
        return SimpleNamespace(total=total, available=available, used=total - available)


def _backend():
    try:
        return PQCryptoMLDSA65Backend()
    except BackendUnavailableError:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return SimulatedMLDSA65Backend(seed=17117)


def _config(backend=None) -> SimulatorConfig:
    backend = backend or _backend()
    return SimulatorConfig(
        economy=EconomyConfig(lock_duration_days=0),
        network=NetworkConfig(),
        node_count=4,
        pruning=PruningConfig(retention_blocks=20, checkpoint_interval=5),
        seed=17,
        crypto_backend=(
            "simulated" if backend.info.mode == "simulated" else "pqcrypto"
        ),
    )


@asynccontextmanager
async def _running_simulator(tmp_path: Path):
    backend = _backend()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend,
        clock=SimulatedClock(start_ms=START_MS),
    )
    await simulator.configure(_config(backend))
    try:
        yield simulator, backend
    finally:
        await simulator.close()


class FakeWebSocket:
    def __init__(self, *, gate: asyncio.Event | None = None) -> None:
        self.gate = gate
        self.sent: list[dict] = []
        self.accepted = False
        self.closed = False
        self.close_calls = 0
        self._disconnect = asyncio.Event()

    async def accept(self) -> None:
        self.accepted = True

    async def send_json(self, data: dict) -> None:
        if self.gate is not None:
            await self.gate.wait()
        self.sent.append(data)

    async def receive(self) -> dict:
        await self._disconnect.wait()
        return {"type": "websocket.disconnect", "code": 1000}

    async def close(self) -> None:
        self.closed = True
        self.close_calls += 1
        self._disconnect.set()

    def disconnect(self) -> None:
        self._disconnect.set()


async def _wait_until(predicate, *, timeout: float = 2.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() >= deadline:
            raise AssertionError("condition non satisfaite avant le délai")
        await asyncio.sleep(0.005)


async def _wait_thread_event(event: threading.Event, timeout: float = 2.0) -> None:
    await _wait_until(event.is_set, timeout=timeout)


def _event_frames(socket: FakeWebSocket) -> list[dict]:
    return [frame for frame in socket.sent if "event" in frame]


@pytest.mark.asyncio
async def test_hub_immediate_snapshot_tick_and_default_period(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        assert hub.period == 1.0
        socket = FakeWebSocket()
        task = asyncio.create_task(hub.handle_socket(socket))
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            assert hub.client_count == 1
            assert socket.sent[0] == {
                "telemetry": collector.snapshot().to_dict()
            }
            assert "event" not in socket.sent[0]
            assert socket.sent[0]["telemetry"]["run_id"] == simulator.run_id

            collector.record_signature(simulator.run_id, 2_000_000)
            assert await hub.publish() == 1
            await _wait_until(lambda: len(socket.sent) >= 2)
            assert socket.sent[1]["telemetry"]["metrics"][
                "pqc_signing_ms"
            ] == pytest.approx(2.0)
        finally:
            socket.disconnect()
            await asyncio.wait_for(task, 2.0)
            await hub.close()
        assert hub.client_count == 0


@pytest.mark.asyncio
async def test_hub_periodic_diffusion_with_short_period(tmp_path: Path) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector, period=0.02)
        await hub.start()
        socket = FakeWebSocket()
        task = asyncio.create_task(hub.handle_socket(socket))
        try:
            await _wait_until(lambda: len(socket.sent) >= 3)
            assert all(set(frame) == {"telemetry"} for frame in socket.sent)
            assert all(
                frame["telemetry"]["run_id"] == simulator.run_id
                for frame in socket.sent
            )
        finally:
            socket.disconnect()
            await asyncio.wait_for(task, 2.0)
            await hub.close()
        assert hub.client_count == 0


@pytest.mark.asyncio
async def test_hub_publishes_event_once_and_deduplicates(tmp_path: Path) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        socket = FakeWebSocket()
        task = asyncio.create_task(hub.handle_socket(socket))
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            event = collector.record_event(
                run_id, "evt-1", "BLOCK_FINALIZED", "bloc 1"
            )
            assert event is not None
            assert await hub.publish_event(event) is True
            await _wait_until(lambda: len(_event_frames(socket)) == 1)
            frame = _event_frames(socket)[0]
            expected_event = {
                "event_id": "evt-1",
                "run_id": run_id,
                "type": "BLOCK_FINALIZED",
                "message": "bloc 1",
            }
            assert frame["event"] == expected_event
            assert frame["telemetry"]["event"] == expected_event

            before = len(socket.sent)
            assert await hub.publish_event(event) is False
            assert await hub.emit_event(
                run_id, "evt-1", "FRAUD_DETECTED", "doublon"
            ) is None
            await asyncio.sleep(0.03)
            assert len(socket.sent) == before

            published = await hub.emit_event(
                run_id, "evt-2", "PAYMENT_ACCEPTED", "paiement accepté"
            )
            assert published is not None
            await _wait_until(lambda: len(_event_frames(socket)) == 2)
            assert [f["event"]["event_id"] for f in _event_frames(socket)] == [
                "evt-1",
                "evt-2",
            ]
            assert collector.snapshot().metrics["fraud_alerts"] == 0
        finally:
            socket.disconnect()
            await asyncio.wait_for(task, 2.0)
            await hub.close()


@pytest.mark.asyncio
async def test_hub_reconnect_has_no_history_and_no_duplicate(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)

        first = FakeWebSocket()
        first_task = asyncio.create_task(hub.handle_socket(first))
        await _wait_until(lambda: len(first.sent) >= 1)
        event1 = collector.record_event(
            run_id, "evt-1", "BLOCK_FINALIZED", "premier"
        )
        assert event1 is not None
        assert await hub.publish_event(event1) is True
        await _wait_until(lambda: len(_event_frames(first)) == 1)
        first.disconnect()
        await asyncio.wait_for(first_task, 2.0)
        assert hub.client_count == 0

        second = FakeWebSocket()
        second_task = asyncio.create_task(hub.handle_socket(second))
        try:
            await _wait_until(lambda: len(second.sent) >= 1)
            await asyncio.sleep(0.03)
            assert len(second.sent) == 1
            assert "event" not in second.sent[0]
            assert "event" not in second.sent[0]["telemetry"]

            assert await hub.publish_event(event1) is False
            await asyncio.sleep(0.03)
            assert len(second.sent) == 1

            event2 = collector.record_event(
                run_id, "evt-2", "PQC_VERIFIED", "vérifié"
            )
            assert event2 is not None
            assert await hub.publish_event(event2) is True
            await _wait_until(lambda: len(_event_frames(second)) == 1)
            assert [f["event"]["event_id"] for f in _event_frames(second)] == [
                "evt-2"
            ]
        finally:
            second.disconnect()
            await asyncio.wait_for(second_task, 2.0)
            await hub.close()


@pytest.mark.asyncio
async def test_hub_slow_client_latest_wins_without_blocking_others(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        fast = FakeWebSocket()
        slow_gate = asyncio.Event()
        slow = FakeWebSocket(gate=slow_gate)
        fast_task = asyncio.create_task(hub.handle_socket(fast))
        slow_task = asyncio.create_task(hub.handle_socket(slow))
        try:
            await _wait_until(lambda: len(fast.sent) >= 1)
            await _wait_until(lambda: hub.client_count == 2)
            assert slow.sent == []

            for index in range(1, 6):
                event = collector.record_event(
                    run_id,
                    f"slow-{index}",
                    "BLOCK_FINALIZED",
                    f"message {index}",
                )
                assert event is not None
                started = time.monotonic()
                assert await hub.publish_event(event) is True
                assert time.monotonic() - started < 0.05
                await asyncio.sleep(0.01)

            await _wait_until(lambda: len(_event_frames(fast)) == 5)
            assert [f["event"]["event_id"] for f in _event_frames(fast)] == [
                "slow-1",
                "slow-2",
                "slow-3",
                "slow-4",
                "slow-5",
            ]
            assert slow.sent == []

            slow_gate.set()
            await _wait_until(lambda: len(slow.sent) >= 2)
            await asyncio.sleep(0.03)
            assert len(slow.sent) == 2
            assert "event" not in slow.sent[0]
            assert slow.sent[1]["event"]["event_id"] == "slow-5"
        finally:
            slow_gate.set()
            fast.disconnect()
            slow.disconnect()
            await asyncio.gather(
                asyncio.wait_for(fast_task, 2.0),
                asyncio.wait_for(slow_task, 2.0),
            )
            await hub.close()


@pytest.mark.asyncio
async def test_hub_rejects_stale_run_and_forgets_event_ids_on_reset(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        socket = FakeWebSocket()
        task = asyncio.create_task(hub.handle_socket(socket))
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            old_run = simulator.run_id
            old_event = collector.record_event(
                old_run, "same-event", "BLOCK_FINALIZED", "ancien"
            )
            assert old_event is not None
            assert await hub.publish_event(old_event) is True
            await _wait_until(lambda: len(_event_frames(socket)) == 1)

            await simulator.reset(_config())
            new_run = simulator.run_id
            assert new_run != old_run
            assert await hub.publish_event(old_event) is False
            await asyncio.sleep(0.03)
            assert len(_event_frames(socket)) == 1

            new_event = collector.record_event(
                new_run, "same-event", "BLOCK_FINALIZED", "nouveau"
            )
            assert new_event is not None
            assert await hub.publish_event(new_event) is True
            await _wait_until(lambda: len(_event_frames(socket)) == 2)
            latest = _event_frames(socket)[1]
            assert latest["event"]["run_id"] == new_run
            assert latest["event"]["message"] == "nouveau"
            assert latest["telemetry"]["run_id"] == new_run
        finally:
            socket.disconnect()
            await asyncio.wait_for(task, 2.0)
            await hub.close()


@pytest.mark.asyncio
async def test_hub_start_and_close_cleanup_periodic_task(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector, period=0.05)
        await hub.start()
        await hub.start()
        await hub.close()
        await hub.close()
        assert hub.client_count == 0
        with pytest.raises(RuntimeError):
            await hub.start()


@pytest.mark.asyncio
async def test_hub_snapshot_async_keeps_event_loop_responsive(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        started = threading.Event()
        release = threading.Event()
        original = collector._collect_snapshot

        def blocking_collect(context, event=None):
            started.set()
            assert release.wait(timeout=2.0)
            return original(context, event)

        collector._collect_snapshot = blocking_collect  # type: ignore[method-assign]
        hub = TelemetryHub(collector)

        async def trigger() -> int | bool:
            return await hub.publish()

        publish_task = asyncio.create_task(trigger())
        try:
            loop = asyncio.get_running_loop()
            deadline = loop.time() + 2.0
            while not started.is_set():
                assert loop.time() < deadline
                await asyncio.sleep(0.005)

            heartbeat_ran = False

            async def heartbeat() -> None:
                nonlocal heartbeat_ran
                await asyncio.sleep(0.01)
                heartbeat_ran = True

            await asyncio.wait_for(heartbeat(), 0.5)
            assert heartbeat_ran is True
            assert not publish_task.done()
        finally:
            release.set()

        assert await asyncio.wait_for(publish_task, 2.0) == 0
        await hub.close()


@pytest.mark.asyncio
async def test_hub_close_cleans_connected_client_and_is_terminal(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector, period=0.05)
        await hub.start()
        socket = FakeWebSocket()
        connection = asyncio.create_task(hub.handle_socket(socket))
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            assert socket.accepted is True
            assert hub.client_count == 1
            sender = hub._clients[0].sender_task
            assert sender is not None

            await asyncio.wait_for(hub.close(), 2.0)
            assert hub.client_count == 0
            assert socket.closed is True
            assert hub._periodic_task is None
            assert hub._clients == []
            assert hub._connection_tasks == set()
            assert hub._sender_tasks == set()
            assert sender.done()
            try:
                await asyncio.wait_for(connection, 2.0)
            except asyncio.CancelledError:
                pass
            assert connection.done()
            assert await hub.publish() is False
            with pytest.raises(RuntimeError):
                await hub.start()
            current = asyncio.current_task()
            leftovers = [
                task
                for task in asyncio.all_tasks()
                if task is not current
                and not task.done()
                and task.get_name().startswith("le-maillon:telemetry")
            ]
            assert leftovers == []
            await hub.close()
        finally:
            if not connection.done():
                connection.cancel()
                try:
                    await connection
                except asyncio.CancelledError:
                    pass
            await hub.close()


@pytest.mark.asyncio
async def test_hub_handle_socket_closes_on_snapshot_error(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )

        async def failing_snapshot(event=None):
            raise RuntimeError("var/current en cours de reset")

        collector.snapshot_async = failing_snapshot  # type: ignore[method-assign]
        hub = TelemetryHub(collector)
        socket = FakeWebSocket()
        await asyncio.wait_for(hub.handle_socket(socket), 2.0)
        assert socket.accepted is True
        assert socket.closed is True
        assert hub.client_count == 0
        assert hub._connection_tasks == set()
        await hub.close()


@pytest.mark.asyncio
async def test_hub_periodic_ignores_reset_frame_then_retries_next_tick(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector, period=0.02)
        socket = FakeWebSocket()
        connection = asyncio.create_task(hub.handle_socket(socket))
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            original = collector.snapshot_async
            calls = 0

            async def flaky_snapshot(event=None):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise RuntimeError("var/current en cours de reset")
                return await original(event)

            collector.snapshot_async = flaky_snapshot  # type: ignore[method-assign]
            await hub.start()
            await _wait_until(lambda: len(socket.sent) >= 2)
            assert calls >= 2
            assert (
                socket.sent[0]["telemetry"]["run_id"] == simulator.run_id
            )
            assert (
                socket.sent[-1]["telemetry"]["run_id"] == simulator.run_id
            )
            periodic = hub._periodic_task
            assert periodic is not None and not periodic.done()
        finally:
            socket.disconnect()
            if not connection.done():
                try:
                    await asyncio.wait_for(connection, 2.0)
                except asyncio.CancelledError:
                    pass
            await hub.close()


def test_hub_real_starlette_websocket_accepts_and_sends_snapshot(
    tmp_path: Path,
) -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        from starlette.testclient import TestClient

    backend = _backend()
    simulator = NetworkSimulator(
        var_root=tmp_path,
        backend=backend,
        clock=SimulatedClock(start_ms=START_MS),
    )
    asyncio.run(simulator.configure(_config(backend)))
    collector = TelemetryCollector(
        simulator,
        monotonic_ns=FakeMonotonic(),
        psutil_module=FakePsutil(),
    )
    hub = TelemetryHub(collector)

    @asynccontextmanager
    async def lifespan(_app):
        try:
            yield
        finally:
            await hub.close()

    app = Starlette(
        routes=[WebSocketRoute("/ws/telemetry", hub.handle_socket)],
        lifespan=lifespan,
    )
    try:
        with TestClient(app) as client:
            with client.websocket_connect("/ws/telemetry") as socket:
                frame = socket.receive_json()
                assert frame["telemetry"]["run_id"] == simulator.run_id
                assert frame["telemetry"]["audit"]["sources"]["block_height"] == (
                    "archive"
                )
                assert hub.client_count == 1
            assert hub.client_count == 0
    finally:
        asyncio.run(simulator.close())


@pytest.mark.asyncio
async def test_emit_event_rolls_back_and_retries_without_double_count_or_frame(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        socket = FakeWebSocket()
        connection = asyncio.create_task(hub.handle_socket(socket))
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            original = collector.snapshot_async
            calls = 0

            async def flaky_snapshot(event=None):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise RuntimeError("snapshot transient")
                return await original(event)

            collector.snapshot_async = flaky_snapshot  # type: ignore[method-assign]
            with pytest.raises(RuntimeError):
                await hub.emit_event(
                    run_id, "evt-retry", "FRAUD_DETECTED", "alerte"
                )
            await asyncio.sleep(0.02)
            assert _event_frames(socket) == []
            assert collector.snapshot().metrics["fraud_alerts"] == 0

            published = await hub.emit_event(
                run_id, "evt-retry", "FRAUD_DETECTED", "alerte"
            )
            assert published is not None
            await _wait_until(lambda: len(_event_frames(socket)) == 1)
            assert collector.snapshot().metrics["fraud_alerts"] == 1
            assert await hub.emit_event(
                run_id, "evt-retry", "FRAUD_DETECTED", "alerte"
            ) is None
            await asyncio.sleep(0.02)
            assert len(_event_frames(socket)) == 1
        finally:
            socket.disconnect()
            await asyncio.wait_for(connection, 2.0)
            await hub.close()


@pytest.mark.asyncio
async def test_publish_event_direct_retry_same_object_after_transient_failure(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        socket = FakeWebSocket()
        connection = asyncio.create_task(hub.handle_socket(socket))
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            recorded = collector.record_event(
                run_id, "evt-direct", "FRAUD_DETECTED", "direct"
            )
            assert recorded is not None
            original = collector.snapshot_async
            calls = 0

            async def flaky_snapshot(event=None):
                nonlocal calls
                calls += 1
                if calls == 1:
                    raise RuntimeError("snapshot transient")
                return await original(event)

            collector.snapshot_async = flaky_snapshot  # type: ignore[method-assign]
            with pytest.raises(RuntimeError):
                await hub.publish_event(recorded)
            assert collector.snapshot().metrics["fraud_alerts"] == 1
            assert await hub.publish_event(recorded) is True
            await _wait_until(lambda: len(_event_frames(socket)) == 1)
            assert await hub.publish_event(recorded) is False
            await asyncio.sleep(0.02)
            assert len(_event_frames(socket)) == 1
            assert collector.snapshot().metrics["fraud_alerts"] == 1
        finally:
            socket.disconnect()
            await asyncio.wait_for(connection, 2.0)
            await hub.close()


@pytest.mark.asyncio
async def test_hub_emit_event_after_close_leaves_collector_audit_unchanged(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        await hub.close()
        before = collector.snapshot().to_dict()
        assert await hub.emit_event(
            run_id, "after-close", "FRAUD_DETECTED", "fermé"
        ) is None
        assert collector.snapshot().to_dict() == before
        assert collector.rollback_event(run_id, "after-close") is False
        assert collector.record_event(
            run_id, "after-close", "FRAUD_DETECTED", "fermé"
        ) is not None


@pytest.mark.asyncio
async def test_hub_close_waits_inflight_worker_during_emit_event_and_rolls_back(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        socket = FakeWebSocket()
        connection = asyncio.create_task(hub.handle_socket(socket))
        original = collector._collect_snapshot
        release = threading.Event()
        emit_task: asyncio.Task | None = None
        close_task: asyncio.Task | None = None
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            before = collector.snapshot().to_dict()
            started = threading.Event()
            finished = threading.Event()

            def blocking_collect(context, event=None):
                started.set()
                try:
                    assert release.wait(timeout=2.0)
                    return original(context, event)
                finally:
                    finished.set()

            collector._collect_snapshot = blocking_collect  # type: ignore[method-assign]
            emit_task = asyncio.create_task(
                hub.emit_event(
                    run_id, "evt-race", "FRAUD_DETECTED", "course"
                )
            )
            await _wait_thread_event(started)
            close_task = asyncio.create_task(hub.close())
            await asyncio.sleep(0.05)
            assert not close_task.done()
            assert not finished.is_set()
            sent_before = len(socket.sent)
            release.set()
            await asyncio.wait_for(close_task, 2.0)
            assert finished.is_set()
            assert await asyncio.wait_for(emit_task, 2.0) is None
            assert collector.rollback_event(run_id, "evt-race") is False
            assert len(socket.sent) == sent_before
            assert socket.closed is True
            assert hub.client_count == 0
            assert hub._snapshot_tasks == set()
            assert hub._connection_tasks == set()
            assert hub._sender_tasks == set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            assert collector.snapshot().to_dict() == before
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if emit_task is not None and not emit_task.done():
                emit_task.cancel()
                try:
                    await emit_task
                except (asyncio.CancelledError, Exception):
                    pass
            if close_task is not None and not close_task.done():
                try:
                    await asyncio.wait_for(close_task, 2.0)
                except (asyncio.CancelledError, Exception):
                    pass
            await hub.close()
            socket.disconnect()
            if not connection.done():
                connection.cancel()
                try:
                    await connection
                except (asyncio.CancelledError, Exception):
                    pass
            else:
                try:
                    await connection
                except (asyncio.CancelledError, Exception):
                    pass


@pytest.mark.asyncio
async def test_hub_close_from_snapshot_task_does_not_self_await(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        original = collector.snapshot_async
        closed = False

        async def closing_snapshot(event=None):
            nonlocal closed
            closed = True
            await hub.close()
            return await original(event)

        collector.snapshot_async = closing_snapshot  # type: ignore[method-assign]
        result = await asyncio.wait_for(hub.publish(), 1.0)
        assert result is False
        assert closed is True
        assert hub._snapshot_tasks == set()
        assert hub._clients == []
        assert await hub.publish() is False


@pytest.mark.asyncio
async def test_emit_event_real_concurrency_error_rolls_back_before_retry(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        socket = FakeWebSocket()
        connection = asyncio.create_task(hub.handle_socket(socket))
        original = collector._collect_snapshot
        release = threading.Event()
        emit_task: asyncio.Task | None = None
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            started = threading.Event()

            def blocking_collect(context, event=None):
                started.set()
                assert release.wait(timeout=2.0)
                return original(context, event)

            collector._collect_snapshot = blocking_collect  # type: ignore[method-assign]
            emit_task = asyncio.create_task(
                hub.emit_event(
                    run_id, "evt-real", "FRAUD_DETECTED", "concurrent"
                )
            )
            await _wait_thread_event(started)

            async def late_fraud(_sim, _config):
                return {"fraud_alerts": 5}

            result = await simulator.run_scenario(
                "late_after_capture", runner=late_fraud
            )
            assert result.status == "completed", result.error
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(emit_task, 2.0)
            await asyncio.sleep(0.02)
            assert _event_frames(socket) == []
            # La réservation a été annulée : l'ID est de nouveau disponible.
            assert collector.rollback_event(run_id, "evt-real") is False

            collector._collect_snapshot = original  # type: ignore[method-assign]
            emitted = await hub.emit_event(
                run_id, "evt-real", "FRAUD_DETECTED", "concurrent"
            )
            assert emitted is not None
            await _wait_until(lambda: len(_event_frames(socket)) == 1)
            frame = _event_frames(socket)[0]
            assert frame["event"]["event_id"] == "evt-real"
            telemetry = frame["telemetry"]
            assert telemetry["metrics"]["fraud_alerts"] == 5
            assert any(
                item["requested_name"] == "late_after_capture"
                for item in telemetry["scenario"]["results"]
            )
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if emit_task is not None and not emit_task.done():
                emit_task.cancel()
                try:
                    await emit_task
                except (asyncio.CancelledError, Exception):
                    pass
            socket.disconnect()
            await asyncio.wait_for(connection, 2.0)
            await hub.close()


@pytest.mark.asyncio
async def test_hub_rejects_concurrent_snapshot_mutation_without_mixed_frame_then_recovers(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        socket = FakeWebSocket()
        connection = asyncio.create_task(hub.handle_socket(socket))
        original = collector._collect_snapshot
        release = threading.Event()
        publish_task: asyncio.Task | None = None
        try:
            await _wait_until(lambda: len(socket.sent) >= 1)
            sent_before = len(socket.sent)
            started = threading.Event()

            def blocking_collect(context, event=None):
                started.set()
                assert release.wait(timeout=2.0)
                return original(context, event)

            collector._collect_snapshot = blocking_collect  # type: ignore[method-assign]
            publish_task = asyncio.create_task(hub.publish())
            await _wait_thread_event(started)

            async def late_scenario(_sim, _config):
                return {"fraud_alerts": 7}

            result = await simulator.run_scenario(
                "late_after_capture", runner=late_scenario
            )
            assert result.status == "completed", result.error
            release.set()
            with pytest.raises(ConcurrentSnapshotError):
                await asyncio.wait_for(publish_task, 2.0)
            await asyncio.sleep(0.02)
            assert len(socket.sent) == sent_before

            collector._collect_snapshot = original  # type: ignore[method-assign]
            assert await hub.publish() == 1
            await _wait_until(lambda: len(socket.sent) >= sent_before + 1)
            latest = socket.sent[-1]["telemetry"]
            assert latest["metrics"]["fraud_alerts"] == 7
            assert any(
                item["requested_name"] == "late_after_capture"
                for item in latest["scenario"]["results"]
            )
            for frame in socket.sent:
                telemetry = frame["telemetry"]
                has_result = any(
                    item["requested_name"] == "late_after_capture"
                    for item in telemetry["scenario"]["results"]
                )
                assert telemetry["metrics"]["fraud_alerts"] == (
                    7 if has_result else 0
                )
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if publish_task is not None and not publish_task.done():
                publish_task.cancel()
                try:
                    await publish_task
                except (asyncio.CancelledError, Exception):
                    pass
            socket.disconnect()
            await asyncio.wait_for(connection, 2.0)
            await hub.close()


def _client_for_queue(queue) -> SimpleNamespace:
    return SimpleNamespace(queue=queue, sender_task=None, websocket=None)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["publish", "publish_event"])
async def test_hub_external_cancellation_close_waits_effective_worker(
    tmp_path: Path,
    method: str,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=1)
        hub._clients.append(_client_for_queue(queue))
        original = collector._collect_snapshot
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()

        def blocking_collect(context, event=None):
            started.set()
            try:
                assert release.wait(timeout=5.0)
                return original(context, event)
            finally:
                finished.set()

        collector._collect_snapshot = blocking_collect  # type: ignore[method-assign]
        if method == "publish_event":
            event = collector.record_event(
                run_id, f"evt-cancel-{method}", "FRAUD_DETECTED", "annulé"
            )
            assert event is not None
            publication_task = asyncio.create_task(hub.publish_event(event))
        else:
            publication_task = asyncio.create_task(hub.publish())
        close_task: asyncio.Task | None = None
        try:
            await _wait_thread_event(started)
            assert len(hub._snapshot_tasks) == 1
            snapshot_task = next(iter(hub._snapshot_tasks))
            publication_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await publication_task

            close_task = asyncio.create_task(hub.close())
            await asyncio.sleep(0.05)
            assert not close_task.done()
            assert not finished.is_set()
            assert snapshot_task in hub._snapshot_tasks

            release.set()
            await asyncio.wait_for(close_task, 2.0)
            assert finished.is_set()
            assert snapshot_task.done()
            assert hub._snapshot_tasks == set()
            assert queue.empty()
        finally:
            release.set()
            collector._collect_snapshot = original  # type: ignore[method-assign]
            if started.is_set():
                await _wait_thread_event(finished)
            if not publication_task.done():
                publication_task.cancel()
            await asyncio.gather(publication_task, return_exceptions=True)
            if close_task is not None and not close_task.done():
                try:
                    await asyncio.wait_for(close_task, 2.0)
                except (asyncio.CancelledError, Exception):
                    pass
            await hub.close()


@pytest.mark.asyncio
async def test_hub_abandoned_shielded_snapshot_logs_late_exception_without_close(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=1)
        hub._clients.append(_client_for_queue(queue))
        started = asyncio.Event()
        release = asyncio.Event()
        failure = RuntimeError("échec snapshot shieldé tardif")

        async def failing_snapshot(event=None):
            started.set()
            await release.wait()
            raise failure

        collector.snapshot_async = failing_snapshot  # type: ignore[method-assign]
        caplog.set_level(logging.WARNING, logger="le_maillon.telemetry.hub")
        publication_task = asyncio.create_task(hub.publish())
        snapshot_task: asyncio.Task | None = None
        try:
            await asyncio.wait_for(started.wait(), 2.0)
            assert len(hub._snapshot_tasks) == 1
            snapshot_task = next(iter(hub._snapshot_tasks))
            publication_task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await publication_task

            # Aucun close() : la tâche interne abandonnée échoue après release.
            release.set()
            await _wait_until(
                lambda: snapshot_task.done()
                and snapshot_task not in hub._snapshot_tasks
            )
            assert not snapshot_task.cancelled()
            assert hub._snapshot_tasks == set()
            assert queue.empty()
            assert any(
                record.name == "le_maillon.telemetry.hub"
                and record.levelno == logging.WARNING
                and str(failure) in record.getMessage()
                for record in caplog.records
            )
        finally:
            release.set()
            if snapshot_task is not None:
                await _wait_until(lambda: snapshot_task.done())
                if not snapshot_task.cancelled():
                    # Nettoie aussi le RED historique sans masquer l'assertion
                    # du warning, effectuée avant cette récupération tardive.
                    snapshot_task.exception()
            await asyncio.gather(publication_task, return_exceptions=True)


class _FailingEnqueueQueue:
    def __init__(self) -> None:
        self.put_calls = 0

    def full(self) -> bool:
        return False

    def put_nowait(self, frame: dict) -> None:
        self.put_calls += 1
        raise RuntimeError("enqueue injecté après le premier client")


@pytest.mark.asyncio
async def test_hub_partial_broadcast_keeps_event_and_dedup_without_rollback(
    tmp_path: Path,
) -> None:
    async with _running_simulator(tmp_path) as (simulator, _backend_used):
        run_id = simulator.run_id
        assert run_id is not None
        collector = TelemetryCollector(
            simulator,
            monotonic_ns=FakeMonotonic(),
            psutil_module=FakePsutil(),
        )
        hub = TelemetryHub(collector)
        first_queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=1)
        failing_queue = _FailingEnqueueQueue()
        third_queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=1)
        hub._clients.extend(
            [
                _client_for_queue(first_queue),
                _client_for_queue(failing_queue),
                _client_for_queue(third_queue),
            ]
        )
        try:
            with pytest.raises(BroadcastPartialError) as caught:
                await hub.emit_event(
                    run_id, "evt-partial", "FRAUD_DETECTED", "partiel"
                )

            assert caught.value.delivered == 1
            assert caught.value.total == 3
            assert failing_queue.put_calls == 1
            assert first_queue.qsize() == 1
            assert third_queue.empty()
            frame = first_queue.get_nowait()
            assert frame["event"]["event_id"] == "evt-partial"
            assert collector.snapshot().metrics["fraud_alerts"] == 1
            assert collector.record_event(
                run_id, "evt-partial", "FRAUD_DETECTED", "doublon"
            ) is None
            assert (run_id, "evt-partial") in hub._published_event_ids

            retry = TelemetryEvent(
                event_id="evt-partial",
                run_id=run_id,
                type="FRAUD_DETECTED",
                message="retry interdit",
            )
            assert await hub.publish_event(retry) is False
            assert first_queue.empty()
            assert failing_queue.put_calls == 1
            assert third_queue.empty()
        finally:
            await hub.close()
