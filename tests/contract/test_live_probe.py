from __future__ import annotations

import base64
from hashlib import sha1
import json
from pathlib import Path
import socket
import struct
import threading

import pytest

import live_probe


ROOT = Path(__file__).resolve().parents[2]
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def server_frame(opcode: int, payload: bytes = b"", *, fin: bool = True) -> bytes:
    first = (0x80 if fin else 0) | opcode
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", first, length)
    elif length <= 0xFFFF:
        header = struct.pack("!BBH", first, 126, length)
    else:
        header = struct.pack("!BBQ", first, 127, length)
    return header + payload


def read_http_head(connection: socket.socket) -> bytes:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = connection.recv(4096)
        if not chunk:
            break
        data += chunk
    return data


def recv_exact(connection: socket.socket, length: int) -> bytes:
    data = b""
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        assert chunk, "connexion fermée pendant une frame"
        data += chunk
    return data


def read_client_frame(connection: socket.socket) -> tuple[int, bytes]:
    head = recv_exact(connection, 2)
    opcode = head[0] & 0x0F
    assert head[1] & 0x80, "une frame client doit être masquée"
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack("!H", recv_exact(connection, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", recv_exact(connection, 8))[0]
    mask = recv_exact(connection, 4)
    payload = recv_exact(connection, length)
    return opcode, bytes(value ^ mask[index % 4] for index, value in enumerate(payload))


class ScriptedServer:
    def __init__(self, *, valid_accept: bool = True, script: int = 0) -> None:
        self.valid_accept = valid_accept
        self.script = script
        self.received: list[tuple[int, bytes]] = []
        self.error: BaseException | None = None
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.listener.settimeout(5)
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self._run, daemon=True)

    @property
    def url(self) -> str:
        return f"ws://127.0.0.1:{self.port}/ws/telemetry"

    def __enter__(self) -> "ScriptedServer":
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.thread.join(timeout=5)
        self.listener.close()
        assert not self.thread.is_alive()
        if self.error is not None:
            raise self.error

    def _run(self) -> None:
        try:
            connection, _ = self.listener.accept()
            with connection:
                connection.settimeout(5)
                request = read_http_head(connection)
                headers = {}
                for line in request.split(b"\r\n")[1:]:
                    if b":" in line:
                        name, value = line.split(b":", 1)
                        headers[name.strip().lower()] = value.strip()
                key = headers[b"sec-websocket-key"]
                accept = base64.b64encode(sha1(key + GUID.encode()).digest())
                if not self.valid_accept:
                    accept = b"incorrect"
                response = (
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Connection: Upgrade\r\n"
                    b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
                )
                connection.sendall(response)
                if not self.valid_accept:
                    return
                if self.script == 1:
                    connection.sendall(
                        server_frame(1, b'{"telemetry":', fin=False)
                        + server_frame(9, b"ping")
                        + server_frame(0, b'"run"}', fin=True)
                    )
                    self.received.append(read_client_frame(connection))
                    self.received.append(read_client_frame(connection))
                elif self.script == 2:
                    connection.sendall(server_frame(8, struct.pack("!H", 1000)))
                    self.received.append(read_client_frame(connection))
        except BaseException as error:  # transmis au test principal
            self.error = error


ATTACK_SCENARIOS = (
    "attack_corrupt_node",
    "attack_sybil_flood",
    "byzantine_attack",
)
EXPECTED_SCENARIO_ORDER = [
    "first_payment",
    "attack_corrupt_node",
    "attack_sybil_flood",
    "byzantine_attack",
    "load_test",
    "load_ramp",
    "network_partition",
]


def telemetry_frame(run_id: str, height: int, archive_block_count: int) -> dict:
    empty = archive_block_count == 0
    archive = {
        "block_count": archive_block_count,
        "canonical_bytes": 0 if empty else archive_block_count * 10,
        "crypto_raw_bytes": 0 if empty else archive_block_count * 10,
    }
    return {
        "telemetry": {
            "run_id": run_id,
            "metrics": {"block_height": height},
            "storage": {
                "block_count": 0 if empty else archive_block_count * 4,
                "canonical_bytes": archive["canonical_bytes"],
                "crypto_raw_bytes": archive["crypto_raw_bytes"],
                "archive": archive,
            },
            "scenario": {"results": []},
        }
    }


def attack_result(
    name: str,
    before_height: int,
    before_archive: int,
    after_height: int,
    after_archive: int,
) -> dict:
    payload = {
        "height_before": before_height,
        "height_after": after_height,
        "archive_block_count_before": before_archive,
        "archive_block_count_after": after_archive,
        "archive_intact": True,
        "ledger_unchanged": True,
    }
    if name == "attack_corrupt_node":
        payload["fraud_alerts"] = 2
    elif name == "attack_sybil_flood":
        payload.update(
            fraud_alerts=2,
            spam_attempts=20,
            spam_rejected=20,
            quorum_lost=True,
        )
    elif name == "byzantine_attack":
        payload.update(fraud_alerts=4, rejected_transactions=20)
    else:
        raise AssertionError(name)
    return {"result": payload}


class SimulatedWebSocket:
    def __init__(self, transport: "SimulatedLiveTransport") -> None:
        self.transport = transport
        self.frames = [transport.snapshot()]
        self.closed = False

    def receive_json(self, timeout: float = 30) -> dict:
        if not self.frames:
            raise live_probe.WebSocketTimeout("timeout simulé")
        frame = self.frames.pop(0)
        if frame.get("event") is None:
            self.transport.operations.append(
                (
                    "snapshot",
                    self.transport.run_id,
                    self.transport.height,
                    self.transport.archive_block_count,
                )
            )
        return frame

    def close(self) -> None:
        self.closed = True


class SimulatedLiveTransport:
    """Transport HTTP/WebSocket en mémoire, sans socket ni serveur réel."""

    def __init__(self) -> None:
        self.run_counter = 0
        self.run_id = "run-0"
        self.height = 0
        self.archive_block_count = 0
        self.first_payment_done = False
        self.scenario_counter = 0
        self.operations: list[tuple] = []
        self.connections: list[SimulatedWebSocket] = []

    def snapshot(self) -> dict:
        return telemetry_frame(self.run_id, self.height, self.archive_block_count)

    def new_run(self) -> None:
        self.run_counter += 1
        self.run_id = f"run-{self.run_counter}"
        self.height = 0
        self.archive_block_count = 0

    def connect(self, url: str, timeout: float = 10) -> SimulatedWebSocket:
        connection = SimulatedWebSocket(self)
        self.connections.append(connection)
        return connection

    def request(
        self,
        base_url: str,
        method: str,
        path: str,
        *,
        payload: dict | None = None,
        headers: dict | None = None,
        timeout: float = 30,
    ) -> live_probe.HTTPResult:
        self.operations.append(("http", method, path))
        if method == "GET" and path == "/openapi.json":
            return live_probe.HTTPResult(200, {"paths": {}}, {}, 0)
        if method == "OPTIONS":
            origin = (headers or {}).get("Origin", "")
            return live_probe.HTTPResult(
                204, None, {"access-control-allow-origin": origin}, 0
            )
        if method == "POST" and path == "/config":
            self.new_run()
            return live_probe.HTTPResult(200, self.snapshot(), {}, 0)
        if method == "POST" and path == "/reset":
            self.new_run()
            return live_probe.HTTPResult(200, self.snapshot(), {}, 0)
        if method == "POST" and path == "/tx":
            assert payload is not None
            if payload.get("amount_eurc") == 12.1234567:
                return live_probe.HTTPResult(422, self.snapshot(), {}, 0)
            if not self.first_payment_done:
                return live_probe.HTTPResult(409, self.snapshot(), {}, 0)
            self.height += 1
            self.archive_block_count += 1
            body = self.snapshot()
            body.update(tx_id="tx-manuel-simule", status="accepted")
            return live_probe.HTTPResult(201, body, {}, 0)
        if method == "POST" and path.startswith("/scenario/"):
            return self.run_scenario(path.rsplit("/", 1)[1])
        raise AssertionError((method, path))

    def run_scenario(self, name: str) -> live_probe.HTTPResult:
        self.scenario_counter += 1
        scenario_id = f"scenario-{self.scenario_counter}"
        response = self.snapshot()
        response.update(
            name=name,
            scenario_id=scenario_id,
            status="running",
            telemetry_capture="pre_start",
        )
        before_height = self.height
        before_archive = self.archive_block_count
        failed = False
        result_payload: dict = {}
        if name == "first_payment":
            self.height = 2
            self.archive_block_count = 3
            self.first_payment_done = True
            result_payload = {
                "balances": {
                    "citizen-demo": 87_500_000,
                    "merchant-demo": 7_500_000,
                    "supplier-demo": 5_000_000,
                },
                "minted_total": 100_000_000,
                "burned_total": 0,
            }
        elif name in ATTACK_SCENARIOS:
            result_payload = attack_result(
                name,
                before_height,
                before_archive,
                before_height,
                before_archive,
            )["result"]
        elif name in {"load_test", "load_ramp"}:
            failed = before_height != 0 or before_archive != 0
            if not failed:
                self.height = 30
                self.archive_block_count = 31
                result_payload = {
                    "final_height": 30,
                    "parameters": {
                        "block_count": 30,
                        "tx_per_block": 2,
                        "burst_size": 2,
                        "max_burst_blocks": 5,
                        "total_transactions": 60,
                        "burst_count": 15,
                        "checkpoint_heights": [5, 10, 15, 20, 25, 30],
                        "checkpoint_interval": 5,
                        "retention_blocks": 20,
                    },
                    "archive": {"block_count": 31, "transaction_count": 60},
                }
        elif name == "network_partition":
            failed = before_height != 0 or before_archive != 0
            if not failed:
                self.height = 0
                self.archive_block_count = 1
                result_payload = {
                    "attempts": 3,
                    "groups": [["rpi-01", "rpi-02"], ["rpi-03", "rpi-04"]],
                    "quorum_required": 3,
                    "archive_block_count": 1,
                    "archive_heights_after": [0],
                    "archive_intact": True,
                    "commit_replay_idempotent": True,
                }
        else:
            raise AssertionError(name)

        status = "failed" if failed else "completed"
        result = {
            "scenario_id": scenario_id,
            "requested_name": name,
            "canonical_name": "load_test" if name == "load_ramp" else name,
            "status": status,
            "error": "précondition simulée absente" if failed else None,
            "result": result_payload,
        }
        frame = self.snapshot()
        frame["telemetry"]["scenario"] = {"results": [result]}
        suffix = "failed" if failed else "completed"
        frame["event"] = {
            "type": "SCENARIO_FAILED" if failed else "SCENARIO_COMPLETED",
            "event_id": f"{self.run_id}:{scenario_id}:{suffix}",
            "run_id": self.run_id,
            "message": f"Scénario {name} {scenario_id} terminé",
        }
        for connection in self.connections:
            if not connection.closed:
                connection.frames.append(frame)
        return live_probe.HTTPResult(202, response, {}, 0)


def test_client_frame_lengths_and_masks() -> None:
    for length, marker, extended_size in (
        (125, 125, 0),
        (126, 126, 2),
        (65536, 127, 8),
    ):
        payload = bytes(index % 251 for index in range(length))
        encoded = live_probe.encode_client_frame(
            1, payload, mask=b"\x01\x02\x03\x04"
        )
        assert encoded[0] == 0x81
        assert encoded[1] == 0x80 | marker
        offset = 2 + extended_size
        assert encoded[offset : offset + 4] == b"\x01\x02\x03\x04"
        masked = encoded[offset + 4 :]
        assert len(masked) == length
        assert bytes(
            value ^ b"\x01\x02\x03\x04"[index % 4]
            for index, value in enumerate(masked)
        ) == payload


def test_server_frame_lengths_are_decoded() -> None:
    client, server = socket.socketpair()
    websocket = live_probe.WebSocket(client)
    try:
        for length in (125, 126, 65536):
            payload = bytes(index % 251 for index in range(length))
            server.sendall(server_frame(1, payload))
            opcode, received = websocket.receive_message(timeout=2)
            assert opcode == 1
            assert received == payload
    finally:
        websocket.close()
        server.close()


def test_websocket_url_derivation() -> None:
    assert live_probe.derive_websocket_url("http://127.0.0.1:8000/") == (
        "ws://127.0.0.1:8000/ws/telemetry"
    )
    assert live_probe.derive_websocket_url("https://example.test/base") == (
        "wss://example.test/base/ws/telemetry"
    )


def test_handshake_fragmentation_and_ping_pong() -> None:
    with ScriptedServer(script=1) as server:
        with live_probe.WebSocket.connect(server.url, timeout=2) as websocket:
            assert websocket.receive_json(timeout=2) == {"telemetry": "run"}
    assert server.received[0] == (10, b"ping")
    assert server.received[1][0] == 8


def test_handshake_rejects_wrong_accept() -> None:
    with ScriptedServer(valid_accept=False) as server:
        with pytest.raises(live_probe.WebSocketError, match="Sec-WebSocket-Accept"):
            live_probe.WebSocket.connect(server.url, timeout=2)


def test_close_frame_is_answered() -> None:
    with ScriptedServer(script=2) as server:
        with live_probe.WebSocket.connect(server.url, timeout=2) as websocket:
            with pytest.raises(live_probe.WebSocketClosed):
                websocket.receive_message(timeout=2)
    assert server.received[0][0] == 8


def test_html_config_and_manual_tx_are_read_from_artifact() -> None:
    contract = live_probe.load_html_contract(ROOT / "Le maillon.html")
    assert contract.config["economy"]["monthly_injection_eurc"] == 20000
    assert contract.config["network"]["committee_size"] == 70
    assert contract.config["node_count"] == 4
    assert set(contract.scenarios) == set(live_probe.SCENARIO_ORDER)
    assert contract.tx["amount_eurc"] == 12.5
    assert contract.tx["from"] == "citizen-demo"
    assert contract.tx["to"] == "merchant-demo"
    assert contract.tx["memo"] == "Monnaie locale de test — paiement de test"
    assert contract.base_url == "http://localhost:8000"
    json.dumps(contract.config, allow_nan=False)


def test_main_returns_one_when_probe_is_not_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class FakeProbe:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def run(self) -> dict[str, object]:
            return {"ok": False, "scenarios": []}

    monkeypatch.setattr(live_probe, "LiveProbe", FakeProbe)
    results_path = tmp_path / "results.json"

    assert live_probe.main(["--results", str(results_path)]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {
        "ok": False,
        "results": str(results_path),
        "scenarios": 0,
    }
    assert captured.err == ""


def test_main_returns_zero_when_probe_is_ok(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class FakeProbe:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def run(self) -> dict[str, object]:
            return {"ok": True, "scenarios": []}

    monkeypatch.setattr(live_probe, "LiveProbe", FakeProbe)
    results_path = tmp_path / "results.json"

    assert live_probe.main(["--results", str(results_path)]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {
        "ok": True,
        "results": str(results_path),
        "scenarios": 0,
    }
    assert captured.err == ""


def test_main_returns_one_when_probe_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    class FailingProbe:
        def __init__(self, *args: object, **kwargs: object) -> None:
            pass

        def run(self) -> dict[str, object]:
            raise RuntimeError("boom")

    monkeypatch.setattr(live_probe, "LiveProbe", FailingProbe)

    assert live_probe.main(["--results", str(tmp_path / "results.json")]) == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "ECHEC sonde live: RuntimeError: boom" in captured.err


@pytest.mark.parametrize("name", ["load_test", "load_ramp"])
def test_load_checkpoint_oracle_excludes_genesis(name: str) -> None:
    checkpoint_heights = [5, 10, 15, 20, 25, 30]
    result = {"result": {"parameters": {"checkpoint_heights": checkpoint_heights}}}

    checks = live_probe._oracle_checks(
        name,
        result,
        telemetry_frame("run-load", 30, 31),
    )
    checkpoint = next(
        check
        for check in checks
        if check["check"] == "parameters.checkpoint_heights"
    )

    assert checkpoint["actual"] == checkpoint_heights
    assert checkpoint["expected"] == checkpoint_heights
    assert checkpoint["ok"] is True
    assert 0 not in checkpoint["actual"]


@pytest.mark.parametrize("name", ATTACK_SCENARIOS)
def test_attack_oracle_accepts_dynamic_equal_height_and_archive(name: str) -> None:
    before = telemetry_frame("run-initial", 7, 11)
    after = telemetry_frame("run-initial", 7, 11)
    result = attack_result(name, 7, 11, 7, 11)

    checks = live_probe._oracle_checks(
        name,
        result,
        after,
        before_frame=before,
        after_frame=after,
    )

    assert checks
    assert all(check["ok"] for check in checks), checks


@pytest.mark.parametrize("name", ATTACK_SCENARIOS)
@pytest.mark.parametrize(
    ("after_height", "after_archive", "failed_check"),
    [
        (8, 11, "telemetry_height_unchanged"),
        (7, 12, "telemetry_archive_block_count_unchanged"),
    ],
)
def test_attack_oracle_refuses_height_or_archive_mutation(
    name: str,
    after_height: int,
    after_archive: int,
    failed_check: str,
) -> None:
    before = telemetry_frame("run-initial", 7, 11)
    after = telemetry_frame("run-initial", after_height, after_archive)
    result = attack_result(name, 7, 11, after_height, after_archive)

    checks = live_probe._oracle_checks(
        name,
        result,
        after,
        before_frame=before,
        after_frame=after,
    )
    by_label = {check["check"]: check for check in checks}

    assert not by_label[failed_check]["ok"]
    assert not all(check["ok"] for check in checks)


@pytest.mark.parametrize(
    ("height", "archive_block_count", "failed_check"),
    [(1, 11, "setup_height"), (7, 2, "setup_archive_block_count")],
)
def test_attack_oracle_requires_documented_setup(
    height: int,
    archive_block_count: int,
    failed_check: str,
) -> None:
    before = telemetry_frame("run-initial", height, archive_block_count)
    result = attack_result(
        "attack_corrupt_node",
        height,
        archive_block_count,
        height,
        archive_block_count,
    )

    checks = live_probe._oracle_checks(
        "attack_corrupt_node",
        result,
        before,
        before_frame=before,
        after_frame=before,
    )
    by_label = {check["check"]: check for check in checks}

    assert not by_label[failed_check]["ok"]


def test_live_probe_sequence_resets_and_reset_events(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = SimulatedLiveTransport()
    monkeypatch.setattr(live_probe, "http_request", transport.request)
    monkeypatch.setattr(
        live_probe.WebSocket,
        "connect",
        staticmethod(transport.connect),
    )
    results_path = tmp_path / "live-results.json"
    probe = live_probe.LiveProbe(
        "http://simulated.test",
        ROOT / "Le maillon.html",
        results_path,
        observe_seconds=0,
    )

    results = probe.run()

    assert results["ok"] is True, results["failures"]
    assert [scenario["name"] for scenario in results["scenarios"]] == (
        EXPECTED_SCENARIO_ORDER
    )
    assert all(scenario["ok"] for scenario in results["scenarios"])

    mutations = [
        operation
        for operation in transport.operations
        if operation[0] == "http"
        and operation[1] == "POST"
        and (
            operation[2] in {"/reset", "/tx"}
            or operation[2].startswith("/scenario/")
        )
    ]
    assert mutations == [
        ("http", "POST", "/reset"),
        ("http", "POST", "/tx"),
        ("http", "POST", "/tx"),
        ("http", "POST", "/scenario/first_payment"),
        ("http", "POST", "/tx"),
        ("http", "POST", "/scenario/attack_corrupt_node"),
        ("http", "POST", "/scenario/attack_sybil_flood"),
        ("http", "POST", "/scenario/byzantine_attack"),
        ("http", "POST", "/reset"),
        ("http", "POST", "/scenario/load_test"),
        ("http", "POST", "/reset"),
        ("http", "POST", "/scenario/load_ramp"),
        ("http", "POST", "/reset"),
        ("http", "POST", "/scenario/network_partition"),
        ("http", "POST", "/reset"),
    ]

    for name in ("load_test", "load_ramp", "network_partition"):
        scenario_index = transport.operations.index(
            ("http", "POST", f"/scenario/{name}")
        )
        snapshot = transport.operations[scenario_index - 1]
        assert snapshot[0] == "snapshot"
        assert snapshot[2:] == (0, 0)
        assert transport.operations[scenario_index - 2] == (
            "http",
            "POST",
            "/reset",
        )

    events = results["reset_events"]
    assert [event["label"] for event in events] == [
        "reset_initial",
        "reset_before_load_test",
        "reset_before_load_ramp",
        "reset_before_network_partition",
        "reset_final",
    ]
    assert [event["execution_order"] for event in events] == [1, 2, 3, 4, 5]
    assert all(event["status"] == 200 for event in events)
    assert all(event["height"] == 0 for event in events)
    assert all(event["archive_block_count"] == 0 for event in events)
    assert all(event["reason"] for event in events)
    assert "load_test.py" in events[1]["reason"]
    assert "load_test.py" in events[2]["reason"]
    assert "partition.py" in events[3]["reason"]
    assert len({event["new_run_id"] for event in events}) == 5
    for previous, current in zip(events, events[1:]):
        assert previous["new_run_id"] != current["new_run_id"]
        assert current["previous_run_id"] == previous["new_run_id"]

    scenarios = {scenario["name"]: scenario for scenario in results["scenarios"]}
    assert events[1]["new_run_id"] == scenarios["load_test"]["run_id"]
    assert events[2]["new_run_id"] == scenarios["load_ramp"]["run_id"]
    assert events[3]["new_run_id"] == scenarios["network_partition"]["run_id"]
    assert results["final_reset"]["observed_events_during_window"] == []
    assert json.loads(results_path.read_text(encoding="utf-8"))["ok"] is True
