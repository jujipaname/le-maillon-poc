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
