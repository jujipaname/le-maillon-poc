"""Sonde HTTP/WebSocket du contrat P0, sans dépendance WebSocket externe.

Le client WebSocket est volontairement écrit avec la bibliothèque standard.
Le parcours live lit les valeurs et les corps dans ``Le maillon.html`` ; il ne
reconstitue pas une configuration métier à partir des défauts Python.
"""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from hashlib import sha1, sha256
from html.parser import HTMLParser
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import struct
import sys
import time
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HTML = ROOT / "Le maillon.html"
DEFAULT_RESULTS = (
    ROOT / ".superpowers" / "sdd" / "PLAN_P0" / "task-19-live-results.json"
)
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
SCENARIO_ORDER = (
    "first_payment",
    "attack_corrupt_node",
    "attack_sybil_flood",
    "byzantine_attack",
    "load_test",
    "load_ramp",
    "network_partition",
)
ATTACK_SCENARIOS = {
    "attack_corrupt_node",
    "attack_sybil_flood",
    "byzantine_attack",
}
RESET_REASONS = {
    "reset_initial": (
        "Run initial : genèse vide, hauteur 0 et archive 0 requises par la sonde"
    ),
    "reset_before_load_test": (
        "Genèse vide à la hauteur 0 requise par load_test.py"
    ),
    "reset_before_load_ramp": (
        "Genèse vide à la hauteur 0 requise par load_test.py pour load_ramp"
    ),
    "reset_before_network_partition": (
        "Hauteur 0, stockages actifs et archive vides requis par partition.py"
    ),
    "reset_final": "Nettoyage final sans rejeu des scénarios",
}
ECONOMY_FIELDS = {
    "monthly_injection_eurc": "injection",
    "exit_fee_pct": "fee",
    "monthly_reconversion_quota_pct": "quota",
    "lock_duration_days": "delay",
    "b2b_bonus_pct": "bonus",
    "local_density_pct": "density",
    "simulation_months": "months",
}
NETWORK_FIELDS = {
    "users": "n_users",
    "merchant_rpi": "n_merchants",
    "citizen_rpi": "n_citizens",
    "availability_pct": "n_uptime",
    "malicious_pct": "n_malicious",
    "sybil_bond_pct": "n_guard",
    "committee_size": "n_committee",
}


class ProbeError(RuntimeError):
    """Écart de contrat ou échec de la sonde."""


class WebSocketError(ProbeError):
    """Erreur de handshake ou de frame WebSocket."""


class WebSocketTimeout(WebSocketError):
    """Deadline WebSocket expirée."""


class WebSocketClosed(WebSocketError):
    """Frame close reçue du pair."""

    def __init__(self, code: int | None = None, reason: str = "") -> None:
        self.code = code
        self.reason = reason
        super().__init__(f"WebSocket fermé ({code}: {reason})")


@dataclass(frozen=True)
class HTMLContract:
    config: dict[str, Any]
    scenarios: tuple[str, ...]
    tx: dict[str, Any]
    base_url: str
    reset_node_count: int


@dataclass(frozen=True)
class HTTPResult:
    status: int
    body: Any
    headers: dict[str, str]
    duration_s: float


class _HTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.inputs: dict[str, str] = {}
        self.scenarios: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        attributes = dict(attrs)
        element_id = attributes.get("id")
        if tag == "input" and element_id and "value" in attributes:
            self.inputs[element_id] = attributes["value"] or ""
        classes = (attributes.get("class") or "").split()
        if tag == "button" and "p0-launch" in classes:
            scenario = attributes.get("data-scenario")
            if scenario:
                self.scenarios.append(scenario)


def _json_number(raw: str, label: str) -> int | float:
    """Traduit la valeur d'un input en nombre JSON fini, sans NaN."""
    value = raw.strip()
    if not value:
        raise ProbeError(f"valeur HTML vide pour {label}")
    try:
        number = Decimal(value)
    except InvalidOperation as exc:
        raise ProbeError(f"valeur HTML non numérique pour {label}: {raw!r}") from exc
    if not number.is_finite():
        raise ProbeError(f"valeur HTML non finie pour {label}")
    if number == number.to_integral_value():
        return int(number)
    result = float(number)
    if not math.isfinite(result):
        raise ProbeError(f"valeur HTML hors plage float pour {label}")
    return result


def _line(text: str, prefix: str) -> str:
    matches = [line for line in text.splitlines() if line.startswith(prefix)]
    if len(matches) != 1:
        raise ProbeError(f"ligne HTML unique attendue: {prefix}")
    return matches[0]


def load_html_contract(path: str | Path = DEFAULT_HTML) -> HTMLContract:
    """Extrait les corps réellement présents dans l'artefact HTML."""
    text = Path(path).read_text(encoding="utf-8")
    parser = _HTMLParser()
    parser.feed(text)

    config_line = _line(text, "function p0Config()")
    if "node_count:Math.max(4,p0.nodes.length||4)" not in config_line:
        raise ProbeError("node_count p0Config() inattendu")
    try:
        economy_source = config_line.split("economy:{", 1)[1].split(
            "},network:{", 1
        )[0]
        network_source = config_line.split("},network:{", 1)[1].split(
            "},node_count:", 1
        )[0]
    except IndexError as exc:
        raise ProbeError("structure p0Config() illisible") from exc

    def extract(source: str, expected: dict[str, str], group: str) -> dict[str, Any]:
        found = re.findall(
            r"([A-Za-z_][A-Za-z0-9_]*):\+(inputs|netInputs)\."
            r"([A-Za-z_][A-Za-z0-9_]*)\.value",
            source,
        )
        values = {field: (source_name, input_id) for field, source_name, input_id in found}
        if set(values) != set(expected):
            raise ProbeError(f"champs {group} HTML inattendus: {sorted(values)}")
        result: dict[str, Any] = {}
        for field, input_id in expected.items():
            source_name, actual_input = values[field]
            wanted_source = "inputs" if group == "economy" else "netInputs"
            if source_name != wanted_source or actual_input != input_id:
                raise ProbeError(f"liaison HTML inattendue pour {field}")
            if input_id not in parser.inputs:
                raise ProbeError(f"input HTML absent: {input_id}")
            result[field] = _json_number(parser.inputs[input_id], input_id)
        return result

    economy = extract(economy_source, ECONOMY_FIELDS, "economy")
    network = extract(network_source, NETWORK_FIELDS, "network")
    reset_line = _line(text, "$('p0Reset').addEventListener")
    reset_match = re.search(r"p0Post\('/reset',\{node_count:(\d+),config:p0Config\(\)\}\)", reset_line)
    if reset_match is None:
        raise ProbeError("corps /reset HTML illisible")
    reset_node_count = int(reset_match.group(1))

    tx_line = _line(text, "$('p0Tx').addEventListener")
    amount_match = re.search(r"amount_eurc:Number\(\$\('([^']+)'\)\.value\)", tx_line)
    from_match = re.search(r"from:'([^']+)'", tx_line)
    to_match = re.search(r"to:'([^']+)'", tx_line)
    memo_match = re.search(r"memo:\$\('([^']+)'\)\.value\.trim\(\)", tx_line)
    if not all((amount_match, from_match, to_match, memo_match)):
        raise ProbeError("corps /tx HTML illisible")
    assert amount_match and from_match and to_match and memo_match
    amount_id = amount_match.group(1)
    memo_id = memo_match.group(1)
    for input_id in (amount_id, memo_id):
        if input_id not in parser.inputs:
            raise ProbeError(f"input HTML absent: {input_id}")
    tx = {
        "amount_eurc": _json_number(parser.inputs[amount_id], amount_id),
        "from": from_match.group(1),
        "to": to_match.group(1),
        "memo": parser.inputs[memo_id].strip(),
    }
    if "p0Post('/tx',body)" not in tx_line:
        raise ProbeError("appel /tx HTML inattendu")

    if len(parser.scenarios) != 7 or set(parser.scenarios) != set(SCENARIO_ORDER):
        raise ProbeError(f"scénarios HTML inattendus: {parser.scenarios}")
    base_url = parser.inputs.get("p0BaseUrl", "").strip()
    if not base_url:
        raise ProbeError("URL de base HTML absente")
    config = {
        "economy": economy,
        "network": network,
        "node_count": reset_node_count,
    }
    # Vérifie immédiatement que la sonde ne produira jamais du JSON non standard.
    json.dumps(config, allow_nan=False)
    json.dumps(tx, allow_nan=False)
    return HTMLContract(
        config=config,
        scenarios=tuple(parser.scenarios),
        tx=tx,
        base_url=base_url,
        reset_node_count=reset_node_count,
    )


def derive_websocket_url(base_url: str) -> str:
    """Reprend la dérivation du HTML, y compris un éventuel préfixe de chemin."""
    base = re.sub(r"/$", "", base_url.strip())
    if re.match(r"^https:/", base, re.IGNORECASE):
        base = re.sub(r"^https:", "wss:", base, flags=re.IGNORECASE)
    elif re.match(r"^http:/", base, re.IGNORECASE):
        base = re.sub(r"^http:", "ws:", base, flags=re.IGNORECASE)
    else:
        raise WebSocketError("l'URL de base doit être http:// ou https://")
    parsed = urlsplit(base)
    if parsed.scheme not in {"ws", "wss"} or not parsed.hostname:
        raise WebSocketError("URL WebSocket invalide")
    if parsed.query or parsed.fragment:
        raise WebSocketError("query/fragment non supportés dans l'URL de base")
    return base + "/ws/telemetry"


def encode_client_frame(
    opcode: int, payload: bytes = b"", *, mask: bytes | None = None, fin: bool = True
) -> bytes:
    """Encode une frame client FIN/masquée avec longueur 7, 16 ou 64 bits."""
    if not 0 <= opcode <= 15:
        raise ValueError("opcode WebSocket invalide")
    if not isinstance(payload, bytes):
        raise TypeError("payload doit être bytes")
    mask = secrets.token_bytes(4) if mask is None else mask
    if len(mask) != 4:
        raise ValueError("le masque WebSocket doit contenir quatre octets")
    length = len(payload)
    first = (0x80 if fin else 0) | opcode
    if length < 126:
        header = struct.pack("!BB", first, 0x80 | length)
    elif length <= 0xFFFF:
        header = struct.pack("!BBH", first, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", first, 0x80 | 127, length)
    masked = bytes(value ^ mask[index % 4] for index, value in enumerate(payload))
    return header + mask + masked


class WebSocket:
    """Petit client RFC 6455 synchrone, sans package tiers."""

    def __init__(self, connection: socket.socket, buffered: bytes = b"") -> None:
        self._connection = connection
        self._buffer = buffered
        self._fragment_opcode: int | None = None
        self._fragments: list[bytes] = []
        self._close_sent = False
        self._closed = False

    @classmethod
    def connect(cls, url: str, timeout: float = 10) -> "WebSocket":
        parsed = urlsplit(url)
        if parsed.scheme not in {"ws", "wss"} or not parsed.hostname:
            raise WebSocketError("URL WebSocket invalide")
        if parsed.username or parsed.password:
            raise WebSocketError("credentials dans l'URL WebSocket refusés")
        port = parsed.port or (443 if parsed.scheme == "wss" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        connection = socket.create_connection((parsed.hostname, port), timeout=timeout)
        try:
            if parsed.scheme == "wss":
                connection = ssl.create_default_context().wrap_socket(
                    connection, server_hostname=parsed.hostname
                )
            connection.settimeout(timeout)
            key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
            host = parsed.hostname
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            default_port = 443 if parsed.scheme == "wss" else 80
            if port != default_port:
                host += f":{port}"
            request = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
            connection.sendall(request)
            response = b""
            while b"\r\n\r\n" not in response:
                chunk = connection.recv(4096)
                if not chunk:
                    raise WebSocketError("handshake WebSocket interrompu")
                response += chunk
                if len(response) > 65536:
                    raise WebSocketError("en-têtes de handshake trop longs")
            head, buffered = response.split(b"\r\n\r\n", 1)
            lines = head.split(b"\r\n")
            status_parts = lines[0].split(b" ", 2)
            if len(status_parts) < 2 or status_parts[1] != b"101":
                raise WebSocketError(f"handshake WebSocket refusé: {lines[0]!r}")
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if b":" not in line:
                    raise WebSocketError("en-tête de handshake invalide")
                name, value = line.split(b":", 1)
                headers[name.strip().lower().decode("ascii")] = value.strip().decode(
                    "latin-1"
                )
            if headers.get("upgrade", "").lower() != "websocket":
                raise WebSocketError("en-tête Upgrade WebSocket absent")
            if "upgrade" not in {
                item.strip().lower() for item in headers.get("connection", "").split(",")
            }:
                raise WebSocketError("en-tête Connection Upgrade absent")
            expected = base64.b64encode(
                sha1((key + WS_GUID).encode("ascii")).digest()
            ).decode("ascii")
            if headers.get("sec-websocket-accept") != expected:
                raise WebSocketError("Sec-WebSocket-Accept invalide")
            return cls(connection, buffered)
        except Exception:
            connection.close()
            raise

    def __enter__(self) -> "WebSocket":
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _read_exact(self, length: int, deadline: float) -> bytes:
        while len(self._buffer) < length:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise WebSocketTimeout("deadline WebSocket expirée")
            self._connection.settimeout(remaining)
            try:
                chunk = self._connection.recv(max(4096, length - len(self._buffer)))
            except (socket.timeout, TimeoutError) as exc:
                raise WebSocketTimeout("deadline WebSocket expirée") from exc
            if not chunk:
                raise WebSocketClosed()
            self._buffer += chunk
        result, self._buffer = self._buffer[:length], self._buffer[length:]
        return result

    def _send_frame(
        self, opcode: int, payload: bytes = b"", *, fin: bool = True
    ) -> None:
        if self._closed:
            raise WebSocketClosed()
        self._connection.sendall(encode_client_frame(opcode, payload, fin=fin))

    def send_json(self, value: Any) -> None:
        payload = json.dumps(value, allow_nan=False, separators=(",", ":")).encode(
            "utf-8"
        )
        self._send_frame(1, payload)

    def _send_close(self, code: int = 1000, reason: bytes = b"") -> None:
        if not self._close_sent and not self._closed:
            self._send_frame(8, struct.pack("!H", code) + reason)
            self._close_sent = True

    def receive_message(self, timeout: float = 30) -> tuple[int, bytes]:
        """Retourne ``(opcode, payload)`` en gérant fragmentation et contrôle."""
        deadline = time.monotonic() + timeout
        while True:
            head = self._read_exact(2, deadline)
            fin = bool(head[0] & 0x80)
            if head[0] & 0x70:
                raise WebSocketError("bits RSV WebSocket non nuls")
            opcode = head[0] & 0x0F
            masked = bool(head[1] & 0x80)
            if masked:
                raise WebSocketError("une frame serveur ne doit pas être masquée")
            length = head[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2, deadline))[0]
                if length < 126:
                    raise WebSocketError("longueur WebSocket 16 bits non canonique")
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8, deadline))[0]
                if length <= 0xFFFF or length & (1 << 63):
                    raise WebSocketError("longueur WebSocket 64 bits invalide")
            if opcode >= 8 and (not fin or length > 125):
                raise WebSocketError("frame de contrôle WebSocket invalide")
            mask = self._read_exact(4, deadline) if masked else b""
            payload = self._read_exact(length, deadline)
            if masked:
                payload = bytes(
                    value ^ mask[index % 4] for index, value in enumerate(payload)
                )

            if opcode == 8:
                if len(payload) == 1:
                    raise WebSocketError("payload close WebSocket invalide")
                code = struct.unpack("!H", payload[:2])[0] if payload else None
                reason = payload[2:].decode("utf-8", errors="replace") if payload else ""
                self._send_close(code or 1000)
                self._closed = True
                raise WebSocketClosed(code, reason)
            if opcode == 9:
                self._send_frame(10, payload)
                continue
            if opcode == 10:
                continue
            if opcode not in {0, 1, 2}:
                raise WebSocketError(f"opcode WebSocket inconnu: {opcode}")
            if opcode == 0:
                if self._fragment_opcode is None:
                    raise WebSocketError("continuation WebSocket sans fragment initial")
                self._fragments.append(payload)
                if not fin:
                    continue
                original_opcode = self._fragment_opcode
                complete = b"".join(self._fragments)
                self._fragment_opcode = None
                self._fragments = []
                return original_opcode, complete
            if self._fragment_opcode is not None:
                raise WebSocketError("nouvelle frame pendant une fragmentation")
            if fin:
                return opcode, payload
            self._fragment_opcode = opcode
            self._fragments = [payload]

    def receive_json(self, timeout: float = 30) -> Any:
        opcode, payload = self.receive_message(timeout)
        if opcode != 1:
            raise WebSocketError("frame WebSocket JSON texte attendue")
        try:
            return json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise WebSocketError("frame WebSocket JSON invalide") from exc

    def close(self) -> None:
        if not self._closed:
            try:
                self._send_close(1000)
            except (OSError, WebSocketError):
                pass
            self._closed = True
        try:
            self._connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self._connection.close()


def http_request(
    base_url: str,
    method: str,
    path: str,
    *,
    payload: Any = None,
    headers: dict[str, str] | None = None,
    timeout: float = 30,
) -> HTTPResult:
    """Effectue une requête HTTP et conserve aussi les erreurs HTTP."""
    body = None
    request_headers = dict(headers or {})
    if payload is not None:
        body = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode(
            "utf-8"
        )
        request_headers.setdefault("Content-Type", "application/json")
    request = Request(
        base_url.rstrip("/") + path,
        data=body,
        headers=request_headers,
        method=method,
    )
    started = time.monotonic()
    try:
        response = urlopen(request, timeout=timeout)
    except HTTPError as exc:
        response = exc
    try:
        raw = response.read()
        response_headers = {key.lower(): value for key, value in response.headers.items()}
        status = response.status
    finally:
        response.close()
    duration = time.monotonic() - started
    if not raw:
        decoded: Any = None
    else:
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            decoded = raw.decode("utf-8", errors="replace")
    return HTTPResult(status, decoded, response_headers, duration)


def _safe_evidence(value: Any, key: str = "") -> Any:
    """Évite d'écrire des clés privées, signatures ou gros objets métier."""
    sensitive_exact = {
        "secret",
        "secret_key",
        "private_key",
        "public_key",
        "signature",
        "keypair",
        "proof_bundle",
        "light_proof",
        "fragments",
        "blocks",
        "mint",
        "b2c",
        "b2b",
    }
    if key.lower() in sensitive_exact or key.lower().endswith("_secret_key"):
        return "[redacted]"
    if isinstance(value, dict):
        return {str(k): _safe_evidence(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_safe_evidence(item) for item in value]
    if isinstance(value, bytes):
        return "[bytes redacted]"
    if isinstance(value, float) and not math.isfinite(value):
        return repr(value)
    if isinstance(value, str) and len(value) > 4096:
        return value[:4096] + "…[truncated]"
    return value


def _telemetry(frame: Any) -> dict[str, Any]:
    if not isinstance(frame, dict) or not isinstance(frame.get("telemetry"), dict):
        raise ProbeError("frame sans objet telemetry")
    return frame["telemetry"]


def _run_id(frame: Any) -> str:
    telemetry = _telemetry(frame)
    run_id = telemetry.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise ProbeError("run_id absent de la télémétrie")
    return run_id


def _height(frame: Any) -> int:
    metrics = _telemetry(frame).get("metrics")
    if not isinstance(metrics, dict) or not isinstance(metrics.get("block_height"), int):
        raise ProbeError("block_height absent de la télémétrie")
    return metrics["block_height"]


def _archive_block_count(frame: Any) -> int:
    storage = _telemetry(frame).get("storage")
    archive = storage.get("archive") if isinstance(storage, dict) else None
    if not isinstance(archive, dict) or not isinstance(archive.get("block_count"), int):
        raise ProbeError("archive.block_count absent de la télémétrie")
    return archive["block_count"]


def _storage_is_empty(frame: Any) -> bool:
    storage = _telemetry(frame).get("storage")
    if not isinstance(storage, dict):
        return False
    archive = storage.get("archive")
    if not isinstance(archive, dict):
        return False
    fields = ("block_count", "canonical_bytes", "crypto_raw_bytes")
    return all(storage.get(field) == 0 for field in fields) and all(
        archive.get(field) == 0 for field in fields
    )


def _state_evidence(frame: Any) -> dict[str, Any]:
    return {
        "run_id": _run_id(frame),
        "height": _height(frame),
        "archive_block_count": _archive_block_count(frame),
    }


def _attack_setup_checks(frame: Any) -> list[dict[str, Any]]:
    height = _height(frame)
    archive_block_count = _archive_block_count(frame)
    return [
        {
            "check": "setup_height",
            "actual": height,
            "expected": ">= 2",
            "ok": height >= 2,
        },
        {
            "check": "setup_archive_block_count",
            "actual": archive_block_count,
            "expected": ">= 3",
            "ok": archive_block_count >= 3,
        },
    ]


def _event(frame: Any) -> dict[str, Any] | None:
    if not isinstance(frame, dict):
        return None
    event = frame.get("event")
    if event is None:
        event = _telemetry(frame).get("event")
    return event if isinstance(event, dict) else None


def _scenario_result(frame: Any, scenario_id: str) -> dict[str, Any] | None:
    scenario = _telemetry(frame).get("scenario")
    if not isinstance(scenario, dict) or not isinstance(scenario.get("results"), list):
        return None
    for result in scenario["results"]:
        if isinstance(result, dict) and result.get("scenario_id") == scenario_id:
            return result
    return None


def _snapshot_signature(frame: Any) -> dict[str, Any]:
    """Parties métier comparables avant/après un refus, hors mesures host."""
    telemetry = _telemetry(frame)
    return {
        "run_id": telemetry.get("run_id"),
        "block_height": telemetry.get("metrics", {}).get("block_height"),
        "economy": telemetry.get("economy"),
        "archive": telemetry.get("storage", {}).get("archive"),
        "scenario": telemetry.get("scenario"),
    }


def _oracle_checks(
    name: str,
    result: dict[str, Any],
    frame: Any,
    *,
    before_frame: Any = None,
    after_frame: Any = None,
) -> list[dict[str, Any]]:
    """Reprend les oracles publics des tests de scénarios, sans nouvelle règle."""
    checks: list[dict[str, Any]] = []

    def check(label: str, actual: Any, expected: Any) -> None:
        checks.append(
            {
                "check": label,
                "actual": actual,
                "expected": expected,
                "ok": actual == expected,
            }
        )

    payload = result.get("result")
    if not isinstance(payload, dict):
        payload = {}
    if name == "first_payment":
        check(
            "balances",
            payload.get("balances"),
            {
                "citizen-demo": 87_500_000,
                "merchant-demo": 7_500_000,
                "supplier-demo": 5_000_000,
            },
        )
        check("minted_total", payload.get("minted_total"), 100_000_000)
        check("burned_total", payload.get("burned_total"), 0)
        check("height_after_first_payment", _height(frame), 2)
    elif name in {"load_test", "load_ramp"}:
        check("final_height", payload.get("final_height"), 30)
        parameters = payload.get("parameters")
        parameters = parameters if isinstance(parameters, dict) else {}
        check("parameters.block_count", parameters.get("block_count"), 30)
        check("parameters.tx_per_block", parameters.get("tx_per_block"), 2)
        burst_size = parameters.get("burst_size")
        checks.append(
            {
                "check": "parameters.burst_size",
                "actual": burst_size,
                "expected": "entier entre 1 et 5",
                "ok": isinstance(burst_size, int)
                and not isinstance(burst_size, bool)
                and 1 <= burst_size <= 5,
            }
        )
        check("parameters.max_burst_blocks", parameters.get("max_burst_blocks"), 5)
        check("parameters.total_transactions", parameters.get("total_transactions"), 60)
        expected_burst_count = (
            (30 + burst_size - 1) // burst_size
            if isinstance(burst_size, int)
            and not isinstance(burst_size, bool)
            and burst_size > 0
            else None
        )
        check("parameters.burst_count", parameters.get("burst_count"), expected_burst_count)
        check(
            "parameters.checkpoint_heights",
            parameters.get("checkpoint_heights"),
            [0, 5, 10, 15, 20, 25, 30],
        )
        check("parameters.checkpoint_interval", parameters.get("checkpoint_interval"), 5)
        check("parameters.retention_blocks", parameters.get("retention_blocks"), 20)
        archive = payload.get("archive")
        check(
            "archive.block_count",
            archive.get("block_count") if isinstance(archive, dict) else None,
            31,
        )
        check(
            "archive.transaction_count",
            archive.get("transaction_count") if isinstance(archive, dict) else None,
            60,
        )
    elif name in ATTACK_SCENARIOS:
        if before_frame is None or after_frame is None:
            raise ProbeError(f"snapshots avant/après requis pour {name}")
        before_height = _height(before_frame)
        after_height = _height(after_frame)
        before_archive = _archive_block_count(before_frame)
        after_archive = _archive_block_count(after_frame)
        checks.extend(_attack_setup_checks(before_frame))
        check("telemetry_run_id_unchanged", _run_id(after_frame), _run_id(before_frame))
        check("telemetry_height_unchanged", after_height, before_height)
        check(
            "telemetry_archive_block_count_unchanged",
            after_archive,
            before_archive,
        )
        check("height_before", payload.get("height_before"), before_height)
        check("height_after", payload.get("height_after"), after_height)
        check(
            "archive_block_count_before",
            payload.get("archive_block_count_before"),
            before_archive,
        )
        check(
            "archive_block_count_after",
            payload.get("archive_block_count_after"),
            after_archive,
        )
        if name == "attack_corrupt_node":
            check("fraud_alerts", payload.get("fraud_alerts"), 2)
            check("archive_intact", payload.get("archive_intact"), True)
            check("ledger_unchanged", payload.get("ledger_unchanged"), True)
        elif name == "attack_sybil_flood":
            check("fraud_alerts", payload.get("fraud_alerts"), 2)
            check("spam_attempts", payload.get("spam_attempts"), 20)
            check("spam_rejected", payload.get("spam_rejected"), 20)
            check("quorum_lost", payload.get("quorum_lost"), True)
            check("archive_intact", payload.get("archive_intact"), True)
        else:
            check("fraud_alerts", payload.get("fraud_alerts"), 4)
            check("rejected_transactions", payload.get("rejected_transactions"), 20)
            check("archive_intact", payload.get("archive_intact"), True)
            check("ledger_unchanged", payload.get("ledger_unchanged"), True)
    elif name == "network_partition":
        check("attempts", payload.get("attempts"), 3)
        check(
            "groups",
            payload.get("groups"),
            [["rpi-01", "rpi-02"], ["rpi-03", "rpi-04"]],
        )
        check("quorum_required", payload.get("quorum_required"), 3)
        check("archive_block_count", payload.get("archive_block_count"), 1)
        check("archive_heights_after", payload.get("archive_heights_after"), [0])
        check("archive_intact", payload.get("archive_intact"), True)
        check("commit_replay_idempotent", payload.get("commit_replay_idempotent"), True)
    return checks


class LiveProbe:
    """Exécute le parcours demandé et conserve toutes les preuves non sensibles."""

    def __init__(
        self,
        base_url: str,
        html_path: str | Path = DEFAULT_HTML,
        results_path: str | Path = DEFAULT_RESULTS,
        *,
        scenario_timeout: float = 180,
        observe_seconds: float = 1.5,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.contract = load_html_contract(html_path)
        self.results_path = Path(results_path)
        self.scenario_timeout = scenario_timeout
        self.observe_seconds = observe_seconds
        self.results: dict[str, Any] = {
            "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "base_url": self.base_url,
            "html_sha256": sha256(Path(html_path).read_bytes()).hexdigest(),
            "html_config": self.contract.config,
            "html_tx": self.contract.tx,
            "http": [],
            "websocket": {},
            "scenarios": [],
            "reset_events": [],
            "failures": [],
            "final_reset": None,
        }
        self.ws: WebSocket | None = None
        self.current_run_id: str | None = None
        self.final_reset_done = False
        self.final_reset_attempted = False

    def fail(self, message: str, **details: Any) -> None:
        failure = {"message": message, **_safe_evidence(details)}
        self.results["failures"].append(failure)
        raise ProbeError(message)

    def record_http(self, label: str, result: HTTPResult) -> None:
        self.results["http"].append({
            "label": label,
            "status": result.status,
            "duration_s": result.duration_s,
            "headers": {
                key: value
                for key, value in result.headers.items()
                if key.startswith("access-control-") or key == "content-type"
            },
            "body": _safe_evidence(result.body),
        })

    def request(self, label: str, method: str, path: str, **kwargs: Any) -> HTTPResult:
        result = http_request(self.base_url, method, path, **kwargs)
        self.record_http(label, result)
        return result

    def connect_ws(self, label: str) -> dict[str, Any]:
        url = derive_websocket_url(self.base_url)
        started = time.monotonic()
        try:
            self.ws = WebSocket.connect(url, timeout=10)
            first = self.ws.receive_json(timeout=15)
        except Exception as exc:
            self.results["websocket"][label] = {
                "url": url,
                "ok": False,
                "error": f"{type(exc).__name__}: {exc}",
                "duration_s": time.monotonic() - started,
            }
            raise
        telemetry = _telemetry(first)
        run_id = _run_id(first)
        if _event(first) is not None:
            self.fail("la première frame WS contient un événement au lieu d'un snapshot", label=label)
        self.current_run_id = run_id
        proof = {
            "url": url,
            "ok": True,
            "duration_s": time.monotonic() - started,
            "first_frame": _safe_evidence(first),
            "run_id": run_id,
            "block_height": _height(first),
            "archive_block_count": _archive_block_count(first),
            "metrics": _safe_evidence(telemetry.get("metrics")),
            "storage": _safe_evidence(telemetry.get("storage")),
        }
        self.results["websocket"][label] = proof
        return first

    def close_ws(self) -> None:
        if self.ws is not None:
            self.ws.close()
            self.ws = None

    def wait_scenario(self, name: str, scenario_id: str, run_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        if self.ws is None:
            self.fail("WebSocket non ouvert avant le POST scénario", scenario=name)
        assert self.ws is not None
        deadline = time.monotonic() + self.scenario_timeout
        seen_events: list[dict[str, Any]] = []
        while time.monotonic() < deadline:
            remaining = deadline - time.monotonic()
            try:
                frame = self.ws.receive_json(timeout=max(0.01, remaining))
            except WebSocketTimeout as exc:
                self.fail("timeout completion WebSocket", scenario=name, scenario_id=scenario_id, error=str(exc))
            event = _event(frame)
            if event is not None:
                seen_events.append(_safe_evidence(event))
                event_type = event.get("type")
                event_run = event.get("run_id")
                event_id = event.get("event_id", "")
                message = event.get("message", "")
                if event_run != run_id or scenario_id not in str(event_id) + str(message):
                    continue
                if event_type not in {"SCENARIO_COMPLETED", "SCENARIO_FAILED"}:
                    continue
                if scenario_id not in str(message):
                    self.fail(
                        "scenario_id absent du message de completion",
                        scenario=name,
                        event=event,
                    )
                expected_suffix = "completed" if event_type == "SCENARIO_COMPLETED" else "failed"
                if event_id != f"{run_id}:{scenario_id}:{expected_suffix}":
                    self.fail("event_id de completion inattendu", scenario=name, event=event)
                result = _scenario_result(frame, scenario_id)
                if result is None:
                    self.fail("résultat de scénario absent de la frame de completion", scenario=name, scenario_id=scenario_id)
                self.results["scenarios"][-1]["completion_event"] = _safe_evidence(event)
                self.results["scenarios"][-1]["completion_frame"] = _safe_evidence(frame)
                self.results["scenarios"][-1]["observed_events"] = seen_events
                return frame, result
        self.fail("timeout completion WebSocket", scenario=name, scenario_id=scenario_id)
        raise AssertionError("unreachable")

    def run_scenario(self, name: str) -> None:
        started = time.monotonic()
        record: dict[str, Any] = {
            "name": name,
            "started_at": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
            ),
        }
        self.results["scenarios"].append(record)
        before_frame: dict[str, Any] | None = None
        after_frame: dict[str, Any] | None = None
        try:
            if self.ws is None:
                self.connect_ws(f"scenario_{name}_pre_post")
            if name in ATTACK_SCENARIOS:
                before_frame = self._auxiliary_snapshot()
                record["before_snapshot"] = _state_evidence(before_frame)
                if _run_id(before_frame) != self.current_run_id:
                    self.fail(
                        "run_id du snapshot d'attaque différent du run courant",
                        scenario=name,
                        expected=self.current_run_id,
                        actual=_run_id(before_frame),
                    )
                setup_checks = _attack_setup_checks(before_frame)
                record["setup_checks"] = setup_checks
                failed_setup = [item for item in setup_checks if not item["ok"]]
                if failed_setup:
                    self.fail(
                        "préconditions d'attaque absentes avant le POST",
                        scenario=name,
                        checks=failed_setup,
                    )

            payload = {"scenario": name, "config": self.contract.config}
            response = self.request(
                f"scenario_{name}_post",
                "POST",
                f"/scenario/{name}",
                payload=payload,
                timeout=30,
            )
            record["post_status"] = response.status
            if response.status != 202:
                self.fail(
                    "POST scénario sans 202",
                    scenario=name,
                    status=response.status,
                    body=response.body,
                )
            body = response.body
            if not isinstance(body, dict):
                self.fail("réponse scénario JSON invalide", scenario=name)
            scenario_id = body.get("scenario_id")
            run_id = _run_id(body)
            record.update(
                {
                    "scenario_id": scenario_id,
                    "run_id": run_id,
                    "response": _safe_evidence(body),
                }
            )
            if not isinstance(scenario_id, str) or not scenario_id:
                self.fail("scenario_id absent", scenario=name)
            if (
                body.get("name") != name
                or body.get("status") != "running"
                or body.get("telemetry_capture") != "pre_start"
            ):
                self.fail(
                    "métadonnées de démarrage scénario inattendues",
                    scenario=name,
                    body=body,
                )
            if run_id != self.current_run_id:
                self.fail(
                    "run_id du scénario différent du run courant",
                    scenario=name,
                    expected=self.current_run_id,
                    actual=run_id,
                )
            frame, result = self.wait_scenario(name, scenario_id, run_id)
            if name in ATTACK_SCENARIOS:
                after_frame = self._auxiliary_snapshot()
                record["after_snapshot"] = _state_evidence(after_frame)
                if _run_id(after_frame) != run_id:
                    self.fail(
                        "run_id du snapshot après attaque incorrect",
                        scenario=name,
                        expected=run_id,
                        actual=_run_id(after_frame),
                    )
            record["duration_s"] = time.monotonic() - started
            record["result_metadata"] = {
                key: result.get(key)
                for key in (
                    "scenario_id",
                    "requested_name",
                    "canonical_name",
                    "status",
                    "error",
                )
            }
            if (
                result.get("scenario_id") != scenario_id
                or result.get("requested_name") != name
            ):
                self.fail(
                    "rattachement du résultat scénario incorrect",
                    scenario=name,
                    result=result,
                )
            expected_canonical = "load_test" if name == "load_ramp" else name
            if result.get("canonical_name") != expected_canonical:
                self.fail(
                    "nom canonique scénario incorrect",
                    scenario=name,
                    expected=expected_canonical,
                    actual=result.get("canonical_name"),
                )
            if result.get("status") != "completed":
                self.fail(
                    "scénario FAILED",
                    scenario=name,
                    error=result.get("error"),
                )
            checks = _oracle_checks(
                name,
                result,
                frame,
                before_frame=before_frame,
                after_frame=after_frame,
            )
            record["oracle_checks"] = _safe_evidence(checks)
            failed_checks = [item for item in checks if not item["ok"]]
            if failed_checks:
                self.fail(
                    "oracle métier du scénario en écart",
                    scenario=name,
                    checks=failed_checks,
                )
            record["ok"] = True
        except Exception as exc:
            record["ok"] = False
            record["error"] = f"{type(exc).__name__}: {exc}"
            record["duration_s"] = time.monotonic() - started
            if not any(
                item.get("scenario") == name for item in self.results["failures"]
            ):
                self.results["failures"].append(
                    {"scenario": name, "message": str(exc)}
                )
            # Aucun reset caché ici : les resets du parcours sont explicites.

    def _auxiliary_snapshot(self) -> dict[str, Any]:
        """Lit un snapshot immédiat sans configurer ni réinitialiser le run."""
        auxiliary = WebSocket.connect(derive_websocket_url(self.base_url), timeout=10)
        try:
            return auxiliary.receive_json(timeout=15)
        finally:
            auxiliary.close()

    def manual_tx(
        self,
        label: str,
        expected_status: int,
        *,
        payload: dict[str, Any] | None = None,
    ) -> HTTPResult:
        before_frame = self._auxiliary_snapshot() if self.ws is not None else None
        response = self.request(
            label,
            "POST",
            "/tx",
            payload=self.contract.tx if payload is None else payload,
            timeout=60,
        )
        after_frame = self._auxiliary_snapshot() if before_frame is not None else None
        if response.status != expected_status:
            self.fail("statut /tx inattendu", label=label, expected=expected_status, actual=response.status, body=response.body)
        if before_frame is not None and after_frame is not None:
            before_signature = _snapshot_signature(before_frame)
            after_signature = _snapshot_signature(after_frame)
            before_height = _height(before_frame)
            after_height = _height(after_frame)
            self.results.setdefault("tx_mutation_checks", []).append({
                "label": label,
                "before": _safe_evidence(before_signature),
                "after": _safe_evidence(after_signature),
                "before_height": before_height,
                "after_height": after_height,
                "unchanged": before_signature == after_signature,
            })
            if expected_status in {409, 422} and before_signature != after_signature:
                self.fail("mutation détectée après refus /tx", label=label)
            if expected_status == 201:
                if after_height != before_height + 1:
                    self.fail(
                        "hauteur /tx manuel incorrecte",
                        label=label,
                        before=before_height,
                        after=after_height,
                    )
                if _height(response.body) != after_height:
                    self.fail("hauteur de la réponse /tx incohérente", label=label)
        return response

    def reset(
        self,
        label: str,
        snapshot_label: str,
        *,
        require_empty_storage: bool = False,
    ) -> dict[str, Any]:
        """Réinitialise explicitement un run et vérifie sa nouvelle snapshot WS."""
        previous_run = self.current_run_id
        response = self.request(
            label,
            "POST",
            "/reset",
            payload={
                "node_count": self.contract.reset_node_count,
                "config": self.contract.config,
            },
            timeout=60,
        )
        event: dict[str, Any] = {
            "execution_order": len(self.results["reset_events"]) + 1,
            "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "label": label,
            "reason": RESET_REASONS[label],
            "status": response.status,
            "previous_run_id": previous_run,
            "new_run_id": None,
            "height": None,
            "archive_block_count": None,
            "snapshot_label": snapshot_label,
            "ok": False,
        }
        self.results["reset_events"].append(event)
        if response.status != 200:
            self.fail(
                f"POST {label} sans 200",
                status=response.status,
                body=response.body,
            )
        new_run = _run_id(response.body)
        event["new_run_id"] = new_run
        if new_run == previous_run:
            self.fail(f"{label} n'a pas créé de nouveau run")
        if _height(response.body) != 0:
            self.fail(
                f"hauteur après {label} non nulle",
                height=_height(response.body),
            )
        if _archive_block_count(response.body) != 0:
            self.fail(
                f"archive après {label} non vide",
                archive_block_count=_archive_block_count(response.body),
            )

        self.current_run_id = new_run
        self.close_ws()
        first = self.connect_ws(snapshot_label)
        if _run_id(first) != new_run:
            self.fail(
                f"run_id de la snapshot après {label} incorrect",
                expected=new_run,
                actual=_run_id(first),
            )
        if _height(first) != 0 or _archive_block_count(first) != 0:
            self.fail(
                f"snapshot après {label} non vide",
                height=_height(first),
                archive_block_count=_archive_block_count(first),
            )
        if require_empty_storage and not _storage_is_empty(first):
            self.fail(f"stockages actifs non vides après {label}")
        event.update(
            height=_height(first),
            archive_block_count=_archive_block_count(first),
            ok=True,
        )
        return event

    def run(self) -> dict[str, Any]:
        try:
            openapi = self.request("openapi", "GET", "/openapi.json", timeout=15)
            if openapi.status != 200 or not isinstance(openapi.body, dict) or "paths" not in openapi.body:
                self.fail("GET /openapi.json inattendu", status=openapi.status)
            for origin in ("null", "http://localhost:3000"):
                preflight = self.request(
                    f"cors_{origin}",
                    "OPTIONS",
                    "/scenario/first_payment",
                    headers={
                        "Origin": origin,
                        "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": "content-type",
                    },
                    timeout=15,
                )
                if preflight.status not in {200, 204}:
                    self.fail("preflight CORS refusé", origin=origin, status=preflight.status)
                if preflight.headers.get("access-control-allow-origin") != origin:
                    self.fail("origine CORS inattendue", origin=origin, headers=preflight.headers)

            initial = self.connect_ws("initial")
            initial_run = _run_id(initial)
            configured = self.request("config", "POST", "/config", payload=self.contract.config, timeout=60)
            if configured.status != 200:
                self.fail("POST /config sans 200", status=configured.status, body=configured.body)
            configured_run = _run_id(configured.body)
            if configured_run == initial_run:
                self.fail("/config n'a pas créé de nouveau run")
            self.current_run_id = configured_run
            self.reset("reset_initial", "after_initial_reset")

            self.manual_tx("tx_before_first_payment", 409)
            invalid_tx = dict(self.contract.tx)
            invalid_tx["amount_eurc"] = 12.1234567
            self.manual_tx(
                "tx_too_many_decimals", 422, payload=invalid_tx
            )

            resets_before = {
                "load_test": ("reset_before_load_test", False),
                "load_ramp": ("reset_before_load_ramp", False),
                "network_partition": ("reset_before_network_partition", True),
            }
            for name in SCENARIO_ORDER:
                if name in resets_before:
                    label, require_empty_storage = resets_before[name]
                    self.reset(
                        label,
                        f"after_{label}",
                        require_empty_storage=require_empty_storage,
                    )
                self.run_scenario(name)
                if name == "first_payment":
                    try:
                        accepted = self.manual_tx("tx_after_first_payment", 201)
                        body = accepted.body
                        if not isinstance(body, dict) or not body.get("tx_id") or body.get("status") != "accepted":
                            self.fail("réponse /tx manuel accepted invalide", body=body)
                        if _run_id(body) != self.current_run_id:
                            self.fail("run_id /tx manuel incorrect")
                        self.results["manual_tx_accepted"] = _safe_evidence(body)
                    except Exception as exc:
                        self.results["failures"].append({
                            "message": f"tx après first_payment: {type(exc).__name__}: {exc}"
                        })
                        self.results["manual_tx_accepted_error"] = str(exc)
            self.final_reset()
        except Exception as exc:
            if not self.results["failures"]:
                self.results["failures"].append({"message": f"{type(exc).__name__}: {exc}"})
            elif not any(item.get("message") == str(exc) for item in self.results["failures"]):
                self.results["failures"].append({"message": f"{type(exc).__name__}: {exc}"})
            # Le reset final reste obligatoire si le parcours a pu démarrer.
            if self.current_run_id is not None and not self.final_reset_attempted:
                try:
                    self.final_reset()
                except Exception as reset_exc:
                    self.results["failures"].append({"message": f"reset final: {type(reset_exc).__name__}: {reset_exc}"})
        finally:
            self.close_ws()
            self.results["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            scenarios_ok = (
                [item.get("name") for item in self.results["scenarios"]]
                == list(SCENARIO_ORDER)
                and all(item.get("ok") is True for item in self.results["scenarios"])
            )
            resets_ok = (
                len(self.results["reset_events"]) == 5
                and all(
                    item.get("ok") is True
                    for item in self.results["reset_events"]
                )
            )
            self.results["ok"] = (
                not self.results["failures"]
                and scenarios_ok
                and resets_ok
                and self.final_reset_done
            )
            if not self.results["ok"] and not self.results["failures"]:
                self.results["failures"].append(
                    {"message": "parcours, resets ou reset final incomplet"}
                )
            self.results_path.parent.mkdir(parents=True, exist_ok=True)
            self.results_path.write_text(
                json.dumps(self.results, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
        if self.results["failures"]:
            raise ProbeError(f"{len(self.results['failures'])} écart(s) live; voir {self.results_path}")
        return self.results

    def final_reset(self) -> None:
        if self.final_reset_done or self.final_reset_attempted:
            return
        self.final_reset_attempted = True
        reset_event = self.reset("reset_final", "after_final_reset")
        previous_run = reset_event["previous_run_id"]
        new_run = reset_event["new_run_id"]
        observed: list[dict[str, Any]] = []
        try:
            deadline = time.monotonic() + self.observe_seconds
            assert self.ws is not None
            while time.monotonic() < deadline:
                try:
                    frame = self.ws.receive_json(
                        timeout=max(0.01, deadline - time.monotonic())
                    )
                except WebSocketTimeout:
                    break
                event = _event(frame)
                if event is not None:
                    observed.append(_safe_evidence(event))
                    if event.get("type") in {
                        "SCENARIO_COMPLETED",
                        "SCENARIO_FAILED",
                    }:
                        self.fail(
                            "ancien événement de completion rejoué après reset",
                            event=event,
                        )
                    if event.get("run_id") == previous_run:
                        self.fail(
                            "événement de l'ancien run rejoué après reset",
                            event=event,
                        )
        except Exception:
            reset_event["ok"] = False
            raise
        self.results["final_reset"] = {
            "previous_run_id": previous_run,
            "new_run_id": new_run,
            "status": reset_event["status"],
            "reason": reset_event["reason"],
            "height": reset_event["height"],
            "archive_block_count": reset_event["archive_block_count"],
            "observed_events_during_window": observed,
            "observation_seconds": self.observe_seconds,
            "ok": True,
        }
        self.final_reset_done = True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default=os.environ.get("LE_MAILLON_BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--html", type=Path, default=DEFAULT_HTML)
    parser.add_argument("--results", type=Path, default=DEFAULT_RESULTS)
    parser.add_argument("--scenario-timeout", type=float, default=180)
    parser.add_argument("--observe-seconds", type=float, default=1.5)
    args = parser.parse_args(argv)
    try:
        probe = LiveProbe(
            args.base_url,
            args.html,
            args.results,
            scenario_timeout=args.scenario_timeout,
            observe_seconds=args.observe_seconds,
        )
        results = probe.run()
    except Exception as exc:
        print(f"ECHEC sonde live: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"ok": results["ok"], "results": str(args.results), "scenarios": len(results["scenarios"])}, ensure_ascii=False))
    return 0 if results["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
