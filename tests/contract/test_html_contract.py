from __future__ import annotations

from dataclasses import fields
from hashlib import sha256
from html.parser import HTMLParser
import inspect
import os
from pathlib import Path
from typing import get_args

from le_maillon.api.app import create_app
from le_maillon.api.schemas import (
    ConfigRequest,
    ManualTxRequest,
    ResetRequest,
    ScenarioRequest,
)
from le_maillon.config import EconomyConfig, NetworkConfig
from le_maillon.domain.models import ScenarioStatus
from le_maillon.scenarios.registry import PUBLIC_SCENARIO_NAMES
from le_maillon.telemetry.collector import TelemetryCollector
from le_maillon.telemetry.models import TelemetryEvent, TelemetrySnapshot


ROOT = Path(__file__).resolve().parents[2]
COPY = ROOT / "Le maillon.html"
API_DOC = ROOT / "docs" / "API_P0.md"
EXPECTED_ORIGINAL_SHA256 = (
    "2e948c9c9cfb0845ddbabc29ce2d9633e43a27748337a687374400f6f5781f89"
)
EXPECTED_ORIGINAL_BYTES = 206591
BEACON_URL = b"https://static.cloudflareinsights.com/"
SCENARIOS = (
    "first_payment",
    "load_test",
    "load_ramp",
    "attack_corrupt_node",
    "attack_sybil_flood",
    "byzantine_attack",
    "network_partition",
)
SCENARIO_OCCURRENCES = {
    "first_payment": 2,
    "load_test": 3,
    "load_ramp": 3,
    "attack_corrupt_node": 2,
    "attack_sybil_flood": 2,
    "byzantine_attack": 2,
    "network_partition": 3,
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


class ContractHTMLParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.inputs: dict[str, str] = {}
        self.ids: set[str] = set()
        self.scenarios: list[str] = []

    def handle_starttag(
        self, tag: str, attrs: list[tuple[str, str | None]]
    ) -> None:
        attributes = dict(attrs)
        element_id = attributes.get("id")
        if element_id:
            self.ids.add(element_id)
        if tag == "input" and element_id and "value" in attributes:
            self.inputs[element_id] = attributes["value"] or ""
        classes = (attributes.get("class") or "").split()
        if tag == "button" and "p0-launch" in classes:
            scenario = attributes.get("data-scenario")
            if scenario is not None:
                self.scenarios.append(scenario)


def original_bytes() -> bytes:
    value = os.environ.get("LE_MAILLON_ORIGINAL_HTML", "")
    assert value, (
        "LE_MAILLON_ORIGINAL_HTML doit pointer vers l’original validé ou vers "
        ".superpowers/sdd/PLAN_P0/Le maillon v2.html ; aucun skip silencieux"
    )
    return Path(value).read_bytes()


def copy_bytes() -> bytes:
    return COPY.read_bytes()


def without_beacon(original: bytes) -> bytes:
    lines = original.splitlines(keepends=True)
    matches = [
        line
        for line in lines
        if line.startswith(b'<script type="module" src="')
        and BEACON_URL in line
        and line.rstrip(b"\r\n").endswith(b"</script>")
    ]
    assert len(matches) == 1, "l’original doit contenir exactement une ligne beacon"
    beacon_line = matches[0]
    assert beacon_line.endswith(b"\n"), "le beacon doit être suivi de son newline"
    assert original.count(BEACON_URL) == 1
    return original.replace(beacon_line, b"", 1)


def parsed_copy() -> tuple[str, ContractHTMLParser]:
    text = copy_bytes().decode("utf-8")
    parser = ContractHTMLParser()
    parser.feed(text)
    return text, parser


def unique_line(text: str, prefix: str) -> str:
    matches = [line for line in text.splitlines() if line.startswith(prefix)]
    assert len(matches) == 1, f"ligne JS unique attendue: {prefix}"
    return matches[0]


def test_original_env_is_required(monkeypatch) -> None:
    monkeypatch.delenv("LE_MAILLON_ORIGINAL_HTML", raising=False)
    try:
        original_bytes()
    except AssertionError as error:
        assert "LE_MAILLON_ORIGINAL_HTML" in str(error)
        assert "skip silencieux" in str(error)
    else:
        raise AssertionError("une source originale absente doit faire échouer le test")


def test_copy_is_original_bytes_minus_exactly_one_beacon_line() -> None:
    original = original_bytes()
    copied = copy_bytes()
    expected = without_beacon(original)

    assert len(original) == EXPECTED_ORIGINAL_BYTES
    assert sha256(original).hexdigest() == EXPECTED_ORIGINAL_SHA256
    assert original.count(BEACON_URL) == 1
    assert copied.count(BEACON_URL) == 0
    assert copied == expected
    assert len(copied) == len(expected)
    print(
        {
            "original_sha256": sha256(original).hexdigest(),
            "original_bytes": len(original),
            "copy_sha256": sha256(copied).hexdigest(),
            "copy_bytes": len(copied),
            "removed_bytes": len(original) - len(copied),
        }
    )


def test_seven_exact_scenarios_in_buttons_dispatch_and_backend() -> None:
    text, parser = parsed_copy()
    assert len(parser.scenarios) == 7
    assert len(set(parser.scenarios)) == 7
    # Les 7 scénarios du HTML restent exacts ; le registre backend est un
    # sur-ensemble (les 3 scénarios P0 additionnels ne sont pas exposés au
    # HTML public, qui est une autre mission).
    assert set(parser.scenarios) == set(SCENARIOS)
    assert set(SCENARIOS) <= set(PUBLIC_SCENARIO_NAMES)
    for name, occurrences in SCENARIO_OCCURRENCES.items():
        assert text.count(name) == occurrences, name
        assert f'data-scenario="{name}"' in text
    launch = unique_line(
        text, "document.querySelectorAll('.p0-launch').forEach"
    )
    assert "btn.dataset.scenario" in launch
    assert "await p0Post('/scenario/'+name,{scenario:name,config:p0Config()});" in launch


def test_p0_config_defaults_fields_and_fastapi_routes_match() -> None:
    text, parser = parsed_copy()
    config_line = unique_line(text, "function p0Config()")
    for field, input_id in ECONOMY_FIELDS.items():
        assert f"{field}:+inputs.{input_id}.value" in config_line
    for field, input_id in NETWORK_FIELDS.items():
        assert f"{field}:+netInputs.{input_id}.value" in config_line
    assert "node_count:Math.max(4,p0.nodes.length||4)" in config_line

    assert set(EconomyConfig.model_json_schema()["properties"]) == set(
        ECONOMY_FIELDS
    )
    assert set(NetworkConfig.model_json_schema()["properties"]) == set(
        NETWORK_FIELDS
    )
    config_properties = ConfigRequest.model_json_schema()["properties"]
    assert {"economy", "network", "node_count"} <= set(config_properties)

    html_defaults = {
        "economy": {
            field: int(parser.inputs[input_id])
            for field, input_id in ECONOMY_FIELDS.items()
        },
        "network": {
            field: int(parser.inputs[input_id])
            for field, input_id in NETWORK_FIELDS.items()
        },
        "node_count": 4,
    }
    assert html_defaults == {
        "economy": EconomyConfig().model_dump(),
        "network": NetworkConfig().model_dump(),
        "node_count": 4,
    }

    app = create_app()
    paths = app.openapi()["paths"]
    assert set(paths) == {"/config", "/reset", "/scenario/{name}", "/tx"}
    assert "200" in paths["/config"]["post"]["responses"]
    assert "200" in paths["/reset"]["post"]["responses"]
    assert "202" in paths["/scenario/{name}"]["post"]["responses"]
    assert "201" in paths["/tx"]["post"]["responses"]
    assert any(
        getattr(route, "path", None) == "/ws/telemetry" for route in app.routes
    )


def test_tx_reset_scenario_bodies_and_documented_schema_match() -> None:
    text, _ = parsed_copy()
    tx_line = unique_line(text, "$('p0Tx').addEventListener")
    assert "amount_eurc:Number($('p0TxAmount').value)" in tx_line
    assert "from:'citizen-demo'" in tx_line
    assert "to:'merchant-demo'" in tx_line
    assert "memo:$('p0TxMemo').value.trim()" in tx_line
    assert "p0Post('/tx',body)" in tx_line
    assert set(ManualTxRequest.model_json_schema()["properties"]) == {
        "amount_eurc",
        "from",
        "to",
        "memo",
    }

    reset_line = unique_line(text, "$('p0Reset').addEventListener")
    assert "p0Post('/reset',{node_count:4,config:p0Config()})" in reset_line
    assert set(ResetRequest.model_json_schema()["properties"]) == {
        "node_count",
        "config",
    }
    assert set(ScenarioRequest.model_json_schema()["properties"]) == {
        "scenario",
        "config",
    }
    sync_line = unique_line(text, "$('p0Sync').addEventListener")
    assert "p0Post('/config',p0Config())" in sync_line

    document = API_DOC.read_text(encoding="utf-8")
    for token in (
        EXPECTED_ORIGINAL_SHA256,
        "/config",
        "/reset",
        "/tx",
        "/scenario/{name}",
        "/ws/telemetry",
        "amount_eurc",
        "node_count",
        "400",
        "404",
        "409",
        "422",
        "500",
        *SCENARIOS,
    ):
        assert token in document, token


def test_websocket_derivation_and_p0_update_match_telemetry_contract() -> None:
    text, parser = parsed_copy()
    base_line = unique_line(text, "const p0Base=")
    urls_line = unique_line(text, "function p0Urls()")
    update_line = unique_line(text, "function p0Update(data)")
    render_line = unique_line(text, "function p0RenderNodes(nodes)")
    connect_line = unique_line(text, "$('p0Connect').addEventListener")
    assert "http://localhost:8000" in base_line
    assert "replace(/^https:/i,'wss:').replace(/^http:/i,'ws:')" in urls_line
    assert "ws+'/ws/telemetry'" in urls_line
    assert "new WebSocket(ws)" in connect_line
    assert "JSON.parse(e.data)" in connect_line

    for token in (
        "data.telemetry||data",
        "t.metrics||t",
        "metrics.block_height",
        "metrics.tps",
        "metrics.real_tps",
        "metrics.block_latency_ms",
        "metrics.pqc_signing_ms",
        "metrics.signature_latency_ms",
        "metrics.cpu_pct",
        "metrics.ram_mb",
        "metrics.fraud_alerts",
        "metrics.fraud_count",
        "economy.multiplier",
        "economy.vault_eurc",
        "economy.burn_eurc",
        "economy.treasury_eurc",
        "e.type||e.event",
        "e.message||e.tx_id",
    ):
        assert token in update_line, token
    for token in ("n.id??n.node_id", "n.fragments_served??n.fragments"):
        assert token in render_line, token

    assert {"run_id", "metrics", "economy", "nodes", "event"} <= {
        field.name for field in fields(TelemetrySnapshot)
    }
    assert {field.name for field in fields(TelemetryEvent)} == {
        "event_id",
        "run_id",
        "type",
        "message",
    }
    metrics_source = inspect.getsource(TelemetryCollector._metrics)
    snapshot_source = inspect.getsource(TelemetryCollector._collect_snapshot)
    for token in (
        '"block_height"',
        '"tps"',
        '"block_latency_ms"',
        '"pqc_signing_ms"',
        '"cpu_pct"',
        '"ram_mb"',
        '"fraud_alerts"',
    ):
        assert token in metrics_source
    for token in (
        '"id": node.node_id',
        '"role": node.role',
        '"status": node.status',
        '"fragments_served"',
        '"multiplier"',
        '"vault_eurc"',
        '"burn_eurc"',
        '"treasury_eurc"',
    ):
        assert token in snapshot_source

    assert set(get_args(ScenarioStatus)) == {"running", "completed", "failed"}
    assert {
        "p0Block",
        "p0Tps",
        "p0Latency",
        "p0Sig",
        "p0Cpu",
        "p0Ram",
        "p0Fraud",
        "p0Multiplier",
        "p0Vault",
        "p0Burn",
        "p0Treasury",
        "p0Nodes",
        "p0NodeSummary",
        "p0Comparison",
        "p0Log",
        "p0BaseUrl",
        "p0WsUrl",
        "p0TxAmount",
        "p0TxMemo",
    } <= parser.ids
    document = API_DOC.read_text(encoding="utf-8")
    for token in (
        "block_height",
        "pqc_signing_ms",
        "fraud_alerts",
        "fragments_served",
        "SCENARIO_COMPLETED",
        "SCENARIO_FAILED",
        "run_id",
        "Origin: null",
        "http://localhost:3000",
    ):
        assert token in document, token
