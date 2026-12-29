"""Tests TDD : registre, exposition API/CLI et contrat REST des 3 nouveaux
scénarios P0 (``supply_chain_loop``, ``validator_rotation``, ``energy_microgrid``)
sans casser les 7 noms existants.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from le_maillon.scenarios.registry import PUBLIC_SCENARIO_NAMES

ROOT = Path(__file__).resolve().parents[2]

EXISTING_SCENARIOS = (
    "first_payment",
    "load_test",
    "attack_corrupt_node",
    "attack_sybil_flood",
    "load_ramp",
    "byzantine_attack",
    "network_partition",
)
NEW_SCENARIOS = (
    "supply_chain_loop",
    "validator_rotation",
    "energy_microgrid",
)


def test_public_names_keep_the_seven_existing_names_first():
    assert PUBLIC_SCENARIO_NAMES[:7] == EXISTING_SCENARIOS
    assert PUBLIC_SCENARIO_NAMES[7:] == NEW_SCENARIOS
    assert len(PUBLIC_SCENARIO_NAMES) == 10
    assert len(set(PUBLIC_SCENARIO_NAMES)) == 10


def test_scenario_modules_expose_the_public_contract():
    from le_maillon.scenarios.energy_microgrid import EnergyMicrogridScenario
    from le_maillon.scenarios.supply_chain_loop import SupplyChainLoopScenario
    from le_maillon.scenarios.validator_rotation import ValidatorRotationScenario

    for module, class_name in (
        ("le_maillon.scenarios.supply_chain_loop", "supply_chain_loop"),
        ("le_maillon.scenarios.validator_rotation", "validator_rotation"),
        ("le_maillon.scenarios.energy_microgrid", "energy_microgrid"),
    ):
        scenario_class = {
            "supply_chain_loop": SupplyChainLoopScenario,
            "validator_rotation": ValidatorRotationScenario,
            "energy_microgrid": EnergyMicrogridScenario,
        }[class_name]
        instance = scenario_class()
        assert instance.name == instance.canonical_name == class_name


def test_cli_runs_supply_chain_loop_and_emits_json_metrics(tmp_path):
    """La CLI locale exécute le scénario hors réseau et produit un JSON exploitable."""
    out_path = tmp_path / "supply_chain_loop-metrics.json"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "le_maillon.scenarios.cli",
            "supply_chain_loop",
            "--var-root",
            str(tmp_path / "var"),
            "--out",
            str(out_path),
        ],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        timeout=600,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload["scenario"] == "supply_chain_loop"
    assert payload["status"] == "completed"
    assert payload["result"]["conservation"]["ok"] is True
    assert payload["result"]["metrics"]["tps"] > 0
    saved = json.loads(out_path.read_text(encoding="utf-8"))
    assert saved["scenario"] == "supply_chain_loop"
    assert saved["result"]["reconversions"][2]["status"] == "accepted"


def test_cli_rejects_unknown_scenario(tmp_path):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT / "src")
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "le_maillon.scenarios.cli",
            "scenario_inconnu",
            "--var-root",
            str(tmp_path / "var"),
        ],
        cwd=ROOT,
        env=env,
        text=True,
        capture_output=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 1
    payload = json.loads(completed.stderr)
    assert payload["error"] == "scénario inconnu"
    assert "scenario_inconnu" in payload["message"]
