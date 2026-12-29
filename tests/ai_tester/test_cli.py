"""Tests CLI du banc Gemma 4 (dry-run sans réseau)."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "gemma_lifecycle.py"


def test_cli_dry_run_realistic_produces_report(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--nodes",
            "4",
            "--users",
            "100",
            "--profile",
            "realistic",
            "--dry-run",
            "--max-steps",
            "120",
            "--seed",
            "21",
            "--report-dir",
            str(tmp_path / "reports"),
            "--var-root",
            str(tmp_path / "var"),
            "--dashboard-dir",
            str(tmp_path / "dashboard"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    reports = list((tmp_path / "reports").glob("gemma4_audit_*.md"))
    assert reports, result.stdout
    content = reports[0].read_text("utf-8")
    assert "# Audit Gemma 4" in content
    assert "realistic" in content
    assert "Recommandations P1" in content
    assert "COMPLETED" in result.stdout
    # Mission live : le dashboard temporaire est lié au run lancé.
    assert "Dashboard:" in result.stdout
    dashboard_reports = tmp_path / "dashboard" / "reports"
    # reports manquant → créé comme symlink vers le dossier du run.
    assert dashboard_reports.is_symlink()
    assert json.loads(
        (dashboard_reports / "live_state.json").read_text("utf-8")
    )["updated_at"]


def test_cli_rejects_nodes_outside_4_to_10(tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            str(SCRIPT),
            "--nodes",
            "11",
            "--dry-run",
            "--report-dir",
            str(tmp_path / "reports"),
            "--var-root",
            str(tmp_path / "var"),
            "--dashboard-dir",
            str(tmp_path / "dashboard"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode != 0
    assert "4" in result.stderr and "10" in result.stderr
