"""Test de fumée : un dry-run realistic complet atteint les cinq phases."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from le_maillon.ai_tester.runner import LifecycleRunner, RunnerConfig


@pytest.mark.asyncio
async def test_dry_run_smoke_five_phases_and_live_state(tmp_path):
    config = RunnerConfig(
        nodes=4,
        users=100,
        profile="realistic",
        dry_run=True,
        max_steps=120,
        llm_timeout=120.0,
        seed=11,
        report_dir=tmp_path / "reports",
        var_root=tmp_path / "var",
    )
    runner = LifecycleRunner(config)
    result = await runner.run()
    assert result.status == "COMPLETED"
    assert [phase["status"] for phase in result.phases] == ["completed"] * 5
    live = json.loads(result.live_state_path.read_text("utf-8"))
    assert live["runner"]["profile"] == "realistic"
    assert live["memory"]["limits"]["sim_limit_gb"] == 4.0
    # Événements dashboard exploitables : tours, phases, mémoire étiquetée.
    events = [
        json.loads(line)
        for line in result.journal_path.read_text("utf-8").splitlines()
        if line.strip()
    ]
    assert any(e["event"] == "turn" for e in events)
    assert any(e["event"] == "phase_completed" for e in events)
    assert any(e["event"] == "harness_action" for e in events)
