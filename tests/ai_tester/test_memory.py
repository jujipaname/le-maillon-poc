"""Tests TDD du circuit breaker mémoire et de l'état live du banc Gemma 4."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from le_maillon.ai_tester.memory import (
    DEFAULT_GEMMA_RAM_LIMIT_GB,
    DEFAULT_HOST_FREE_RESERVE_GB,
    DEFAULT_SIM_RAM_LIMIT_GB,
    MemoryGuard,
    MemoryGuardConfig,
)
from le_maillon.ai_tester.runner import LifecycleRunner, RunnerConfig
from le_maillon.ai_tester.testbed import LifecycleTestbed, TestbedConfig

GB = 1024**3


def _runner_config(tmp_path: Path, **overrides) -> RunnerConfig:
    values = dict(
        nodes=4,
        users=100,
        profile="realistic",
        dry_run=True,
        max_steps=120,
        llm_timeout=120.0,
        seed=13,
        report_dir=tmp_path / "reports",
        var_root=tmp_path / "var",
    )
    values.update(overrides)
    return RunnerConfig(**values)


def test_memory_guard_config_defaults():
    config = MemoryGuardConfig.from_env()
    assert config.sim_limit_gb == DEFAULT_SIM_RAM_LIMIT_GB == 4.0
    assert config.gemma_limit_gb == DEFAULT_GEMMA_RAM_LIMIT_GB == 21.5
    assert config.host_reserve_gb == DEFAULT_HOST_FREE_RESERVE_GB == 2.0


def test_memory_guard_env_overrides_and_sim_limit_max_8(monkeypatch):
    monkeypatch.setenv("SIM_RAM_LIMIT_GB", "6")
    monkeypatch.setenv("GEMMA_RAM_LIMIT_GB", "20")
    monkeypatch.setenv("HOST_FREE_RESERVE_GB", "1.5")
    config = MemoryGuardConfig.from_env()
    assert config.sim_limit_gb == 6.0
    assert config.gemma_limit_gb == 20.0
    assert config.host_reserve_gb == 1.5

    monkeypatch.setenv("SIM_RAM_LIMIT_GB", "10")
    with pytest.raises(ValueError):
        MemoryGuardConfig.from_env()


def _guard(**sampler_overrides) -> MemoryGuard:
    samplers = dict(
        sim_rss_bytes_sampler=lambda: int(1 * GB),
        gemma_rss_bytes_sampler=lambda: None,
        host_available_bytes_sampler=lambda: int(10 * GB),
    )
    samplers.update(sampler_overrides)
    return MemoryGuard(MemoryGuardConfig(), **samplers)


def test_guard_detects_sim_gemma_and_host_breaches():
    sim = _guard(sim_rss_bytes_sampler=lambda: int(5 * GB))
    reason = sim.breach_reason()
    assert reason is not None and "SIM" in reason

    gemma = _guard(gemma_rss_bytes_sampler=lambda: int(22 * GB))
    reason = gemma.breach_reason()
    assert reason is not None and "GEMMA" in reason

    host = _guard(host_available_bytes_sampler=lambda: int(1 * GB))
    reason = host.breach_reason()
    assert reason is not None and "HOST" in reason

    healthy = _guard()
    assert healthy.breach_reason() is None


def test_guard_sample_reports_wsl_and_windows_host_labels():
    guard = _guard(sim_rss_bytes_sampler=lambda: int(2 * GB))
    sample = guard.sample()
    assert "wsl" in sample and "windows_host" in sample
    assert "limits" in sample
    assert sample["wsl"]["rss_bytes"] == int(2 * GB)
    assert sample["wsl"]["host_available_bytes"] == int(10 * GB)
    # Sans Gemma ni PID/moniteur, la voie Windows est explicitement indisponible.
    assert sample["windows_host"]["available"] is False
    assert sample["windows_host"]["rss_bytes"] is None


@pytest.mark.asyncio
async def test_network_state_exposes_memory_metrics_with_labels(tmp_path):
    testbed = LifecycleTestbed(
        TestbedConfig(node_count=4, users=100, profile="realistic", seed=12),
        var_root=tmp_path / "var",
    )
    await testbed.start()
    try:
        state = testbed.get_network_state()
        memory = state["memory"]
        assert "wsl" in memory and "windows_host" in memory
        assert memory["wsl"]["limit_gb"] == 4.0
        assert memory["limits"]["sim_limit_gb"] == 4.0
        assert memory["limits"]["max_sim_limit_gb"] == 8.0
    finally:
        await testbed.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["realistic", "chaos"])
async def test_dry_run_writes_live_state_json(tmp_path, profile):
    runner = LifecycleRunner(_runner_config(tmp_path, profile=profile))
    result = await runner.run()
    assert result.status == "COMPLETED"
    assert result.live_state_path is not None
    assert result.live_state_path.exists()
    payload = json.loads(result.live_state_path.read_text("utf-8"))
    assert payload["height"] >= 1
    assert len(payload["nodes"]) == 4
    assert "memory" in payload
    assert "wsl" in payload["memory"] and "windows_host" in payload["memory"]
    assert payload["runner"]["profile"] == profile


class _GuardBreachingAtSecondCheck:
    """Garde-fou factice : franchit la limite au deuxième contrôle."""

    def __init__(self) -> None:
        self.checks = 0

    def sample(self) -> dict:
        return {
            "wsl": {"rss_bytes": int(9 * GB), "limit_gb": 4.0},
            "windows_host": {"rss_bytes": None, "available": False},
            "limits": {"sim_limit_gb": 4.0},
        }

    def breach_reason(self) -> str | None:
        self.checks += 1
        if self.checks >= 2:
            return "MEMORY_GUARD: SIM_RAM_LIMIT_GB dépassée (test)"
        return None


@pytest.mark.asyncio
async def test_memory_guard_breach_stops_run_cleanly(tmp_path):
    from tests.ai_tester.test_runner import ScriptedLLM

    llm = ScriptedLLM([])
    guard = _GuardBreachingAtSecondCheck()
    runner = LifecycleRunner(
        _runner_config(tmp_path, users=1000, max_steps=200),
        llm=llm,
        guard=guard,
    )
    result = await runner.run()

    assert result.status == "MEMORY_GUARD"
    assert result.closed is True
    assert result.report_path.exists()
    assert result.journal_path.exists()
    report = result.report_path.read_text("utf-8")
    assert "MEMORY_GUARD" in report
    # Aucun appel LLM après le déclenchement du garde-fou.
    assert len(llm.calls) <= 1


@pytest.mark.asyncio
async def test_runner_close_after_memory_guard_has_no_orphan_tasks(tmp_path):
    import asyncio

    from tests.ai_tester.test_runner import ScriptedLLM

    before = asyncio.all_tasks()
    llm = ScriptedLLM([])
    runner = LifecycleRunner(
        _runner_config(tmp_path, users=100),
        llm=llm,
        guard=_GuardBreachingAtSecondCheck(),
    )
    result = await runner.run()
    after = asyncio.all_tasks()
    assert result.status == "MEMORY_GUARD"
    assert all(task.done() or task in before for task in after)
