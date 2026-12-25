from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "p0_loops.py"
sys.path.insert(0, str(SCRIPT.parent))

import p0_loops  # noqa: E402


POLICY = {
    "warn_consecutive_kos": 2,
    "pause_consecutive_kos": 3,
    "pause_total_cycles": 6,
    "pause_same_finding_after_fix": 2,
    "pause_consecutive_provider_failures": 3,
}


def make_cycle(
    verdict: str,
    *,
    findings: tuple[str, ...] = (),
    decision: str = "Décision consignée avant exécution",
    close: bool = False,
    immediate_pause_reasons: tuple[str, ...] = (),
) -> dict:
    cycle = {
        "recorded_at": "2026-12-25T12:00:00Z",
        "verdict": verdict,
        "findings": list(findings),
        "decision": decision,
        "commits": [],
        "reports": [],
        "close": close,
    }
    if immediate_pause_reasons:
        cycle["immediate_pause_reasons"] = list(immediate_pause_reasons)
    return cycle


def make_register() -> dict:
    return {
        "schema_version": 1,
        "updated_at": "2026-12-25T12:00:00Z",
        "authority": {
            "name": "Flo",
            "decision": "Choix autonome de l’option recommandée jusqu’à la fin de P0",
        },
        "loop_policy": dict(POLICY),
        "tasks": {
            "task-17": {"status": "in_progress", "cycles": []},
            "task-18": {"status": "in_progress", "cycles": []},
        },
        "standing_decisions": [],
    }


def write_register(path: Path, register: dict) -> None:
    path.write_text(json.dumps(register, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run_cli(*args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *(str(arg) for arg in args)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
    )


def run_check(path: Path, task: str | None = None) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    args: list[object] = ["check", "--register", path]
    if task is not None:
        args.extend(["--task", task])
    result = run_cli(*args)
    rows = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    return result, rows


def test_watch_at_two_consecutive_kos_with_distinct_root_causes(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle("KO", findings=("finalization-retry-lost",)),
        make_cycle("KO", findings=("delayed-events-after-completion",)),
    ]
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 0, result.stderr
    assert len(rows) == 1
    assert rows[0]["task"] == "task-18"
    assert rows[0]["state"] == "watch"
    assert rows[0]["consecutive_kos"] == 2
    assert rows[0]["total_kos"] == 2
    assert rows[0]["recurring_findings"] == []
    assert "watch_consecutive_kos" in rows[0]["reasons"]


def test_task_17_is_green_after_five_kos_then_explicit_ok_close(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-17"] = {
        "status": "closed",
        "cycles": [
            *(make_cycle("KO", findings=(f"root-cause-{index}",)) for index in range(5)),
            make_cycle("OK", decision="SPEC OK / QUALITY OK", close=True),
        ],
    }
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-17")

    assert result.returncode == 0, result.stderr
    assert rows[0]["state"] == "green"
    assert rows[0]["consecutive_kos"] == 0
    assert rows[0]["total_kos"] == 5
    assert rows[0]["consecutive_provider_failures"] == 0


def test_delivered_register_is_consistent_and_task_17_green() -> None:
    result, rows = run_check(ROOT / "docs" / "arbitrations-p0.json")

    print(result.stdout, end="")
    print(f"CHECK_EXIT={result.returncode}")
    expected_exit = 2 if any(row["state"] == "paused" for row in rows) else 0
    assert result.returncode == expected_exit, result.stderr
    by_task = {row["task"]: row for row in rows}
    task_18 = by_task["task-18"]
    assert task_18["total_kos"] >= 2
    assert 0 <= task_18["consecutive_kos"] <= task_18["total_kos"]
    if task_18["consecutive_kos"] >= 3:
        assert task_18["state"] == "paused"
        assert "pause_consecutive_kos" in task_18["reasons"]
    assert by_task["task-17"]["state"] == "green"
    assert by_task["task-17"]["consecutive_kos"] == 0
    assert by_task["task-17"]["total_kos"] == 5
    assert by_task["task-13"]["state"] == "open"
    assert "review_blocked:ExceededBudget" in by_task["task-13"]["reasons"]


def test_third_consecutive_ko_pauses_and_check_exits_2(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle(
            "KO",
            findings=(f"root-cause-{index}",),
            decision="Correctif consigné",
        )
        for index in range(2)
    ]
    register["tasks"]["task-18"]["cycles"].append(
        make_cycle(
            "KO",
            findings=("task-18-temporary-third-ko-proof",),
            decision="Fixture temporaire : troisième KO",
        )
    )
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    print(result.stdout, end="")
    print(f"CHECK_EXIT={result.returncode}")
    assert result.returncode == 2
    assert rows[0]["state"] == "paused"
    assert rows[0]["consecutive_kos"] == 3
    assert "pause_consecutive_kos" in rows[0]["reasons"]


def test_same_finding_after_recorded_fix_pauses(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle("KO", findings=("precise-root-cause",), decision="Correctif A consigné"),
        make_cycle("KO", findings=("precise-root-cause",), decision="Correctif A2 consigné"),
    ]
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 2
    assert rows[0]["state"] == "paused"
    assert rows[0]["recurring_findings"] == ["precise-root-cause"]
    assert "pause_same_finding_after_fix" in rows[0]["reasons"]


def test_six_cumulative_kos_pause_even_when_ok_resets_consecutive_count(tmp_path: Path) -> None:
    cycles = []
    for index in range(6):
        cycles.append(make_cycle("KO", findings=(f"root-cause-{index}",)))
        cycles.append(make_cycle("OK", decision="Progrès consigné, sans clôture"))
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = cycles
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 2
    assert rows[0]["state"] == "paused"
    assert rows[0]["total_kos"] == 6
    assert rows[0]["consecutive_kos"] == 0
    assert "pause_total_cycles" in rows[0]["reasons"]


def test_three_consecutive_provider_failures_pause_without_business_ko(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle("BLOCKED", decision="Quota provider"),
        make_cycle("PROVIDER_ERROR", decision="Erreur provider"),
        make_cycle("BLOCKED", decision="Provider encore bloqué"),
    ]
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 2
    assert rows[0]["state"] == "paused"
    assert rows[0]["consecutive_kos"] == 0
    assert rows[0]["total_kos"] == 0
    assert rows[0]["consecutive_provider_failures"] == 3
    assert "pause_consecutive_provider_failures" in rows[0]["reasons"]


def test_ok_resets_consecutive_kos_and_provider_failures(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-17"]["cycles"] = [
        make_cycle("KO", findings=("root-cause-1",)),
        make_cycle("KO", findings=("root-cause-2",)),
        make_cycle("OK", decision="Revue OK sans clôture"),
    ]
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle("PROVIDER_ERROR", decision="Erreur provider"),
        make_cycle("BLOCKED", decision="Quota provider"),
        make_cycle("OK", decision="Provider rétabli sans clôture"),
    ]
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path)

    assert result.returncode == 0, result.stderr
    by_task = {row["task"]: row for row in rows}
    assert by_task["task-17"]["state"] == "in_progress"
    assert by_task["task-17"]["consecutive_kos"] == 0
    assert by_task["task-17"]["total_kos"] == 2
    assert by_task["task-18"]["state"] == "in_progress"
    assert by_task["task-18"]["consecutive_provider_failures"] == 0


def test_immediate_pause_is_independent_of_counters(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle(
            "BLOCKED",
            decision="Installation requérant un gate",
            immediate_pause_reasons=("installation",),
        )
    ]
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 2
    assert rows[0]["state"] == "paused"
    assert rows[0]["total_kos"] == 0
    assert "immediate_pause:installation" in rows[0]["reasons"]


def test_record_close_requires_explicit_ok_and_writes_utc_cycle(tmp_path: Path) -> None:
    path = tmp_path / "register.json"
    write_register(path, make_register())

    opened = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        "OK",
        "--decision",
        "OK sans clôture",
    )
    assert opened.returncode == 0, opened.stderr
    assert json.loads(opened.stdout)["state"] == "in_progress"
    assert json.loads(path.read_text(encoding="utf-8"))["tasks"]["task-18"]["status"] == "in_progress"

    closed = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        "OK",
        "--decision",
        "Clôture explicite",
        "--close",
    )
    assert closed.returncode == 0, closed.stderr
    payload = json.loads(path.read_text(encoding="utf-8"))
    task = payload["tasks"]["task-18"]
    assert task["status"] == "closed"
    assert task["cycles"][-1]["close"] is True
    assert task["cycles"][-1]["recorded_at"].endswith("Z")
    assert payload["updated_at"].endswith("Z")

    checked, rows = run_check(path, "task-18")
    assert checked.returncode == 0
    assert rows[0]["state"] == "green"


@pytest.mark.parametrize("verdict", ["KO", "BLOCKED", "PROVIDER_ERROR"])
def test_record_rejects_close_for_non_ok_without_writing(tmp_path: Path, verdict: str) -> None:
    path = tmp_path / "register.json"
    write_register(path, make_register())
    before = path.read_bytes()
    args: list[object] = [
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        verdict,
        "--decision",
        "Clôture interdite",
        "--close",
    ]
    if verdict == "KO":
        args.extend(["--finding", "root-cause"])

    result = run_cli(*args)

    assert result.returncode == 1
    assert "error" in json.loads(result.stderr)
    assert path.read_bytes() == before


def test_record_returns_2_when_the_new_cycle_pauses(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle("KO", findings=("root-cause-1",)),
        make_cycle("KO", findings=("root-cause-2",)),
    ]
    path = tmp_path / "register.json"
    write_register(path, register)

    result = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        "KO",
        "--finding",
        "root-cause-3",
        "--decision",
        "Troisième KO consigné",
    )

    assert result.returncode == 2
    assert json.loads(result.stdout)["state"] == "paused"
    assert len(json.loads(path.read_text(encoding="utf-8"))["tasks"]["task-18"]["cycles"]) == 3


def test_atomic_record_preserves_other_tasks_and_uses_os_replace(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    register = make_register()
    register["tasks"]["task-17"] = {
        "status": "closed",
        "cycles": [make_cycle("OK", decision="Task 17 close", close=True)],
    }
    register["tasks"]["task-18"]["cycles"] = [make_cycle("KO", findings=("root-cause-1",))]
    path = tmp_path / "register.json"
    write_register(path, register)
    other_task_before = json.loads(json.dumps(register["tasks"]["task-17"]))
    replace_calls: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def checked_replace(source: object, destination: object) -> None:
        replace_calls.append((Path(source), Path(destination)))
        real_replace(source, destination)

    monkeypatch.setattr(p0_loops.os, "replace", checked_replace)

    outcome = p0_loops.record_cycle(
        path,
        "task-18",
        "KO",
        findings=("root-cause-2",),
        decision="Correctif ciblé consigné",
        commits=("5a8f245e696e618ce80c9d191ef85428432a88d8",),
        reports=(".superpowers/sdd/PLAN_P0/task-18-report.md",),
    )

    assert outcome["state"] == "watch"
    assert len(replace_calls) == 1
    source, destination = replace_calls[0]
    assert source.parent == path.parent
    assert source != path
    assert destination == path
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["tasks"]["task-17"] == other_task_before
    assert len(saved["tasks"]["task-18"]["cycles"]) == 2
    assert list(tmp_path.glob(".*.tmp")) == []


def test_atomic_replace_failure_preserves_original_and_cleans_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "register.json"
    write_register(path, make_register())
    before = path.read_bytes()

    def fail_replace(source: object, destination: object) -> None:
        raise OSError("échec injecté")

    monkeypatch.setattr(p0_loops.os, "replace", fail_replace)

    with pytest.raises(OSError, match="échec injecté"):
        p0_loops.record_cycle(
            path,
            "task-18",
            "OK",
            decision="OK sans clôture",
        )

    assert path.read_bytes() == before
    assert list(tmp_path.glob(".*.tmp")) == []


@pytest.mark.parametrize("malformed", [True, False])
def test_invalid_json_is_refused_without_overwrite(tmp_path: Path, malformed: bool) -> None:
    path = tmp_path / "register.json"
    if malformed:
        original = b'{"schema_version": 1, "tasks":'
    else:
        invalid = make_register()
        del invalid["loop_policy"]
        original = (json.dumps(invalid) + "\n").encode()
    path.write_bytes(original)

    result = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        "OK",
        "--decision",
        "Ne doit pas être écrit",
    )

    assert result.returncode == 1
    assert "error" in json.loads(result.stderr)
    assert path.read_bytes() == original
    assert list(tmp_path.glob(".*.tmp")) == []
