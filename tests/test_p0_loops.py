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


def make_pause_lift(
    *, active: bool = True, lift_reasons: tuple[str, ...] = ()
) -> dict:
    lift = {
        "recorded_at": "2026-12-25T12:00:00Z",
        "scope": "task-18-test-lift",
        "decision": "Autorisation explicite pour ce correctif uniquement",
        "active": active,
        "model": "mammouth/mistral-5-flash#max",
        "preflight_session": "session-de-test",
    }
    if lift_reasons:
        lift["lift_reasons"] = list(lift_reasons)
    return lift


def write_register(path: Path, register: dict) -> None:
    path.write_text(json.dumps(register, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def run_cli(*args: object) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *(str(arg) for arg in args)],
        cwd=ROOT,
        text=True,
        capture_output=True,
        check=False,
        timeout=5,
    )


def run_check(path: Path, task: str | None = None) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    args: list[object] = ["check", "--register", path]
    if task is not None:
        args.extend(["--task", task])
    result = run_cli(*args)
    rows = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    return result, rows


def pending_reasons(row: dict) -> list[str]:
    return [
        reason for reason in row["reasons"] if reason.startswith("review_pending:")
    ]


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
        delivered = json.loads(
            (ROOT / "docs" / "arbitrations-p0.json").read_text(encoding="utf-8")
        )
        pause_lift = delivered["tasks"]["task-18"].get("pause_lift", {})
        if pause_lift.get("active") is True:
            assert task_18["state"] == "watch"
            assert "pause_consecutive_kos" not in task_18["reasons"]
            assert f"pause_lift:{pause_lift['scope']}" in task_18["reasons"]
            assert "watch_consecutive_kos" in task_18["reasons"]
        else:
            assert task_18["state"] == "paused"
            assert "pause_consecutive_kos" in task_18["reasons"]
    assert by_task["task-17"]["state"] == "green"
    assert by_task["task-17"]["consecutive_kos"] == 0
    assert by_task["task-17"]["total_kos"] == 5
    assert by_task["task-13"]["state"] == "open"
    assert "review_blocked:ExceededBudget" in by_task["task-13"]["reasons"]


def test_delivered_task_18_pending_matches_latest_cycle() -> None:
    register = json.loads(
        (ROOT / "docs" / "arbitrations-p0.json").read_text(encoding="utf-8")
    )
    task = register["tasks"]["task-18"]
    latest = task["cycles"][-1]
    result, rows = run_check(ROOT / "docs" / "arbitrations-p0.json", "task-18")

    print(result.stdout, end="")
    print(f"CHECK_EXIT={result.returncode}")
    assert len(rows) == 1
    assert result.returncode == (2 if rows[0]["state"] == "paused" else 0), result.stderr
    if latest["verdict"] == "KO" and task["status"] != "closed":
        expected = [f"review_pending:{finding}" for finding in latest["findings"]]
    else:
        expected = []
    assert pending_reasons(rows[0]) == expected
    assert not any(
        reason.startswith("review_blocked:") for reason in rows[0]["reasons"]
    )


def test_delivered_task_19_block_matches_latest_cycle() -> None:
    source = ROOT / "docs" / "arbitrations-p0.json"
    register = json.loads(source.read_text(encoding="utf-8"))
    task = register["tasks"]["task-19"]
    latest = task["cycles"][-1]

    result, rows = run_check(source, "task-19")

    print(result.stdout, end="")
    print(f"CHECK_EXIT={result.returncode}")
    assert len(rows) == 1
    row = rows[0]
    assert result.returncode == (2 if row["state"] == "paused" else 0), result.stderr
    expected_provider_failures = 0
    for cycle in reversed(task["cycles"]):
        if cycle["verdict"] not in {"BLOCKED", "PROVIDER_ERROR"}:
            break
        expected_provider_failures += 1
    assert row["consecutive_provider_failures"] == expected_provider_failures

    if latest["verdict"] in {"BLOCKED", "PROVIDER_ERROR"}:
        assert f"review_blocked:{latest['decision']}" in row["reasons"]
        assert pending_reasons(row) == []
    elif latest["verdict"] == "KO" and task["status"] != "closed":
        assert pending_reasons(row) == [
            f"review_pending:{finding}" for finding in latest["findings"]
        ]
        pause_lift = task.get("pause_lift", {})
        lifted_reasons = (
            set(pause_lift.get("lift_reasons", []))
            if pause_lift.get("active") is True
            else set()
        )
        for reason in latest.get("immediate_pause_reasons", []):
            immediate_reason = f"immediate_pause:{reason}"
            if immediate_reason in lifted_reasons:
                assert immediate_reason not in row["reasons"]
            else:
                assert immediate_reason in row["reasons"]
    else:
        assert not any(
            reason.startswith(("review_blocked:", "review_pending:"))
            for reason in row["reasons"]
        )


def test_ok_close_on_delivered_task_19_copy_clears_provider_block(
    tmp_path: Path,
) -> None:
    source = ROOT / "docs" / "arbitrations-p0.json"
    path = tmp_path / "register.json"
    path.write_bytes(source.read_bytes())
    before = json.loads(source.read_text(encoding="utf-8"))

    result = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-19",
        "--verdict",
        "OK",
        "--decision",
        "Simulation OK avec clôture explicite sur copie",
        "--close",
    )

    print(result.stdout, end="")
    print(f"SIMULATION_EXIT={result.returncode}")
    assert result.returncode == 0, result.stderr
    outcome = json.loads(result.stdout)
    assert outcome["state"] == "green"
    assert outcome["reasons"] == []
    assert outcome["consecutive_provider_failures"] == 0

    checked, rows = run_check(path, "task-19")
    assert checked.returncode == 0, checked.stderr
    assert rows[0]["state"] == "green"
    assert rows[0]["reasons"] == []
    assert rows[0]["consecutive_provider_failures"] == 0

    saved = json.loads(path.read_text(encoding="utf-8"))
    task = saved["tasks"]["task-19"]
    assert task["review"] == before["tasks"]["task-19"]["review"]
    assert task["cycles"][:-1] == before["tasks"]["task-19"]["cycles"]
    assert len(task["cycles"]) == len(before["tasks"]["task-19"]["cycles"]) + 1


def test_latest_ok_clears_manual_views_and_new_provider_error_uses_new_decision(
    tmp_path: Path,
) -> None:
    register = make_register()
    register["tasks"]["task-17"] = {
        "status": "in_progress",
        "cycles": [make_cycle("OK", decision="Provider rétabli")],
        "review": {"state": "pending", "finding_id": "ancien-pending"},
    }
    register["tasks"]["task-18"] = {
        "status": "in_progress",
        "cycles": [make_cycle("OK", decision="Provider rétabli")],
        "review": {"state": "blocked", "reason": "Ancien blocage manuel"},
    }
    path = tmp_path / "register.json"
    write_register(path, register)

    checked, rows = run_check(path)
    assert checked.returncode == 0, checked.stderr
    by_task = {row["task"]: row for row in rows}
    assert by_task["task-17"]["reasons"] == []
    assert by_task["task-18"]["reasons"] == []

    result = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        "PROVIDER_ERROR",
        "--decision",
        "Nouvelle décision provider",
    )

    assert result.returncode == 0, result.stderr
    outcome = json.loads(result.stdout)
    assert outcome["consecutive_provider_failures"] == 1
    assert outcome["reasons"] == ["review_blocked:Nouvelle décision provider"]
    assert pending_reasons(outcome) == []


def test_latest_ko_preserves_manual_block_and_latest_finding_ids(
    tmp_path: Path,
) -> None:
    register = make_register()
    register["tasks"]["task-18"] = {
        "status": "in_progress",
        "cycles": [make_cycle("KO", findings=("nouveau-finding",))],
        "review": {
            "state": "blocked",
            "reason": "Blocage manuel conservé",
            "finding_id": "ancien-pending",
        },
    }
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 0, result.stderr
    assert "review_blocked:Blocage manuel conservé" in rows[0]["reasons"]
    assert pending_reasons(rows[0]) == ["review_pending:nouveau-finding"]


def test_manual_review_states_without_cycles_remain_visible(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-17"] = {
        "status": "open",
        "cycles": [],
        "review": {"state": "blocked", "reason": "ExceededBudget"},
    }
    register["tasks"]["task-18"] = {
        "status": "open",
        "cycles": [],
        "review": {"state": "pending", "finding_id": "manual-finding"},
    }
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path)

    assert result.returncode == 0, result.stderr
    by_task = {row["task"]: row for row in rows}
    assert by_task["task-17"]["state"] == "open"
    assert "review_blocked:ExceededBudget" in by_task["task-17"]["reasons"]
    assert by_task["task-18"]["state"] == "open"
    assert pending_reasons(by_task["task-18"]) == ["review_pending:manual-finding"]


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


def three_kos_with_lift(lift_reasons: tuple[str, ...] = ()) -> dict:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle("KO", findings=(f"root-cause-{index}",))
        for index in range(3)
    ]
    register["tasks"]["task-18"]["pause_lift"] = make_pause_lift(
        lift_reasons=lift_reasons
    )
    return register


def test_active_pause_lift_watch_at_three_kos_with_visible_scope(
    tmp_path: Path,
) -> None:
    path = tmp_path / "register.json"
    write_register(path, three_kos_with_lift())

    result, rows = run_check(path, "task-18")

    assert result.returncode == 0, result.stderr
    row = rows[0]
    assert row["state"] == "watch"
    assert row["consecutive_kos"] == 3
    assert row["total_kos"] == 3
    assert "pause_consecutive_kos" not in row["reasons"]
    assert "pause_lift:task-18-test-lift" in row["reasons"]
    assert "watch_consecutive_kos" in row["reasons"]


def test_lift_pause_cli_removes_only_the_exact_immediate_reason(
    tmp_path: Path,
) -> None:
    register = make_register()
    cycles = [
        make_cycle(
            "KO",
            findings=("html-contract",),
            immediate_pause_reasons=("task-19-html-missing-three-p0-scenarios",),
        )
    ]
    register["tasks"]["task-18"]["cycles"] = cycles
    path = tmp_path / "register.json"
    write_register(path, register)

    result = run_cli(
        "lift-pause",
        "--register",
        path,
        "--task",
        "task-18",
        "--scope",
        "task-19-html-contract-option1-v2",
        "--decision",
        "Option 1 validée par Flo",
        "--model",
        "mammouth/mistral-5-flash#max",
        "--preflight-session",
        "ses_d511db1f3ffei8mnFS4wIi1NQB",
        "--lift-reason",
        "immediate_pause:task-19-html-missing-three-p0-scenarios",
    )

    assert result.returncode == 0, result.stderr
    outcome = json.loads(result.stdout)
    assert outcome["state"] == "in_progress"
    assert (
        "immediate_pause:task-19-html-missing-three-p0-scenarios"
        not in outcome["reasons"]
    )
    assert "pause_lift:task-19-html-contract-option1-v2" in outcome["reasons"]
    assert pending_reasons(outcome) == ["review_pending:html-contract"]
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["tasks"]["task-18"]["cycles"] == cycles
    assert saved["tasks"]["task-18"]["pause_lift"]["lift_reasons"] == [
        "immediate_pause:task-19-html-missing-three-p0-scenarios"
    ]


def test_active_pause_lift_preserves_any_other_immediate_reason(
    tmp_path: Path,
) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle(
            "KO",
            findings=("html-contract",),
            immediate_pause_reasons=("exact-gate", "other-gate"),
        )
    ]
    register["tasks"]["task-18"]["pause_lift"] = make_pause_lift(
        lift_reasons=("immediate_pause:exact-gate",)
    )
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 2
    row = rows[0]
    assert row["state"] == "paused"
    assert "immediate_pause:exact-gate" not in row["reasons"]
    assert "immediate_pause:other-gate" in row["reasons"]
    assert "pause_lift:task-18-test-lift" in row["reasons"]


def test_pause_lift_preserves_total_recurring_and_immediate_pauses(
    tmp_path: Path,
) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle(
            "KO",
            findings=("recurrent-root-cause",),
            immediate_pause_reasons=("gate",) if index == 5 else (),
        )
        for index in range(6)
    ]
    register["tasks"]["task-18"]["pause_lift"] = make_pause_lift()
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 2
    row = rows[0]
    assert row["state"] == "paused"
    assert "pause_consecutive_kos" not in row["reasons"]
    assert "pause_total_cycles" in row["reasons"]
    assert "pause_same_finding_after_fix" in row["reasons"]
    assert "immediate_pause:gate" in row["reasons"]
    assert "pause_lift:task-18-test-lift" in row["reasons"]


def test_pause_lift_preserves_consecutive_provider_failures(tmp_path: Path) -> None:
    register = make_register()
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle("BLOCKED", decision="Provider indisponible")
        for _ in range(3)
    ]
    register["tasks"]["task-18"]["pause_lift"] = make_pause_lift()
    path = tmp_path / "register.json"
    write_register(path, register)

    result, rows = run_check(path, "task-18")

    assert result.returncode == 2
    assert rows[0]["state"] == "paused"
    assert "pause_consecutive_provider_failures" in rows[0]["reasons"]
    assert "pause_consecutive_kos" not in rows[0]["reasons"]


def test_new_ko_expires_lift_and_restores_consecutive_pause(tmp_path: Path) -> None:
    path = tmp_path / "register.json"
    write_register(
        path, three_kos_with_lift(("immediate_pause:exact-gate",))
    )

    result = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        "KO",
        "--finding",
        "root-cause-after-lift",
        "--finding",
        "second-root-cause-after-lift",
        "--decision",
        "Nouveau KO après la levée",
    )

    assert result.returncode == 2, result.stderr
    outcome = json.loads(result.stdout)
    assert outcome["state"] == "paused"
    assert "pause_consecutive_kos" in outcome["reasons"]
    assert "pause_lift:task-18-test-lift" not in outcome["reasons"]
    assert pending_reasons(outcome) == [
        "review_pending:root-cause-after-lift",
        "review_pending:second-root-cause-after-lift",
    ]
    saved = json.loads(path.read_text(encoding="utf-8"))
    lift = saved["tasks"]["task-18"]["pause_lift"]
    assert lift["active"] is False
    assert lift["expired_at"].endswith("Z")
    assert lift["expiry_reason"] == "new_cycle_recorded"
    assert lift["lift_reasons"] == ["immediate_pause:exact-gate"]
    assert len(saved["tasks"]["task-18"]["cycles"]) == 4


def test_ok_close_expires_lift_and_can_be_green(tmp_path: Path) -> None:
    path = tmp_path / "register.json"
    write_register(
        path, three_kos_with_lift(("immediate_pause:exact-gate",))
    )

    result = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        "OK",
        "--decision",
        "Revue OK avec clôture explicite",
        "--close",
    )

    assert result.returncode == 0, result.stderr
    outcome = json.loads(result.stdout)
    assert outcome["state"] == "green"
    assert outcome["consecutive_kos"] == 0
    assert pending_reasons(outcome) == []
    assert not any(
        reason.startswith("review_blocked:") for reason in outcome["reasons"]
    )
    saved = json.loads(path.read_text(encoding="utf-8"))
    task = saved["tasks"]["task-18"]
    assert task["status"] == "closed"
    assert task["pause_lift"]["active"] is False
    assert task["pause_lift"]["expiry_reason"] == "new_cycle_recorded"
    assert task["pause_lift"]["expired_at"].endswith("Z")
    assert task["pause_lift"]["lift_reasons"] == ["immediate_pause:exact-gate"]


def test_ok_close_on_delivered_copy_clears_pending_and_preserves_history(
    tmp_path: Path,
) -> None:
    source = ROOT / "docs" / "arbitrations-p0.json"
    path = tmp_path / "register.json"
    path.write_bytes(source.read_bytes())
    before = json.loads(source.read_text(encoding="utf-8"))

    result = run_cli(
        "record",
        "--register",
        path,
        "--task",
        "task-18",
        "--verdict",
        "OK",
        "--decision",
        "Revue OK avec clôture explicite sur copie",
        "--close",
    )

    print(result.stdout, end="")
    print(f"SIMULATION_EXIT={result.returncode}")
    assert result.returncode == 0, result.stderr
    outcome = json.loads(result.stdout)
    assert outcome["state"] == "green"
    assert outcome["consecutive_kos"] == 0
    assert outcome["total_kos"] == sum(
        cycle["verdict"] == "KO" for cycle in before["tasks"]["task-18"]["cycles"]
    )
    assert pending_reasons(outcome) == []

    checked, rows = run_check(path, "task-18")
    assert checked.returncode == 0, checked.stderr
    assert rows[0]["state"] == "green"
    assert pending_reasons(rows[0]) == []

    saved = json.loads(path.read_text(encoding="utf-8"))
    task = saved["tasks"]["task-18"]
    assert task["status"] == "closed"
    assert task["pause_lift"]["active"] is False
    assert task["pause_lift"]["expiry_reason"] == "new_cycle_recorded"
    assert task["pause_lift"]["expired_at"].endswith("Z")
    assert task["cycles"][:-1] == before["tasks"]["task-18"]["cycles"]
    assert len(task["cycles"]) == len(before["tasks"]["task-18"]["cycles"]) + 1
    assert saved["loop_policy"] == before["loop_policy"]
    for task_id, other_task in before["tasks"].items():
        if task_id != "task-18":
            assert saved["tasks"][task_id] == other_task


def test_lift_pause_is_atomic_and_preserves_other_tasks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    register = make_register()
    register["tasks"]["task-17"] = {
        "status": "closed",
        "cycles": [make_cycle("OK", decision="Task 17 close", close=True)],
    }
    register["tasks"]["task-18"]["cycles"] = [
        make_cycle("KO", findings=(f"root-cause-{index}",))
        for index in range(3)
    ]
    path = tmp_path / "register.json"
    write_register(path, register)
    other_task_before = json.loads(json.dumps(register["tasks"]["task-17"]))
    cycles_before = json.loads(json.dumps(register["tasks"]["task-18"]["cycles"]))
    replace_calls: list[tuple[Path, Path]] = []
    real_replace = os.replace

    def checked_replace(source: object, destination: object) -> None:
        replace_calls.append((Path(source), Path(destination)))
        real_replace(source, destination)

    monkeypatch.setattr(p0_loops.os, "replace", checked_replace)

    outcome = p0_loops.lift_pause(
        path,
        "task-18",
        scope="scope-atomic",
        decision="Levée atomique consignée",
        model="mammouth/mistral-5-flash#max",
        preflight_session="session-atomique",
        lift_reasons=("immediate_pause:exact-gate", "immediate_pause:other-gate"),
    )

    assert outcome["state"] == "watch"
    assert "pause_lift:scope-atomic" in outcome["reasons"]
    assert len(replace_calls) == 1
    source, destination = replace_calls[0]
    assert source.parent == path.parent
    assert source != path
    assert destination == path
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert saved["tasks"]["task-17"] == other_task_before
    assert saved["tasks"]["task-18"]["cycles"] == cycles_before
    lift = saved["tasks"]["task-18"]["pause_lift"]
    assert lift == {
        "recorded_at": saved["updated_at"],
        "scope": "scope-atomic",
        "decision": "Levée atomique consignée",
        "active": True,
        "model": "mammouth/mistral-5-flash#max",
        "preflight_session": "session-atomique",
        "lift_reasons": [
            "immediate_pause:exact-gate",
            "immediate_pause:other-gate",
        ],
    }
    assert list(tmp_path.glob(".*.tmp")) == []


@pytest.mark.parametrize("malformed", [True, False])
def test_lift_pause_invalid_json_is_refused_without_overwrite(
    tmp_path: Path, malformed: bool
) -> None:
    path = tmp_path / "register.json"
    if malformed:
        original = b'{"schema_version": 1, "tasks":'
    else:
        invalid = make_register()
        del invalid["loop_policy"]
        original = (json.dumps(invalid) + "\n").encode()
    path.write_bytes(original)

    result = run_cli(
        "lift-pause",
        "--register",
        path,
        "--task",
        "task-18",
        "--scope",
        "scope-invalide",
        "--decision",
        "Ne doit pas être écrit",
    )

    assert result.returncode == 1
    assert "error" in json.loads(result.stderr)
    assert "invalid choice" not in result.stderr
    assert path.read_bytes() == original
    assert list(tmp_path.glob(".*.tmp")) == []


def test_lift_pause_rejects_invalid_commands_without_writing(tmp_path: Path) -> None:
    path = tmp_path / "register.json"
    write_register(path, make_register())
    before = path.read_bytes()
    commands = [
        (
            "lift-pause",
            "--register",
            path,
            "--task",
            "task-18",
            "--scope",
            "scope-sans-decision",
        ),
        (
            "lift-pause",
            "--register",
            path,
            "--task",
            "task-absente",
            "--scope",
            "scope",
            "--decision",
            "decision",
        ),
        (
            "lift-pause",
            "--register",
            path,
            "--task",
            "task-18",
            "--scope",
            " ",
            "--decision",
            "decision",
        ),
        (
            "lift-pause",
            "--register",
            path,
            "--task",
            "task-18",
            "--scope",
            "scope",
            "--decision",
            "decision",
            "--lift-reason",
            " ",
        ),
        (
            "lift-pause",
            "--register",
            path,
            "--task",
            "task-18",
            "--scope",
            "scope",
            "--decision",
            "decision",
            "--lift-reason",
            "immediate_pause:gate",
            "--lift-reason",
            "immediate_pause:gate",
        ),
    ]

    for command in commands:
        result = run_cli(*command)
        assert result.returncode == 1
        assert "error" in json.loads(result.stderr)
        assert path.read_bytes() == before


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("recorded_at", "2026-12-25 12:00:00"),
        ("scope", ""),
        ("decision", " "),
        ("active", "true"),
        ("model", ""),
        ("preflight_session", " "),
        ("lift_reasons", "immediate_pause:gate"),
        ("lift_reasons", [""]),
        ("lift_reasons", ["immediate_pause:gate", "immediate_pause:gate"]),
        ("lift_reasons", ["immediate_pause:gate", 1]),
    ],
)
def test_pause_lift_schema_rejects_invalid_fields(field: str, value: object) -> None:
    register = three_kos_with_lift()
    register["tasks"]["task-18"]["pause_lift"][field] = value

    with pytest.raises(p0_loops.RegisterError):
        p0_loops.validate_register(register)


def test_pause_lift_schema_validates_expiration_fields() -> None:
    register = three_kos_with_lift()
    lift = register["tasks"]["task-18"]["pause_lift"]
    lift["active"] = False
    lift["expired_at"] = "invalide"
    lift["expiry_reason"] = "new_cycle_recorded"

    with pytest.raises(p0_loops.RegisterError):
        p0_loops.validate_register(register)
