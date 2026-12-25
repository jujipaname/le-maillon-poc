#!/usr/bin/env python3
"""Registre des arbitrages P0 et détection de boucles, sans dépendance externe."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
from typing import Any, Sequence


SCHEMA_VERSION = 1
VERDICTS = frozenset({"OK", "KO", "BLOCKED", "PROVIDER_ERROR"})
PROVIDER_VERDICTS = frozenset({"BLOCKED", "PROVIDER_ERROR"})
TASK_STATUSES = frozenset({"open", "in_progress", "closed"})
POLICY_THRESHOLDS = (
    "warn_consecutive_kos",
    "pause_consecutive_kos",
    "pause_total_cycles",
    "pause_same_finding_after_fix",
    "pause_consecutive_provider_failures",
)
TOP_LEVEL_FIELDS = (
    "schema_version",
    "updated_at",
    "authority",
    "loop_policy",
    "tasks",
    "standing_decisions",
)
CYCLE_FIELDS = (
    "recorded_at",
    "verdict",
    "findings",
    "decision",
    "commits",
    "reports",
)


class RegisterError(ValueError):
    """Registre ou commande invalide, sans afficher le contenu sensible."""


class JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise RegisterError(message)


def _require_mapping(value: Any, field: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise RegisterError(f"{field} doit être un objet JSON")
    return value


def _require_list(value: Any, field: str) -> list[Any]:
    if not isinstance(value, list):
        raise RegisterError(f"{field} doit être une liste JSON")
    return value


def _validate_string_list(value: Any, field: str, *, unique: bool = False) -> None:
    values = _require_list(value, field)
    for index, item in enumerate(values):
        if not isinstance(item, str) or not item.strip():
            raise RegisterError(f"{field}[{index}] doit être une chaîne non vide")
    if unique and len(set(values)) != len(values):
        raise RegisterError(f"{field} contient des doublons")


def _validate_timestamp(value: Any, field: str) -> None:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise RegisterError(f"{field} doit être un horodatage UTC terminant par Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise RegisterError(f"{field} est un horodatage UTC invalide") from error
    if parsed.tzinfo != timezone.utc:
        raise RegisterError(f"{field} doit être un horodatage UTC")


def _validate_cycle(cycle: Any, field: str) -> None:
    cycle_map = _require_mapping(cycle, field)
    missing = [name for name in CYCLE_FIELDS if name not in cycle_map]
    if missing:
        raise RegisterError(f"{field} manque les champs requis: {', '.join(missing)}")
    _validate_timestamp(cycle_map["recorded_at"], f"{field}.recorded_at")
    verdict = cycle_map["verdict"]
    if verdict not in VERDICTS:
        raise RegisterError(f"{field}.verdict est invalide")
    _validate_string_list(cycle_map["findings"], f"{field}.findings", unique=True)
    if verdict == "KO" and not cycle_map["findings"]:
        raise RegisterError(f"{field}.findings doit identifier au moins une cause racine sur KO")
    if not isinstance(cycle_map["decision"], str) or not cycle_map["decision"].strip():
        raise RegisterError(f"{field}.decision doit être une chaîne non vide")
    _validate_string_list(cycle_map["commits"], f"{field}.commits", unique=True)
    _validate_string_list(cycle_map["reports"], f"{field}.reports", unique=True)
    if "close" in cycle_map and not isinstance(cycle_map["close"], bool):
        raise RegisterError(f"{field}.close doit être un booléen")
    if cycle_map.get("close") is True and verdict != "OK":
        raise RegisterError(f"{field}.close est réservé à un verdict OK")
    if "immediate_pause_reasons" in cycle_map:
        _validate_string_list(
            cycle_map["immediate_pause_reasons"],
            f"{field}.immediate_pause_reasons",
            unique=True,
        )


def validate_register(register: Any) -> None:
    """Valide la structure nécessaire au détecteur avant toute lecture ou écriture."""

    root = _require_mapping(register, "registre")
    missing = [name for name in TOP_LEVEL_FIELDS if name not in root]
    if missing:
        raise RegisterError(f"registre incomplet, champs requis manquants: {', '.join(missing)}")
    if type(root["schema_version"]) is not int or root["schema_version"] != SCHEMA_VERSION:
        raise RegisterError(f"schema_version doit être égal à {SCHEMA_VERSION}")
    _validate_timestamp(root["updated_at"], "updated_at")
    _require_mapping(root["authority"], "authority")
    policy = _require_mapping(root["loop_policy"], "loop_policy")
    for name in POLICY_THRESHOLDS:
        if name not in policy:
            raise RegisterError(f"loop_policy manque le seuil requis: {name}")
        if type(policy[name]) is not int or policy[name] <= 0:
            raise RegisterError(f"loop_policy.{name} doit être un entier strictement positif")
    tasks = _require_mapping(root["tasks"], "tasks")
    for task_id, task in tasks.items():
        if not isinstance(task_id, str) or not task_id.strip():
            raise RegisterError("tasks contient un identifiant de tâche invalide")
        field = f"tasks.{task_id}"
        task_map = _require_mapping(task, field)
        if "status" not in task_map or "cycles" not in task_map:
            raise RegisterError(f"{field} requiert status et cycles")
        if task_map["status"] not in TASK_STATUSES:
            raise RegisterError(f"{field}.status est invalide")
        cycles = _require_list(task_map["cycles"], f"{field}.cycles")
        for index, cycle in enumerate(cycles):
            _validate_cycle(cycle, f"{field}.cycles[{index}]")
        if task_map["status"] == "closed" and (
            not cycles or cycles[-1]["verdict"] != "OK"
        ):
            raise RegisterError(f"{field} closed exige un dernier cycle OK")
        if "review" in task_map:
            review = _require_mapping(task_map["review"], f"{field}.review")
            if "state" in review and not isinstance(review["state"], str):
                raise RegisterError(f"{field}.review.state doit être une chaîne")
    _require_list(root["standing_decisions"], "standing_decisions")


def _reject_json_constant(value: str) -> None:
    raise RegisterError(f"constante JSON non finie refusée: {value}")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise RegisterError(f"clé JSON dupliquée refusée: {key}")
        result[key] = value
    return result


def load_register(path: str | os.PathLike[str]) -> dict[str, Any]:
    register_path = Path(path)
    try:
        content = register_path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as error:
        raise RegisterError(f"lecture du registre impossible: {register_path}") from error
    try:
        register = json.loads(
            content,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_unique_object,
        )
    except json.JSONDecodeError as error:
        raise RegisterError(f"JSON invalide dans {register_path}: ligne {error.lineno}") from error
    validate_register(register)
    return register


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _trailing_count(cycles: list[dict[str, Any]], verdicts: frozenset[str]) -> int:
    count = 0
    for cycle in reversed(cycles):
        if cycle["verdict"] not in verdicts:
            break
        count += 1
    return count


def _recurring_findings(cycles: list[dict[str, Any]], threshold: int) -> list[str]:
    occurrences: dict[str, list[int]] = {}
    for index, cycle in enumerate(cycles):
        if cycle["verdict"] != "KO":
            continue
        for finding_id in cycle["findings"]:
            occurrences.setdefault(finding_id, []).append(index)

    recurring: list[str] = []
    for finding_id, indexes in occurrences.items():
        if threshold == 1:
            recurring.append(finding_id)
            continue
        qualified_occurrences = 1
        for previous, current in zip(indexes, indexes[1:]):
            # La décision du cycle précédent et tout correctif intermédiaire sont inclus.
            fix_recorded = any(
                cycles[index]["decision"].strip() or cycles[index]["commits"]
                for index in range(previous, current)
            )
            if fix_recorded:
                qualified_occurrences += 1
            else:
                qualified_occurrences = 1
            if qualified_occurrences >= threshold:
                recurring.append(finding_id)
                break
    return sorted(recurring)


def evaluate_task(task_id: str, task: dict[str, Any], policy: dict[str, Any]) -> dict[str, Any]:
    cycles = task["cycles"]
    consecutive_kos = _trailing_count(cycles, frozenset({"KO"}))
    total_kos = sum(cycle["verdict"] == "KO" for cycle in cycles)
    consecutive_provider_failures = _trailing_count(cycles, PROVIDER_VERDICTS)
    recurring_findings = _recurring_findings(
        cycles, policy["pause_same_finding_after_fix"]
    )

    reasons: list[str] = []
    if consecutive_kos >= policy["pause_consecutive_kos"]:
        reasons.append("pause_consecutive_kos")
    if total_kos >= policy["pause_total_cycles"]:
        reasons.append("pause_total_cycles")
    if recurring_findings:
        reasons.append("pause_same_finding_after_fix")
    if consecutive_provider_failures >= policy["pause_consecutive_provider_failures"]:
        reasons.append("pause_consecutive_provider_failures")
    if cycles:
        for reason in cycles[-1].get("immediate_pause_reasons", []):
            reasons.append(f"immediate_pause:{reason}")

    paused = bool(reasons)
    if paused:
        state = "paused"
    elif task["status"] == "closed":
        state = "green"
    elif consecutive_kos >= policy["warn_consecutive_kos"]:
        state = "watch"
        reasons.append("watch_consecutive_kos")
    elif task["status"] == "open":
        state = "open"
    else:
        state = "in_progress"

    review = task.get("review", {})
    review_state = review.get("state")
    if review_state == "blocked":
        reasons.append(f"review_blocked:{review.get('reason', 'revue')}")
    elif review_state == "pending":
        reasons.append(f"review_pending:{review.get('finding_id', 'revue')}")

    return {
        "task": task_id,
        "state": state,
        "reasons": reasons,
        "consecutive_kos": consecutive_kos,
        "total_kos": total_kos,
        "consecutive_provider_failures": consecutive_provider_failures,
        "recurring_findings": recurring_findings,
    }


def check_register(
    path: str | os.PathLike[str], task_id: str | None = None
) -> list[dict[str, Any]]:
    register = load_register(path)
    tasks = register["tasks"]
    if task_id is not None:
        if task_id not in tasks:
            raise RegisterError(f"tâche absente du registre: {task_id}")
        selected = [(task_id, tasks[task_id])]
    else:
        selected = sorted(tasks.items())
    return [
        evaluate_task(selected_id, task, register["loop_policy"])
        for selected_id, task in selected
    ]


def _atomic_write_json(path: Path, register: dict[str, Any]) -> None:
    validate_register(register)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(register, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary_path, stat.S_IMODE(path.stat().st_mode))
        os.replace(temporary_path, path)
    finally:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass


def record_cycle(
    path: str | os.PathLike[str],
    task_id: str,
    verdict: str,
    *,
    findings: Sequence[str] = (),
    decision: str,
    commits: Sequence[str] = (),
    reports: Sequence[str] = (),
    close: bool = False,
    immediate_pause_reasons: Sequence[str] = (),
) -> dict[str, Any]:
    if verdict not in VERDICTS:
        raise RegisterError("verdict invalide")
    if close and verdict != "OK":
        raise RegisterError("--close est réservé à un verdict OK explicite")
    if not isinstance(decision, str) or not decision.strip():
        raise RegisterError("--decision doit être une chaîne non vide")
    if verdict == "KO" and not findings:
        raise RegisterError("--finding est requis sur un verdict KO")

    register_path = Path(path)
    register = load_register(register_path)
    task = register["tasks"].setdefault(
        task_id, {"status": "in_progress", "cycles": []}
    )
    timestamp = utc_now()
    cycle: dict[str, Any] = {
        "recorded_at": timestamp,
        "verdict": verdict,
        "findings": list(dict.fromkeys(findings)),
        "decision": decision,
        "commits": list(dict.fromkeys(commits)),
        "reports": list(dict.fromkeys(reports)),
        "close": close,
    }
    if immediate_pause_reasons:
        cycle["immediate_pause_reasons"] = list(
            dict.fromkeys(immediate_pause_reasons)
        )
    task["cycles"].append(cycle)
    if verdict == "KO":
        task["status"] = "in_progress"
    elif close:
        task["status"] = "closed"
    register["updated_at"] = timestamp

    _atomic_write_json(register_path, register)
    outcome = evaluate_task(task_id, task, register["loop_policy"])
    outcome.update({"recorded": True, "updated_at": timestamp, "cycle": cycle})
    return outcome


def build_parser() -> JsonArgumentParser:
    parser = JsonArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser("check", help="évalue les tâches sans écrire")
    check.add_argument("--register", required=True)
    check.add_argument("--task")

    record = subparsers.add_parser("record", help="ajoute un cycle et écrit atomiquement")
    record.add_argument("--register", required=True)
    record.add_argument("--task", required=True)
    record.add_argument("--verdict", required=True, choices=sorted(VERDICTS))
    record.add_argument("--finding", action="append", default=[])
    record.add_argument("--decision", required=True)
    record.add_argument("--commit", action="append", default=[])
    record.add_argument("--report", action="append", default=[])
    record.add_argument("--close", action="store_true")
    record.add_argument("--immediate-pause", action="append", default=[])
    return parser


def _print_json(value: Any, *, stream: Any = sys.stdout) -> None:
    print(
        json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False),
        file=stream,
    )


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        if args.command == "check":
            outcomes = check_register(args.register, args.task)
            for outcome in outcomes:
                _print_json(outcome)
            return 2 if any(outcome["state"] == "paused" for outcome in outcomes) else 0

        outcome = record_cycle(
            args.register,
            args.task,
            args.verdict,
            findings=args.finding,
            decision=args.decision,
            commits=args.commit,
            reports=args.report,
            close=args.close,
            immediate_pause_reasons=args.immediate_pause,
        )
        _print_json(outcome)
        return 2 if outcome["state"] == "paused" else 0
    except (RegisterError, OSError) as error:
        _print_json({"error": str(error)}, stream=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
