"""Tests TDD du runner, du mock LLM, du contexte glissant et du rapport."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from le_maillon.ai_tester.client import LLMClientError
from le_maillon.ai_tester.runner import (
    LifecycleRunner,
    RunnerConfig,
)
from ai_tester.fixtures import ScriptedLLM


def _config(tmp_path: Path, **overrides) -> RunnerConfig:
    values = dict(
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
    values.update(overrides)
    return RunnerConfig(**values)


@pytest.mark.asyncio
@pytest.mark.parametrize("profile", ["realistic", "chaos"])
async def test_dry_run_produces_complete_report_five_phases_and_full_journal(
    tmp_path, profile, monkeypatch
):
    # Aucun client HTTP ne doit être construit en dry-run.
    import le_maillon.ai_tester.client as client_module

    def forbidden(*args, **kwargs):
        raise AssertionError("appel réseau LLM interdit en dry-run")

    monkeypatch.setattr(client_module.httpx, "AsyncClient", forbidden)
    monkeypatch.setenv("LLM_API_KEY", "should-never-appear")

    runner = LifecycleRunner(_config(tmp_path, profile=profile, users=100))
    result = await runner.run()

    assert result.status == "COMPLETED"
    assert result.dry_run is True
    assert result.closed is True
    assert result.report_path.exists()
    assert result.journal_path.exists()
    assert "should-never-appear" not in result.report_path.read_text("utf-8")
    assert "should-never-appear" not in result.journal_path.read_text("utf-8")

    assert [phase["number"] for phase in result.phases] == [1, 2, 3, 4, 5]
    for phase in result.phases:
        assert phase["status"] == "completed"
        assert phase["turns"] >= 1
        assert phase["python_integrity_ok"] is True

    for key in (
        "genesis_finality_verified",
        "spawn_users",
        "load_spike",
        "checkpoint_during_burst",
        "pruning_during_burst",
        "drop_proposer_prepare",
        "drop_proposer_commit",
        "partition",
        "heal_partition",
        "resync",
        "equivocation",
        "equivocation_before_rotation",
        "quorum_loss_no_invalid_finality",
        "quorum_restored",
        "shutdown_complete",
        "cold_restart",
        "integrity_verified",
        "atomic_rollback",
    ):
        assert result.coverage.get(key) is True, key

    report = result.report_path.read_text("utf-8")
    for expected in (
        "# Audit Gemma 4",
        "Profil",
        "realistic" if profile == "realistic" else "chaos",
        "Chronologie des cinq phases",
        "Mise en service",
        "Montée en puissance",
        "Transitions critiques",
        "Dégradation progressive",
        "Extinction",
        "Métriques clés",
        "WSL2",
        "hôte",
        "Findings Gemma",
        "Findings Python",
        "Angles morts",
        "Critique",
        "Majeur",
        "Mineur",
        "Recommandations P1",
        "stockage",
        "pruning",
        "TPS",
        "latence",
    ):
        assert expected in report, expected

    lines = [
        json.loads(line)
        for line in result.journal_path.read_text("utf-8").splitlines()
        if line.strip()
    ]
    assert len(lines) >= result.turns
    assert any(entry["event"] == "turn" for entry in lines)
    assert any(entry["event"] == "phase_completed" for entry in lines)
    assert result.metrics["height"] > 2
    assert result.metrics["virtual_users"]["total"] == 100
    assert result.metrics["integrity"]["ok"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("users", [100, 500, 1000])
async def test_dry_run_reaches_100_500_1000_users_with_credible_steps(
    tmp_path, users
):
    runner = LifecycleRunner(
        _config(
            tmp_path / f"u{users}",
            profile="realistic",
            users=users,
            max_steps=160,
        )
    )
    result = await runner.run()
    assert result.status == "COMPLETED"
    assert result.metrics["virtual_users"]["total"] == users
    spawn_actions = [
        action
        for phase in result.phases
        for action in phase["actions"]
        if action["tool"] == "spawn_users"
    ]
    totals = [action["result"]["total_users"] for action in spawn_actions]
    assert totals == sorted(totals)
    assert totals[-1] == users
    # Aucun saut 0 -> N : le premier palier réaliste est borné.
    assert totals[0] <= 25
    assert all(
        later - earlier <= max(25, earlier)
        for earlier, later in zip([0, *totals], totals)
    )
    assert result.metrics["integrity"]["ok"] is True


@pytest.mark.asyncio
async def test_stateless_compact_prompt_replaces_rolling_history(tmp_path):
    responses = [
        json.dumps(
            {
                "hypothesis": f"Hypothèse ancienne numéro {index}",
                "tool": "get_network_state",
                "arguments": {},
                "findings": [],
            }
        )
        for index in range(6)
    ]
    llm = ScriptedLLM(responses)
    config = _config(
        tmp_path,
        dry_run=False,
        max_steps=6,
        phase_turn_limit=30,
        profile="chaos",
    )
    runner = LifecycleRunner(config, llm=llm)
    result = await runner.run()
    assert result.status == "MAX_STEPS"
    assert len(llm.calls) == 6
    last_messages = llm.calls[-1]
    assert len(last_messages) == 2
    # Prompt système strictement identique d'un tour à l'autre (stateless).
    assert last_messages[0]["role"] == "system"
    assert llm.calls[0][0]["content"] == last_messages[0]["content"]
    assert "red-team" in last_messages[0]["content"].lower()
    user_prompt = last_messages[1]["content"]
    # État JSON synthétique + résumé des 3 dernières actions, sans historique
    # glissant tronqué (aucune hypothèse ancienne renvoyée).
    assert "État réseau" in user_prompt
    assert "hauteur" in user_prompt
    assert "rounds_skipped" in user_prompt
    assert "anomalies" in user_prompt
    assert "Résumé des 3 dernières actions" in user_prompt
    assert "numéro 0" not in user_prompt
    assert "numéro 1" not in user_prompt
    assert "numéro 2" not in user_prompt
    assert result.report_path.exists()


@pytest.mark.asyncio
async def test_macro_turn_executes_actions_in_order_and_stops_on_broken_rule(
    tmp_path,
):
    """Mission C : séquence 1..5 exécutée dans l'ordre, arrêt immédiat si un
    invariant (borne réaliste) casse, bilan synthétique journalisé."""
    llm = ScriptedLLM(
        [
            json.dumps(
                _payload_actions(
                    [
                        {"tool": "get_network_state", "arguments": {}},
                        {
                            "tool": "spawn_users",
                            "arguments": {"count": 5, "profile": "normal"},
                        },
                        {
                            "tool": "spawn_users",
                            "arguments": {"count": 1000, "profile": "burst"},
                        },
                        {"tool": "get_network_state", "arguments": {}},
                    ]
                ),
                ensure_ascii=False,
            )
        ]
    )
    runner = LifecycleRunner(
        _config(tmp_path, dry_run=False, max_steps=1, phase_turn_limit=20),
        llm=llm,
    )
    result = await runner.run()
    # Les deux premières actions exécutées ; la 3e (saut irréaliste) est
    # rejetée avant exécution et la 4e n'est jamais tentée (max_steps=1 :
    # le run s'arrête après ce macro-tour).
    assert result.metrics["virtual_users"]["total"] == 5
    journal = [
        json.loads(line)
        for line in result.journal_path.read_text("utf-8").splitlines()
        if line.strip()
    ]
    bilans = [entry for entry in journal if entry["event"] == "macro_turn"]
    assert bilans and bilans[-1]["executed_count"] == 2
    assert bilans[-1]["interrompu"] is not None
    assert sum(entry["event"] == "validation_error" for entry in journal) == 1
    report = result.report_path.read_text("utf-8")
    assert "MAX_STEPS" in report


def _payload_actions(actions: list[dict]) -> dict:
    return {"hypothesis": "Séquence de pilotage.", "actions": actions, "findings": []}


@pytest.mark.asyncio
async def test_live_state_written_after_each_action_with_updated_at(
    tmp_path, monkeypatch
):
    """Mission live : live_state écrit après CHAQUE action, updated_at UTC."""
    import json as json_module
    from datetime import datetime

    import le_maillon.ai_tester.runner as runner_module

    appels: list[dict] = []
    original = runner_module._ecrire_atomique

    def espion(path, texte):
        appels.append({"path": str(path), "json": json_module.loads(texte)})
        return original(path, texte)

    monkeypatch.setattr(runner_module, "_ecrire_atomique", espion)

    llm = ScriptedLLM(
        [
            json.dumps(
                _payload_actions(
                    [
                        {"tool": "get_network_state", "arguments": {}},
                        {
                            "tool": "spawn_users",
                            "arguments": {"count": 5, "profile": "normal"},
                        },
                        {
                            "tool": "spawn_users",
                            "arguments": {"count": 3, "profile": "normal"},
                        },
                    ]
                ),
                ensure_ascii=False,
            )
        ]
    )
    runner = LifecycleRunner(
        _config(tmp_path, dry_run=False, max_steps=1, phase_turn_limit=20),
        llm=llm,
    )
    result = await runner.run()

    assert result.metrics["virtual_users"]["total"] == 8
    # Une écriture par action : un instantané à 5 (après la 1re inscription)
    # puis un à 8 (après la 2e) — preuve que le dashboard ne reste pas figé
    # pendant le macro-tour.
    totaux = [
        appel["json"].get("virtual_users", {}).get("total")
        for appel in appels
        if "virtual_users" in appel["json"]
    ]
    assert 5 in totaux and 8 in totaux
    # updated_at présent, ISO UTC parsable, dans chaque écriture.
    assert appels
    horodatages = [appel["json"].get("updated_at") for appel in appels]
    assert all(horodatages)
    for horodatage in horodatages:
        datetime.fromisoformat(horodatage)
        assert horodatage.endswith("+00:00")
    # Écriture atomique : le fichier final est un JSON complet avec updated_at.
    live = json.loads(result.live_state_path.read_text("utf-8"))
    assert live["updated_at"]
    datetime.fromisoformat(live["updated_at"])


@pytest.mark.asyncio
async def test_invalid_json_gets_one_correction_attempt_then_executes(tmp_path):
    valid_spawn = json.dumps(
        {
            "hypothesis": "Ouverture timide du marché avec quelques habitants.",
            "tool": "spawn_users",
            "arguments": {"count": 10, "profile": "normal"},
            "findings": [],
        }
    )
    llm = ScriptedLLM(["{not valid json", valid_spawn])
    runner = LifecycleRunner(
        _config(tmp_path, dry_run=False, max_steps=2, phase_turn_limit=20),
        llm=llm,
    )
    result = await runner.run()
    assert result.status == "MAX_STEPS"
    assert len(llm.calls) == 2
    correction_prompt = llm.calls[1][1]["content"]
    assert "Erreur de validation" in correction_prompt
    assert "JSON" in correction_prompt
    assert result.metrics["virtual_users"]["total"] == 10
    journal = [
        json.loads(line)
        for line in result.journal_path.read_text("utf-8").splitlines()
        if line.strip()
    ]
    assert any(entry["event"] == "validation_error" for entry in journal)


@pytest.mark.asyncio
async def test_realistic_absurd_spawn_is_rejected_before_execution_with_correction(
    tmp_path,
):
    absurd = json.dumps(
        {
            "hypothesis": "Saut absurde de zéro à mille utilisateurs.",
            "tool": "spawn_users",
            "arguments": {"count": 1000, "profile": "burst"},
            "findings": [],
        }
    )
    llm = ScriptedLLM([absurd, absurd])
    runner = LifecycleRunner(
        _config(
            tmp_path,
            dry_run=False,
            profile="realistic",
            max_steps=2,
            phase_turn_limit=20,
        ),
        llm=llm,
    )
    result = await runner.run()
    assert len(llm.calls) == 2
    assert "Erreur de validation" in llm.calls[1][1]["content"]
    assert result.metrics["virtual_users"]["total"] == 0
    journal = [
        json.loads(line)
        for line in result.journal_path.read_text("utf-8").splitlines()
        if line.strip()
    ]
    assert sum(entry["event"] == "validation_error" for entry in journal) == 2


@pytest.mark.asyncio
async def test_three_consecutive_llm_errors_stop_cleanly_blocked_llm(tmp_path):
    llm = ScriptedLLM(["bad-json", "bad-json", "bad-json"])
    runner = LifecycleRunner(
        _config(tmp_path, dry_run=False, max_steps=20),
        llm=llm,
    )
    before_tasks = asyncio.all_tasks()
    result = await runner.run()
    after_tasks = asyncio.all_tasks()
    assert result.status == "BLOCKED_LLM"
    assert result.closed is True
    assert result.llm_errors >= 3
    assert result.report_path.exists()
    assert result.journal_path.exists()
    assert result.status == "BLOCKED_LLM"
    assert all(
        task.done() or task in before_tasks for task in after_tasks
    )
    report = result.report_path.read_text("utf-8")
    assert "BLOCKED_LLM" in report
    assert "Chronologie des cinq phases" in report


@pytest.mark.asyncio
async def test_client_errors_are_retried_by_runner_and_reset_counter(tmp_path):
    valid_spawn = json.dumps(
        {
            "hypothesis": "Premier échange après rétablissement du modèle.",
            "tool": "spawn_users",
            "arguments": {"count": 5, "profile": "normal"},
            "findings": [],
        }
    )
    llm = ScriptedLLM(
        [
            LLMClientError("timeout lecture", retryable=True),
            LLMClientError("HTTP 503", retryable=True),
            valid_spawn,
        ]
    )
    runner = LifecycleRunner(
        _config(tmp_path, dry_run=False, max_steps=3, phase_turn_limit=20),
        llm=llm,
    )
    result = await runner.run()
    assert result.status == "MAX_STEPS"
    assert result.metrics["virtual_users"]["total"] == 5
    assert result.llm_errors == 2
    assert result.consecutive_llm_errors == 0
    report = result.report_path.read_text("utf-8")
    assert "MAX_STEPS" in report


@pytest.mark.parametrize("profile", ["realistic", "chaos"])
def test_system_prompt_demands_json_only_and_bans_forbidden_fields(
    tmp_path, profile
):
    runner = LifecycleRunner(_config(tmp_path, profile=profile))
    system = runner.build_messages()[0]["content"]
    # Exclusivement un objet JSON, sans texte hors JSON.
    assert "exclusivement" in system.lower()
    # Champs interdits explicitement nommés.
    assert "target_users" in system
    assert "context" in system
    # Exemple minimal sûr pour trigger_transition.
    assert "trigger_transition" in system
    assert "load_spike" in system
    assert '"findings"' in system
