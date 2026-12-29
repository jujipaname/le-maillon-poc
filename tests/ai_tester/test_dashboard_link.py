"""Tests TDD du helper de liaison dashboard ↔ dernier run (Mission live)."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from le_maillon.ai_tester.dashboard_link import (
    RefusLiaisonError,
    link_dashboard_to_run,
)


def test_link_updates_symlinks_inside_existing_reports_dir(tmp_path):
    dashboard = tmp_path / "dashboard"
    reports = dashboard / "reports"
    reports.mkdir(parents=True)
    (reports / "live_state.json").symlink_to("/ancien/live_state.json")
    (reports / "gemma4-lifecycle-events.jsonl").symlink_to(
        "/ancien/events.jsonl"
    )
    run_reports = tmp_path / "run" / "reports"
    run_reports.mkdir(parents=True)

    resultat = link_dashboard_to_run(dashboard, run_reports)

    assert resultat["mode"] == "symlinks_in_dir"
    lien_etat = reports / "live_state.json"
    lien_events = reports / "gemma4-lifecycle-events.jsonl"
    assert lien_etat.is_symlink() and lien_events.is_symlink()
    cible_etat = os.readlink(lien_etat)
    cible_events = os.readlink(lien_events)
    assert cible_etat == str((run_reports / "live_state.json").resolve())
    assert cible_events == str(
        (run_reports / "gemma4-lifecycle-events.jsonl").resolve()
    )
    # Rien d'autre n'est touché dans le dossier dashboard.
    assert reports.is_dir() and not reports.is_symlink()


def test_link_replaces_existing_reports_symlink(tmp_path):
    dashboard = tmp_path / "dashboard"
    dashboard.mkdir(parents=True)
    ancien = tmp_path / "ancien"
    ancien.mkdir()
    (dashboard / "reports").symlink_to(ancien)
    run_reports = tmp_path / "run" / "reports"
    run_reports.mkdir(parents=True)

    resultat = link_dashboard_to_run(dashboard, run_reports)

    assert resultat["mode"] == "dir_symlink"
    reports = dashboard / "reports"
    assert reports.is_symlink()
    assert os.readlink(reports) == str(run_reports.resolve())


def test_link_creates_missing_dashboard_and_reports(tmp_path):
    dashboard = tmp_path / "nouveau" / "dashboard"
    run_reports = tmp_path / "run" / "reports"
    run_reports.mkdir(parents=True)

    resultat = link_dashboard_to_run(dashboard, run_reports)

    assert dashboard.exists()
    assert (dashboard / "reports").is_symlink()
    assert os.readlink(dashboard / "reports") == str(run_reports.resolve())


def test_link_refuses_real_file_without_destruction(tmp_path):
    dashboard = tmp_path / "dashboard"
    reports = dashboard / "reports"
    reports.mkdir(parents=True)
    (reports / "live_state.json").write_text('{"ancien": true}', encoding="utf-8")
    run_reports = tmp_path / "run" / "reports"
    run_reports.mkdir(parents=True)

    with pytest.raises(RefusLiaisonError):
        link_dashboard_to_run(dashboard, run_reports)

    # Aucune destruction : le vrai fichier reste intact, rien n'est lié.
    assert (reports / "live_state.json").read_text("utf-8") == '{"ancien": true}'
    assert not (reports / "gemma4-lifecycle-events.jsonl").is_symlink()


def test_link_target_files_readable_through_symlink(tmp_path):
    dashboard = tmp_path / "dashboard"
    reports = dashboard / "reports"
    reports.mkdir(parents=True)
    (reports / "live_state.json").symlink_to("/ancien/live_state.json")
    run_reports = tmp_path / "run" / "reports"
    run_reports.mkdir(parents=True)
    (run_reports / "live_state.json").write_text(
        json.dumps({"updated_at": "present"}), encoding="utf-8"
    )

    link_dashboard_to_run(dashboard, run_reports)

    # Le dashboard lit le contenu du NOUVEAU run à travers le lien.
    lu = json.loads((reports / "live_state.json").read_text("utf-8"))
    assert lu["updated_at"] == "present"
