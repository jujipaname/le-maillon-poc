"""Tests TDD du dashboard « fourmilière » lifecycle_dashboard.html."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DASHBOARD = ROOT / "docs" / "lifecycle_dashboard.html"


def test_dashboard_exists_and_is_self_contained():
    assert DASHBOARD.exists(), "docs/lifecycle_dashboard.html doit exister"
    text = DASHBOARD.read_text("utf-8")
    lowered = text.lower()
    assert "<html" in lowered
    assert "<!doctype html" in lowered
    # Aucune dépendance externe (CDN, police ou script distant).
    assert "https://" not in text
    assert 'script src="http' not in lowered
    assert 'link href="http' not in lowered
    # Lisible sur mobile.
    assert "viewport" in lowered


def test_dashboard_expected_labels_and_keys():
    text = DASHBOARD.read_text("utf-8")
    for expected in (
        "live_state.json",
        "gemma4-lifecycle-events.jsonl",
        "fourmilière",
        "replay",
        "TPS",
        "latence",
        "CPU",
        "RAM",
        "hauteur",
        "comité",
        "quorum",
        "stockage",
        "archive",
        "pruning",
        "FRAUD_DETECTED",
        "checkpoint",
        "Critique",
        "Majeur",
        "Mineur",
        "sain",
        "hors ligne",
        "corrompu",
        "latence injectée",
        "partitionné",
        "hypothèse",
        "phase",
    ):
        assert expected in text, expected


def test_dashboard_reads_memory_labels():
    text = DASHBOARD.read_text("utf-8")
    assert "wsl" in text
    assert "windows_host" in text


def test_dashboard_has_no_write_route():
    text = DASHBOARD.read_text("utf-8")
    # Lecture seule : jamais d'appel d'écriture vers l'API de contrôle.
    assert "POST" not in text
    assert "PUT" not in text
    assert "DELETE" not in text


def test_dashboard_polls_live_state_and_tolerates_missing_json():
    text = DASHBOARD.read_text("utf-8")
    # Polling de l'état live et gestion d'un JSON absent/vide.
    assert "live_state.json" in text
    assert "catch" in text


def test_dashboard_scenario_banner_ids_present():
    text = DASHBOARD.read_text("utf-8")
    for ident in (
        "phase-titre",
        "scenario-hypothesis",
        "scenario-action",
        "phase-statut",
    ):
        assert f'id="{ident}"' in text, ident
    # La phase courante provient de runner.phase, le statut de runner.status.
    assert "runner" in text


def test_dashboard_colony_population_labels():
    text = DASHBOARD.read_text("utf-8")
    for expected in ("clients", "commerçants", "fourmis"):
        assert expected in text, expected
    # Population bornée pilotée par virtual_users (total + merchants).
    assert "virtual_users" in text


def test_dashboard_node_transition_labels():
    text = DASHBOARD.read_text("utf-8")
    for expected in ("nœud apparu", "nœud dégradé", "nœud restauré"):
        assert expected in text, expected
