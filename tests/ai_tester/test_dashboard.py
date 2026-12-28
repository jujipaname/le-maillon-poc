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


def test_dashboard_v3_exact_population_and_spending_flows():
    text = DASHBOARD.read_text("utf-8")
    for expected in (
        "population-exacte",
        "depenses-animées",
        "population ×",
        "dépenses animées",
        "dépenses ×",
        "clients",
        "commerçants",
    ):
        assert expected in text, expected


def test_dashboard_v3_population_no_longer_capped_at_eight():
    text = DASHBOARD.read_text("utf-8")
    # total <= 100 : exactement total clients (au moins 8 même à vide).
    assert "total <= 100" in text or "total<=100" in text
    assert "Math.max(total, 8)" in text
    # total > 100 : au plus 100 clients + étiquette population ×N.
    assert "Math.min(total, 100)" in text
    assert "Math.ceil(total / 100)" in text
    # L'ancien plafond/échelle à 8 clients est retiré.
    assert "bornes(total / 25, 8, 60)" not in text


def test_dashboard_v3_spending_flows_modulated_by_load():
    text = DASHBOARD.read_text("utf-8")
    assert "queued" in text
    assert "transactions_total" in text


def test_dashboard_v3_scene_rebuilt_without_flicker():
    text = DASHBOARD.read_text("utf-8")
    # Reconstruction conditionnelle : la scène n'est pas effacée si les
    # données sont identiques (animations continues, pas de clignotement).
    assert "signatureScene" in text


def _bloc_fonction(text: str, nom: str, nom_suivant: str) -> str:
    debut = text.index(nom)
    fin = text.index(nom_suivant, debut)
    return text[debut:fin]


def test_dashboard_v4_endpoint_actif_and_offline_links():
    text = DASHBOARD.read_text("utf-8")
    assert "endpointActif" in text
    bloc = _bloc_fonction(
        text, "function rendreLien", "function dessinerFourmiliere"
    )
    assert "endpointActif" in bloc
    # Lien avec extrémité hors ligne : gris, mention, AUCUN paquet animé.
    hors_ligne = bloc.index("nœud hors ligne")
    premier_paquet = bloc.index("<animateMotion")
    assert hors_ligne < premier_paquet
    # Branches visibles : partition prioritaire, latence ambre, suspect rouge.
    assert "lien coupé" in bloc
    assert "var(--fraude)" in bloc
    assert "paquets suspects" in bloc


def test_dashboard_v4_legend_offline_suspects_proposer():
    text = DASHBOARD.read_text("utf-8")
    assert "nœud hors ligne : aucun paquet" in text
    assert "paquets suspects" in text
    assert "cercle bleu pointillé = proposeur actif" in text
    assert "dépenses animées" in text
    # Le marqueur du proposeur n'est plus orange (confusion latence).
    assert 'stroke="var(--latence)" stroke-width="1.5" stroke-dasharray="4 3"' not in text
    assert 'stroke="var(--accue)" stroke-width="1.5" stroke-dasharray="4 3"' in text
    # Étiquette proposeur près du nœud concerné.
    assert "proposeur" in text


def test_dashboard_v4_spending_only_to_active_nodes():
    text = DASHBOARD.read_text("utf-8")
    bloc = _bloc_fonction(
        text, "function dessinerDepenses", "function dessinerPanneauPopulation"
    )
    assert "endpointActif" in bloc
    # Tous les nœuds hors ligne → aucune dépense dessinée.
    assert "aucune dépense" in bloc
    # Visibilité renforcée : au moins 12 flux, rayon 4,5 px.
    assert "12 +" in text
    assert 'r="4.5"' in bloc


def test_dashboard_v4_offline_node_keeps_maintenance_badge():
    text = DASHBOARD.read_text("utf-8")
    assert "maintenance" in text


def test_dashboard_v5_duration_function_by_distance():
    text = DASHBOARD.read_text("utf-8")
    assert "dureeParDistance" in text
    bloc = _bloc_fonction(
        text, "function dureeParDistance", "function endpointActif"
    )
    # Distance euclidienne réelle, vitesse en px/s, facteur appliqué.
    assert "Math.hypot" in bloc or "Math.sqrt" in bloc
    assert "vitesse" in bloc
    assert "facteur" in bloc
    # Durée bornée pour rester lisible (0,8 s min / 8 s max) : à la vitesse
    # choisie (65 px/s), les distances réelles de la scène (176–300 px)
    # donnent 2,7–4,6 s et restent toutes différenciées.
    assert "Math.max(0.8," in bloc
    assert "Math.min(8," in bloc


def test_dashboard_v5_links_use_distance_and_latency_factor():
    text = DASHBOARD.read_text("utf-8")
    bloc = _bloc_fonction(
        text, "function rendreLien", "function dessinerFourmiliere"
    )
    assert "dureeParDistance(" in bloc
    assert "facteurLatence" in bloc
    # Plus aucune durée fixe liée à l'index dans les liens.
    assert 'dur="${2 +' not in bloc
    # Micro-jitter léger par paquet (pas de mouvement mécanique synchrone).
    assert "jitter" in bloc
    # Décalage de départ présent.
    assert "begin=" in bloc


def test_dashboard_v5_spending_follows_same_rule():
    text = DASHBOARD.read_text("utf-8")
    bloc = _bloc_fonction(
        text, "function dessinerDepenses", "function dessinerPanneauPopulation"
    )
    assert "dureeParDistance(" in bloc
    assert "jitter" in bloc
    assert "facteurLatence" in bloc


def test_dashboard_v6_clients_over_full_surface():
    text = DASHBOARD.read_text("utf-8")
    # Répartition déterministe par grille sur tout le rectangle de la scène.
    assert "repartitionClients" in text
    bloc = _bloc_fonction(
        text, "function repartitionClients", "function dessinerClients"
    )
    assert "LARGEUR_SCENE" in bloc
    assert "HAUTEUR_SCENE" in bloc
    # Évitement des nœuds et des commerçants.
    assert "noeud" in bloc.lower() or "nœud" in bloc
    assert "commerçant" in bloc.lower() or "commercant" in bloc


def test_dashboard_v6_merchants_are_sedentary():
    text = DASHBOARD.read_text("utf-8")
    assert "sédentaire" in text
    bloc = _bloc_fonction(
        text, "function dessinerCommercants", "function dessinerPanneauPopulation"
    )
    # Aucune animation de mouvement pour les commerçants.
    assert "animateTransform" not in bloc


def test_dashboard_v6_red_transaction_chain():
    text = DASHBOARD.read_text("utf-8")
    assert "client → commerçant → nœud" in text
    bloc = _bloc_fonction(
        text, "function dessinerDepenses", "function dessinerPanneauPopulation"
    )
    # Transactions rouges, jamais bleues.
    assert "var(--fraude)" in bloc
    assert "var(--accue)" not in bloc
    # Chemin en deux segments : client → commerçant puis commerçant → nœud.
    assert "L ${mx" in bloc
    assert "L ${nx" in bloc


def test_dashboard_v6_orange_node_packets_and_bicolor_corrupted():
    text = DASHBOARD.read_text("utf-8")
    assert "--orange" in text
    bloc = _bloc_fonction(
        text, "function rendreLien", "function dessinerFourmiliere"
    )
    assert "var(--orange)" in bloc
    assert "rouge/jaune bicolore" in bloc
    # Bord jaune du paquet bicolore (rouge + jaune).
    assert 'stroke="var(--jaune)"' in bloc


def test_dashboard_v6_turn_timer_and_transaction_counter():
    text = DASHBOARD.read_text("utf-8")
    assert "durée du dernier tour" in text
    assert "last_turn_duration_s" in text
    assert "transactions :" in text
