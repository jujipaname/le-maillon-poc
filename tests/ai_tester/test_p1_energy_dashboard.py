"""Tests TDD légers de la page P1 Énergie (docs/p1_energy_dashboard.html).

La page est autonome : elle lit le JSON local metrics/energy-both-modes.json
(fallback : valeurs de secours intégrées, issues du run réel) et ne dépend
d'aucune ressource externe. Elle est reliée à la fourmilière P0 via un lien
« P1 Énergie » dans docs/lifecycle_dashboard.html.
"""

from __future__ import annotations

import html
import json
import re
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PAGE = ROOT / "docs" / "p1_energy_dashboard.html"
DASHBOARD = ROOT / "docs" / "lifecycle_dashboard.html"
METRIQUES = ROOT / "maillon-core" / "metrics" / "energy-both-modes.json"


def _texte_normalise(path: Path) -> str:
    """Texte du fichier, entités HTML dééchappées, espaces réduits."""
    brut = path.read_text("utf-8")
    dechappe = html.unescape(brut)
    return re.sub(r"[\s\u00a0\u202f]+", " ", dechappe)


def test_page_existe_et_est_autonome():
    assert PAGE.exists(), "docs/p1_energy_dashboard.html doit exister"
    brut = PAGE.read_text("utf-8")
    lowered = brut.lower()
    assert "<!doctype html" in lowered
    assert "<html" in lowered
    assert "viewport" in lowered
    # Aucune dépendance externe : ni CDN, ni police/script/style distant.
    assert "https://" not in brut
    assert "http://" not in brut
    assert "cdn" not in lowered
    assert "@import" not in lowered
    assert "<script src=" not in lowered
    assert "integrity=" not in lowered


def test_page_ne_lit_que_le_json_local_en_lecture_seule():
    brut = PAGE.read_text("utf-8")
    # Lecture seule : jamais d'appel d'écriture.
    for interdit in ("POST", "PUT", "DELETE"):
        assert interdit not in brut, interdit
    # Tous les chemins JSON référencés sont locaux et relatifs (jamais distants).
    cibles = re.findall(r'"([^"]+\.json)"', brut)
    assert cibles, "la page doit référencer metrics/energy-both-modes.json"
    for cible in cibles:
        assert not cible.startswith(("http://", "https://", "//")), cible
        assert not cible.startswith("/"), cible
    assert "fetch(" in brut
    assert any("energy-both-modes.json" in c for c in cibles)
    # Fallback annoncé clairement si le JSON est absent.
    assert "valeurs de secours" in brut


def test_page_labels_et_ids_essentiels():
    brut = PAGE.read_text("utf-8")
    texte = _texte_normalise(PAGE)
    for attendu in (
        "P1 Énergie — energy_microgrid",
        "Site Isolé vs Village BFT 4 nœuds",
        "Réduction on-chain",
        "Conservation de l'énergie",
        "state_root identique",
        "Finalité BFT",
        "Comparatif — Site Isolé vs Village BFT",
        "Village BFT — phases du run",
        "Preuves & garanties",
        "Merkle BLAKE3",
        "ML-DSA-65",
        "P0 Python intact",
        "← Fourmilière P0",
    ):
        assert attendu in texte, attendu
    for ident in (
        "titre-page", "badge-modes", "lien-fourmiliere", "bandeau-source",
        "val-reduction", "jauge-reduction", "val-lots-flux",
        "val-wh-in", "val-wh-out", "val-stored", "badge-conservation",
        "val-state-root", "val-duree-isolee", "val-duree-bft",
        "val-finalite-mean", "val-finalite-p95", "val-finalite-quorum",
        "val-batch-bytes", "val-block-bytes-isole", "val-block-bytes-bft",
        "val-compteurs", "val-passerelles", "val-lots", "val-noeuds",
        "scene", "scene-sous-titre", "scene-state-root",
        "cmp-duree-i", "cmp-duree-b", "cmp-lots-i", "cmp-lots-b",
        "cmp-hauteur-i", "cmp-hauteur-b", "cmp-doublons-i", "cmp-doublons-b",
        "cmp-merkle-i", "cmp-merkle-b", "cmp-root-i", "cmp-root-b",
        "cmp-conservation-i", "cmp-conservation-b",
        "liste-phases", "note-merkle", "note-mldsa", "note-p0",
    ):
        assert f'id="{ident}"' in brut, ident


def test_page_affiche_les_metriques_reelles_du_run():
    donnees = json.loads(METRIQUES.read_text("utf-8"))
    c = donnees["comparison"]
    texte = _texte_normalise(PAGE)

    # Réduction 288 → 48 lots = 83,3 % (permille → pour cent, virgule FR).
    pourcent = f"{c['reduction_permille'] / 10:.1f}".replace(".", ",")
    assert f"{pourcent} %" in texte
    assert f"{c['onchain_tx_before']} → {c['onchain_tx_after_isolated']} lots" in texte

    # Conservation stricte.
    assert str(c["wh_in_total"]) in texte
    assert str(c["wh_out_total"]) in texte
    assert str(c["stored_wh"]) in texte

    # Durées et finalité.
    assert f"{c['duration_ms_isolated']} ms" in texte
    assert f"{c['duration_ms_bft'] / 1000:.1f}".replace(".", ",") + " s" in texte
    assert f"{c['finality_mean_ms_bft']:.1f}".replace(".", ",") + " ms" in texte
    assert f"{c['finality_p95_ms_bft']:.0f} ms" in texte

    # Tailles moyennes.
    for taille in (
        c["avg_batch_bytes"],
        c["avg_block_bytes_isolated"],
        c["avg_block_bytes_bft"],
    ):
        assert str(taille) in texte

    # Racine d'état identique (forme courte 8 premiers + 4 derniers caractères).
    racine = c["state_root_bft"]
    assert racine in PAGE.read_text("utf-8")  # title= complet, valeur de secours
    assert f"{racine[:8]}…{racine[-4:]}" in texte


def test_page_scene_compteurs_passerelles_lots_validateurs():
    texte = _texte_normalise(PAGE)
    # Comptes du scénario affichés en chips et construits côté scène.
    for attendu in ("compteurs", "passerelles", "lots on-chain", "validateurs BFT"):
        assert attendu in texte, attendu
    # La scène est générée à partir des métriques (meters, gateways, steps, nodes).
    brut = PAGE.read_text("utf-8")
    for champ in ("iso.meters", "iso.gateways", "iso.steps", "bft.nodes", "bft.quorum"):
        assert champ in brut, champ
    # Animation douce des flux : paquets SMIL et pulsation des lots.
    assert "<animateMotion" in brut
    assert "pulsation" in brut


def test_lifecycle_dashboard_relie_la_page_p1_energie():
    assert DASHBOARD.exists()
    brut = DASHBOARD.read_text("utf-8")
    assert 'href="/p1-energy.html"' in brut, "lien visible vers /p1-energy.html requis"
    assert "P1 Énergie" in brut, "libellé « P1 Énergie » requis"
    # Le lien reste autonome (pas d'URL distante) et le dashboard reste sain.
    assert "https://" not in brut


class _VerifStructure(HTMLParser):
    """Parseur simple : collecte les ids et vérifie l'équilibre des balises."""

    VOID = {"meta", "link", "br", "hr", "img", "input", "wbr"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.pile: list[str] = []
        self.ids: set[str] = set()
        self.erreurs: list[str] = []

    def _id(self, attrs):
        d = dict(attrs)
        if "id" in d:
            if d["id"] in self.ids:
                self.erreurs.append(f"id dupliqué : {d['id']}")
            self.ids.add(d["id"])

    def handle_starttag(self, tag, attrs):
        self._id(attrs)
        if tag not in self.VOID:
            self.pile.append(tag)

    def handle_startendtag(self, tag, attrs):
        self._id(attrs)

    def handle_endtag(self, tag):
        if tag in self.VOID:
            return
        if not self.pile or self.pile[-1] != tag:
            self.erreurs.append(f"balise déséquilibrée : </{tag}>")
        else:
            self.pile.pop()


def test_page_html_bien_formee_sans_id_duplique():
    """Contrôle simple du HTML : ids uniques, balises équilibrées, pas d'URL distante."""
    brut = PAGE.read_text("utf-8")
    v = _VerifStructure()
    v.feed(brut)
    assert v.erreurs == [], v.erreurs
    restantes = [t for t in v.pile if t not in ("html", "body")]
    assert restantes == [], restantes
    assert len(v.ids) >= 40, "la page expose les ids des cartes, scène et tableau"
    assert not re.findall(r'"https?://[^"]+"', brut), "aucune URL distante référencée"


def test_page_javascript_equilibre():
    """Contrôle simple du JS embarqué : délimiteurs équilibrés dans le <script>."""
    brut = PAGE.read_text("utf-8")
    script = brut[brut.index("<script>") + len("<script>"):brut.rindex("</script>")]
    # Retire les template literals et les commentaires avant comptage.
    sans_chaines = re.sub(r"`[^`]*`", "''", script, flags=re.S)
    sans_chaines = re.sub(r"'[^'\n]*'", "''", sans_chaines)
    sans_chaines = re.sub(r'"[^"\n]*"', '""', sans_chaines)
    sans_chaines = re.sub(r"//[^\n]*", "", sans_chaines)
    paires = {"(": ")", "[": "]", "{": "}"}
    pile = []
    for caractere in sans_chaines:
        if caractere in paires:
            pile.append(paires[caractere])
        elif caractere in (")", "]", "}"):
            assert pile and pile.pop() == caractere, f"délimiteur déséquilibré : {caractere}"
    assert not pile, "délimiteurs non fermés : " + "".join(pile)
    assert script.count("<animateMotion") > 0 or "paquet(" in script
