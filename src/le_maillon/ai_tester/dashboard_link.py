"""Liaison automatique du dashboard au dernier run (mission live).

`link_dashboard_to_run(dashboard_dir, report_dir)` :
- si ``dashboard_dir/reports`` est un dossier existant, met à jour uniquement
  les symlinks ``live_state.json`` et ``gemma4-lifecycle-events.jsonl`` vers
  ``report_dir`` ;
- si ``dashboard_dir/reports`` est déjà un symlink, le remplace vers
  ``report_dir`` ;
- ne supprime jamais un vrai fichier/dossier non-symlink : en présence d'un
  vrai fichier à l'emplacement d'un lien, lève ``RefusLiaisonError`` sans
  destruction ; crée ce qui manque (dossier dashboard, dossier reports).
"""

from __future__ import annotations

import os
from pathlib import Path

FICHIERS_LIES = ("live_state.json", "gemma4-lifecycle-events.jsonl")


class RefusLiaisonError(RuntimeError):
    """Refus explicite : un vrai fichier/dossier non-symlink gêne la liaison."""


def link_dashboard_to_run(dashboard_dir: str | Path, report_dir: str | Path) -> dict:
    """Pointe le dashboard vers le répertoire de rapport du run qui démarre."""
    dashboard = Path(dashboard_dir)
    reports = dashboard / "reports"
    run_reports = Path(report_dir)
    run_reports.mkdir(parents=True, exist_ok=True)
    dashboard.mkdir(parents=True, exist_ok=True)

    cible_dir = str(run_reports.resolve())
    if reports.is_symlink() or not reports.exists():
        # reports déjà symlink → remplacé ; reports manquant → créé
        # directement comme symlink vers le run (rien d'autre à gérer).
        if reports.is_symlink() and os.readlink(reports) != cible_dir:
            os.unlink(reports)
        if not reports.is_symlink():
            os.symlink(cible_dir, reports)
        return {
            "mode": "dir_symlink",
            "dashboard_dir": str(dashboard),
            "report_dir": cible_dir,
            "lies": [],
        }

    lies: list[str] = []
    for nom in FICHIERS_LIES:
        lien = reports / nom
        cible = str((run_reports / nom).resolve())
        if lien.exists() and not lien.is_symlink():
            raise RefusLiaisonError(
                f"refus de liaison : {lien} est un vrai fichier non-symlink "
                "(aucune suppression automatique)"
            )
        if lien.is_symlink() and os.readlink(lien) == cible:
            lies.append(nom)
            continue
        if lien.is_symlink():
            os.unlink(lien)
        os.symlink(cible, lien)
        lies.append(nom)
    return {
        "mode": "symlinks_in_dir",
        "dashboard_dir": str(dashboard),
        "report_dir": str(run_reports.resolve()),
        "lies": lies,
    }


__all__ = ["FICHIERS_LIES", "RefusLiaisonError", "link_dashboard_to_run"]
