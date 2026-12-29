"""Conftest racine : défaut d'environnement aligné sur scripts/verify.sh.

``verify.sh`` exporte ``LE_MAILLON_ORIGINAL_HTML`` vers l'original validé.
Pour toute invocation pytest directe, on applique le même défaut sans jamais
écraser une valeur fournie : le test de contrat échoue bruyamment si le fichier
est absent ou altéré (aucun skip silencieux).
"""

from __future__ import annotations

import os
from pathlib import Path

os.environ.setdefault(
    "LE_MAILLON_ORIGINAL_HTML",
    str(
        Path(__file__).resolve().parent
        / ".superpowers"
        / "sdd"
        / "PLAN_P0"
        / "Le maillon v2.html"
    ),
)
