#!/usr/bin/env python3
"""CLI du banc de test Gemma 4 « cycle de vie & chaos ».

Sans ``--dry-run``, appelle le LLM configuré (LLM_BASE_URL / LLM_API_KEY /
LLM_MODEL). Avec ``--dry-run`` : mock déterministe, aucun appel réseau LLM.
Aucun lancement de Gemma, aucune écriture réseau : le banc reste local.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_SRC = ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from le_maillon.ai_tester.dashboard_link import (
    RefusLiaisonError,
    link_dashboard_to_run,
)
from le_maillon.ai_tester.runner import LifecycleRunner, RunnerConfig  # noqa: E402


def _nodes(value: str) -> int:
    try:
        nodes = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"nombre de nœuds invalide : {value!r} (entier attendu entre 4 et 10)"
        ) from exc
    if not 4 <= nodes <= 10:
        raise argparse.ArgumentTypeError(
            f"les nœuds doivent être compris entre 4 et 10 (reçu : {nodes})"
        )
    return nodes


def _users(value: str) -> int:
    try:
        users = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"nombre d'utilisateurs invalide : {value!r} (entier 1..1000)"
        ) from exc
    if not 1 <= users <= 1000:
        raise argparse.ArgumentTypeError(
            f"les utilisateurs doivent être compris entre 1 et 1000 (reçu : {users})"
        )
    return users


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gemma_lifecycle.py",
        description=(
            "Banc de test autonome Gemma 4 : cinq phases, profils "
            "realistic|chaos, dry-run sans réseau."
        ),
    )
    parser.add_argument("--nodes", type=_nodes, default=4, help="4..10, défaut 4")
    parser.add_argument(
        "--users", type=_users, default=100, help="1..1000, défaut 100"
    )
    parser.add_argument(
        "--profile",
        choices=("realistic", "chaos"),
        default="realistic",
        help="realistic (défaut) ou chaos",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="mock LLM déterministe, aucun appel réseau LLM",
    )
    parser.add_argument(
        "--max-steps", type=int, default=120, help="limite globale de tours (défaut 120)"
    )
    parser.add_argument(
        "--llm-timeout",
        type=float,
        default=120.0,
        help="timeout de lecture LLM en secondes (défaut 120)",
    )
    parser.add_argument("--seed", type=int, default=0, help="graine déterministe")
    parser.add_argument(
        "--report-dir", default="reports", help="répertoire des rapports (défaut reports)"
    )
    parser.add_argument(
        "--var-root", default="var", help="racine des données du simulateur (défaut var)"
    )
    parser.add_argument(
        "--dashboard-dir",
        default=None,
        help=(
            "dossier dashboard à lier au run (défaut : GEMMA_DASHBOARD_DIR, "
            "puis /tmp/gemma4-dashboard s'il existe)"
        ),
    )
    parser.add_argument(
        "--context-window",
        type=int,
        default=7,
        help="fenêtre glissante de tours envoyés au LLM (défaut 7)",
    )
    parser.add_argument(
        "--phase-turn-limit",
        type=int,
        default=60,
        help="limite de tours par phase (défaut 60)",
    )
    parser.add_argument(
        "--max-duration",
        type=float,
        default=600.0,
        help="durée maximale du run en secondes (défaut 600)",
    )
    return parser


def lier_dashboard(args) -> str | None:
    """Mission live : lie le dashboard au run qui démarre (avant le runner).

    Ordre de résolution : --dashboard-dir, puis GEMMA_DASHBOARD_DIR, puis
    /tmp/gemma4-dashboard s'il existe déjà. Un refus explicite (vrai fichier
    non-symlink) n'empêche jamais le run de démarrer.
    """
    dashboard_dir = args.dashboard_dir or os.environ.get("GEMMA_DASHBOARD_DIR")
    if not dashboard_dir:
        repli = Path("/tmp/gemma4-dashboard")
        if repli.exists():
            dashboard_dir = str(repli)
    if not dashboard_dir:
        return None
    try:
        resultat = link_dashboard_to_run(dashboard_dir, Path(args.report_dir))
    except RefusLiaisonError as exc:
        return f"REFUSÉ ({exc})"
    return (
        f"{resultat['mode']} → {resultat['report_dir']} "
        f"(liens : {', '.join(resultat['lies']) or 'dossier entier'})"
    )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    config = RunnerConfig(
        nodes=args.nodes,
        users=args.users,
        profile=args.profile,
        dry_run=args.dry_run,
        max_steps=args.max_steps,
        llm_timeout=args.llm_timeout,
        seed=args.seed,
        report_dir=Path(args.report_dir),
        var_root=Path(args.var_root),
        context_window=args.context_window,
        phase_turn_limit=args.phase_turn_limit,
        max_duration_s=args.max_duration,
    )
    liaison = lier_dashboard(args)
    if liaison:
        print(f"Dashboard: {liaison}")
    result = asyncio.run(LifecycleRunner(config).run())
    print(f"Statut: {result.status}")
    if result.reason:
        print(f"Raison: {result.reason}")
    print(f"Rapport: {result.report_path}")
    print(f"Journal: {result.journal_path}")
    print(f"État live: {result.live_state_path}")
    return 0 if result.status == "COMPLETED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
