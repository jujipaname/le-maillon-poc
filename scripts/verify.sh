#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN=${PYTHON_BIN:-"$ROOT/.venv/bin/python"}
LE_MAILLON_ORIGINAL_HTML=${LE_MAILLON_ORIGINAL_HTML:-"$ROOT/.superpowers/sdd/PLAN_P0/Le maillon v2.html"}

if [[ ! -x "$PYTHON_BIN" ]]; then
    printf 'ERREUR — PYTHON_BIN absent ou non exécutable : %s\n' "$PYTHON_BIN" >&2
    exit 1
fi
if [[ ! -f "$LE_MAILLON_ORIGINAL_HTML" ]]; then
    printf 'ERREUR — LE_MAILLON_ORIGINAL_HTML absent : %s\n' "$LE_MAILLON_ORIGINAL_HTML" >&2
    exit 1
fi

export LE_MAILLON_ORIGINAL_HTML
cd "$ROOT"
bash -n "$ROOT/scripts/dev.sh" "$ROOT/scripts/verify.sh" "$ROOT/scripts/push-all.sh"
"$PYTHON_BIN" -m pytest -q
printf 'PASS — suite P0 vérifiée\n'
