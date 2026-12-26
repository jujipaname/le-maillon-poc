#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
HOST=${HOST:-127.0.0.1}
PORT=${PORT:-8000}
UVICORN_BIN=${UVICORN_BIN:-"$ROOT/.venv/bin/uvicorn"}

cd "$ROOT"
exec "$UVICORN_BIN" le_maillon.api.app:app --host "$HOST" --port "$PORT"
