#!/usr/bin/env bash
set -euo pipefail

git push origin main && git push gitea main
