#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

./.venv/bin/python scripts/export_schemas.py
if ! git diff --quiet -- schemas/; then
  echo "schemas/ changed after export; commit the regenerated schemas" >&2
  git diff --stat -- schemas/ >&2
  exit 1
fi
./.venv/bin/python -m pytest -q
