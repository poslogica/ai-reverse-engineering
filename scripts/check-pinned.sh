#!/usr/bin/env bash
# CI gate: deployments must use pinned basewarden tags, not work tags.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "${BASEWARDEN_CHECKOUT:-$ROOT/../basewarden}/scripts/pin-compose.py" "$ROOT" --check
