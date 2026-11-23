#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd "$SCRIPT_DIR/.." && pwd)

"$SCRIPT_DIR/setup-venv.sh"

cd "$ROOT_DIR"
exec "$ROOT_DIR/.venv/bin/python" tests/runner.py "$@"
