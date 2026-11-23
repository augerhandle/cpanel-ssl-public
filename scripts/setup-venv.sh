#!/bin/sh
set -eu

SCRIPT_DIR=$(CDPATH= cd "$(dirname "$0")" && pwd)
ROOT_DIR=$(CDPATH= cd "$SCRIPT_DIR/.." && pwd)
VENV_DIR="$ROOT_DIR/.venv"
VENV_PYTHON="$VENV_DIR/bin/python"
REQUIREMENTS_FILE="$ROOT_DIR/requirements.txt"
REQUIREMENTS_HASH_FILE="$VENV_DIR/.requirements.sha256"

if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' "Python 3 is required to set up the project environment." >&2
    exit 1
fi

cd "$ROOT_DIR"

if [ ! -x "$VENV_PYTHON" ]; then
    printf '%s\n' "Creating virtual environment at .venv..."
    python3 -m venv "$VENV_DIR"
fi

REQUIREMENTS_HASH=$(python3 -c \
    'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' \
    "$REQUIREMENTS_FILE")
INSTALLED_HASH=""
if [ -f "$REQUIREMENTS_HASH_FILE" ]; then
    INSTALLED_HASH=$(cat "$REQUIREMENTS_HASH_FILE")
fi

if [ "$REQUIREMENTS_HASH" != "$INSTALLED_HASH" ]; then
    printf '%s\n' "Installing project requirements..."
    "$VENV_PYTHON" -m pip install -r "$REQUIREMENTS_FILE"
    printf '%s\n' "$REQUIREMENTS_HASH" > "$REQUIREMENTS_HASH_FILE"
else
    printf '%s\n' "Virtual environment is up to date."
fi
