#!/bin/sh
# Build the CardReaver firmware with a project-local PlatformIO install.
# No global changes: the toolchain lives under $ROOT/.pio-core.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TOOLCHAIN="$ROOT/.pio-core"
mkdir -p "$TOOLCHAIN"

if [ -x "$ROOT/.pio-venv/bin/pio" ]; then
    PIO="$ROOT/.pio-venv/bin/pio"
elif command -v pio >/dev/null 2>&1; then
    PIO=pio
else
    echo "error: pio not found; create a venv, e.g." >&2
    echo "  python3 -m venv $ROOT/.pio-venv" >&2
    echo "  $ROOT/.pio-venv/bin/pip install platformio" >&2
    exit 1
fi

export PLATFORMIO_CORE_DIR="$TOOLCHAIN"
export PLATFORMIO_WORKSPACE_DIR="$ROOT/.pio-work"
cd "$ROOT"
exec "$PIO" run "$@"
