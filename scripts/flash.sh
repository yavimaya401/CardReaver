#!/bin/sh
# Flash CardReaver firmware to a manually connected device.
#
# SAFETY: this script only runs `pio run -t upload`. You must press/hold G0
# (BtnA) during reset to enter the ESP32-S3 USB bootloader yourself. Nothing
# here scans for devices or selects a port. PlatformIO/esptool can reset
# the explicitly selected device before and after writing.
#
# Usage: scripts/flash.sh [PORT]   e.g. scripts/flash.sh /dev/cu.usbmodem*
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ -z "$1" ]; then
    echo "usage: $0 PORT" >&2
    echo "do not run without an explicit port and a device you connected" >&2
    exit 1
fi
PORT="$1"
shift
if [ -x "$ROOT/.pio-venv/bin/pio" ]; then
    PIO="$ROOT/.pio-venv/bin/pio"
else
    PIO=pio
fi
export PLATFORMIO_CORE_DIR="$ROOT/.pio-core"
export PLATFORMIO_WORKSPACE_DIR="$ROOT/.pio-work"
cd "$ROOT"
exec "$PIO" run -t upload --upload-port "$PORT" "$@"
