#!/bin/sh
# Create a reviewable source + firmware release directory. This script never
# builds, uploads, enumerates serial devices, or touches connected hardware.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo "usage: $0 DESTINATION_DIRECTORY" >&2
    echo "build first with scripts/build.sh; destination must not exist" >&2
    exit 2
fi

DEST=$1
case "$DEST" in
    /*) ;;
    *) DEST="$PWD/$DEST" ;;
esac
BUILD="$ROOT/.pio-work/build/cardputer_adv"
FRAMEWORK="$ROOT/.pio-core/packages/framework-arduinoespressif32"
BOOT_APP0="$FRAMEWORK/tools/partitions/boot_app0.bin"

for required in "$BUILD/bootloader.bin" "$BUILD/partitions.bin" \
    "$BUILD/firmware.bin" "$BOOT_APP0"; do
    if [ ! -f "$required" ]; then
        echo "error: missing build/release input: $required" >&2
        echo "run scripts/build.sh first and ensure the PlatformIO Arduino framework is installed" >&2
        exit 1
    fi
done
if [ -e "$DEST" ]; then
    echo "error: destination already exists: $DEST" >&2
    exit 1
fi

mkdir -p "$(dirname -- "$DEST")"
mkdir "$DEST"
cleanup() {
    rm -rf "$DEST"
}
trap cleanup HUP INT TERM

for item in docs lib scripts sd-card src tests; do
    cp -R "$ROOT/$item" "$DEST/"
done
cp "$ROOT/platformio.ini" "$ROOT/partitions_8mb.csv" "$DEST/"
# Include only the reviewable passive RX lab sources/configuration. Never copy
# its local build directory, caches, or generated binaries into a release.
mkdir -p "$DEST/lab/native-eapol-rx/src"
cp "$ROOT/lab/native-eapol-rx/README.md" \
    "$ROOT/lab/native-eapol-rx/platformio.ini" "$DEST/lab/native-eapol-rx/"
cp "$ROOT/lab/native-eapol-rx/src/main.cpp" "$DEST/lab/native-eapol-rx/src/"
mkdir "$DEST/firmware"
cp "$BUILD/bootloader.bin" "$DEST/firmware/bootloader.bin"
cp "$BUILD/partitions.bin" "$DEST/firmware/partitions.bin"
cp "$BUILD/firmware.bin" "$DEST/firmware/firmware.bin"
cp "$BOOT_APP0" "$DEST/firmware/boot_app0.bin"

# Keep local metadata and Python bytecode out of the release and its manifest.
# These removals are confined to the newly created destination.
find "$DEST" -type d -name __pycache__ -prune -exec rm -rf {} +
find "$DEST" -type f \( -name .DS_Store -o -name '*.pyc' \) -exec rm -f {} +

cat > "$DEST/firmware/FLASH-IMAGES.txt" <<'EOF'
CardReaver Cardputer ADV firmware image map (M5Stack Cardputer ADV / ESP32-S3 / 8 MiB flash)

0x0000  bootloader.bin
0x8000  partitions.bin
0xe000  boot_app0.bin  (included by the pinned PlatformIO Arduino upload builder)
0x10000 firmware.bin  (app0)

These offsets belong only to this build and partitions_8mb.csv. Do not flash to
another board or partition layout. scripts/flash.sh invokes the pinned
PlatformIO upload recipe when supplied an explicit port; package-release.sh
does not flash or select a device.
EOF

cat > "$DEST/RELEASE-MANIFEST.txt" <<'EOF'
CardReaver firmware release bundle

Contents: source, tests, documentation, SD-card seed assets, pinned project
configuration, build scripts, and generated ESP32-S3 firmware images.
PlatformIO Core used by this project configuration: 6.2.0.
PlatformIO Espressif32 platform: 6.13.0.
Arduino-ESP32 framework package currently resolved by that platform:
3.20017.241212+sha.dcc1105b.
Build target: M5Stack Cardputer ADV / ESP32-S3 / 8 MiB flash.
Partition table source: partitions_8mb.csv.

Physical hardware behavior is not certified by packaging. See
docs/hardware-checklist.md. Live WPS transport remains unsupported.
EOF

python3 - "$DEST" <<'PY'
import csv
import hashlib
import pathlib
import struct
import sys

root = pathlib.Path(sys.argv[1])
flash_limit = 0x800000
image_dir = root / "firmware"

def fail(message):
    raise SystemExit("release validation failed: " + message)

def read_image(name):
    data = (image_dir / name).read_bytes()
    if len(data) < 4 or data[0] != 0xE9:
        fail(f"{name} does not have an ESP image header")
    flash_size_code = data[3] >> 4
    if flash_size_code != 3:  # ESP_IMAGE_FLASH_SIZE_8MB in the pinned ESP-IDF headers.
        fail(f"{name} header flash-size code {flash_size_code} is not 8 MiB (3)")
    return data

bootloader = read_image("bootloader.bin")
firmware = read_image("firmware.bin")
if len(bootloader) > 0x8000:
    fail("bootloader.bin overlaps the partition table at 0x8000")

type_codes = {"app": 0, "data": 1}
subtype_codes = {
    "ota_0": 0x10, "ota_1": 0x11, "nvs": 0x02, "ota": 0x00,
    "spiffs": 0x82, "coredump": 0x03,
}
expected = []
intervals = []
with (root / "partitions_8mb.csv").open(newline="", encoding="utf-8") as source:
    rows = csv.reader(line for line in source if not line.lstrip().startswith("#"))
    for row in rows:
        if not row or not row[0].strip():
            continue
        name, kind, subtype, offset, size = [cell.strip() for cell in row[:5]]
        off, length = int(offset, 0), int(size, 0)
        if kind not in type_codes or subtype not in subtype_codes:
            fail(f"unknown partition type/subtype in CSV row {name}")
        if off < 0 or length <= 0 or off + length > flash_limit:
            fail(f"partition {name} is outside the 8 MiB flash range")
        intervals.append((off, off + length, name))
        expected.append((type_codes[kind], subtype_codes[subtype], off, length, name))

intervals.sort()
for previous, current in zip(intervals, intervals[1:]):
    if previous[1] > current[0]:
        fail(f"partitions overlap: {previous[2]} and {current[2]}")

table = (image_dir / "partitions.bin").read_bytes()
actual = []
for offset in range(0, len(table) - 31, 32):
    entry = table[offset:offset + 32]
    magic = struct.unpack_from("<H", entry, 0)[0]
    if magic == 0xEBEB:
        break
    if magic == 0xFFFF:
        continue
    if magic != 0x50AA:
        fail(f"invalid partition-table entry magic at byte {offset}")
    kind, subtype = entry[2], entry[3]
    off, length = struct.unpack_from("<II", entry, 4)
    name = entry[12:28].split(b"\0", 1)[0].decode("ascii", "strict")
    actual.append((kind, subtype, off, length, name))
if actual != expected:
    fail("compiled partition table does not match partitions_8mb.csv")

app0 = next((entry for entry in expected if entry[4] == "app0"), None)
if app0 is None or app0[2] != 0x10000 or len(firmware) > app0[3]:
    fail("firmware.bin does not fit the app0 partition at 0x10000")
boot_app0 = (image_dir / "boot_app0.bin").read_bytes()
if len(boot_app0) != 8192:
    fail("boot_app0.bin has an unexpected size")

manifest = []
for path in sorted(p for p in root.rglob("*") if p.is_file() and p.name != "SHA256SUMS"):
    rel = path.relative_to(root).as_posix()
    manifest.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {rel}")
(root / "SHA256SUMS").write_text("\n".join(manifest) + "\n", encoding="utf-8")
PY

trap - HUP INT TERM
echo "Release package created: $DEST"
echo "Validated 8 MiB image headers, partition table/offsets, app0 fit, and SHA-256 manifest."
