# CardReaver release guide

This guide describes the checked-in Cardputer ADV firmware build and its current release bundle. The target is an M5Stack Cardputer ADV with an ESP32-S3 and 8 MB flash. Hardware behavior has not been certified by this guide; record each physical check in [hardware-checklist.md](hardware-checklist.md).

## Scope and status

The current firmware provides a display/keyboard interface, passive 2.4 GHz management-frame observation, local catalog and history storage on microSD, cited router-intelligence lookup, and labeled synthetic/offline demonstrations. It does not transmit Wi-Fi frames, associate with an access point, read credentials, derive PINs, perform a live WPS exchange, or diagnose a router. Live WPS transport remains **unsupported** on this stock build. A synthetic audit result is not a hardware radio test or a real-router assessment.

The source configuration currently pins PlatformIO Espressif32 platform `6.13.0`, Arduino-ESP32 framework selected by that platform, M5Unified `0.3.0`, M5GFX `0.3.0`, and M5Cardputer `1.1.1`. The checked-in local build used PlatformIO Core `6.2.0`. The project-local build scripts keep PlatformIO's core and workspace under `.pio-core/` and `.pio-work/`.

## Host setup and build

Use a supported Python 3 installation and a data-capable USB-C cable. From the project root:

```sh
python3 -m venv .pio-venv
.pio-venv/bin/python -m pip install "platformio==6.2.0"
scripts/build.sh
```

The first build downloads the pinned platform, framework, libraries, and compiler packages. Subsequent builds reuse `.pio-core/`. `platformio.ini` selects `cardputer_adv`, Arduino, `esp32-s3-devkitc-1`, the custom `partitions_8mb.csv`, an 8 MB upload size, and a 115200 baud monitor. The build command does not connect to a device.

Run the host-side test scripts independently when validating a source change:

```sh
tests/run-host.sh
tests/run-intel.sh
tests/run-audit.sh
tests/run-workflow.sh
tests/run-settings.sh
tests/run-simulator.sh
tests/run-audit-report.sh
```

They compile and run host tests; they do not exercise the Cardputer display, radio, SD slot, or battery. Check the output from every command and retain the source revision and tool versions with the release record.

## Images and flash layout

The build output is `.pio-work/build/cardputer_adv/`. The release package contains:

| Image | Address | Use |
| --- | ---: | --- |
| `bootloader.bin` | `0x0000` | ESP32-S3 second-stage bootloader |
| `partitions.bin` | `0x8000` | Compiled custom partition table |
| `boot_app0.bin` | `0xe000` | Arduino OTA-selection data image included by the pinned PlatformIO Arduino upload builder |
| `firmware.bin` | `0x10000` | Application image for `app0` |

The `boot_app0.bin` image is included because the actual Arduino PlatformIO builder installs it as an extra upload image at `0xe000`; the partition table's `otadata` partition also starts there. Do not omit or relocate it when reproducing the builder's full upload image set. Do not use these offsets with a different board, flash size, partition table, or build.

The partition table currently defines `nvs` at `0x9000`/`0x5000`, `otadata` at `0xe000`/`0x2000`, `app0` at `0x10000`/`0x330000`, `app1` at `0x340000`/`0x330000`, `spiffs` at `0x670000`/`0x180000`, and `coredump` at `0x7f0000`/`0x10000`. All listed ranges fit within the configured `0x800000` (8 MiB) flash. The package script checks that the ESP image headers identify ESP32-S3 and encode the 8 MB flash-size nibble, and that the compiled partition entries agree with the CSV and do not overlap.

Create a source-plus-images release directory after a successful build:

```sh
scripts/package-release.sh /absolute/path/to/CardReaver-release
```

The destination must not already exist. The directory contains `src/`, `lib/`, `tests/`, `docs/`, `sd-card/`, the build configuration and scripts, the four images above, a flash-offset note, and SHA-256 checksums. The project source and removable-card seed are included; the PlatformIO cache/compiler installation is not. The packaged `sd-card/intel.tsv` is a lookup data seed, not firmware or evidence about any nearby network. Copy its contents to `/cardreaver/intel.tsv` on a FAT-formatted microSD card if that database is wanted on-device; otherwise the firmware's bundled empty fallback is used.

## Manual upload

Uploading changes flash contents. Only continue when an operator deliberately intends to install this exact build on a connected Cardputer ADV. Connect the board by USB-C and identify its serial device explicitly. On macOS it is commonly named `/dev/cu.usbmodem…`; on Linux it may be `/dev/ttyACM…` or `/dev/ttyUSB…`. Do not guess if multiple devices are connected.

1. Confirm that the selected port belongs to the Cardputer ADV.
2. Hold the board's G0 / BtnA while resetting it to enter the ESP32-S3 USB bootloader, as required by `scripts/flash.sh`.
3. Run the explicit-port uploader, for example `scripts/flash.sh /dev/cu.usbmodemXXXX`.
4. Wait for PlatformIO/esptool to report successful write and verification, then release/reset the board.

The script requires an explicit port and invokes PlatformIO's `upload` target. The pinned uploader uses esptool's default reset before upload and hard reset afterward. Use G0 to ensure download mode before invoking it. Do not use a wildcard port argument. Back up the existing flash before the first upload.

## Serial observation

For boot diagnostics, open the selected port at 115200 baud before resetting the board. One option is:

```sh
PLATFORMIO_CORE_DIR="$PWD/.pio-core" PLATFORMIO_WORKSPACE_DIR="$PWD/.pio-work" \
  .pio-venv/bin/pio device monitor --port /dev/cu.usbmodemXXXX --baud 115200
```

Exit the monitor with Ctrl-C. Capture the raw log together with the test date, board revision, image hashes, SD-card details, and observed result. The current firmware emits bounded application diagnostics for radio start/stop and setup errors, SD mount/layout, settings load/save, and related state changes. It does not provide a complete per-key/UI event trace. The monitor also shows ROM/SDK boot output and panic/reset diagnostics. Save the raw output and note any missing expected messages; record the screen separately. No serial connection or device test has been performed as part of this release guide.

## Post-upload smoke sequence

Use [hardware-checklist.md](hardware-checklist.md) as the test record. Begin with the SD card removed to check the no-card path, then insert a known-good card and repeat storage checks. Use `D` for clearly synthetic records and verify their label persists in reports/history. `P` opens settings; `J`/`K` select a row, `[`/`]` adjust a value, `S` saves to SD, and `R` restores defaults. Reboot to verify persisted settings. The shipped `sd-card/settings.ini` is an optional starter file for `/cardreaver/settings.ini`; if it is absent, firmware defaults apply. Use `G` only for passive receive observation in a controlled environment; the scanner is not an association or WPS test. Stop it with `G` and verify cancellation shuts down promiscuous mode. Press `U` only to inspect the synthetic/offline audit display; the live transport must remain labeled **unsupported**. Do not treat the `F` offline fixture or synthetic audit as evidence about any real AP.

### Bounded live WPS transport gate

Live WPS exchange is **unsupported and disabled** in this release. Any future proposal to change that status is gated on the bounded, explicitly authorized, one-exchange lab assessment in [active-wps-feasibility.md](active-wps-feasibility.md): one owned/authorized test AP isolated from production, a second receiver for independent capture, a short timeout, one attempt, observed bidirectional registrar-controlled WPS messages, exact target binding, attempt ceilings, cancellation and clean teardown, and recorded SDK revision/state evidence. No automatic retry or lockout probing is permitted. If supported API behavior does not demonstrate the registrar exchange and cancellation, preserve the unsupported status. The present project has only static SDK review; physical RF behavior and transport availability are **hardware-unverified**.
