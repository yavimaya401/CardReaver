# CardReaver hardware verification checklist

**Status: hardware-unverified.** This is a test record template, not a claim that any physical check has passed. Complete it on the exact M5Stack Cardputer ADV unit and firmware build under review. Keep unsupported features explicitly marked unsupported.

## Test record

- Date / operator:
- Cardputer ADV board revision / serial identifier:
- Firmware version / source revision:
- SHA-256 (`firmware.bin`):
- Host OS / PlatformIO Core / ESP32 platform:
- SD card make / capacity / filesystem:
- Battery initial state / charger used:
- Serial device / baud rate: `115200`
- Lab AP / receiver setup and authorization (for passive radio only):
- Overall outcome: **not run**

## First-flash safety gate

Do not mark this gate passed from a simulator or build alone. Before writing any image, photograph/record the ADV identity and flash ID, read the complete 8 MiB flash address range, verify the backup can be read back and hash it, and copy/hash any SD contents that must be preserved. Record the exact four-image addresses and source revision. Use a data-capable USB cable, explicit G0/download mode, and a recoverable power/serial setup. An unexpected flash size, board identity, partition layout, failed backup verification, or inability to restore is a **stop**.

| Status | First-flash check | Procedure and evidence to record |
| --- | --- | --- |
| not run | Backup and image identity | Full 8 MiB flash dump plus SD image, SHA-256 values, flash ID, ADV board identity, firmware/source revision, and image addresses. Keep the dump outside the disposable test media. |
| not run | First boot without SD | Leave the slot empty. Confirm board guard, native USB CDC enumeration/reconnect, serial boot diagnostics, usable landscape display, and one single-key action. Record reset reason and any panic/brownout. |
| not run | Cold SD insertion | Power off before inserting a disposable FAT card. Confirm mount, `/cardreaver` layout, catalog save/reopen, reboot persistence, and clean removal/reinsertion behavior. |
| not run | Isolated passive capture | With an independent receiver and authorized lab AP, record start/hop/stop captures and verify no probes, association/authentication, EAPOL/WPS, or other application-originated transmission. Save receiver filters and serial log. |

For each row, record `pass`, `fail`, `not run`, or `unsupported`, plus observed behavior and evidence (photo, serial log, SD contents, or independent receiver capture). A `not run` result must remain distinguishable from a pass. If a result depends on conditions, document them.

## Boot, display, keyboard, and power

| Status | Check | Procedure and evidence to record |
| --- | --- | --- |
| not run | Cold boot | Power up from off on battery, then repeat over USB power. Confirm boot completes without reboot loop, panic, or brownout. Record time to usable screen and any ROM/SDK serial output. |
| not run | Display | Confirm screen lights, orientation and text are legible, no persistent corruption/flicker, and status updates remain visible through a short idle period. Photograph start, scan, and storage views. |
| not run | Keyboard | Type representative keys including `G`, `D`, `S`, `U`, Enter, `J`/`K`, and `Q`; confirm one intended action per key and that held/repeated keys do not trap the interface. Check the physical keyboard and delete/back behavior. |
| not run | Battery / charging | Check battery-powered operation, charge indication/charging behavior supported by the board, and orderly behavior as the charge level changes. Repeat boot on USB only. Record measured charge state and any shutdown/reset. This firmware does not provide a documented battery telemetry readout; verify physical behavior independently. |
| not run | Sleep / wake and power cycle | If sleep/wake behavior is part of the target board workflow, exercise it and record wake reliability. Power-cycle after a saved catalog/session and confirm the expected data can be loaded from SD. |

## Storage and persistence

The ADV microSD slot is wired for SPI: SCK/G40, MISO/G39, MOSI/G14, and
CS/G12, following M5Stack's Cardputer microSD example. The slot has no
independent card-detect signal, so removal is noticed when a filesystem
operation fails; the adapter then remounts once and retries mounting on later
operations. Check both removal during an operation and reinsertion afterward.

| Status | Check | Procedure and evidence to record |
| --- | --- | --- |
| not run | Missing SD card | Boot with no card. Confirm the firmware remains usable and identifies storage as missing/unmounted rather than treating it as an empty valid catalog. Record the screen and serial diagnostics. |
| not run | Mount and directory layout | Insert a known-good FAT-formatted card, open Storage, and confirm the mount state. Trigger catalog/session storage so `/cardreaver` is created. Record card format and directory contents. |
| not run | Catalog save/load persistence | Seed synthetic records with `D`, save the catalog with `C`, clear memory with `X`, and reload with `L`. Confirm records return and remain marked synthetic. Remove/reinsert the card or reboot and repeat load. |
| not run | Session history persistence | Save a session with `E`; open history with `H`, select a record, inspect pages with `[`/`]`, return, reboot, and inspect again. Confirm the report distinguishes synthetic records and passive observations. |
| not run | Missing / empty / malformed data | With disposable card data, verify missing catalog and empty history are reported distinctly from unreadable/corrupt records. Preserve the card image or files used for this check. Do not use a card containing valuable data. |
| not run | Router-intelligence seed | Optionally copy `sd-card/intel.tsv` to `/cardreaver/intel.tsv`; reload through the interface and record whether SD data or bundled fallback is in use. Confirm cited evidence and identity confidence are not presented as proof that a particular unit is vulnerable. |

## Wi-Fi receive path, persistence, and cancellation

All radio checks must use an isolated, authorized lab AP and an independent receiver configured to observe the same 2.4 GHz environment. This firmware is receive-only and passively observes beacon/probe-response management frames while channel hopping. It does not connect to an AP or test WPS. A zero-result scan by itself does not establish a defect: record AP channel, beacon visibility, distance, RF conditions, and independent capture.

| Status | Check | Procedure and evidence to record |
| --- | --- | --- |
| not run | Passive observations | Start/stop scanning with `G`. Compare observed SSID/BSSID/channel and beacon/probe-response counts against the independent receiver. Confirm WPS is labeled only as an advertised/unknown information-element observation. Save a report and verify it says passive observations only. |
| not run | Radio does not transmit | During scan start, channel hopping, and stop, use the independent receiver to check that the device emits no probes, association/authentication, EAPOL/WPS exchange, or other application-originated frames. Attach capture/filter details. This is a lab acceptance check, not inferred from the UI. |
| not run | Cancel / stop behavior | Stop a scan with `G`; confirm the scan stops promptly and resumed UI interaction works. In the synthetic/offline audit view, test the cancel/back key path and confirm the session ends as cancelled. Check that no real target exchange is started and radio returns off after scanning. |
| not run | Saved passive observation integrity | Save a passive scan session and inspect the JSON/text record. Confirm it does not claim association, authentication, credential capture, WPS registration, or a vulnerability assessment. |
| unsupported | Live WPS transport | Live WPS is not available in this firmware. The audit view should continue to label live transport **unsupported**. The synthetic audit/fixture does not change this status. Do not attempt live exchanges in this release. |

## Bounded lab gate for any future live transport proposal

This gate is **not authorization to enable or run live WPS in the current release**. The current stock-board assessment is static SDK review only; transport and RF behavior remain **hardware-unverified**, and live transport remains **unsupported**. A future engineering review may consider the one-exchange gate only after separate explicit authorization:

1. Use one stock Cardputer ADV and one owned or explicitly authorized WPS test AP on a physically/logically separate lab network. Keep ordinary production APs out of range or disabled.
2. Use a second receiver for independent capture and USB serial logging. Record the exact SDK/platform revision, configuration, AP identity, and receiver setup.
3. Permit at most one explicitly bound attempt with a short deadline and no automatic retries. Verify the target binding before any exchange.
4. Require independent evidence of association state, registrar-controlled WPS messages in both directions, message timing, cancellation, and clean radio/session teardown. Record return codes and the capture; an associated station alone is not success.
5. Confirm attempt ceilings and observe the AP's lockout behavior only as part of that single bounded attempt; do not continue probing or attempt to force lockout.
6. If supported public APIs cannot demonstrate a registrar exchange and deterministic cancellation/teardown, stop the investigation and retain the **unsupported** label.

See [active-wps-feasibility.md](active-wps-feasibility.md) for the present SDK evidence and assessment boundary. Do not change the label to supported based on synthetic fixtures, a successful passive scan, a station association, private-header symbols, or an unreviewed code path.

## Release decision

- Checks passed:
- Checks failed / blocked:
- Checks not run:
- Hardware-unverified items:
- Unsupported items retained:
- Reviewer / decision / date:
