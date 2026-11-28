# Operator guide

## Keyboard

- `G` starts or stops passive scanning. `J`/`K` move through scan results; Enter opens the selected network detail. `W` toggles all records versus records with an observed WPS advertisement. `I` opens router intelligence for the selected network.
- In router intelligence, `J`/`K` switch between cited evidence and reference/affected-version details. `R` reloads the SD database (falling back to the bundled seed); `Q` returns to scanning.
- `E` saves the current passive scan session. `S` opens storage and `H` opens the saved scan history. In history, `J`/`K` choose a saved record, Enter opens it, `[`/`]` page through its bounded text, and `R` refreshes the list.
- `C` saves the catalog; `L` loads it. `D` seeds clearly marked synthetic scan data. `X` clears the in-memory catalog.
- `U` opens the audit screen. Audit results are shown there as separate synthetic/offline checks; they are not passive scan history and do not indicate a real router audit.
- On the audit screen, `L` loads and checks `/cardreaver/pixie-capture.txt` and its optional supplied `known_pin`. `B` starts bounded offline zero-nonce recovery without a PIN; press `Y` to let the UI worker advance the next bounded batch. The result is only for that supplied capture and is not a live WPS action.

## Storage and router intelligence

The storage screen distinguishes a missing/unmounted SD card from a mounted card with a missing or empty catalog. History browsing reports empty history separately from unreadable or empty records. Reinsert a card and press `R` in history to reload.

Router intelligence is a small, cited lookup. A model match does not establish that a specific unit is affected. Firmware and hardware revisions may be unknown, and no match does not mean a device is unaffected. The displayed reference and affected-version fields describe the published record only.

## Settings, filters and simulated audit export

- Press `P` for settings. Use `J`/`K` to select brightness, channel dwell or history retention, and `[`/`]` to adjust. Press `S` to save or `R` to restore in-memory defaults. Save again to persist restored defaults.
- Press `F` in history to cycle All, Passive and SIM-data filters. On the scan screen, `W` is the WPS-advertisement-only filter, based on captured management metadata rather than an active WPS test. Outside history, `F` runs the synthetic cryptographic fixture workflow.
- In the audit screen, confirm the displayed BSSID with `Y` to start the scripted simulation. Use `X` to cancel a running simulation. Press `E` after a terminal simulated outcome to save a separately labeled report beneath `/cardreaver/audits/`.
- Copy `sd-card/intel.tsv` and optionally `sd-card/settings.ini` into `/cardreaver/` on the card. A failed intelligence reload leaves the last valid in-memory database available.

Exports are passive-receive-only. WPS-advertisement breakdown counts cover real observed records; synthetic records are reported separately and are excluded from those counts. They do not indicate WPS enablement, vulnerability, association, or a live exchange.

Pixie capture handling requires an externally acquired, explicitly authorized capture. Use the exact text format and field sizes documented in [active-wps-feasibility.md](active-wps-feasibility.md). The bounded worker tests one all-zero-nonce hypothesis (10,000 first-half candidates × 1,000 second-half candidates with the WPS checksum); `known_pin` is optional and is used only by `L`. No RF acquisition or report logging is performed, and no match does not establish safety.

## Current physical evidence

The production app has been flashed and booted on the ADV. A bounded physical run mounted the regular SD card and recorded 2 APs, 8 beacons, 2 channels, 0 probe responses, 0 queue drops, and 0 parse errors; final state was 2 real records and 0 synthetic. This evidence is limited to that run. SD writes/readback, settings/history persistence, full key-matrix behavior, battery-only operation, independent RF-silence measurement, and live WPS remain unverified or unsupported.
