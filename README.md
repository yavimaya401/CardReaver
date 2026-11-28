# CardReaver

Firmware for the **M5Stack Cardputer ADV** (ESP32-S3) that turns it into a pocket-sized Wi-Fi/WPS recon and research tool — built as an **AI-assisted port of the ideas behind Reaver/Pixie Dust** onto ESP32's internal, undocumented Wi-Fi driver APIs, rather than a copy of Reaver's own Linux/libpcap source.

> **For authorized security testing and research only.** This firmware is meant for pentesting your own gear, CTFs, and lab work with explicit permission on networks you own or are contracted to test. It has no transmit path by default, logs no credentials, and every "active" feature requires an on-device confirmation against one exact, operator-selected target.

## What it actually does

| Capability | Status |
| --- | --- |
| **Passive scan** — promiscuous beacon/probe-response capture, WPS advertisement classification | Working, RF-verified on hardware |
| **SIM mode** — synthetic data generator for UI/workflow testing with the radio off | Working |
| **SD persistence** — catalog, scan history, JSON/text report export, settings | Working |
| **Router intel** — SSID/OUI/model matching against a sourced vulnerability database | Working |
| **Offline Pixie Dust** — zero-nonce HMAC recovery against an externally captured WSC exchange | Working (offline only) |
| **Classic WPS PIN-flaw recovery** — offline PIN-half recovery from a captured E-SNonce, exploiting the fact that hostap's own registrar code never validates *its own* R-Hash | Host-tested, compile-verified |
| **Native WPS registrar engine** — a from-scratch M1→M7 protocol/crypto implementation on ESP32's internal `esp_wifi_internal_*` APIs, driving the exchange far enough to capture what offline recovery needs, without ever searching a PIN live | Host-tested, **RF-unverified** — no physical run yet |
| **Default-PIN candidates** — two real, cited algorithms (a generic ComputePIN-style formula, and the Arcadyan/EasyBox formula from SEC Consult advisory 20130805-0) | Working, candidate generation only |
| **Vendor/OUI identification** — passive "who makes this" lookup against IEEE's OUI registry | Working |

See [docs/feature-status.md](docs/feature-status.md) and [docs/reaver-port.md](docs/reaver-port.md) for the detailed, source-cited breakdown of what's verified vs. still unproven.

## Why this exists

Reaver and pixiewps are Linux tools built on libpcap and a monitor-mode NIC. The Cardputer ADV's ESP32-S3 has neither — so this project re-derives the protocol logic from hostap's own public source (`wps_registrar.c`, `wps_attr_build.c`, `wps_common.c`) and reimplements it natively against ESP32's internal (unsupported, undocumented) `esp_wifi_internal_reg_rxcb`/`esp_wifi_internal_tx` transport primitives. No Reaver or hostap code is imported or copied anywhere in this repo.

## Hardware

- M5Stack **Cardputer ADV** (ESP32-S3, ST7789V2 135×240 LCD, TCA8418 keyboard, microSD)
- PlatformIO, `espressif32@6.13.0`, Arduino framework, pinned ESP-IDF 4.4.7

## Building

```bash
pio run -e cardputer_adv
```

The firmware image lands at `.pio/build/cardputer_adv/firmware.bin` — a raw app image you can flash over USB (`pio run -t upload`) or via an SD-card flasher like M5Launcher.

Host-side logic (everything that doesn't need the ESP32) has its own test suite, runnable on a dev machine with no board attached:

```bash
bash tests/run-host.sh
```

## Project layout

- `src/` — main firmware application (UI, scanner, persistence, control surface)
- `lib/CardReaverCore/` — the portable core: WPS parsing, crypto, recovery engines, catalog/storage, reports
- `lab/` — three isolated PlatformIO sub-projects gating the riskiest, least-proven pieces (raw EAPOL RX, associated EAPOL RX, the native registrar) before anything touches the main firmware
- `tests/` — ASan/UBSan host test suites (`run-*.sh`) covering the core library in isolation
- `docs/` — the project's own research notes, feasibility writeups, and hardware-readiness status, written as it was built

## Built with AI

This firmware was developed collaboratively with AI pair-programming (ChatGPT, then Claude) — protocol logic was re-derived from hostap's public source and cross-checked against independently computed reference values rather than guessed, and every claim about what's "verified" vs. "unproven" in the docs reflects that standard. Dead ends (algorithms that turned out not to apply, APIs that didn't do what their names implied) are documented rather than erased, because that's as much a part of the research record as what worked.
