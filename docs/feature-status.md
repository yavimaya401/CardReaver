# CardReaver hardware-readiness status

| Capability | Software verification | Remaining limits |
| --- | --- | --- |
| ADV firmware and flash images | Clean PlatformIO build, 8 MiB partition validation, ESP32-S3 image validation and package hashes; production app flash completed and booted on the ADV | Full display/key-matrix, battery operation and native USB-console coverage remain incomplete |
| Operator UI, settings and scan history | Actual firmware application compiled against deterministic host adapters; settings and workflow suites independently exercise parsing, retention, save/reopen and error recovery; physical menu navigation and SD mount observed | Real display readability, full key behavior, SD write/readback, settings/history persistence, storage timing and retention under power loss |
| Passive Wi-Fi and WPS metadata | Bounded queue, overflow counter, deterministic synthetic observations, decoder/core tests; physical bounded run observed 2 APs/8 beacons/2 channels with clean stop | Independent RF-silence measurement, legal channel behavior, queue behavior under broader traffic, and live WPS transport (unsupported) |
| SD router intelligence | Eight sourced exact-model entries across three CVEs; validated loading, evidence confidence, ambiguity, last-known-good handling and literal firmware comparison | Seed coverage is limited. Unobserved firmware, unsourced WPS defaults and unverified MAC-to-product mapping stay unknown |
| Passive history and report export | JSON/text and separate history with bounded reads, filtering, collision-safe names and partial save handling; WPS-advertisement export breakdown counts real observed records and reports synthetic records separately | Physical SD write/readback, settings/history persistence, actual FAT media and interrupted power validation |
| Active assessment logic | Exact-target confirmation, bounded scripted transport, attempt/deadline, cancellation, lockout/disconnect/error and separate simulation reports | Live backend unavailable, pending the documented authorized lab gate |
| Offline Pixie Dust evidence | Known-answer HMAC commitment parity, tampering and missing inputs, deterministic zero-nonce/nonzero controls, and bounded recovery over supplied captures | One zero-nonce hypothesis only; requires externally acquired capture, optional known PIN for `L`, bounded `B`/`Y` worker recovery, no RF/live capability, and no-match is not a safety conclusion |

The integrated build reports 52,896 bytes of static RAM (16.1% of the PlatformIO budget) and 1,271,233 bytes of app flash (38.0% of the selected app slot). The firmware logs the main task's boot-time stack high-water mark in bytes. Runtime peak heap/stack and Wi-Fi queue utilization require the physical checklist.

The clean build exposed an unused local variable in the pinned M5GFX dependency. Project-owned warnings in the intelligence parser and audit report filename formatter were repaired and the affected sources rebuilt. Simulator hardware adapters do not reproduce timing, voltage or RF behavior.

See [release-guide.md](release-guide.md), [hardware-checklist.md](hardware-checklist.md), and [active-wps-feasibility.md](active-wps-feasibility.md) for reproduction and lab acceptance.

## Independent acceptance results

All eight host runners exited 0: `run-host.sh` (544 checks), `run-audit.sh`, `run-intel.sh`, `run-workflow.sh`, `run-settings.sh`, `run-audit-report.sh`, `run-sd-recovery.sh`, and `run-simulator.sh`. The simulator and supported host suites use ASan/UBSan.

`run-wps-native-registrar.sh` additionally exercises the native registrar protocol/crypto engine (`cr::WpsNativeRegistrar`, see [reaver-port.md](reaver-port.md)) end to end against a fake-but-symmetric DH stand-in and real HMAC-SHA256: a full M1->M2->M3 exchange with independent authenticator cross-verification, and rejection of a tampered M3. This validates protocol/crypto glue only; it says nothing about the still-unverified RF transport in [`lab/native-registrar`](../lab/native-registrar).

The simulator compiles the firmware's actual `src/main.cpp`. It drives the real controls through boot, synthetic discovery, selection, a cited SD intel match, audit confirmation and cancellation, completed simulated audit export, fixture display, settings save, history reopening, JSON/text exports, and storage failure. The simulator substitutes hardware adapters. A separate fault-injection test compiles the actual SD adapter and checks interrupted replacement and recovery.

Flash command arguments were checked against a mock PlatformIO executable. Neither the test nor packaging performed an upload.
