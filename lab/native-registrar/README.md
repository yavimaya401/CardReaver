# Native registrar lab (Gate 3): one live M1-M3 exchange attempt

Isolated Arduino/PlatformIO proof of concept. Not wired into the production
firmware. This is the actual "attempt the live WPS exchange" experiment the
project's own research gated behind: [`../native-eapol-rx`](../native-eapol-rx)
(passive RX only, no association) and
[`../associated-eapol-rx`](../associated-eapol-rx) (RX visibility while
associated, no TX, no protocol) came first. This lab adds TX
(`esp_wifi_internal_tx`) and drives the real, host-tested protocol/crypto
engine at
[`../../lib/CardReaverCore/src/cr/wps_native_registrar.{h,cpp}`](../../lib/CardReaverCore/src/cr/wps_native_registrar.h).

## What it does

Associates normally (stock `WiFi.begin()`) to one compile-time pinned lab
AP, registers the undocumented `esp_wifi_internal_reg_rxcb` callback, and
drives `cr::WpsNativeRegistrar` through:

`EAPOL-Start -> Identity-Response -> (receive M1) real DH keypair + key
derivation + a real, authenticated M2 -> (receive M3) capture E-Hash1/
E-Hash2, then stop.`

It never builds M4: that would require a PIN-derived R-Hash, which is out
of scope for this project (see the class comment in `wps_native_registrar.h`
and [`../../docs/reaver-port.md`](../../docs/reaver-port.md)). On a
successful M1+M3, it prints the capture as a `CARDREAVER-PIXIE-CAPTURE-1`
fixture — the exact format
[`cr::check_pixie_capture`](../../lib/CardReaverCore/src/cr/audit.h) and the
existing offline `PixieRecovery` path already consume (see
[`../../sd-card/examples/pixie-zero-nonce.txt`](../../sd-card/examples/pixie-zero-nonce.txt)).
No PIN search, PIN entry, or PIN logic of any kind happens on this device.

Before building, replace `kLabSsid`, `kLabPassword`, `kAllowedBssid`, and
`kAllowedChannel` in `src/main.cpp` with one explicitly authorized lab AP.
Every run is bounded: an 8-second association timeout, then at most a
10-second M1-M3 exchange window, then full teardown (unregister the
callback, disconnect, `WiFi.mode(WIFI_OFF)`) — never an attempt to restore
whatever callback was previously registered, for the same reason as the
other two labs.

Build only (no upload): from this directory run `pio run -e native_registrar`.
Do not run `pio run -t upload` outside an authorized, isolated lab session.

## What is and is not already verified

**Host-verified** (see
[`../../tests/run-wps-native-registrar.sh`](../../tests/run-wps-native-registrar.sh)):
the protocol/crypto glue — DH key derivation, the WPS KDF, M2's attribute
set and Authenticator, M3 parsing and Authenticator verification (including
rejecting a tampered M3) — against a fake-but-symmetric DH stand-in and real
HMAC-SHA256. Message attribute IDs and the M2/M4/M6/M8 builder order were
cross-checked against hostap's `wps_registrar.c` and `wps_defs.h` (see
citations in `wps_native_registrar.h`).

**Not verified by anything above, only by a physical run on real hardware
against a real AP**:
- Whether `esp_wifi_internal_reg_rxcb` / `esp_wifi_internal_tx` actually
  deliver/accept EAPOL on an associated STA, or disrupt the stock
  supplicant/netif path. Same open question as Gate 2, now exercised on the
  TX side too.
- Whether the assumed Ethernet-II encapsulation (`dst || src || 0x888e ||
  EAPOL`) is what the driver actually expects for `esp_wifi_internal_tx`,
  or what it actually delivers for RX. This is the same "unresolved
  primitive" `docs/associated-eapol.md` flags; it is now assumed in both
  directions, still unconfirmed in either.
- Whether any specific AP's enrollee implementation accepts this M2's exact
  attribute set and proceeds to send M3 at all. That is
  AP-implementation-dependent behavior, not something a spec reading or a
  host test can settle.
- Whether registering the internal RX callback mid-association causes the
  device to crash, hang, or otherwise misbehave under real driver load
  (gate 2's README already flagged this; gate 3 adds real TX traffic on
  top of it).

## Record

Board identity, firmware build hash, exact SDK version
(`espressif32@6.13.0`), AP BSSID/channel, raw serial output, and — if a
capture is produced — whether `cr::check_pixie_capture` /
`PixieRecovery` finds a match against it. A no-match is not a safety
conclusion (see `docs/feature-status.md`). There is currently no physical-run
evidence for this experiment; it is a gate, not a claim that any registrar
transport works end to end.
