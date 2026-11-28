# Associated-STA internal EAPOL RX visibility lab (Gate 2)

Isolated Arduino/PlatformIO proof of concept. Not wired into the production
firmware. This is the "RX visibility" experiment specified in
[`../../docs/associated-eapol.md`](../../docs/associated-eapol.md), one step
further than [`../native-eapol-rx`](../native-eapol-rx) (which only sniffs
promiscuously and never associates).

## What it does

Uses stock Arduino `WiFi.begin()` to associate normally, as a station, to one
compile-time pinned SSID/BSSID/channel. In `diag` mode it then registers the
undocumented, internal `esp_wifi_internal_reg_rxcb(WIFI_IF_STA, ...)` callback
(from `esp_private/wifi.h`, which Espressif's header explicitly marks as
internal and not recommended for application use) and counts frames with
EtherType `0x888e` (EAPOL) that arrive through it. In `control` mode it
associates and registers no callback, establishing the baseline.

Before building, replace `kLabSsid`, `kLabPassword`, `kAllowedBssid`, and
`kAllowedChannel` in `src/main.cpp` with one explicitly authorized lab
AP/network. The firmware boots inert and accepts only the two exact
allowlisted `start ...` commands it prints at boot (built from those same
compile-time constants) or `cancel`.

Every run is bounded to an 8-second association timeout followed by at most a
5-second capture window, then full teardown (`WiFi.disconnect()` +
`WiFi.mode(WIFI_OFF)`) — never an attempt to restore whatever callback (if
any) was previously registered for the interface, because no such
getter/restore contract exists in the installed SDK headers.

Build only (no upload): from this directory run `pio run -e associated_eapol_rx`.
It uses the same pinned `espressif32@6.13.0` package as the main project. Do
not run `pio run -t upload` outside an authorized, isolated lab session.

## What a physical run would need to show

Run the `control` command first and confirm ordinary association/connectivity
works at all during this test window — that is the baseline this experiment
is comparing against, not a proof of anything live.

Then run `diag` on the same AP with an independent monitor-mode capture on
the same channel running throughout. Correlate:

- Does `eapol_seen` ever go above 0 while the independent capture shows real
  EAPOL traffic on that BSSID? (Evidence the internal callback receives
  application-visible EAPOL on an associated STA at all.)
- Does registering the callback visibly break the station's normal IP
  connectivity relative to the `control` run? (Expected, per the "only one RX
  callback per interface" header comment — not itself a failure of the
  experiment, but record it.)
- Does the device survive 5 seconds of `diag` capture and clean teardown
  without a crash/reboot? A crash is itself a result: it refutes the
  assumption that calling `esp_wifi_internal_free_rx_buffer(eb)` on the
  opaque `eb` handle is the correct way to release driver-owned buffers here,
  since that contract is not documented, only inferred from the header
  comment on the free function.

None of this settles bidirectional ownership (receiving AND safely
constructing/sending an EAPOL response). That is the separate, harder,
not-yet-attempted TX/encapsulation question in
[`../../docs/associated-eapol.md`](../../docs/associated-eapol.md)'s
"Unresolved primitives" item 2, which this lab does not touch.

## Record

Board identity, firmware build hash, exact SDK version (`platformio.ini`
pins `espressif32@6.13.0`), AP BSSID/channel, pass/fail per the questions
above, and raw serial output. There is currently no physical-run evidence
for this experiment; it is a gate, not a claim that any registrar transport
works.
