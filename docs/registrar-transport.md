# Registrar transport boundary

This note assesses whether the stock Cardputer ADV and its pinned Arduino-ESP32/ESP-IDF 4.4.7 stack can carry a bounded WPS registrar exchange. The installed headers are at `CardReaver/.pio-core/packages/framework-arduinoespressif32/tools/sdk/esp32s3/include/`. Current work includes a semantic session/wire adapter and a separate passive native EAPOL RX counter lab. Neither is a live registrar transport: compile acceptance and RF acceptance are separate, and physical RF acceptance remains pending.

## Capability matrix

| Capability | Pinned public interface evidence | Assessment for a registrar |
| --- | --- | --- |
| STA association | `esp_wifi_set_mode`, station configuration, `esp_wifi_connect`, and `WIFI_EVENT_STA_CONNECTED`/`DISCONNECTED` in `esp_wifi/include/esp_wifi.h` and `esp_wifi_types.h` | Supported as driver-managed association; association alone does not provide application-owned EAPOL/WSC exchange. |
| Wi-Fi events | Event IDs include start/stop, connect/disconnect, auth-mode change, and WPS enrollee success/failure/timeout/PIN/PBC overlap. | Useful lifecycle/status signals. WPS event surface is explicitly enrollee-oriented, not registrar control. |
| Raw 802.11 TX | `esp_wifi_80211_tx` documents beacon, probe request/response, action, and non-QoS data only; buffer length 24–1500 bytes. After association `en_sys_seq` must be true. | Restricted frames and sequence handling make this unsuitable as a documented self-contained association/EAPOL registrar transport. Do not infer EAPOL support from “data frame.” |
| Promiscuous RX | `esp_wifi_set_promiscuous_rx_cb`, packet type filters, and `esp_wifi_set_promiscuous` are public. Callback receives packet buffer/type metadata. | Supported for passive observation. Callback is not a documented per-connection EAPOL delivery/ownership contract; promiscuous capture is not equivalent to a controllable associated EAPOL path. |
| `esp_netif` ingress and driver ownership | `esp_netif_attach` associates an I/O driver with an interface. `esp_netif_receive` documentation says it passes driver-received packets into the appropriate TCP/IP stack. `esp_wifi_register_if_rxcb` registers an interface RX callback, typically `esp_netif_receive`. | This is network-stack ingress/driver plumbing. It does not establish application ownership of individual EAPOL frames, their bidirectional delivery, or deterministic registrar teardown on an associated STA. |
| Built-in WPS role | `wpa_supplicant/esp_supplicant/include/esp_wps.h` defines `ESP_ERR_WIFI_REGISTRAR` as “WPS registrar is not supported.” | Reject the built-in WPS API as registrar backend; documented WPS path is enrollee. |

The lab's passive RX-only counter is distinct from the stock matrix question: it tests whether promiscuous capture can count unprotected EAPOL data in a tightly bounded setup. It does not show application-owned EAPOL ingress on an associated station, bidirectional registrar control, or WPS message handling. Its source and limits are documented in [native-eapol-rx README](../lab/native-eapol-rx/README.md).

The checked-in transport boundary is also summarized in [active-wps-feasibility.md](active-wps-feasibility.md). Header search targets were the explicit SDK include directories above (including `esp_wifi/include`, `esp_netif/include`, and `wpa_supplicant/esp_supplicant/include`); this avoids relying on hidden-directory discovery defaults.

## Candidate paths

| Path | Assessment |
| --- | --- |
| Native stock ESP-IDF APIs | Keep as a test candidate only. The separate native lab is passive RX only: compile it without upload, then separately perform an authorized RF observation. Even a successful count does not establish application-controlled registrar EAPOL both ways on an associated STA. |
| Private driver modification | Could theoretically change frame handling/ownership, but would depend on private internals, fork maintenance, and new validation. It is not a supported stock transport and is outside the current implementation. |
| Linux companion | Most practical live-test candidate: a Linux host plus a dedicated monitor/injection-capable NIC can own association, packet I/O, registrar state, and cancellation. Existing USB serial control could carry a narrow request/status protocol; that companion protocol has not been implemented. The Cardputer must not expose arbitrary raw-frame sending. |

## One authorized lab experiment

The implemented compile-only lab is deliberately narrower than a registrar experiment. Configure one explicitly authorized lab AP's BSSID and channel as compile-time constants in `lab/native-eapol-rx/src/main.cpp`. It starts inert, accepts only the exact allowlisted serial command, sets `WIFI_MODE_NULL`, enables DATA promiscuous RX, counts unprotected EAPOL directions for at most five seconds, and accepts `cancel`. It has no connect/association call and no transmit call. It reports counts and cleanup status only; it does not expose payloads. Run `pio run -e native_eapol_rx` from `lab/native-eapol-rx` for compile evidence only; do not upload as part of that step.

If RF acceptance is separately authorized, use exactly that configured BSSID/channel and an independent monitor-mode receiver on the same channel with known benign EAPOL traffic. Compare the independent capture to the device's counts and direction labels. Verify timeout at five seconds, cancellation, cleanup status, rejection of a non-allowlisted BSSID/channel, and absence of any association or transmitted frame in the independent capture. Do not perform PIN operations, registrar exchange, lockout probing, or retry. This experiment can confirm/refute passive promiscuous RX counting only; it cannot settle the associated-station EAPOL ownership question in the matrix.

### Evidence that decides the candidate

**Evidence supporting this passive RX lab** is compile success followed by a separately authorized RF run in which the independent capture and device's uplink/downlink EAPOL counts agree, cancellation/timeout stops capture with successful cleanup, and the capture shows no association or device TX. That result does not support a live registrar candidate. A future native registrar claim would separately require association-bound bidirectional application EAPOL delivery and lifecycle evidence; the current code contains no such path.

**Evidence refuting passive RX counting** includes mismatch with the independent capture, incorrect direction counts, inability to cancel or time out cleanly, or any unexpected association/transmission. A successful compile alone is not RF evidence. Results do not establish or refute application-owned associated EAPOL; that remains unproven. Do not add retries or PIN activity to interpret a negative result.

Record board identity, firmware/build hash, exact SDK version, AP BSSID, channel, deadline, timestamps, and sanitized result. The project currently has no physical-run evidence; this experiment is a gate, not a claim that transport works.

### Prospective second gate: associated STA application RX

This separate trial is specified, not implemented or run. Consider it only after the passive RX lab has separate compile and RF evidence, and after separate explicit authorization for an isolated lab AP, its single pinned BSSID, the lab-supplied ordinary association settings, and the known lab peer. Use the stock pinned firmware/SDK, associate to that one instrumented AP, and set one short deadline with an explicit cancel and teardown path. Do not add raw-frame transmission, private driver hooks, or undocumented API assumptions. First identify a documented public application receive hook that is valid for the associated STA and delivers the relevant EAPOL event; if no such hook is available under documented API preconditions, stop and record the native application-RX trial as unsupported without attempting the exchange.

If that precondition is met, have the known lab peer/AP issue exactly one controlled non-credential EAP Identity request and one semantic EAP-WSC opener. Compare the application's callback event and EAP identifier/state with an independent monitor capture of both directions. Where the supported stack path permits a response, verify the AP received exactly one expected semantic response and that the stack and application did not both answer or produce duplicate responses. This tests only event delivery and ownership for a non-credential opener; it does not test registrar cryptography or a complete WPS exchange. No PIN or credential data is used. Cancel or let the deadline expire, then verify radio/interface teardown and no subsequent response or reconnect.

**Confirming evidence** is a documented associated-STA callback receiving the exact Identity request and WSC opener with matching identifiers/order, independent capture corroborating the same direction and timing, and (only where supported by that hook) the AP observing exactly one expected response with no stack/application duplicate. The same run must show cancel/deadline teardown and no post-terminal traffic. **Refuting evidence** is no documented app hook, missing or malformed callback events despite independent RF reception, identifier/order mismatch, duplicate or unexpected responses, AP/device capture disagreement, or failed cancellation/teardown. Inability to satisfy the documented-hook precondition is itself a stop result; do not substitute promiscuous RX, raw injection, or private driver modification and label it application-owned RX. This trial remains pending and provides no current evidence that native registrar transport works.

## Reaver source boundary

The existing [reaver-port.md](reaver-port.md) describes Reaver as Linux/libpcap-oriented and identifies exchange orchestration/protocol builders (`exchange.c`, `builder.c`) separately from packet sending/interface setup (`send.c`, `iface.c`, `wpscrack.c`). It also identifies bundled hostap WPS registrar/helper code, including `src/wps/wps_registrar.c`. Published [t6x Reaver repository](https://github.com/t6x/reaver-wps-fork-t6x) and its [bundled registrar file](https://github.com/t6x/reaver-wps-fork-t6x/blob/master/src/wps/wps_registrar.c) support that relationship. Full source is not vendored in this checkout, so implementation details, exact call graph, and licensing of files have not been independently audited here. CardReaver's session state machine and strict inbound event decoder are independently authored code: there are no Reaver imports or copied registrar implementation. The session models EAPOL-Start, Identity, M1–M8 and WSC Done/Ack milestones in simulations, with strict inbound event dispatch. It implements no WPS crypto, PIN search, production live wiring, or EAP-close verification; Complete means only that the modeled Done/Ack milestone was reached.

## References

- [Pinned ESP-IDF 4.4.7 ESP32-S3 Wi-Fi API](https://docs.espressif.com/projects/esp-idf/en/v4.4.7/esp32s3/api-reference/network/esp_wifi.html)
- [Pinned ESP-IDF 4.4.7 ESP-NETIF API](https://docs.espressif.com/projects/esp-idf/en/v4.4.7/esp32s3/api-reference/network/esp_netif.html)
- [ESP-IDF 4.4.7 Wi-Fi driver guide](https://docs.espressif.com/projects/esp-idf/en/v4.4.7/esp32s3/api-guides/wifi.html)
- [t6x Reaver repository](https://github.com/t6x/reaver-wps-fork-t6x)
- [Bundled hostap WPS registrar file in Reaver](https://github.com/t6x/reaver-wps-fork-t6x/blob/master/src/wps/wps_registrar.c)
- [Debian archived Reaver copyright record](https://sources.debian.org/src/reaver/1.6.5-1/debian/copyright)
