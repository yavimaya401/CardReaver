# Active WPS feasibility on Cardputer ADV

The build uses the stock ESP32-S3 and the pinned Arduino-ESP32 SDK. The audit session controller is transport-injected. The device UI can run a synthetic assessment and reports the live transport as unsupported. The scan itself uses promiscuous receive on 2.4 GHz.

## Evidence

- The pinned SDK's `wpa_supplicant/esp_supplicant/include/esp_wps.h` declares PIN/PBC setup and labels `ESP_ERR_WIFI_REGISTRAR` “WPS registrar is not supported.” Espressif documents the ESP32-S3 WPS API as an enrollee.
- The pinned SDK's public `esp_wifi.h` restricts `esp_wifi_80211_tx` to beacon, probe request/response, action and non-QoS data frames. The supported raw API does not establish a complete, controllable association and WPS registrar exchange.
- A registrar using an SDK-managed association and a separately supported EAPOL path is an engineering question. Public support for the necessary message lifecycle, raw or associated EAPOL handling, and deterministic cancellation and teardown has not been established. A symbol in a private header is not a supported transport contract.

## Lab acceptance

Before enabling live mode, demonstrate a controlled registrar exchange against an explicitly authorized test AP with an independent capture. Verify target binding, message receipt and timing, attempt ceilings, cancellation, and observed lockout with no automatic retries. Record SDK revision and evidence of the frames and state transitions. If the required role or transport cannot be demonstrated, keep the live path unavailable on stock hardware.

The offline Pixie workflow accepts an externally acquired, authorized capture and checks one all-zero-nonce hypothesis. `L` checks an optional supplied `known_pin` (for fixture validation); `B` starts the bounded offline recovery without a PIN, and `Y` advances it in the UI worker. Recovery is limited to the two 10,000/1,000 half-PIN ranges and the WPS checksum, and returns only a candidate for the supplied capture. It does not transmit, associate, acquire captures, or diagnose a live router. A no-match result does not establish safety. Router intelligence separately reports cited historical evidence and identity-match confidence.

The capture format is `/cardreaver/pixie-capture.txt`: first line `CARDREAVER-PIXIE-CAPTURE-1`, then `auth_key` (32 bytes hex), `pke` and `pkr` (192 bytes hex each), `e_hash1` and `e_hash2` (32 bytes hex each), and optional `known_pin` (eight ASCII digits with a WPS checksum). Authorization and capture acquisition are external operator responsibilities; this build performs no RF capture or report logging for this workflow. See the independently generated sample [pixie-zero-nonce.txt](../sd-card/examples/pixie-zero-nonce.txt); its answer PIN is intentionally omitted.

## References

- [Espressif ESP32-S3 Wi-Fi security and roaming](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/wifi-driver/security-and-roaming.html)
- [Espressif ESP32-S3 Wi-Fi API](https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-reference/network/esp_wifi.html)
- [Reaver](https://github.com/t6x/reaver-wps-fork-t6x)
- [Pixiewps](https://github.com/wiire-a/pixiewps)

## Bounded SDK assessment (ESP-IDF 4.4.7)

The installed SDK identifies itself as 4.4.7 in `esp_idf_version.h`. The following checks were performed against its public headers and the corresponding [ESP-IDF 4.4.7 Wi-Fi API guide](https://docs.espressif.com/projects/esp-idf/en/v4.4.7/esp32s3/api-reference/network/esp_wifi.html).

| Candidate | Evidence | Outcome |
| --- | --- | --- |
| Built-in station WPS | `esp_wps.h` offers PIN/PBC station setup and explicitly names the unsupported registrar error | Reject as a registrar backend |
| Public raw TX | `esp_wifi_80211_tx` documents beacon, probe, action and non-QoS data support. It does not list raw authentication or association requests | Reject as a self-contained raw registrar transport |
| Driver-managed association plus supported EAPOL I/O | Association and the generic network-interface driver boundary are public. The reviewed public interfaces do not establish that application code can exchange registrar EAPOL traffic through that association or control its ownership and lifecycle | Candidate for one physical lab test only |

### One lab gate

Use one stock Cardputer ADV, one owned or explicitly authorized 2.4 GHz WPS test AP, a second receiver for independent capture, and USB serial logging. Keep the test on a separate lab network. Attempt one controlled exchange with a known lab configuration and enforce a short timeout. Record the association status, bidirectional EAPOL/WPS message evidence, and clean cancellation/teardown. Record SDK return values and distinguish an associated station from a working registrar. If the exchange cannot reach a registrar-controlled WPS message and receive the peer's response through supported APIs, close the stock transport investigation at that result. The groundwork in this build is static SDK verification. RF behavior and device transport availability remain unverified.
