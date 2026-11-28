// Associated-STA internal EAPOL RX visibility experiment. Gate 2 of the
// native registrar transport investigation in
// ../../docs/associated-eapol.md ("Smallest bounded hardware experiments",
// row "RX visibility"). This is a disposable diagnostic build, not
// production code, and it is NOT wired into the main firmware.
//
// What this does, and nothing else:
//   - Normal, stock Arduino WiFi.begin() STA association to one compile-time
//     pinned SSID/BSSID/channel. No credential/PIN logic of any kind.
//   - In "diag" mode only, registers the UNDOCUMENTED/INTERNAL
//     esp_wifi_internal_reg_rxcb(WIFI_IF_STA, ...) callback (declared in
//     esp_private/wifi.h, which Espressif explicitly marks as internal and
//     "not recommended" for application use) and counts frames with
//     EtherType 0x888E (EAPOL) that arrive through it.
//   - In "control" mode, associates normally and registers no callback, to
//     establish the baseline (does plain association/connectivity work at
//     all during this test).
//   - Bounds every capture window to 5 seconds, accepts "cancel", and always
//     performs full teardown (disconnect + WiFi off) afterward rather than
//     attempting to restore the prior internal callback, because no
//     getter/restore contract for that callback is documented anywhere in
//     the installed SDK headers. See docs/associated-eapol.md, section
//     "Unresolved primitives", items 1 and 3.
//
// What this explicitly does NOT establish:
//   - Whether esp_wifi_internal_reg_rxcb replaces or merely chains behind
//     the stock netif/supplicant RX path. Registering it may break normal
//     IP connectivity for the duration of the test; that is expected and is
//     not itself a failure of this experiment.
//   - The exact wire format delivered to the callback. This code ASSUMES
//     the driver hands the callback an Ethernet-II frame (dst[6] src[6]
//     ethertype[2] ...), matching the documented esp_netif ingress
//     contract, because the EAPOL-carrying "buffer" argument here is the
//     same kind of frame esp_netif_receive expects. That assumption is
//     unverified against the real device/driver and must be checked against
//     an independent monitor-mode capture, not assumed from this build
//     succeeding.
//   - Buffer ownership. esp_wifi_internal_free_rx_buffer(eb) is called on
//     the opaque `eb` pointer because its header comment describes it as
//     "free the rx buffer which allocated by wifi driver" and eb is the
//     only driver-owned handle offered to the callback; this is the
//     project's best reading of an undocumented contract, not a confirmed
//     one. Any resulting crash/instability is itself a result: treat it as
//     refuting evidence for this candidate, not as a bug to silently retry.
//
// Physical acceptance requires: an explicitly authorized lab AP at the
// pinned BSSID/channel below, and an independent monitor-mode capture on
// the same channel for comparison. No live run is part of this source.
// Build only: `pio run -e associated_eapol_rx` from this directory. Do not
// `pio run -t upload` outside an authorized, isolated lab session.

#include <Arduino.h>
#include <WiFi.h>
#include <esp_private/wifi.h>
#include <atomic>
#include <cstdio>
#include <cstring>

// Replace all four of these with one explicitly authorized lab AP and
// network before building for a physical run.
static const char kLabSsid[] = "REPLACE_BEFORE_BUILD_SSID";
static const char kLabPassword[] = "REPLACE_BEFORE_BUILD_PASSWORD";
static constexpr uint8_t kAllowedBssid[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static constexpr int32_t kAllowedChannel = 6;

static constexpr uint32_t kAssociateTimeoutMs = 8000;
static constexpr uint32_t kCaptureWindowMs = 5000;
static constexpr size_t kSerialBytesPerLoop = 16;

enum class Mode : uint8_t { None, Control, Diag };
enum class State : uint8_t { Inert, Associating, Capturing, Failed };

static std::atomic<State> state{State::Inert};
static std::atomic<Mode> mode{Mode::None};
static std::atomic<uint32_t> eapolSeen{0};
static std::atomic<uint32_t> eapolSrcMatchesBssid{0};
static std::atomic<bool> rxcbRegistered{false};
static uint32_t stageDeadline = 0;
static char line[96]{};
static size_t lineLength = 0;
static bool lineOverflow = false;

// Called from the Wi-Fi driver task, not the Arduino loop task. Touch only
// atomics here; do not log, allocate, or block.
static esp_err_t receiveInternal(void* buffer, uint16_t len, void* eb) {
  if (state.load(std::memory_order_acquire) == State::Capturing &&
      mode.load(std::memory_order_acquire) == Mode::Diag &&
      buffer != nullptr && len >= 14) {
    const auto* f = static_cast<const uint8_t*>(buffer);
    const uint16_t ethertype = static_cast<uint16_t>(f[12]) << 8 | f[13];
    if (ethertype == 0x888e) {
      eapolSeen.fetch_add(1, std::memory_order_relaxed);
      if (std::memcmp(f + 6, kAllowedBssid, sizeof(kAllowedBssid)) == 0) {
        eapolSrcMatchesBssid.fetch_add(1, std::memory_order_relaxed);
      }
    }
  }
  // Best-effort per the header comment; see file-level note on ownership.
  if (eb != nullptr) esp_wifi_internal_free_rx_buffer(eb);
  return ESP_OK;
}

static void formatStartCommand(Mode m, char* out, size_t capacity) {
  std::snprintf(out, capacity, "start %s %02X:%02X:%02X:%02X:%02X:%02X %ld %s",
                kLabSsid, kAllowedBssid[0], kAllowedBssid[1], kAllowedBssid[2],
                kAllowedBssid[3], kAllowedBssid[4], kAllowedBssid[5],
                static_cast<long>(kAllowedChannel),
                m == Mode::Diag ? "diag" : "control");
}

static void teardown(const char* why) {
  if (rxcbRegistered.load(std::memory_order_acquire)) {
    // Stop delivery to our callback. This is not restoration of whatever
    // callback (if any) was previously registered for this interface; no
    // such getter/restore contract is documented.
    esp_wifi_internal_reg_rxcb(WIFI_IF_STA, nullptr);
    rxcbRegistered.store(false, std::memory_order_release);
  }
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  Serial.printf(
      "stopped (%s); mode=%s eapol_seen=%lu eapol_src_matches_bssid=%lu\n",
      why, mode.load(std::memory_order_relaxed) == Mode::Diag ? "diag" : "control",
      static_cast<unsigned long>(eapolSeen.load(std::memory_order_relaxed)),
      static_cast<unsigned long>(eapolSrcMatchesBssid.load(std::memory_order_relaxed)));
  state.store(State::Inert, std::memory_order_release);
  mode.store(Mode::None, std::memory_order_release);
}

static bool startAssociation(Mode m) {
  if (state.load(std::memory_order_acquire) != State::Inert) return false;
  eapolSeen.store(0, std::memory_order_relaxed);
  eapolSrcMatchesBssid.store(0, std::memory_order_relaxed);
  mode.store(m, std::memory_order_release);
  WiFi.mode(WIFI_STA);
  WiFi.begin(kLabSsid, kLabPassword, kAllowedChannel, kAllowedBssid, true);
  state.store(State::Associating, std::memory_order_release);
  stageDeadline = millis() + kAssociateTimeoutMs;
  Serial.println("associating to pinned lab BSSID/channel...");
  return true;
}

static bool commandMatches(const char* command, Mode* outMode) {
  char expected[128];
  formatStartCommand(Mode::Control, expected, sizeof(expected));
  if (std::strcmp(command, expected) == 0) { *outMode = Mode::Control; return true; }
  formatStartCommand(Mode::Diag, expected, sizeof(expected));
  if (std::strcmp(command, expected) == 0) { *outMode = Mode::Diag; return true; }
  return false;
}

void setup() {
  Serial.begin(115200);
  Serial.println("associated EAPOL RX lab: inert; stock STA association only");
  char cmd[128];
  formatStartCommand(Mode::Control, cmd, sizeof(cmd));
  Serial.print("compile-time authorized control command: ");
  Serial.println(cmd);
  formatStartCommand(Mode::Diag, cmd, sizeof(cmd));
  Serial.print("compile-time authorized diag command:    ");
  Serial.println(cmd);
  Serial.println("type cancel during association or capture to stop early");
}

void loop() {
  for (size_t consumed = 0; consumed < kSerialBytesPerLoop && Serial.available() > 0; ++consumed) {
    const int c = Serial.read();
    if (c < 0) break;
    if (c == '\n') {
      if (!lineOverflow) {
        if (lineLength && line[lineLength - 1] == '\r') --lineLength;
        line[lineLength] = '\0';
        if (std::strcmp(line, "cancel") == 0) {
          if (state.load(std::memory_order_acquire) != State::Inert) teardown("cancelled");
        } else {
          Mode requested;
          if (state.load(std::memory_order_acquire) == State::Inert &&
              commandMatches(line, &requested)) {
            startAssociation(requested);
          } else {
            Serial.println("rejected; exact allowlisted start command required, or already running");
          }
        }
      } else {
        Serial.println("rejected; command too long");
      }
      lineLength = 0;
      lineOverflow = false;
    } else if (!lineOverflow) {
      if (c == 0 || lineLength + 1 >= sizeof(line)) lineOverflow = true;
      else line[lineLength++] = static_cast<char>(c);
    }
  }

  const State s = state.load(std::memory_order_acquire);
  if (s == State::Associating) {
    if (WiFi.status() == WL_CONNECTED) {
      if (mode.load(std::memory_order_acquire) == Mode::Diag) {
        if (esp_wifi_internal_reg_rxcb(WIFI_IF_STA, &receiveInternal) == ESP_OK) {
          rxcbRegistered.store(true, std::memory_order_release);
        } else {
          Serial.println("esp_wifi_internal_reg_rxcb failed");
          teardown("rxcb-register-failed");
          return;
        }
      }
      state.store(State::Capturing, std::memory_order_release);
      stageDeadline = millis() + kCaptureWindowMs;
      Serial.println("associated; capturing for at most 5 seconds; type cancel to stop");
    } else if (static_cast<int32_t>(millis() - stageDeadline) >= 0) {
      teardown("association-timeout");
    }
  } else if (s == State::Capturing) {
    if (static_cast<int32_t>(millis() - stageDeadline) >= 0) teardown("timeout");
  }
}
