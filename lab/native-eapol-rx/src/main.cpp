// Passive-only EAPOL counter proof of concept. Never transmits or connects.
#include <Arduino.h>
#include <esp_wifi.h>
#include <atomic>
#include <cstdio>
#include <cstring>

// Replace with one explicitly authorized lab AP before building.
static constexpr uint8_t kAllowedBssid[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static constexpr uint8_t kAllowedChannel = 6;
static constexpr uint32_t kMaxCaptureMs = 5000;
static constexpr size_t kSerialBytesPerLoop = 16;

enum class State : uint8_t { Inert, Capturing, Failed };
static std::atomic<State> state{State::Inert};
static std::atomic<uint32_t> fromAp{0};
static std::atomic<uint32_t> fromStation{0};
static uint32_t captureDeadline = 0;
static bool driverInitialized = false;
static bool driverStarted = false;
static bool promiscuousEnabled = false;
static char line[80]{};
static size_t lineLength = 0;
static bool lineOverflow = false;

static bool sameBssid(const uint8_t* p) {
  return std::memcmp(p, kAllowedBssid, sizeof(kAllowedBssid)) == 0;
}

// Inspect bounded headers and SNAP type only. Never retain or print frame data.
static void receive(void* buffer, wifi_promiscuous_pkt_type_t type) {
  if (state.load(std::memory_order_acquire) != State::Capturing ||
      type != WIFI_PKT_DATA || buffer == nullptr) return;
  const auto* packet = static_cast<const wifi_promiscuous_pkt_t*>(buffer);
  const size_t captured = packet->rx_ctrl.sig_len;
  const uint8_t* f = packet->payload;
  // sig_len includes the four-byte FCS in the pinned ESP-IDF RX descriptor.
  if (captured < 24 + 8 + 4) return;

  const uint16_t fc = static_cast<uint16_t>(f[0]) | (static_cast<uint16_t>(f[1]) << 8);
  const uint8_t frameType = static_cast<uint8_t>((fc >> 2) & 0x3);
  const uint8_t subtype = static_cast<uint8_t>((fc >> 4) & 0xf);
  const bool toDs = (fc & (1u << 8)) != 0;
  const bool fromDs = (fc & (1u << 9)) != 0;
  const bool moreFragments = (fc & (1u << 10)) != 0;
  const bool protectedFrame = (fc & (1u << 14)) != 0;
  if (frameType != 2 || protectedFrame || (toDs && fromDs) || moreFragments) return;
  if (subtype != 0 && subtype != 8) return; // Data or QoS Data only.
  const uint16_t seq = static_cast<uint16_t>(f[22]) |
                       (static_cast<uint16_t>(f[23]) << 8);
  if ((seq & 0x000f) != 0) return; // Ignore non-initial fragments.

  size_t headerLength = 24;
  if (subtype == 8) {
    headerLength += 2;
    if (captured < headerLength + 8 + 4 || (f[24] & 0x80) != 0) return; // no A-MSDU
  }
  if (subtype == 8 && (fc & (1u << 15)) != 0) headerLength += 4; // QoS HT control.
  if (captured < headerLength + 8 + 4) return;

  const uint8_t* bssid = toDs ? f + 4 : (fromDs ? f + 10 : f + 16);
  if (!sameBssid(bssid)) return;
  const uint8_t* llc = f + headerLength;
  if (llc[0] != 0xaa || llc[1] != 0xaa || llc[2] != 0x03 ||
      llc[3] != 0 || llc[4] != 0 || llc[5] != 0 ||
      llc[6] != 0x88 || llc[7] != 0x8e) return;

  if (fromDs && !toDs) fromAp.fetch_add(1, std::memory_order_relaxed);
  else if (toDs && !fromDs) fromStation.fetch_add(1, std::memory_order_relaxed);
  // Distribution-system=0 frames have no unambiguous AP/station direction.
}

static bool cleanupDriver() {
  bool ok = true;
  if (promiscuousEnabled) {
    if (esp_wifi_set_promiscuous(false) != ESP_OK) ok = false;
    promiscuousEnabled = false;
  }
  if (driverInitialized && esp_wifi_set_promiscuous_rx_cb(nullptr) != ESP_OK) ok = false;
  if (driverStarted) {
    if (esp_wifi_stop() != ESP_OK) ok = false;
    driverStarted = false;
  }
  if (driverInitialized) {
    if (esp_wifi_deinit() != ESP_OK) ok = false;
    driverInitialized = false;
  }
  if (!ok) state.store(State::Failed, std::memory_order_release);
  return ok;
}

static void stopCapture(const char* why) {
  if (state.load(std::memory_order_acquire) != State::Capturing) return;
  state.store(State::Inert, std::memory_order_release); // Gate callback first.
  const bool clean = cleanupDriver();
  Serial.printf("stopped (%s); EAPOL from AP=%lu from station=%lu; cleanup=%s\n",
                why, static_cast<unsigned long>(fromAp.load(std::memory_order_relaxed)),
                static_cast<unsigned long>(fromStation.load(std::memory_order_relaxed)),
                clean ? "ok" : "error; further starts disabled");
}

static void formatStartCommand(char* expected, size_t capacity) {
  std::snprintf(expected, capacity, "start %02X:%02X:%02X:%02X:%02X:%02X %u",
                kAllowedBssid[0], kAllowedBssid[1], kAllowedBssid[2],
                kAllowedBssid[3], kAllowedBssid[4], kAllowedBssid[5],
                static_cast<unsigned>(kAllowedChannel));
}

static bool commandMatchesAllowlist(const char* command) {
  char expected[64];
  formatStartCommand(expected, sizeof(expected));
  return std::strcmp(command, expected) == 0;
}

static bool startCapture(const char* command) {
  if (state.load(std::memory_order_acquire) != State::Inert ||
      !commandMatchesAllowlist(command)) return false;
  fromAp.store(0, std::memory_order_relaxed);
  fromStation.store(0, std::memory_order_relaxed);

  wifi_init_config_t config = WIFI_INIT_CONFIG_DEFAULT();
  config.nvs_enable = 0;
  if (esp_wifi_init(&config) != ESP_OK) return false;
  driverInitialized = true;
  if (esp_wifi_set_storage(WIFI_STORAGE_RAM) != ESP_OK ||
      esp_wifi_set_mode(WIFI_MODE_NULL) != ESP_OK ||
      esp_wifi_start() != ESP_OK) {
    cleanupDriver();
    return false;
  }
  driverStarted = true;
  if (esp_wifi_set_promiscuous_rx_cb(&receive) != ESP_OK) {
    cleanupDriver();
    return false;
  }
  wifi_promiscuous_filter_t filter{};
  filter.filter_mask = WIFI_PROMIS_FILTER_MASK_DATA;
  if (esp_wifi_set_promiscuous_filter(&filter) != ESP_OK ||
      esp_wifi_set_channel(kAllowedChannel, WIFI_SECOND_CHAN_NONE) != ESP_OK) {
    cleanupDriver();
    return false;
  }
  state.store(State::Capturing, std::memory_order_release);
  if (esp_wifi_set_promiscuous(true) != ESP_OK) {
    state.store(State::Inert, std::memory_order_release);
    cleanupDriver();
    return false;
  }
  promiscuousEnabled = true;
  captureDeadline = millis() + kMaxCaptureMs;
  Serial.println("capturing authorized lab channel for at most 5 seconds; type cancel to stop");
  return true;
}

void setup() {
  Serial.begin(115200);
  Serial.println("native EAPOL RX lab: inert; no transmit/connect path");
  char command[64];
  formatStartCommand(command, sizeof(command));
  Serial.print("compile-time authorized lab command: ");
  Serial.println(command);
  Serial.println("type cancel during capture to stop early");
}

void loop() {
  for (size_t consumed = 0; consumed < kSerialBytesPerLoop && Serial.available() > 0; ++consumed) {
    const int c = Serial.read();
    if (c < 0) break;
    if (c == '\n') {
      if (!lineOverflow) {
        if (lineLength && line[lineLength - 1] == '\r') --lineLength;
        line[lineLength] = '\0';
        if (std::strcmp(line, "cancel") == 0) stopCapture("cancelled");
        else if (!startCapture(line)) Serial.println("rejected; exact allowlisted start required");
      } else Serial.println("rejected; command too long");
      lineLength = 0;
      lineOverflow = false;
    } else if (!lineOverflow) {
      if (c == 0 || lineLength + 1 >= sizeof(line)) lineOverflow = true;
      else line[lineLength++] = static_cast<char>(c);
    }
  }
  if (state.load(std::memory_order_acquire) == State::Capturing &&
      static_cast<int32_t>(millis() - captureDeadline) >= 0) stopCapture("timeout");
}
