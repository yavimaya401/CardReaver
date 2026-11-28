// CardReaver — M5Stack Cardputer ADV firmware baseline (v0.1.0)
//
// Scope: genuine ADV display/keyboard UI, passive Wi-Fi observation
// (promiscuous beacon/probe-response capture only — no probes are sent, no
// frames are transmitted, no credentials are read), WPS advertised/unknown
// classification, microSD catalog/history/report persistence, and a SIM mode
// that is the only source of synthetic data (radio off, records labeled).
//
// This firmware contains no credential capture, no PIN derivation, no WPS
// registration and no transmit path. Radio use is receive-only.

#include <M5Unified.h>
#include <M5Cardputer.h>
#include <WiFi.h>
#include <esp_wifi.h>
#include <mbedtls/md.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>

#include <cstdio>
#include <cstring>
#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <memory>
#include <string>
#include <utility>
#include <vector>

#include "cr/beacon.h"
#include "cr/audit.h"
#include "cr/audit_report.h"
#include "cr/catalog.h"
#include "cr/intel.h"
#include "cr/report.h"
#include "cr/settings.h"
#include "cr/storage.h"
#include "cr/workflow.h"
#include "cr/util.h"
#include "cr/version.h"
#include "cr/wps.h"
#include "cr/wsc_wire.h"
#include "sd_store.h"
#include "synthetic.h"

// ---------------------------------------------------------------------------
// App state
// ---------------------------------------------------------------------------

namespace {

enum class Screen : uint8_t { Scan, Detail, Storage, About, Audit, Intel, History, Settings };

struct Stats {
    uint16_t beacons = 0;
    uint16_t probes = 0;
    uint16_t dropped = 0;
    uint16_t parse_errors = 0;
    uint16_t channels_seen = 0;
    bool scan_done = false;
};

cr::Catalog g_catalog;
cr::SdFileStore g_store;
cr::CatalogStore* g_catalog_store = nullptr;
Stats g_stats;
Screen g_screen = Screen::Scan;
bool g_board_ready = false;
int16_t g_cursor = 0;
uint8_t g_detail_page = 0;
std::atomic<bool> g_scan_running{false};
cr::Bssid g_selected_bssid;
bool g_selected_bssid_valid = false;
// Scan list filter: W selects records with a valid, observed WPS IE.
bool g_scan_wps_only = false;
bool g_sim_mode = false;
std::string g_last_action = "boot";
uint32_t g_session_start = 0;
cr::AuditSession g_audit;
cr::Bssid g_audit_target;
std::unique_ptr<cr::SimulatedAuditTransport> g_sim_audit_transport;
uint32_t g_audit_next_tick = 0;
bool g_audit_confirm_pending = false;
bool g_audit_simulation = false;
bool g_fixture_normal_negative = false;
bool g_fixture_zero_positive = false;
bool g_fixture_checked = false;
cr::RouterIntel g_intel;
cr::IntelMatch g_intel_match;
bool g_intel_loaded = false;
bool g_intel_from_sd = false;
cr::SessionWorkflow g_workflow(g_store);
std::vector<std::string> g_history_files;
std::vector<std::string> g_history_all_files;
std::string g_history_text;
int16_t g_history_cursor = 0;
uint16_t g_history_scroll = 0;
bool g_history_corrupt = false;
std::string g_storage_state = "SD status unknown";
std::string g_intel_status = "not loaded";
uint16_t g_intel_page = 0;
uint16_t g_intel_scroll = 0;
uint8_t g_history_filter = 0;  // 0 all, 1 passive-only, 2 synthetic-only
std::string g_catalog_status = "catalog not checked";
std::string g_audit_save_status = "not saved";
std::string g_pixie_capture_status = "not loaded";
cr::PixieRecovery g_pixie_recovery;
bool g_pixie_recovery_confirm_pending = false;

void ui_draw();
void handle_key(const Keyboard_Class::KeysState& st);

// USB serial control is intentionally a small, line-oriented operator surface.
// Keep parsing fixed-size and do not expose record identifiers or radio data.
constexpr size_t kControlLineCapacity = 32;
constexpr uint8_t kControlBytesPerLoop = 16;
char g_control_line[kControlLineCapacity]{};
size_t g_control_line_size = 0;
bool g_control_line_overflow = false;

const char* control_screen_name() {
    switch (g_screen) {
        case Screen::Scan: return "scan";
        case Screen::Detail: return "detail";
        case Screen::Storage: return "storage";
        case Screen::About: return "about";
        case Screen::Audit: return "audit";
        case Screen::Intel: return "intel";
        case Screen::History: return "history";
        case Screen::Settings: return "settings";
    }
    return "unknown";
}

void control_reply_error(const char* reason) {
    Serial.print("CRCTL ERR ");
    Serial.println(reason);
}

void control_command(const char* line, size_t length) {
    if (length == 4 && memcmp(line, "PING", 4) == 0) {
        Serial.println("CRCTL OK PONG");
        return;
    }
    if (length == 5 && memcmp(line, "STATE", 5) == 0) {
        char response[128];
        const size_t count = g_catalog.size();
        const size_t synthetic = g_catalog.synthetic_count();
        const int cursor = std::max<int>(0, g_cursor);
        snprintf(response, sizeof(response),
                 "CRCTL OK STATE screen=%s records=%u synthetic=%u cursor=%u",
                 control_screen_name(), static_cast<unsigned>(count),
                 static_cast<unsigned>(synthetic), static_cast<unsigned>(cursor));
        Serial.println(response);
        return;
    }
    if (length >= 5 && memcmp(line, "KEY ", 4) == 0) {
        Keyboard_Class::KeysState state{};
        if (length == 9 && memcmp(line + 4, "ENTER", 5) == 0) {
            state.enter = true;
        } else if (length == 8 && memcmp(line + 4, "BACK", 4) == 0) {
            state.del = true;
        } else if (length == 5 && static_cast<unsigned char>(line[4]) >= 0x21 &&
                   static_cast<unsigned char>(line[4]) <= 0x7e) {
            state.word.assign(1, line[4]);
        } else {
            control_reply_error("invalid KEY syntax");
            return;
        }
        handle_key(state);
        ui_draw();
        Serial.println("CRCTL OK KEY");
        return;
    }
    control_reply_error("unknown command");
}

void control_serial_poll() {
    for (uint8_t consumed = 0; consumed < kControlBytesPerLoop && Serial.available() > 0; ++consumed) {
        const int value = Serial.read();
        if (value < 0) break;
        const char byte = static_cast<char>(value);
        if (byte == '\n') {
            size_t length = g_control_line_size;
            if (length && g_control_line[length - 1] == '\r') --length;
            if (g_control_line_overflow) control_reply_error("line too long");
            else if (length == 0) control_reply_error("empty command");
            else control_command(g_control_line, length);
            g_control_line_size = 0;
            g_control_line_overflow = false;
            continue;
        }
        if (g_control_line_overflow) continue;
        if (g_control_line_size >= sizeof(g_control_line) - 1) {
            g_control_line_overflow = true;
            continue;
        }
        g_control_line[g_control_line_size++] = byte;
        g_control_line[g_control_line_size] = '\0';
    }
}

// Passive scanner: promiscuous RX of management frames only. The transmitter
// is never used; channel changes are passive tuning.
uint16_t g_hop_interval_ms = 350;
uint8_t g_channel = 1;
uint8_t g_first_channel = 1;
uint8_t g_last_channel = 13;
uint32_t g_last_hop = 0;
uint16_t g_channel_flags = 0;  // channels 1-13 use distinct bits

struct QueuedWifiFrame {
    uint32_t generation;
    uint16_t length;
    uint8_t channel;
    int8_t rssi;
    uint8_t payload[cr::kMaxFrameBytes];
};

constexpr UBaseType_t kFrameQueueDepth = 8;
QueueHandle_t g_frame_queue = nullptr;
std::atomic<uint32_t> g_scan_generation{0};
std::atomic<uint32_t> g_queue_overflows{0};
cr::SettingsStore g_settings_store(g_store);
cr::Settings g_settings;
uint8_t g_settings_cursor = 0;
std::string g_settings_status = "defaults";

void promisc_cb(void* buffer, wifi_promiscuous_pkt_type_t type) {
    const uint32_t generation = g_scan_generation.load(std::memory_order_acquire);
    if (!g_scan_running.load(std::memory_order_acquire) || !g_frame_queue || type != WIFI_PKT_MGMT) return;
    wifi_promiscuous_pkt_t* pkt =
        static_cast<wifi_promiscuous_pkt_t*>(buffer);
    // IDF sig_len includes the four-byte FCS. The parser expects only the
    // 802.11 frame body and IEs, so never pass the FCS into its TLV loop.
    const uint16_t sig_len = pkt->rx_ctrl.sig_len;
    if (pkt->rx_ctrl.rx_state != 0 || sig_len < 28 ||
        sig_len - 4 > cr::kMaxFrameBytes ||
        pkt->rx_ctrl.channel < 1 || pkt->rx_ctrl.channel > 14) return;
    const uint8_t subtype = pkt->payload[0] & 0xf0;
    if (subtype != 0x80 && subtype != 0x50) return;  // beacon / probe response
    const uint16_t len = static_cast<uint16_t>(sig_len - 4);

    // This callback only copies bounded metadata and bytes. Parsing and all
    // application state changes happen in loop() after dequeue.
    QueuedWifiFrame queued{};
    queued.generation = generation;
    queued.length = len;
    queued.channel = pkt->rx_ctrl.channel;
    queued.rssi = static_cast<int8_t>(pkt->rx_ctrl.rssi);
    memcpy(queued.payload, pkt->payload, len);
    if (xQueueSend(g_frame_queue, &queued, 0) != pdTRUE)
        g_queue_overflows.fetch_add(1, std::memory_order_relaxed);
}

void collect_queue_overflows() {
    const uint32_t pending = g_queue_overflows.exchange(0, std::memory_order_relaxed);
    const uint32_t total = static_cast<uint32_t>(g_stats.dropped) + pending;
    g_stats.dropped = static_cast<uint16_t>(std::min<uint32_t>(total, UINT16_MAX));
}

void increment_saturated(uint16_t& value) {
    if (value < UINT16_MAX) ++value;
}

void ingest_queued_frames() {
    collect_queue_overflows();
    if (!g_frame_queue) return;
    QueuedWifiFrame queued;
    // Keep each UI iteration responsive when the radio continuously fills
    // the queue; the queue remains the bounded backpressure mechanism.
    for (uint8_t n = 0; n < 4 && xQueueReceive(g_frame_queue, &queued, 0) == pdTRUE; ++n) {
        if (!g_scan_running.load(std::memory_order_acquire) ||
            queued.generation != g_scan_generation.load(std::memory_order_acquire) ||
            queued.channel < g_first_channel || queued.channel > g_last_channel) continue;
        g_channel_flags |= static_cast<uint16_t>(1u << queued.channel);
        g_stats.channels_seen = __builtin_popcount(static_cast<unsigned>(g_channel_flags));

        cr::BeaconInfo bi = cr::parse_beacon_frame(queued.payload, queued.length);
        if (!bi.valid) {
            increment_saturated(g_stats.parse_errors);
            continue;
        }
        if (bi.probe_response) increment_saturated(g_stats.probes);
        else increment_saturated(g_stats.beacons);

        cr::Observation o;
        o.ssid = bi.ssid;
        o.ssid_present = bi.ssid_present;
        o.hidden_ssid = bi.hidden_ssid;
        o.channel = bi.channel_known ? bi.channel : queued.channel;
        o.rssi = queued.rssi;
        o.auth = bi.auth;
        o.auth_known = bi.auth != cr::AuthKind::Unknown || !bi.rsn_present;
        o.auth_from_ie = bi.auth_from_ie;
        o.beacon_seen = true;
        o.rsn_seen = bi.rsn_present;
        o.wps_ie_seen = bi.wps_present;
        o.wps = bi.wps;
        o.at = millis() / 1000;
        memcpy(o.bssid.octets, bi.bssid, 6);
        g_catalog.upsert(o);
    }
}

bool scanner_start() {
    if (g_scan_running.load(std::memory_order_acquire)) return true;
    if (!g_frame_queue) {
        g_last_action = "scan unavailable: frame queue allocation failed";
        Serial.println("[CardReaver] scan start failed: frame queue unavailable");
        return false;
    }
    xQueueReset(g_frame_queue);
    g_scan_generation.fetch_add(1, std::memory_order_acq_rel);
    g_queue_overflows.store(0, std::memory_order_relaxed);
    g_stats = Stats{};
    g_channel_flags = 0;
    g_session_start = millis();
    WiFi.persistent(false);
    WiFi.setAutoReconnect(false);
    if (!WiFi.mode(WIFI_STA)) {
        WiFi.mode(WIFI_OFF);
        g_last_action = "scan failed: Wi-Fi mode unavailable";
        Serial.println("[CardReaver] scan start failed: Wi-Fi mode unavailable");
        return false;
    }
    wifi_country_t country{};
    if (esp_wifi_get_country(&country) == ESP_OK && country.nchan > 0) {
        g_first_channel = country.schan;
        g_last_channel = static_cast<uint8_t>(country.schan + country.nchan - 1);
    } else {
        WiFi.mode(WIFI_OFF);
        g_last_action = "scan failed: country channel range unavailable";
        Serial.println("[CardReaver] scan start failed: country channel range unavailable");
        return false;
    }
    if (g_first_channel < 1 || g_first_channel > 14 ||
        g_last_channel < g_first_channel || g_last_channel > 14) {
        WiFi.mode(WIFI_OFF);
        g_last_action = "scan failed: invalid country channel range";
        return false;
    }
    if (g_channel < g_first_channel || g_channel > g_last_channel) g_channel = g_first_channel;
    if (esp_wifi_set_promiscuous_rx_cb(&promisc_cb) != ESP_OK) {
        WiFi.mode(WIFI_OFF);
        g_last_action = "scan failed: RX callback setup";
        Serial.println("[CardReaver] scan start failed: RX callback setup");
        return false;
    }
    wifi_promiscuous_filter_t filt{};
    filt.filter_mask = WIFI_PROMIS_FILTER_MASK_MGMT;
    if (esp_wifi_set_promiscuous_filter(&filt) != ESP_OK ||
        esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE) != ESP_OK ||
        esp_wifi_set_promiscuous(true) != ESP_OK) {
        esp_wifi_set_promiscuous(false);
        WiFi.mode(WIFI_OFF);
        g_last_action = "scan failed: radio setup";
        Serial.println("[CardReaver] scan start failed: radio setup");
        return false;
    }
    g_scan_running.store(true, std::memory_order_release);
    g_last_hop = millis();
    g_last_action = "passive scan started";
    Serial.println("[CardReaver] passive scan started; receive-only; no credentials logged");
    return true;
}

void scanner_stop() {
    if (!g_scan_running.exchange(false, std::memory_order_acq_rel)) {
        if (g_frame_queue) xQueueReset(g_frame_queue);
        return;
    }
    g_scan_generation.fetch_add(1, std::memory_order_acq_rel);
    const esp_err_t promisc_result = esp_wifi_set_promiscuous(false);
    const esp_err_t callback_result = esp_wifi_set_promiscuous_rx_cb(nullptr);
    if (g_frame_queue) {
        const UBaseType_t pending = uxQueueMessagesWaiting(g_frame_queue);
        if (pending) g_queue_overflows.fetch_add(pending, std::memory_order_relaxed);
        xQueueReset(g_frame_queue);
    }
    collect_queue_overflows();
    const bool radio_off = WiFi.mode(WIFI_OFF);
    g_stats.scan_done = true;
    const bool stopped_cleanly = promisc_result == ESP_OK && callback_result == ESP_OK && radio_off;
    g_last_action = stopped_cleanly ? "passive scan stopped" : "scan stopped; radio cleanup error";
    Serial.printf("[CardReaver] scan stopped: aps=%u beacons=%u probes=%u drops=%u parse_errors=%u channels=%u\n",
                  static_cast<unsigned>(g_catalog.size()), g_stats.beacons, g_stats.probes,
                  g_stats.dropped, g_stats.parse_errors, g_stats.channels_seen);
    if (!stopped_cleanly) Serial.println("[CardReaver] warning: radio shutdown reported an error");
}

void scanner_tick() {
    if (!g_scan_running.load(std::memory_order_acquire)) return;
    uint32_t now = millis();
    if (now - g_last_hop >= g_hop_interval_ms) {
        g_last_hop = now;
        g_channel = g_channel >= g_last_channel ? g_first_channel : g_channel + 1;
        if (esp_wifi_set_channel(g_channel, WIFI_SECOND_CHAN_NONE) != ESP_OK) {
            Serial.println("[CardReaver] channel hop failed; stopping scan");
            scanner_stop();
            g_last_action = "scan stopped: channel hop failed";
        }
    }
}

// ---------------------------------------------------------------------------
// SIM mode (synthetic data only — radio off)
// ---------------------------------------------------------------------------

void sim_seed() {
    std::vector<cr::Observation> obs;
    cr::push_synthetic_observations(obs);
    for (auto& o : obs) {
        g_catalog.upsert(o);
    }
    g_last_action = "sim seeded";
}

// ---------------------------------------------------------------------------
// Persistence
// ---------------------------------------------------------------------------

bool ensure_storage() {
    if (!g_store.begin()) {
        g_storage_state = "SD missing / mount failed";
        g_last_action = "no SD card";
        Serial.println("[CardReaver] SD mount failed; continuing without SD");
        return false;
    }
    if (g_catalog_store == nullptr) {
        static cr::CatalogStore store(g_store, "/cardreaver");
        g_catalog_store = &store;
    }
    auto r = g_catalog_store->ensure_layout();
    if (!r.ok) {
        g_storage_state = "SD mounted; layout error";
        g_last_action = "layout: " + r.message;
        Serial.printf("[CardReaver] storage layout failed: %s\n", r.message.c_str());
        return false;
    }
    g_storage_state = "SD mounted /cardreaver";
    Serial.println("[CardReaver] SD mounted at /cardreaver");
    return true;
}

void apply_settings() {
    g_hop_interval_ms = g_settings.scan_dwell_ms;
    const uint16_t brightness = static_cast<uint16_t>(g_settings.brightness_percent) * 255 / 100;
    M5.Display.setBrightness(static_cast<uint8_t>(brightness));
}

void load_settings() {
    g_settings = cr::Settings{};
    cr::StorageResult r = g_settings_store.load(g_settings);
    if (r.ok) g_settings_status = r.bytes ? "loaded from SD" : "defaults (no settings file)";
    else g_settings_status = "defaults (settings read failed)";
    apply_settings();
    Serial.printf("[CardReaver] settings: %s; dwell=%u ms brightness=%u%% history_limit=%u\n",
                  g_settings_status.c_str(), static_cast<unsigned>(g_settings.scan_dwell_ms),
                  static_cast<unsigned>(g_settings.brightness_percent),
                  static_cast<unsigned>(g_settings.history_limit));
}

void save_settings() {
    if (!ensure_storage()) {
        g_settings_status = "save failed: SD unavailable";
        return;
    }
    cr::StorageResult r = g_settings_store.save(g_settings);
    g_settings_status = r.ok ? "saved to SD" : "save failed";
    g_last_action = r.ok ? "settings saved" : "settings save: " + r.message;
    Serial.printf("[CardReaver] settings save %s\n", r.ok ? "ok" : "failed");
}

void adjust_setting(int direction) {
    if (g_settings_cursor == 0) {
        int value = static_cast<int>(g_settings.scan_dwell_ms) + direction * 50;
        value = std::max<int>(cr::kMinScanDwellMs, std::min<int>(cr::kMaxScanDwellMs, value));
        g_settings.scan_dwell_ms = static_cast<uint16_t>(value);
    } else if (g_settings_cursor == 1) {
        int value = static_cast<int>(g_settings.brightness_percent) + direction * 5;
        value = std::max<int>(cr::kMinBrightnessPercent, std::min<int>(cr::kMaxBrightnessPercent, value));
        g_settings.brightness_percent = static_cast<uint8_t>(value);
    } else {
        int value = static_cast<int>(g_settings.history_limit) + direction;
        value = std::max<int>(cr::kMinHistoryLimit, std::min<int>(cr::kMaxHistoryLimit, value));
        g_settings.history_limit = static_cast<uint8_t>(value);
    }
    apply_settings();
    g_settings_status = "changed; press S to save";
}

cr::SessionSummary make_summary() {
    cr::SessionSummary s;
    s.id = std::to_string(millis());
    s.board = CARDREAPER_BOARD;
    s.started_at = g_session_start / 1000;
    s.ended_at = millis() / 1000;
    s.channels_scanned = g_stats.channels_seen;
    s.scan_aps = static_cast<uint16_t>(g_catalog.size());
    s.beacons_captured = g_stats.beacons;
    s.probe_responses = g_stats.probes;
    s.frames_dropped = g_stats.dropped;
    s.parse_errors = g_stats.parse_errors;
    s.sd_mounted = g_store.mounted();
    s.clock_valid = false;  // no RTC: uptime-based timestamps only
    s.scan_completed = g_stats.scan_done;
    return s;
}

void action_export() {
    if (g_scan_running) {
        g_last_action = "stop scan before exporting";
        return;
    }
    if (!ensure_storage()) return;
    collect_queue_overflows();
    auto s = make_summary();
    cr::StorageResult result = g_workflow.save(g_catalog, s, g_settings.history_limit);
    g_last_action = result.ok ? "scan session saved" : "save failed: " + result.message;
}

void action_open_history(int16_t index) {
    if (!ensure_storage()) return;
    if (g_history_files.empty()) {
        g_history_text.clear();
        g_last_action = "history empty";
        return;
    }
    if (index < 0) index = 0;
    if (index >= static_cast<int16_t>(g_history_files.size()))
        index = static_cast<int16_t>(g_history_files.size() - 1);
    g_history_cursor = index;
    g_history_scroll = 0;
    cr::StorageResult r = g_workflow.read_history(g_history_files[index], g_history_text);
    g_history_corrupt = !r.ok || r.bytes == 0;
    g_last_action = r.ok ? "opened passive scan history" : "history corrupt: " + r.message;
}

void select_history(int16_t index) {
    if (g_history_files.empty()) return;
    if (index < 0) index = 0;
    if (index >= static_cast<int16_t>(g_history_files.size()))
        index = static_cast<int16_t>(g_history_files.size() - 1);
    g_history_cursor = index;
    g_history_scroll = 0;
    g_history_text.clear();
    g_history_corrupt = false;
    g_last_action = "selected passive scan history";
}

void apply_history_filter() {
    g_history_files.clear();
    for (const std::string& name : g_history_all_files) {
        if (g_history_filter == 0) {
            g_history_files.push_back(name);
            continue;
        }
        std::string data;
        cr::StorageResult r = g_workflow.read_history(name, data);
        if (!r.ok) {
            g_history_files.push_back(name);  // retain unreadable records for inspection
            continue;
        }
        const std::string marker = "\"synthetic_records\":";
        size_t p = data.find(marker);
        if (p == std::string::npos) {
            g_history_files.push_back(name);  // unknown schema should remain visible
            continue;
        }
        p += marker.size();
        const long synthetic = std::strtol(data.c_str() + p, nullptr, 10);
        if ((g_history_filter == 1 && synthetic == 0) ||
            (g_history_filter == 2 && synthetic > 0))
            g_history_files.push_back(name);
    }
    g_history_cursor = 0;
    g_history_text.clear();
    g_history_corrupt = false;
    g_history_scroll = 0;
}

void action_refresh_history() {
    if (!ensure_storage()) return;
    g_history_all_files = g_workflow.history_files();
    apply_history_filter();
    if (g_history_files.empty()) {
        g_history_text.clear();
        g_history_corrupt = false;
        g_last_action = "history empty";
        return;
    }
    select_history(0);
}

void action_save_catalog() {
    if (!ensure_storage()) return;
    auto r = g_catalog_store->save(g_catalog);
    g_catalog_status = r.ok ? "catalog saved" : "catalog save failed";
    g_last_action = r.ok ? "catalog saved" : "save: " + r.message;
}

void action_load_catalog() {
    if (!ensure_storage()) return;
    auto r = g_catalog_store->load(g_catalog);
    g_catalog_status = r.ok ? (g_catalog.empty() ? "catalog empty" : "catalog loaded") :
                              (!g_store.exists(g_catalog_store->catalog_path()) ? "catalog missing" : "catalog corrupt / unreadable");
    g_last_action = r.ok ? "loaded " + std::to_string(g_catalog.size())
                         : "load: " + r.message;
}

void action_audit_selected() {
    if (g_scan_running) scanner_stop();
    if (!g_selected_bssid_valid || !g_catalog.find_mutable(g_selected_bssid)) {
        g_last_action = "selection no longer available";
        return;
    }
    g_audit_target = g_selected_bssid;
    g_audit_confirm_pending = true;
    g_audit_simulation = false;
    g_pixie_capture_status = "not loaded";
    g_screen = Screen::Audit;
    g_last_action = "exact target confirmation required";
}

bool hmac_sha256(const uint8_t* key, size_t key_len, const uint8_t* message,
                 size_t message_len, uint8_t output[32]) {
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    return info && mbedtls_md_hmac(info, key, key_len, message, message_len, output) == 0;
}

bool read_pixie_capture(std::string& text) {
    const char* path = "/cardreaver/pixie-capture.txt";
    if (!g_store.begin()) {
        g_pixie_capture_status = "SD unavailable";
        return false;
    }
    std::string error;
    if (g_store.read_file(path, cr::kMaxPixieCaptureBytes, text, error)) return true;
    if (error == "sd not mounted") g_pixie_capture_status = "SD unavailable";
    else if (error == "file too large") g_pixie_capture_status = "capture too large";
    else if (error == "open failed" && !g_store.exists(path))
        g_pixie_capture_status = g_store.mounted() ? "capture file missing" : "SD unavailable";
    else g_pixie_capture_status = g_store.mounted() ? "capture read failed" : "SD unavailable";
    return false;
}

void action_offline_fixture() {
    if (g_scan_running) scanner_stop();
    if (g_audit.summary().status == cr::AuditStatus::Running) g_audit.cancel();
    g_audit_confirm_pending = false;
    g_audit_simulation = false;
    g_pixie_capture_status = "not loaded";
    const cr::PixieFixture fixture = cr::synthetic_pixie_fixture();
    const cr::FixtureResult result = cr::validate_pixie_fixture(fixture, &hmac_sha256);
    const cr::PixieFixture zero_control = cr::synthetic_zero_nonce_fixture();
    g_fixture_normal_negative = !cr::matches_zero_nonce_hypothesis(fixture, &hmac_sha256);
    g_fixture_zero_positive = cr::matches_zero_nonce_hypothesis(zero_control, &hmac_sha256);
    g_fixture_checked = result.valid;
    g_last_action = result.valid ? "synthetic offline HMAC checks complete" : result.label;
    g_screen = Screen::Audit;
}

void action_load_pixie_capture() {
    // This is deliberately available only from the inactive audit screen.
    if (g_audit_confirm_pending || g_audit.summary().status == cr::AuditStatus::Running) return;
    // A new load invalidates any result tied to the previous in-memory capture.
    g_pixie_recovery_confirm_pending = false;
    g_pixie_recovery.cancel();
    std::string text;
    if (!read_pixie_capture(text)) {
        g_last_action = "capture load: " + g_pixie_capture_status;
        return;
    }
    const cr::PixieCaptureStatus result = cr::check_pixie_capture(text, &hmac_sha256);
    switch (result) {
        case cr::PixieCaptureStatus::Match: g_pixie_capture_status = "zero-nonce match"; break;
        case cr::PixieCaptureStatus::NoMatch: g_pixie_capture_status = "zero-nonce no match"; break;
        case cr::PixieCaptureStatus::Invalid: g_pixie_capture_status = "invalid capture"; break;
        case cr::PixieCaptureStatus::CryptoError: g_pixie_capture_status = "crypto error"; break;
    }
    g_last_action = "offline capture checked; known PIN scope only";
}

bool audit_idle_for_wsc() {
    return g_screen == Screen::Audit && !g_audit_confirm_pending &&
        !g_audit_simulation &&
        g_audit.summary().status != cr::AuditStatus::Running &&
        !g_pixie_recovery_confirm_pending &&
        g_pixie_recovery.status() != cr::PixieRecoveryStatus::Running &&
        g_pixie_recovery.status() != cr::PixieRecoveryStatus::Match;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

const char* wsc_opcode_label(cr::WscOpcode opcode) {
    switch (opcode) {
        case cr::WscOpcode::Start: return "Start";
        case cr::WscOpcode::Ack: return "Ack";
        case cr::WscOpcode::Nack: return "Nack";
        case cr::WscOpcode::Message: return "Message";
        case cr::WscOpcode::Done: return "Done";
        case cr::WscOpcode::FragAck: return "FragAck";
    }
    return "Unknown";
}

void action_decode_wsc_file() {
    if (!audit_idle_for_wsc()) return;
    std::string text, error;
    // 512 decoded bytes plus at most one line ending; the fixed path prevents
    // callers from selecting arbitrary SD files.
    if (!g_store.read_file("/cardreaver/wsc-frame.hex", 1026, text, error)) {
        g_last_action = error == "file too large" ? "WSC: too large" : "WSC: file unavailable";
        return;
    }
    if (text.size() > 1026) {
        g_last_action = "WSC: too large";
        return;
    }
    if (!text.empty() && text.back() == '\n') {
        text.pop_back();
        if (!text.empty() && text.back() == '\r') text.pop_back();
    }
    if (text.size() > 1024) {
        g_last_action = "WSC: too large";
        return;
    }
    if (text.size() & 1u) {
        g_last_action = "WSC: odd hex length";
        return;
    }
    uint8_t bytes[512];
    const size_t byte_count = text.size() / 2;
    for (size_t i = 0; i < byte_count; ++i) {
        const int hi = hex_nibble(text[i * 2]);
        const int lo = hex_nibble(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            g_last_action = "WSC: invalid hex";
            return;
        }
        bytes[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    cr::WscFrame frame;
    const cr::WscDecodeStatus status = cr::decode_wsc_eapol(bytes, byte_count, frame);
    if (status == cr::WscDecodeStatus::Ok) {
        const char* direction = frame.eap_code == 1 ? "Request" :
                                frame.eap_code == 2 ? "Response" : "EAP";
        g_last_action = std::string("WSC: ") + direction + " " + wsc_opcode_label(frame.opcode);
    } else if (status == cr::WscDecodeStatus::NotWsc) g_last_action = "WSC: not WSC";
    else if (status == cr::WscDecodeStatus::Truncated) g_last_action = "WSC: truncated";
    else if (status == cr::WscDecodeStatus::Fragmented) g_last_action = "WSC: fragmented";
    else g_last_action = "WSC: invalid frame";
}

void action_begin_pixie_recovery() {
    if (g_audit_confirm_pending || g_audit.summary().status == cr::AuditStatus::Running ||
        g_audit_simulation || g_pixie_recovery_confirm_pending) return;
    if (g_scan_running) scanner_stop();
    g_pixie_recovery.cancel();
    g_pixie_capture_status = "recovery pending";
    g_pixie_recovery_confirm_pending = true;
    g_last_action = "recovery confirmation required";
}

void action_start_pixie_recovery() {
    if (!g_pixie_recovery_confirm_pending) return;
    g_pixie_recovery_confirm_pending = false;
    std::string text;
    if (!read_pixie_capture(text)) {
        g_last_action = "recovery: " + g_pixie_capture_status;
        return;
    }
    const auto s = g_pixie_recovery.start(text, &hmac_sha256);
    if (s == cr::PixieRecoveryStatus::Invalid) {
        g_pixie_capture_status = "invalid capture";
        g_last_action = "recovery: invalid capture";
    }
    else if (s == cr::PixieRecoveryStatus::CryptoError) {
        g_pixie_capture_status = "recovery crypto error";
        g_last_action = "recovery: crypto error";
    } else {
        g_pixie_capture_status = "recovery running";
        g_last_action = "recovery running";
    }
}

void pixie_recovery_tick() {
    if (g_pixie_recovery.status() != cr::PixieRecoveryStatus::Running) return;
    const auto s = g_pixie_recovery.tick(32);
    if (s == cr::PixieRecoveryStatus::Match) {
        g_pixie_capture_status = "recovery match";
        g_last_action = "recovery match (PIN shown locally)";
    } else if (s == cr::PixieRecoveryStatus::NoMatch) {
        g_pixie_capture_status = "recovery no match";
        g_last_action = "recovery no match";
    } else if (s == cr::PixieRecoveryStatus::CryptoError) {
        g_pixie_capture_status = "recovery crypto error";
        g_last_action = "recovery crypto error";
    }
    if (s != cr::PixieRecoveryStatus::Running) ui_draw();
}

void action_start_simulated_audit() {
    if (!g_audit_confirm_pending) return;
    // Scripted backend is offline and bound to the exact selected BSSID.
    g_sim_audit_transport.reset(new cr::SimulatedAuditTransport(g_audit_target));
    const cr::AuditStep script[] = {cr::AuditStep::Continue,
                                    cr::AuditStep::Finding,
                                    cr::AuditStep::Done};
    if (!g_sim_audit_transport->set_script(script, sizeof(script) / sizeof(script[0]))) {
        g_audit_confirm_pending = false;
        g_last_action = "SIM audit script setup failed";
        return;
    }
    cr::AuditLimits limits;
    limits.max_attempts = 3;
    limits.deadline_ms = 5000;
    cr::AuditSummary started = g_audit.start(g_audit_target, limits,
                                             *g_sim_audit_transport, millis());
    g_audit_confirm_pending = false;
    g_audit_simulation = true;
    g_audit_save_status = "not saved";
    g_audit_next_tick = millis() + 700;
    g_last_action = started.status == cr::AuditStatus::Running
        ? "SIM audit running; N cancels"
        : std::string("SIM session: ") + cr::audit_status_label(started.status);
}

void audit_tick() {
    if (!g_audit_simulation || g_audit.summary().status != cr::AuditStatus::Running) return;
    const uint32_t now = millis();
    if (static_cast<int32_t>(now - g_audit_next_tick) < 0) return;
    const cr::AuditSummary summary = g_audit.tick(now);
    g_audit_next_tick = now + 700;
    if (summary.status != cr::AuditStatus::Running) {
        g_last_action = std::string("SIM audit ") + cr::audit_status_label(summary.status);
        // The loop's periodic redraw condition checks Running after this tick.
        // Redraw here so the terminal result appears immediately.
        ui_draw();
    }
}

void save_audit_report() {
    if (g_scan_running) {
        g_audit_save_status = "stop scan before saving report";
        g_last_action = "stop scan before exporting";
        return;
    }
    if (!g_audit_simulation || !g_sim_audit_transport ||
        g_audit.summary().status == cr::AuditStatus::Idle ||
        g_audit.summary().status == cr::AuditStatus::Running) {
        g_audit_save_status = "only terminal SIM results can be saved";
        g_last_action = "no terminal simulated audit to save";
        return;
    }
    if (!ensure_storage()) {
        g_audit_save_status = "save failed: SD unavailable";
        return;
    }
    const cr::StorageResult result = cr::save_simulated_audit(
        g_store, g_audit_target, g_audit.summary(), *g_sim_audit_transport);
    g_audit_save_status = result.ok ? "saved to /cardreaver/audits" : "save failed";
    g_last_action = result.ok ? "SIM audit report saved" : "audit save: " + result.message;
    Serial.printf("[CardReaver] simulated audit report save %s\n", result.ok ? "ok" : "failed");
}

void action_load_intel() {
    cr::RouterIntel candidate;
    if (ensure_storage()) {
        cr::IntelLoadReport report = candidate.load_file(g_store, "/cardreaver/intel.tsv");
        if (report.ok) {
            // IntelMatch::record points into g_intel; clear it before replacing
            // the vector so a removed/evicted record cannot leave a dangling pointer.
            g_intel_match = cr::IntelMatch{};
            g_intel = std::move(candidate);
            g_intel_loaded = true;
            g_intel_from_sd = true;
            g_intel_status = "SD entries " + std::to_string(report.loaded);
            g_last_action = "SD intel loaded " + std::to_string(report.loaded);
            return;
        }
        if (g_intel_loaded) {
            g_intel_status = "SD reload failed; last good kept";
            g_last_action = "intel reload failed; using last good database";
            Serial.printf("[CardReaver] intel reload failed; retained last good database: %s\n", report.message.c_str());
            return;
        }
    }
    // If storage is unavailable or the SD file cannot be loaded, preserve a
    // previously loaded database and its source status. Only load fallback
    // when there is no usable database yet.
    if (g_intel_loaded) {
        if (g_intel_from_sd) g_intel_status = "SD reload failed; last good kept";
        else g_intel_status = "SD unavailable; bundled database kept";
        g_last_action = "intel reload failed; using last good database";
        return;
    }
    cr::IntelLoadReport fallback = candidate.load_text(cr::RouterIntel::bundled_seed());
    if (fallback.ok) {
        g_intel_match = cr::IntelMatch{};
        g_intel = std::move(candidate);
        g_intel_loaded = true;
        g_intel_from_sd = false;
        g_intel_status = "bundled entries " + std::to_string(fallback.loaded);
        g_last_action = "bundled intel loaded";
    } else if (g_intel_loaded) {
        g_intel_status = "reload failed; last good kept";
        g_last_action = "intel reload failed; using last good database";
    } else {
        g_intel_status = "intel corrupt / unavailable";
        g_last_action = "intel unavailable";
    }
}

void action_match_selected() {
    if (!g_selected_bssid_valid) {
        g_last_action = "select a network first";
        return;
    }
    if (!g_intel_loaded) action_load_intel();
    cr::RouterRecord* selected = g_catalog.find_mutable(g_selected_bssid);
    if (!selected) {
        g_last_action = "selection no longer available";
        return;
    }
    const cr::RouterRecord& record = *selected;
    char oui[9];
    snprintf(oui, sizeof(oui), "%02x:%02x:%02x", record.bssid.octets[0],
             record.bssid.octets[1], record.bssid.octets[2]);
    std::string hint;
    cr::IntelHintSource source = cr::IntelHintSource::None;
    if (record.wps.has_model_name) {
        hint = cr::sanitize_text(record.wps.model_name, sizeof(record.wps.model_name));
        source = cr::IntelHintSource::AdvertisedModel;
    } else if (!record.display_ssid().empty()) {
        hint = record.display_ssid();
        source = cr::IntelHintSource::Ssid;
    }
    g_intel_match = g_intel.match(oui, hint, source);
    g_intel_page = 0;
    g_intel_scroll = 0;
    g_screen = Screen::Intel;
    if (g_intel_match.ambiguous) g_last_action = "intel match ambiguous";
    else if (g_intel_match.record) g_last_action = "intel evidence matched";
    else g_last_action = "no matching intel evidence";
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------

// Every ui_* function below redraws its whole screen (fillScreen, then many
// drawString/fillRect calls as separate SPI transactions). Drawing those
// directly to the live panel let the panel show the just-cleared (blank)
// frame for the several milliseconds it takes to stream the rest of the
// draw calls out over SPI -- the "blanks out every few frames" flicker.
// Everything below draws into this off-screen sprite instead; ui_draw()
// composites it to the real panel in one pushSprite() after a screen is
// fully drawn, so the panel only ever shows a complete frame.
lgfx::LGFX_Sprite canvas(&M5.Display);
lgfx::LovyanGFX& dsp = canvas;

constexpr uint32_t kInk = 0xF7BE;    // warm white
constexpr uint32_t kDim = 0x630C;    // grey
constexpr uint32_t kHead = 0x020F;   // header band
constexpr uint32_t kBg = 0x0000;
constexpr uint32_t kSel = 0x2104;    // selection band
constexpr uint32_t kWarn = 0xFD20;   // amber

std::string fit_text(const std::string& value, size_t chars = 38) {
    std::string out = cr::sanitize_text(value, chars);
    if (out.size() > chars) out.resize(chars);
    return out;
}

void ui_header(const char* right) {
    dsp.fillRect(0, 0, dsp.width(), 16, kHead);
    dsp.setTextColor(kInk, kHead);
    dsp.setTextSize(1);
    dsp.setTextDatum(textdatum_t::top_left);
    dsp.drawString("CardReaver v" CARDREAPER_VERSION, 4, 3);
    dsp.setTextDatum(textdatum_t::top_right);
    dsp.drawString(right, dsp.width() - 4, 3);
    dsp.setTextDatum(textdatum_t::top_left);
}

void ui_footer() {
    dsp.fillRect(0, dsp.height() - 12, dsp.width(), 12, kHead);
    dsp.setTextColor(kDim, kHead);
    dsp.setTextSize(1);
    dsp.setTextDatum(textdatum_t::bottom_left);
    dsp.drawString(fit_text(g_last_action, 37).c_str(), 4, dsp.height());
    dsp.setTextDatum(textdatum_t::bottom_right);
    dsp.drawString(g_scan_running ? "SCAN" : (g_sim_mode ? "SIM" : "IDLE"),
                   dsp.width() - 4, dsp.height());
    dsp.setTextDatum(textdatum_t::top_left);
}

char wps_glyph(const cr::RouterRecord& r) {
    switch (r.wps_advert) {
        case cr::WpsAdvert::Advertised: return 'A';
        case cr::WpsAdvert::NotAdvertised: return 'N';
        case cr::WpsAdvert::Malformed: return '!';
        default: return '?';
    }
}

std::vector<size_t> scan_order() {
    auto order = g_catalog.order_by_rssi();
    if (g_scan_wps_only) {
        order.erase(std::remove_if(order.begin(), order.end(), [](size_t index) {
            return g_catalog.records()[index].wps_advert != cr::WpsAdvert::Advertised;
        }), order.end());
    }
    return order;
}

std::string trim_ssid(const cr::RouterRecord& r, size_t max) {
    if (r.hidden_ssid && r.ssid.empty()) return "<hidden>";
    std::string s = cr::sanitize_text(r.display_ssid(), 32);
    return s.size() > max ? s.substr(0, max) : s;
}

void ui_scan() {
    dsp.fillScreen(kBg);
    char right[48];
    const size_t visible_count = scan_order().size();
    snprintf(right, sizeof(right), "A%u B%u C%u", (unsigned)visible_count,
             g_stats.beacons, g_stats.channels_seen);
    ui_header(right);

    auto order = scan_order();
    if (order.empty()) g_cursor = 0;
    else if (g_cursor >= static_cast<int16_t>(order.size())) g_cursor = static_cast<int16_t>(order.size() - 1);
    const int rows = 6;
    dsp.setTextColor(kInk, kBg);
    dsp.setTextSize(1);
    int16_t sel = g_cursor;
    int y = 18;
    // Draw rows from the ordered list, keeping the selection visible.
    size_t top = 0;
    if (sel >= 0 && (size_t)sel < order.size()) {
        if (sel >= rows) top = sel - rows + 1;
    }
    if (sel >= 0 && static_cast<size_t>(sel) < order.size()) {
        g_selected_bssid = g_catalog.records()[order[sel]].bssid;
        g_selected_bssid_valid = true;
    } else {
        g_selected_bssid_valid = false;
    }
    for (int row = 0; row < rows; ++row) {
        size_t idx = top + row;
        if (idx >= order.size()) break;
        const cr::RouterRecord& r = g_catalog.records()[order[idx]];
        bool is_sel = static_cast<int>(idx) == sel;
        if (is_sel) dsp.fillRect(0, y - 1, dsp.width(), 12, kSel);
        char line[64];
        snprintf(line, sizeof(line), "%s%-18s %2d %4d %c %s%s",
                 is_sel ? ">" : " ", trim_ssid(r, 18).c_str(), r.channel,
                 (int)r.best_rssi, wps_glyph(r),
                 cr::auth_kind_label(r.auth), r.synthetic ? " S" : "");
        dsp.setTextColor(is_sel ? kInk : kDim, is_sel ? kSel : kBg);
        dsp.drawString(fit_text(line, 38).c_str(), 2, y);
        y += 12;
    }
    if (order.empty()) {
        dsp.setTextColor(kDim, kBg);
        dsp.drawString(g_scan_wps_only ? "No WPS advertisements" : "No access points yet", 4, 28);
        dsp.drawString("G passive scan  D synthetic", 4, 42);
    }

    // Legend + counts
    y = dsp.height() - 42;
    dsp.setTextColor(kDim, kBg);
    dsp.drawString("W=filter A=adv N=none !=mal ?=unk", 2, y);
    char counts[64];
    snprintf(counts, sizeof(counts), "%s %u/%u adv:%u sim:%u",
             g_scan_wps_only ? "FILTER WPS" : "FILTER ALL",
             (unsigned)visible_count, (unsigned)g_catalog.size(),
             (unsigned)g_catalog.wps_advertised_count(),
             (unsigned)g_catalog.synthetic_count());
    dsp.drawString(counts, 2, y + 12);
    ui_footer();
}

void ui_detail() {
    dsp.fillScreen(kBg);
    ui_header("J/K net [ ] info");
    auto order = scan_order();
    if (g_cursor < 0 || g_cursor >= (int16_t)order.size()) {
        g_selected_bssid_valid = false;
        dsp.setTextColor(kDim, kBg);
        dsp.drawString("no record (G scan / D sim)", 4, 24);
        ui_footer();
        return;
    }
    const cr::RouterRecord& r = g_catalog.records()[order[g_cursor]];
    g_selected_bssid = r.bssid;
    g_selected_bssid_valid = true;
    dsp.setTextColor(kInk, kBg);
    dsp.setTextSize(2);
    const std::string title = std::string(r.synthetic ? "SIM " : "") + trim_ssid(r, r.synthetic ? 10 : 13);
    dsp.drawString(title.c_str(), 4, 20);
    dsp.setTextSize(1);

    char buf[64];
    dsp.setTextColor(kInk, kBg);
    dsp.drawString(cr::format_bssid(r.bssid).c_str(), 4, 42);
    dsp.setTextColor(kDim, kBg);
    if (g_detail_page == 0) {
        snprintf(buf, sizeof(buf), "auth: %s%s", cr::auth_kind_label(r.auth),
                 r.auth_from_beacon ? " (IE)" : " (scan)");
        dsp.drawString(fit_text(buf, 38).c_str(), 4, 55);
        snprintf(buf, sizeof(buf), "ch %u RSSI %d/%d seen %ux", r.channel,
                 (int)r.best_rssi, (int)r.last_rssi, r.seen_count);
        dsp.drawString(fit_text(buf, 38).c_str(), 4, 68);
        const char* wl = r.wps_advert == cr::WpsAdvert::Advertised ? "WPS: advertised" :
                         r.wps_advert == cr::WpsAdvert::NotAdvertised ? "WPS: not advertised" :
                         r.wps_advert == cr::WpsAdvert::Malformed ? "WPS: malformed IE" : "WPS: unknown";
        dsp.setTextColor(r.wps_advert == cr::WpsAdvert::Advertised ? kWarn : kDim, kBg);
        dsp.drawString(wl, 4, 81);
        if (r.wps.valid_advertisement()) {
            snprintf(buf, sizeof(buf), "state %s  locked %s",
                     r.wps.has_state ? (r.wps.state == 0x01 ? "unconfig" : "config") : "unknown",
                     r.wps.has_ap_setup_locked ? (r.wps.ap_setup_locked ? "yes" : "no") : "unknown");
            dsp.setTextColor(kDim, kBg);
            dsp.drawString(fit_text(buf, 38).c_str(), 4, 94);
            const std::string manufacturer = std::string("WPS manufacturer: ") +
                (r.wps.has_manufacturer ? cr::sanitize_text(r.wps.manufacturer, 18) : "unknown");
            dsp.drawString(fit_text(manufacturer, 38).c_str(), 4, 107);
        }
    } else {
        snprintf(buf, sizeof(buf), "beacons %u  WPS IE %u  RSN %s",
                 r.beacon_count, r.wps_ie_count, r.rsn_seen ? "yes" : "no");
        dsp.drawString(fit_text(buf, 38).c_str(), 4, 55);
        if (r.wps.valid_advertisement()) {
            char attrs[20];
            snprintf(attrs, sizeof(attrs), "attrs %u  model ", r.wps.attribute_count);
            const std::string model = std::string(attrs) +
                (r.wps.has_model_name ? cr::sanitize_text(r.wps.model_name, 24) : "unknown");
            dsp.drawString(fit_text(model, 38).c_str(), 4, 68);
        }
        snprintf(buf, sizeof(buf), "WPS confidence %s", cr::confidence_label(r.wps_confidence));
        dsp.drawString(fit_text(buf, 38).c_str(), 4, 81);
        snprintf(buf, sizeof(buf), "Identity confidence %s", cr::confidence_label(r.identity_confidence));
        dsp.drawString(fit_text(buf, 38).c_str(), 4, 94);
        dsp.drawString(fit_text(r.evidence_summary(), 38).c_str(), 4, 107);
    }
    ui_footer();
}

void ui_storage() {
    dsp.fillScreen(kBg);
    ui_header("storage");
    dsp.setTextColor(kInk, kBg);
    dsp.setTextSize(1);
    bool sd = g_store.mounted();
    dsp.setTextColor(sd ? kInk : kWarn, kBg);
    dsp.drawString(sd ? "SD: mounted (SPI)" : "SD: missing / mount failed", 4, 20);
    dsp.setTextColor(kDim, kBg);
    size_t hist = g_catalog_store ? g_catalog_store->history_count() : 0;
    char buf[48];
    snprintf(buf, sizeof(buf), "root /cardreaver  history %u", (unsigned)hist);
    dsp.drawString(buf, 4, 34);
    if (sd && g_catalog_store) {
        std::string cat;
        if (!g_store.exists(g_catalog_store->catalog_path())) cat = "catalog missing";
        else if (g_catalog_status == "catalog corrupt / unreadable") cat = g_catalog_status;
        else if (g_catalog_status == "catalog empty") cat = g_catalog_status;
        else if (g_catalog_status == "catalog loaded") cat = "catalog loaded";
        else if (g_catalog_status == "catalog cleared in memory") cat = "catalog cleared in memory";
        else cat = "catalog present; press L to load";
        dsp.drawString(fit_text(cat, 38).c_str(), 4, 44);
    }
    dsp.drawString("E save scan C save catalog L load", 4, 56);
    dsp.drawString("H browse passive scan history", 4, 68);
    dsp.drawString("D sim seed X clear G scan", 4, 80);
    dsp.drawString("U audit  I intel  P settings", 4, 92);
    dsp.setTextColor(kWarn, kBg);
    if (g_sim_mode) dsp.drawString("SIM MODE: synthetic scan data", 4, 104);
    ui_footer();
}

void ui_history() {
    dsp.fillScreen(kBg);
    ui_header("history J/K [ ]");
    dsp.setTextSize(1);
    dsp.setTextColor(kDim, kBg);
    if (!g_store.mounted()) {
        dsp.setTextColor(kWarn, kBg);
        dsp.drawString("SD missing / cannot browse", 4, 24);
        dsp.drawString("Insert card; press R to reload", 4, 38);
        ui_footer();
        return;
    }
    if (g_history_files.empty()) {
        dsp.drawString(g_history_all_files.empty() ? "No scan history saved" : "No records match this filter", 4, 24);
        const char* filter = g_history_filter == 1 ? "PASSIVE" : g_history_filter == 2 ? "SIM" : "ALL";
        dsp.drawString((std::string("Filter: ") + filter + " (F changes)").c_str(), 4, 38);
        dsp.drawString("E saves current session; R reload", 4, 52);
        ui_footer();
        return;
    }
    char line[48];
    snprintf(line, sizeof(line), "%d/%u  %s", (int)g_history_cursor + 1,
             (unsigned)g_history_files.size(),
             g_history_files[g_history_cursor].c_str());
    dsp.setTextColor(kInk, kBg);
    dsp.drawString(fit_text(line, 38).c_str(), 4, 20);
    dsp.setTextColor(kDim, kBg);
    const char* filter = g_history_filter == 1 ? "PASSIVE" :
                         g_history_filter == 2 ? "SIM DATA" : "ALL";
    dsp.drawString((std::string("Filter: ") + filter).c_str(), 4, 32);
    if (g_history_corrupt) {
        dsp.setTextColor(kWarn, kBg);
        dsp.drawString(g_history_text.empty() ? "Record empty / corrupt" : "Record corrupt / unreadable", 4, 48);
        dsp.drawString("J/K file Enter open F filter", 4, 62);
    } else if (g_history_text.empty()) {
        dsp.drawString("Enter opens selected scan record", 4, 48);
        dsp.drawString("J/K file Enter open F filter", 4, 62);
    } else {
        // Show a bounded text window; history files have a small workflow cap.
        size_t offset = g_history_scroll;
        int y = 48;
        for (int row = 0; row < 6 && offset < g_history_text.size(); ++row) {
            size_t end = g_history_text.find('\n', offset);
            if (end == std::string::npos) end = g_history_text.size();
            if (end - offset > 38) end = offset + 38;
            std::string visible = fit_text(g_history_text.substr(offset, end - offset), 38);
            dsp.setTextColor(kDim, kBg);
            dsp.drawString(visible.c_str(), 4, y);
            y += 12;
            offset = end;
            if (offset < g_history_text.size() && g_history_text[offset] == '\n') ++offset;
        }
    }
    dsp.setTextColor(kDim, kBg);
    ui_footer();
}

void ui_settings() {
    dsp.fillScreen(kBg);
    ui_header("settings");
    dsp.setTextSize(1);
    char line[48];
    const uint16_t values[] = {g_settings.scan_dwell_ms, g_settings.brightness_percent,
                               g_settings.history_limit};
    const char* labels[] = {"Scan dwell (ms)", "Brightness (%)", "History retention"};
    for (uint8_t i = 0; i < 3; ++i) {
        snprintf(line, sizeof(line), "%c %-18s %u", i == g_settings_cursor ? '>' : ' ',
                 labels[i], static_cast<unsigned>(values[i]));
        dsp.setTextColor(i == g_settings_cursor ? kInk : kDim,
                         i == g_settings_cursor ? kSel : kBg);
        if (i == g_settings_cursor) dsp.fillRect(0, 28 + i * 18, dsp.width(), 14, kSel);
        dsp.drawString(line, 4, 28 + i * 18);
    }
    dsp.setTextColor(kDim, kBg);
    dsp.drawString(fit_text(g_settings_status, 38).c_str(), 4, 88);
    dsp.drawString("J/K row  [ ] adjust  S save", 4, 104);
    dsp.drawString("R reset defaults  Q back", 4, 112);
    ui_footer();
}

void ui_audit() {
    dsp.fillScreen(kBg);
    ui_header("audit");
    dsp.setTextColor(kInk, kBg);
    dsp.setTextSize(1);
    dsp.drawString("AUDIT / OFFLINE", 4, 22);
    if (g_audit_confirm_pending) {
        dsp.setTextColor(kWarn, kBg);
        dsp.drawString("Selected exact target:", 4, 40);
        dsp.setTextColor(kInk, kBg);
        dsp.drawString(cr::format_bssid(g_audit_target).c_str(), 4, 54);
        dsp.drawString("Y start offline SIM audit", 4, 72);
        dsp.drawString("N cancel  T unsupported", 4, 84);
        dsp.setTextColor(kDim, kBg);
        dsp.drawString("No RF actions are supported.", 4, 102);
    } else if (g_pixie_recovery_confirm_pending) {
        dsp.setTextColor(kWarn, kBg); dsp.drawString("AUTHORIZED OFFLINE RECOVERY?", 4, 44);
        dsp.setTextColor(kDim, kBg); dsp.drawString("Y confirm  N/Q cancel", 4, 62);
        dsp.drawString("No RF; PIN stays local", 4, 80);
    } else if (g_pixie_recovery.status() == cr::PixieRecoveryStatus::Running) {
        dsp.setTextColor(kWarn, kBg); dsp.drawString("RECOVERY RUNNING (offline)", 4, 44);
        dsp.setTextColor(kDim, kBg); dsp.drawString("N cancel  Q return", 4, 62);
    } else if (g_pixie_recovery.status() == cr::PixieRecoveryStatus::Match) {
        dsp.setTextColor(kInk, kBg); dsp.drawString("RECOVERY MATCH (local only)", 4, 44);
        dsp.drawString((std::string("PIN: ") + g_pixie_recovery.pin()).c_str(), 4, 62);
        dsp.setTextColor(kDim, kBg); dsp.drawString("N/Q clear result", 4, 80);
    } else if (g_audit_simulation && g_audit.summary().status == cr::AuditStatus::Running) {
        const cr::AuditSummary& s = g_audit.summary();
        dsp.setTextColor(kWarn, kBg);
        dsp.drawString("SIMULATION RUNNING (offline)", 4, 42);
        dsp.setTextColor(kInk, kBg);
        dsp.drawString(cr::format_bssid(g_audit_target).c_str(), 4, 58);
        char progress[40];
        snprintf(progress, sizeof(progress), "step %u/3  findings %u",
                 s.attempts, s.findings);
        dsp.drawString(progress, 4, 74);
        dsp.setTextColor(kDim, kBg);
        dsp.drawString("N cancel  Q return", 4, 92);
        dsp.drawString("No RF actions; scripted result only", 4, 106);
    } else if (g_audit_simulation) {
        const cr::AuditSummary& s = g_audit.summary();
        dsp.setTextColor(kInk, kBg);
        dsp.drawString("SIMULATION RESULT (offline)", 4, 42);
        dsp.drawString(cr::format_bssid(g_audit_target).c_str(), 4, 58);
        char result[40];
        snprintf(result, sizeof(result), "%s  steps %u findings %u",
                 cr::audit_status_label(s.status), static_cast<unsigned>(s.attempts),
                 static_cast<unsigned>(s.findings));
        dsp.drawString(fit_text(result, 38).c_str(), 4, 74);
        dsp.setTextColor(kDim, kBg);
        dsp.drawString("E save report  Q return", 4, 92);
        dsp.drawString(fit_text(g_audit_save_status, 38).c_str(), 4, 106);
    } else {
        dsp.setTextColor(kDim, kBg);
        dsp.drawString("Live audit transport: unsupported", 4, 40);
        dsp.drawString("U select target  F offline fixture", 4, 56);
        dsp.drawString("L capture  B recover  J WSC", 4, 68);
        dsp.drawString((std::string("Capture: ") + g_pixie_capture_status).c_str(), 4, 80);
        if (g_fixture_checked && !g_audit_simulation) {
            dsp.setTextColor(kInk, kBg);
            dsp.drawString("Synthetic normal negative:", 4, 82);
            dsp.setTextColor(kDim, kBg);
            dsp.drawString(g_fixture_normal_negative ? "PASS (no zero-nonce match)" : "FAIL", 4, 94);
            dsp.setTextColor(kInk, kBg);
            dsp.setTextColor(kDim, kBg);
            dsp.drawString(g_fixture_zero_positive ? "Zero control: PASS" : "Zero control: FAIL", 4, 106);
        }
    }
    ui_footer();
}

void ui_intel() {
    dsp.fillScreen(kBg);
    char header[24];
    snprintf(header, sizeof(header), "intel %u/3 J/K [ ]", static_cast<unsigned>(g_intel_page + 1));
    ui_header(header);
    dsp.setTextColor(kInk, kBg);
    dsp.setTextSize(1);
    dsp.drawString(fit_text(g_intel_from_sd ? "Source: SD /cardreaver/intel.tsv" : "Source: bundled fallback", 38).c_str(), 4, 22);
    dsp.setTextColor(kDim, kBg);
    dsp.drawString(cr::sanitize_text(g_intel_status, 36).c_str(), 4, 34);
    if (g_intel_match.ambiguous) {
        dsp.setTextColor(kWarn, kBg);
        dsp.drawString("Ambiguous; no claim assigned", 4, 52);
        dsp.drawString("Identity cannot be resolved", 4, 66);
    } else if (g_intel_match.record) {
        const cr::IntelRecord& r = *g_intel_match.record;
        dsp.drawString(fit_text(r.manufacturer + " " + r.model, 36).c_str(), 4, 40);
        dsp.drawString((std::string("Confidence: ") +
            (g_intel_match.confidence == cr::IntelConfidence::High ? "high" :
             g_intel_match.confidence == cr::IntelConfidence::Medium ? "medium" : "low")).c_str(), 4, 54);
        dsp.setTextColor(kDim, kBg);
        if (g_intel_page == 0) {
            dsp.drawString("Published evidence:", 4, 70);
            dsp.drawString(fit_text(r.evidence, 38).c_str(), 4, 84);
            dsp.drawString(fit_text(r.vulnerability, 38).c_str(), 4, 98);
            dsp.drawString("Match does not prove this unit affected", 4, 112);
        } else if (g_intel_page == 1) {
            dsp.drawString("Reference:", 4, 70);
            const size_t max_offset = r.reference.size() > 76 ? r.reference.size() - 76 : 0;
            if (g_intel_scroll > max_offset) g_intel_scroll = static_cast<uint16_t>(max_offset);
            const size_t first = std::min<size_t>(g_intel_scroll, r.reference.size());
            const size_t second = std::min<size_t>(first + 38, r.reference.size());
            dsp.drawString(fit_text(r.reference.substr(first, 38)).c_str(), 4, 84);
            dsp.drawString(fit_text(r.reference.substr(second, 38)).c_str(), 4, 98);
            dsp.drawString("[ ] scroll reference", 4, 112);
        } else {
            dsp.drawString("Affected version scope:", 4, 70);
            dsp.drawString(fit_text(r.affected_versions, 38).c_str(), 4, 84);
            const cr::IntelFirmwareComparison fw = cr::RouterIntel::compare_firmware(r, "", false);
            const char* label = fw == cr::IntelFirmwareComparison::Unknown ? "UNKNOWN" :
                fw == cr::IntelFirmwareComparison::Unavailable ? "comparison unavailable" :
                fw == cr::IntelFirmwareComparison::ExactMatch ? "exact match" : "different";
            dsp.drawString((std::string("Observed firmware: ") + label).c_str(), 4, 98);
            dsp.drawString("Hardware unknown; advisory only", 4, 112);
        }
    } else {
        dsp.setTextColor(kDim, kBg);
        dsp.drawString("No cited evidence matched this network.", 4, 52);
        dsp.drawString("No match does not mean unaffected.", 4, 66);
        dsp.drawString("Coverage is limited; identity uncertain.", 4, 80);
    }
    dsp.setTextColor(kDim, kBg);
    ui_footer();
}

void ui_about() {
    dsp.fillScreen(kBg);
    ui_header("about");
    dsp.setTextColor(kDim, kBg);
    dsp.setTextSize(1);
    dsp.setTextColor(kInk, kBg);
    dsp.drawString("passive Wi-Fi observation", 4, 22);
    dsp.setTextColor(kDim, kBg);
    dsp.drawString("rx-only mgmt frames, no tx", 4, 36);
    dsp.drawString("no credentials, no PIN logic", 4, 48);
    dsp.drawString("schema cr::kSchemaReport", 4, 60);
    dsp.drawString("G scan  D sim  S storage", 4, 76);
    dsp.drawString("U audit  I intel  P settings", 4, 88);
    ui_footer();
}

void ui_draw() {
    switch (g_screen) {
        case Screen::Scan: ui_scan(); break;
        case Screen::Detail: ui_detail(); break;
        case Screen::Storage: ui_storage(); break;
        case Screen::About: ui_about(); break;
        case Screen::Audit: ui_audit(); break;
        case Screen::Intel: ui_intel(); break;
        case Screen::History: ui_history(); break;
        case Screen::Settings: ui_settings(); break;
    }
    // Single blit of the fully-drawn off-screen frame; the panel never sees
    // an intermediate (blank/partial) state.
    canvas.pushSprite(0, 0);
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

void handle_key(const Keyboard_Class::KeysState& st) {
    if (g_screen == Screen::Settings) {
        for (char key : st.word) {
            if (key == 'q' || key == 'Q' || key == 'x' || key == 'X') g_screen = Screen::Storage;
            else if (key == 'j' || key == 'J') g_settings_cursor = static_cast<uint8_t>((g_settings_cursor + 1) % 3);
            else if (key == 'k' || key == 'K') g_settings_cursor = static_cast<uint8_t>((g_settings_cursor + 2) % 3);
            else if (key == '[') adjust_setting(-1);
            else if (key == ']') adjust_setting(1);
            else if (key == 's' || key == 'S') save_settings();
            else if (key == 'r' || key == 'R') {
                g_settings = cr::Settings{};
                apply_settings();
                g_settings_status = "defaults; press S to save";
            }
        }
        if (st.del) g_screen = Screen::Storage;
        return;
    }
    if (g_screen == Screen::Audit) {
        for (char key : st.word) {
            const bool running = g_audit.summary().status == cr::AuditStatus::Running;
            if (running) {
                if (key == 'n' || key == 'N' || key == 'x' || key == 'X') {
                    g_audit.cancel();
                    g_last_action = "SIM audit cancelled";
                } else if (key == 'q' || key == 'Q') {
                    g_audit.cancel();
                    g_last_action = "SIM audit cancelled on exit";
                    g_screen = Screen::Scan;
                }
            } else if (g_audit_confirm_pending) {
                if (key == 'y' || key == 'Y') action_start_simulated_audit();
                else if (key == 'n' || key == 'N' || key == 'x' || key == 'X') {
                    g_audit_confirm_pending = false;
                    g_audit.cancel();
                    g_last_action = "audit cancelled";
                } else if (key == 't' || key == 'T') {
                    g_audit_confirm_pending = false;
                    g_audit_simulation = false;
                    g_last_action = "unsupported: no live transport";
                }
            } else if (g_pixie_recovery_confirm_pending) {
                if (key == 'y' || key == 'Y') action_start_pixie_recovery();
                else if (key == 'n' || key == 'N' || key == 'x' || key == 'X' || key == 'q' || key == 'Q') {
                    g_pixie_recovery_confirm_pending = false;
                    g_pixie_capture_status = "recovery cancelled";
                    g_last_action = "recovery cancelled";
                    if (key == 'q' || key == 'Q') g_screen = Screen::Scan;
                }
            } else if (g_pixie_recovery.status() == cr::PixieRecoveryStatus::Running ||
                       g_pixie_recovery.status() == cr::PixieRecoveryStatus::Match) {
                if (key == 'n' || key == 'N' || key == 'x' || key == 'X' || key == 'q' || key == 'Q') {
                    g_pixie_recovery.cancel();
                    g_pixie_capture_status = "recovery cancelled";
                    g_last_action = "recovery cancelled";
                    if (key == 'q' || key == 'Q') g_screen = Screen::Scan;
                }
            } else if (key == 'b' || key == 'B') action_begin_pixie_recovery();
            else if (key == 'j' || key == 'J') action_decode_wsc_file();
            else if (key == 'n' || key == 'N' || key == 'q' || key == 'Q') { g_pixie_recovery.cancel(); g_screen = Screen::Scan; }
            else if (key == 'u' || key == 'U') action_audit_selected();
            else if ((key == 'e' || key == 'E') && g_audit_simulation) save_audit_report();
            else if (key == 'f' || key == 'F') action_offline_fixture();
            else if (key == 'l' || key == 'L') action_load_pixie_capture();
            else if (key == 't' || key == 'T') {
                g_last_action = "unsupported: no live transport; no RF";
                g_audit_simulation = false;
            } else if (key == 'x' || key == 'X' || key == 'q' || key == 'Q') g_screen = Screen::Scan;
        }
        if (st.del) {
            if (g_pixie_recovery_confirm_pending || g_pixie_recovery.status() == cr::PixieRecoveryStatus::Running ||
                g_pixie_recovery.status() == cr::PixieRecoveryStatus::Match) {
                g_pixie_recovery_confirm_pending = false;
                g_pixie_recovery.cancel();
                g_pixie_capture_status = "recovery cancelled";
                g_last_action = "recovery cancelled";
            }
            if (g_audit_confirm_pending) {
                g_audit_confirm_pending = false;
                g_audit.cancel();
                g_last_action = "audit cancelled";
            } else if (g_audit.summary().status == cr::AuditStatus::Running) {
                g_audit.cancel();
                g_last_action = "SIM audit cancelled on exit";
            }
            g_screen = Screen::Scan;
        }
        return;
    }
    if (g_screen == Screen::Intel) {
        for (char key : st.word) {
            if (key == 'q' || key == 'Q' || key == 'x' || key == 'X') g_screen = Screen::Scan;
            else if (key == 'j' || key == 'J') { g_intel_page = static_cast<uint16_t>(std::min<int>(2, g_intel_page + 1)); g_intel_scroll = 0; }
            else if (key == 'k' || key == 'K') { if (g_intel_page) --g_intel_page; g_intel_scroll = 0; }
            else if (key == '[') g_intel_scroll = g_intel_scroll > 38 ? g_intel_scroll - 38 : 0;
            else if (key == ']') g_intel_scroll = static_cast<uint16_t>(std::min<size_t>(65535, g_intel_scroll + 38));
            else if (key == 'r' || key == 'R') { action_load_intel(); action_match_selected(); }
        }
        if (st.del) g_screen = Screen::Scan;
        return;
    }
    if (g_screen == Screen::History) {
        for (char key : st.word) {
            if (key == 'q' || key == 'Q' || key == 'x' || key == 'X') g_screen = Screen::Storage;
            else if (key == 'r' || key == 'R' || key == 'h' || key == 'H') action_refresh_history();
            else if (key == 'f' || key == 'F') {
                g_history_filter = static_cast<uint8_t>((g_history_filter + 1) % 3);
                action_refresh_history();
            } else if (key == 'j' || key == 'J') {
                if (g_history_files.empty()) action_refresh_history();
                else select_history(g_history_cursor + 1);
            } else if (key == 'k' || key == 'K') select_history(g_history_cursor - 1);
            else if (key == '[') g_history_scroll = g_history_scroll > 228 ? g_history_scroll - 228 : 0;
            else if (key == ']') {
                const size_t max_offset = g_history_text.size() > 228 ? g_history_text.size() - 228 : 0;
                g_history_scroll = static_cast<uint16_t>(std::min<size_t>(max_offset, g_history_scroll + 228));
            }
        }
        if (st.enter) action_open_history(g_history_cursor);
        if (st.del) g_screen = Screen::Storage;
        return;
    }
    if (!st.word.empty()) {
        for (char c : st.word) switch (c) {
            case 'g': case 'G':
                if (g_scan_running) scanner_stop();
                else {
                    if (g_sim_mode) { g_sim_mode = false; g_last_action = "sim off"; }
                    (void)scanner_start();
                }
                break;
            case 'd': case 'D':
                scanner_stop();
                g_sim_mode = true;
                sim_seed();
                break;
            case 'e': case 'E': action_export(); break;
            case 'c': case 'C': action_save_catalog(); break;
            case 'l': case 'L': action_load_catalog(); break;
            case 'x': case 'X': g_catalog.clear(); g_cursor = 0; g_selected_bssid_valid = false; g_catalog_status = "catalog cleared in memory"; g_last_action = "cleared"; break;
            case 's': case 'S': g_screen = Screen::Storage; break;
            case 'p': case 'P': g_screen = Screen::Settings; break;
            case 'h': case 'H': g_screen = Screen::History; action_refresh_history(); break;
            case 'a': case 'A': g_screen = Screen::About; break;
            case 'u': case 'U': action_audit_selected(); break;
            case 'i': case 'I': action_match_selected(); break;
            case 'f': case 'F': action_offline_fixture(); break;
            case 'w': case 'W':
                if (g_screen == Screen::Scan) {
                    g_scan_wps_only = !g_scan_wps_only;
                    g_cursor = 0;
                    g_selected_bssid_valid = false;
                    g_last_action = g_scan_wps_only ? "WPS advertisement filter" : "showing all records";
                }
                break;
            case 'q': case 'Q':
                g_screen = g_screen == Screen::Detail ? Screen::Scan :
                           g_screen == Screen::History ? Screen::Storage : Screen::Scan;
                break;
            default: break;
        }
    }
    // This keyboard library exposes typed characters rather than arrow-key
    // direction flags. J/K move through entries; bracket keys page through.
    bool up = false, down = false, left = false, right = false;
    for (char key : st.word) {
        if (key == 'k' || key == 'K') up = true;
        if (key == 'j' || key == 'J') down = true;
        if (key == '[') left = true;
        if (key == ']') right = true;
    }
    if (up || down || left || right) {
        auto order = scan_order();
        if (g_screen == Screen::Scan || g_screen == Screen::Detail) {
            int16_t max = (int16_t)order.size() - 1;
            if (max < 0) max = 0;
            if (up && g_cursor > 0) --g_cursor;
            if (down && g_cursor < max) ++g_cursor;
            if (g_screen == Screen::Detail) {
                if (left) g_detail_page = 0;
                if (right) g_detail_page = 1;
            } else {
                if (left) g_cursor = std::max<int16_t>(0, g_cursor - 8);
                if (right && g_cursor < max) g_cursor = std::min<int16_t>(max, g_cursor + 8);
            }
            if (g_cursor > max) g_cursor = max;
            if (g_cursor < 0) g_cursor = 0;
        }
    }
    if (st.enter) {
        if (g_screen == Screen::Scan) {
            // Do not open an empty Detail screen when the active filter has no rows.
            auto order = scan_order();
            if (!order.empty() && g_cursor >= 0 && g_cursor < static_cast<int16_t>(order.size())) {
                g_detail_page = 0;
                g_screen = Screen::Detail;
            } else {
                g_last_action = "no record selected";
            }
        }
        else if (g_screen == Screen::Detail) g_screen = Screen::Scan;
    }
    // Backspace is the keyboard's available delete key and returns to Scan.
    if (st.del) {
        g_screen = g_screen == Screen::History ? Screen::Storage : Screen::Scan;
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// Setup / loop
// ---------------------------------------------------------------------------

void setup() {
    Serial.begin(115200);
    Serial.println("[CardReaver] boot; passive receive only; SSIDs and credentials are never logged");
    auto cfg = m5::M5Unified::config_t();
    M5.begin(cfg);
    if (M5.getBoard() != m5::board_t::board_M5CardputerADV) {
        Serial.printf("[CardReaver] ADV board detection failed (board=%u); keyboard, SD and radio disabled\n",
                      static_cast<unsigned>(M5.getBoard()));
        M5.Display.drawString("Cardputer ADV required", 4, 24);
        return;
    }
    M5Cardputer.begin(cfg, true);  // M5.begin is already complete; this enables the ADV keyboard.
    g_board_ready = true;
    M5.Display.setRotation(0);
    M5.Display.setTextScroll(false);
    g_session_start = millis();
    g_frame_queue = xQueueCreate(kFrameQueueDepth, sizeof(QueuedWifiFrame));

    canvas.setColorDepth(M5.Display.getColorDepth());
    if (!canvas.createSprite(M5.Display.width(), M5.Display.height())) {
        Serial.println("[CardReaver] warning: off-screen canvas allocation failed; UI will flicker");
    }

    dsp.fillScreen(kBg);
    ui_header("boot");
    dsp.setTextColor(kDim, kBg);
    dsp.drawString("mounting SD...", 4, 24);
    if (ensure_storage()) {
        dsp.drawString("SD ok", 4, 38);
        load_settings();
    } else {
        g_settings = cr::Settings{};
        apply_settings();
        dsp.setTextColor(kWarn, kBg);
        dsp.drawString(g_last_action.c_str(), 4, 38);
        dsp.setTextColor(kDim, kBg);
        dsp.drawString("continue without SD", 4, 52);
    }
    dsp.drawString("G scan  D sim  S storage  A about", 4, 70);
    if (!g_frame_queue) {
        dsp.setTextColor(kWarn, kBg);
        dsp.drawString("scan queue unavailable", 4, 84);
    }
    canvas.pushSprite(0, 0);
    Serial.printf("[CardReaver] boot complete; frame_queue=%s stack_high_water=%u bytes\n",
                  g_frame_queue ? "ready" : "unavailable",
                  static_cast<unsigned>(uxTaskGetStackHighWaterMark(nullptr)));
}

void loop() {
    if (!g_board_ready) {
        delay(100);
        return;
    }
    control_serial_poll();
    M5Cardputer.update();
    auto& keys = M5Cardputer.Keyboard;
    if (keys.isChange()) {
        handle_key(keys.keysState());
        ui_draw();
    }
    ingest_queued_frames();
    scanner_tick();
    audit_tick();
    pixie_recovery_tick();

    static uint32_t last_draw = 0;
    uint32_t now = millis();
    if ((now - last_draw > 1000 && g_screen == Screen::Scan) ||
        (now - last_draw > 200 && g_screen == Screen::Audit &&
         g_audit.summary().status == cr::AuditStatus::Running)) {
        last_draw = now;
        ui_draw();
    }
    delay(10);
}
