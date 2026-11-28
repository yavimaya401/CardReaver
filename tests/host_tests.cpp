// Host-side tests for the portable CardReaverCore library.
//
// All frames and records below are synthetic fixtures built from public
// 802.11/WSC field layouts. No capture, credential, or hardware data is used.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "cr/beacon.h"
#include "cr/catalog.h"
#include "cr/report.h"
#include "cr/storage.h"
#include "cr/types.h"
#include "cr/util.h"
#include "cr/wps.h"

namespace {

int g_checks = 0;
int g_failures = 0;

void fail(int line, const char* text) {
    std::fprintf(stderr, "FAIL host_tests.cpp:%d: %s\n", line, text);
}

void check_u32(int line, const char* what, uint32_t got, uint32_t want) {
    ++g_checks;
    if (got != want) {
        ++g_failures;
        std::fprintf(stderr, "FAIL host_tests.cpp:%d: %s got %u want %u\n", line,
                     what, got, want);
    }
}

void check_str(int line, const char* what, const std::string& got,
               const std::string& want) {
    ++g_checks;
    if (got != want) {
        ++g_failures;
        std::fprintf(stderr, "FAIL host_tests.cpp:%d: %s got \"%s\" want \"%s\"\n",
                     line, what, got.c_str(), want.c_str());
    }
}

#define CHECK(cond)                                                     \
    do {                                                                \
        ++g_checks;                                                     \
        if (!(cond)) {                                                  \
            ++g_failures;                                               \
            fail(__LINE__, #cond);                                      \
        }                                                               \
    } while (0)

#define CHECK_U(got, want)                                              \
    check_u32(__LINE__, #got, static_cast<uint32_t>(got),               \
              static_cast<uint32_t>(want))

#define CHECK_STR(got, want) check_str(__LINE__, #got, (got), (want))

typedef std::vector<uint8_t> Bytes;

Bytes bytes(std::initializer_list<unsigned> values) {
    Bytes out;
    for (unsigned value : values) {
        out.push_back(static_cast<uint8_t>(value));
    }
    return out;
}

void append(Bytes& out, const Bytes& more) {
    out.insert(out.end(), more.begin(), more.end());
}

Bytes ascii(const std::string& text) {
    return Bytes(text.begin(), text.end());
}

Bytes wps_attr(uint16_t type, const Bytes& value) {
    Bytes out;
    out.push_back(static_cast<uint8_t>(type >> 8));
    out.push_back(static_cast<uint8_t>(type & 0xff));
    out.push_back(static_cast<uint8_t>(value.size() >> 8));
    out.push_back(static_cast<uint8_t>(value.size() & 0xff));
    append(out, value);
    return out;
}

// DD <len> 00:50:F2:04 <WSC attributes>
Bytes wps_ie(const Bytes& payload) {
    Bytes out;
    out.push_back(0xdd);
    out.push_back(static_cast<uint8_t>(4 + payload.size()));
    out.push_back(0x00);
    out.push_back(0x50);
    out.push_back(0xf2);
    out.push_back(0x04);
    append(out, payload);
    return out;
}

Bytes wps_payload_fixture() {
    Bytes payload;
    append(payload, wps_attr(0x104a, bytes({0x10})));                  // version
    append(payload, wps_attr(0x1044, bytes({0x02})));                  // state
    append(payload, wps_attr(0x1057, bytes({0x00})));                  // locked
    append(payload, wps_attr(0x1041, bytes({0x01})));                  // registrar
    append(payload, wps_attr(0x1012, bytes({0x00, 0x04})));            // DP id
    append(payload, wps_attr(0x1008, bytes({0x01, 0x88})));            // methods
    append(payload, wps_attr(0x103c, bytes({0x01})));                  // RF bands
    append(payload, wps_attr(0x103b, bytes({0x02})));                  // response
    Bytes uuid;
    for (unsigned i = 0; i < 16; ++i) {
        uuid.push_back(static_cast<uint8_t>(i));
    }
    append(payload, wps_attr(0x1047, uuid));                           // UUID-E
    append(payload, wps_attr(0x1054, bytes({0x00, 0x01, 0x00, 0x50,
                                            0xf2, 0x04, 0x00, 0x01})));
    append(payload, wps_attr(0x1011, ascii("CardReaver-Test-AP")));    // name
    append(payload, wps_attr(0x1021, ascii("Synthetic Labs")));        // maker
    append(payload, wps_attr(0x1023, ascii("Model-X")));               // model
    append(payload, wps_attr(0x1024, ascii("M-1")));                   // number
    append(payload, wps_attr(0x1042, ascii("SN0001")));                // serial
    append(payload, wps_attr(0x9999, bytes({0xaa, 0xbb, 0xcc})));      // unknown
    return payload;
}

// RSN IE with one CCMP pairwise suite and the requested AKM suite type.
Bytes rsn_ie(uint8_t akm_type, bool mfp_capable = false) {
    const uint8_t value[] = {
        0x01, 0x00,                    // version
        0x00, 0x0f, 0xac, 0x04,        // group CCMP
        0x01, 0x00, 0x00, 0x0f, 0xac, 0x04,  // pairwise count 1, CCMP
        0x01, 0x00, 0x00, 0x0f, 0xac, akm_type,
    };
    Bytes v(value, value + sizeof(value));
    if (mfp_capable) {
        v.push_back(0x00);
        v.push_back(0xc0);  // MFPC + MFPR
    }
    Bytes ie;
    ie.push_back(48);
    ie.push_back(static_cast<uint8_t>(v.size()));
    append(ie, v);
    return ie;
}

// Vendor WPA IE (00:50:F2:01) with TKIP/PSK.
Bytes wpa_ie() {
    Bytes value = bytes({0x00, 0x50, 0xf2, 0x01,  // OUI + type 1
                         0x01, 0x00,              // version 1
                         0x00, 0x50, 0xf2, 0x02,  // group TKIP
                         0x01, 0x00, 0x00, 0x50, 0xf2, 0x02,
                         0x01, 0x00, 0x00, 0x50, 0xf2, 0x02});
    Bytes ie;
    ie.push_back(221);
    ie.push_back(static_cast<uint8_t>(value.size()));
    append(ie, value);
    return ie;
}

struct FrameOptions {
    uint8_t subtype;
    uint16_t capability;
    bool include_ssid;
    Bytes ssid;
    int channel;
    std::vector<Bytes> ies;

    FrameOptions()
        : subtype(8),
          capability(0),
          include_ssid(true),
          ssid(ascii("TestNet")),
          channel(-1) {}
};

Bytes make_frame(const FrameOptions& options) {
    const Bytes bssid = bytes({0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01});
    Bytes frame(24, 0);
    frame[0] = options.subtype == 5 ? 0x50 : 0x80;
    frame[1] = 0x00;
    for (size_t i = 0; i < 6; ++i) {
        frame[16 + i] = bssid[i];
    }
    frame.resize(36, 0);
    frame[34] = static_cast<uint8_t>(options.capability & 0xff);
    frame[35] = static_cast<uint8_t>(options.capability >> 8);

    if (options.include_ssid) {
        frame.push_back(0);
        frame.push_back(static_cast<uint8_t>(options.ssid.size()));
        append(frame, options.ssid);
    }
    if (options.channel > 0) {
        frame.push_back(3);
        frame.push_back(1);
        frame.push_back(static_cast<uint8_t>(options.channel));
    }
    for (const Bytes& ie : options.ies) {
        append(frame, ie);
    }
    return frame;
}

cr::Bssid make_bssid(const char* text) {
    cr::Bssid bssid;
    if (!cr::parse_bssid(text, bssid)) {
        std::fprintf(stderr, "bad fixture BSSID: %s\n", text);
    }
    return bssid;
}

std::string bssid_text(unsigned index) {
    char buffer[18];
    std::snprintf(buffer, sizeof(buffer), "02:00:00:00:00:%02X", index & 0xff);
    return std::string(buffer);
}

cr::Observation make_obs(const char* mac, const std::string& ssid, int rssi,
                         uint8_t channel, uint32_t at) {
    cr::Observation observation;
    observation.bssid = make_bssid(mac);
    observation.ssid = ssid;
    observation.ssid_present = true;
    observation.rssi = static_cast<int8_t>(rssi);
    observation.channel = channel;
    observation.at = at;
    return observation;
}

cr::WpsInfo valid_wps_info() {
    const Bytes ie = wps_ie(wps_payload_fixture());
    return cr::parse_wps_ie(ie.data(), ie.size());
}

std::vector<std::string> split_text_lines(const std::string& text) {
    std::vector<std::string> lines;
    std::string current;
    for (char c : text) {
        if (c == '\n') {
            if (!current.empty()) {
                lines.push_back(current);
            }
            current.clear();
        } else {
            current.push_back(c);
        }
    }
    if (!current.empty()) {
        lines.push_back(current);
    }
    return lines;
}

std::string replace_field(const std::string& line, size_t index,
                          const std::string& value) {
    std::vector<std::string> fields;
    std::string current;
    for (char c : line) {
        if (c == '\t') {
            fields.push_back(current);
            current.clear();
        } else {
            current.push_back(c);
        }
    }
    fields.push_back(current);
    if (index < fields.size()) {
        fields[index] = value;
    }
    std::string out;
    for (size_t i = 0; i < fields.size(); ++i) {
        if (i != 0) {
            out.push_back('\t');
        }
        out += fields[i];
    }
    return out;
}

std::string drop_last_field(const std::string& line) {
    const size_t position = line.rfind('\t');
    return position == std::string::npos ? line : line.substr(0, position);
}

size_t field_count(const std::string& line) {
    size_t count = 1;
    for (char c : line) {
        if (c == '\t') {
            ++count;
        }
    }
    return count;
}

std::string format_octets(const uint8_t* octets) {
    cr::Bssid bssid;
    for (size_t i = 0; i < 6; ++i) {
        bssid.octets[i] = octets[i];
    }
    return cr::format_bssid(bssid);
}

void test_wps_valid() {
    const Bytes payload = wps_payload_fixture();
    const Bytes ie = wps_ie(payload);
    const cr::WpsInfo info = cr::parse_wps_ie(ie.data(), ie.size());

    CHECK(info.present);
    CHECK(!info.malformed);
    CHECK(!info.truncated);
    CHECK(info.valid_advertisement());
    CHECK_U(info.attribute_count, 16);
    CHECK_U(info.unknown_attribute_count, 1);
    CHECK_U(info.duplicate_attribute_count, 0);

    CHECK(info.has_version);
    CHECK_U(info.version, 0x10);
    CHECK(info.has_state);
    CHECK_U(info.state, 2);
    CHECK(info.has_ap_setup_locked);
    CHECK_U(info.ap_setup_locked, 0);
    CHECK(info.has_selected_registrar);
    CHECK_U(info.selected_registrar, 1);
    CHECK(info.has_device_password_id);
    CHECK_U(info.device_password_id, 4);
    CHECK(info.has_config_methods);
    CHECK_U(info.config_methods, 0x0188);
    CHECK(info.has_rf_bands);
    CHECK_U(info.rf_bands, 1);
    CHECK(info.has_response_type);
    CHECK_U(info.response_type, 2);
    CHECK(info.has_uuid_e);
    CHECK_U(info.uuid_e[0], 0);
    CHECK_U(info.uuid_e[15], 15);
    CHECK(info.has_primary_device_type);
    CHECK_U(info.primary_device_type[6], 0);
    CHECK(info.has_device_name);
    CHECK_STR(std::string(info.device_name), "CardReaver-Test-AP");
    CHECK(info.has_manufacturer);
    CHECK_STR(std::string(info.manufacturer), "Synthetic Labs");
    CHECK(info.has_model_name);
    CHECK_STR(std::string(info.model_name), "Model-X");
    CHECK(info.has_model_number);
    CHECK_STR(std::string(info.model_number), "M-1");
    CHECK(info.has_serial_number);
    CHECK_STR(std::string(info.serial_number), "SN0001");

    const cr::WpsInfo direct = cr::parse_wps_payload(payload.data(), payload.size());
    CHECK(direct.present);
    CHECK_U(direct.attribute_count, 16);

    Bytes with_duplicate = payload;
    append(with_duplicate, wps_attr(0x104a, bytes({0x10})));
    const cr::WpsInfo duplicate =
        cr::parse_wps_payload(with_duplicate.data(), with_duplicate.size());
    CHECK(duplicate.duplicate_attributes);
    CHECK_U(duplicate.duplicate_attribute_count, 1);
    CHECK_U(duplicate.attribute_count, 17);
    CHECK_U(duplicate.version, 0x10);

    CHECK_STR(cr::wps_version_label(0x10), "1.0");
    CHECK_STR(cr::wps_version_label(0x20), "2.0");
    CHECK_STR(cr::wps_version_label(0x99), "0x99");
    CHECK_STR(cr::wps_state_label(1), "not configured");
    CHECK_STR(cr::wps_state_label(2), "configured");
    CHECK_STR(cr::wps_state_label(9), "unknown");
    CHECK_STR(cr::wps_device_password_id_label(0), "Default (PIN)");
    CHECK_STR(cr::wps_device_password_id_label(4), "PushButton");
    CHECK_STR(cr::wps_device_password_id_label(0xffff), "unknown");
    CHECK_STR(cr::wps_response_type_label(2), "AP");
    CHECK_STR(cr::wps_response_type_label(3), "Registrar+AP");
    CHECK_STR(cr::wps_config_methods_labels(0), "none");
    CHECK_STR(cr::wps_config_methods_labels(0x0003), "USB-A|Ethernet");
    CHECK_STR(cr::wps_config_methods_labels(0x0188), "Display|UFD|PushButton");
    CHECK_STR(cr::wps_config_methods_labels(0x0280), "PhysicalPushButton");
    CHECK_STR(cr::wps_config_methods_labels(0x0200), "VirtualPushButton");
    CHECK_STR(cr::wps_rf_bands_labels(0x03), "2.4GHz|5GHz");
    CHECK_STR(cr::wps_rf_bands_labels(0x0c), "60GHz|other");
}

void test_wps_malformed() {
    cr::WpsInfo info;

    const Bytes other_vendor = bytes({0xdd, 0x04, 0x00, 0x50, 0xf2, 0x01});
    info = cr::parse_wps_ie(other_vendor.data(), other_vendor.size());
    CHECK(!info.present);
    CHECK(!info.malformed);

    const Bytes wrong_element = bytes({0x00, 0x04, 0x00, 0x50, 0xf2, 0x04});
    info = cr::parse_wps_ie(wrong_element.data(), wrong_element.size());
    CHECK(!info.present);

    const Bytes lone_dd = bytes({0xdd});
    info = cr::parse_wps_ie(lone_dd.data(), lone_dd.size());
    CHECK(info.present);
    CHECK(info.malformed);
    CHECK(info.truncated);
    CHECK(!info.valid_advertisement());

    const Bytes empty_payload = bytes({0xdd, 0x04, 0x00, 0x50, 0xf2, 0x04});
    info = cr::parse_wps_ie(empty_payload.data(), empty_payload.size());
    CHECK(info.present);
    CHECK(info.malformed);
    CHECK(!info.valid_advertisement());

    // Declared IE length exceeds the bytes present, but the WSC payload that
    // is present parses cleanly. The outer truncation must not be dropped.
    const Bytes short_ie = bytes({0xdd, 0x0c, 0x00, 0x50, 0xf2, 0x04,
                                  0x10, 0x4a, 0x00, 0x01, 0x10});
    info = cr::parse_wps_ie(short_ie.data(), short_ie.size());
    CHECK(info.present);
    CHECK(info.truncated);
    CHECK(info.malformed);
    CHECK(info.has_version);
    CHECK_U(info.attribute_count, 1);
    CHECK(!info.valid_advertisement());

    const Bytes short_attribute = bytes({0x10, 0x4a, 0x00, 0x02, 0x10});
    info = cr::parse_wps_payload(short_attribute.data(), short_attribute.size());
    CHECK(info.present);
    CHECK(info.malformed);
    CHECK(info.truncated);

    const Bytes trailing = bytes({0x10, 0x4a, 0x00, 0x01, 0x10, 0x10, 0x4a});
    info = cr::parse_wps_payload(trailing.data(), trailing.size());
    CHECK(info.malformed);
    CHECK(info.truncated);

    const Bytes wrong_fixed_length = bytes({0x10, 0x4a, 0x00, 0x02, 0x10, 0x00});
    info = cr::parse_wps_payload(wrong_fixed_length.data(),
                                 wrong_fixed_length.size());
    CHECK(info.malformed);
    CHECK(info.bad_attribute_length);

    info = cr::parse_wps_payload(nullptr, 0);
    CHECK(info.present);
    CHECK(info.malformed);

    Bytes many;
    for (int i = 0; i < 49; ++i) {
        append(many, wps_attr(0x9999, Bytes()));
    }
    info = cr::parse_wps_payload(many.data(), many.size());
    CHECK(info.attribute_limit_hit);
    CHECK(info.truncated);
    CHECK_U(info.attribute_count, 48);

    Bytes exactly_limit;
    for (int i = 0; i < 48; ++i) {
        append(exactly_limit, wps_attr(0x9999, Bytes()));
    }
    info = cr::parse_wps_payload(exactly_limit.data(), exactly_limit.size());
    CHECK(!info.attribute_limit_hit);
    CHECK_U(info.attribute_count, 48);

    Bytes long_name = wps_attr(0x1011, ascii(std::string(60, 'N')));
    info = cr::parse_wps_payload(long_name.data(), long_name.size());
    CHECK(info.has_device_name);
    CHECK(info.string_truncated);
    CHECK_U(std::strlen(info.device_name), cr::kMaxWpsStringLength);

    const Bytes oversized(600, 0);
    info = cr::parse_wps_payload(oversized.data(), oversized.size());
    CHECK(info.present);
    CHECK(info.truncated);
}

void test_beacon_valid() {
    FrameOptions options;
    options.capability = 0x0011;  // ESS + privacy
    options.channel = 6;
    options.ies.push_back(rsn_ie(2, true));
    options.ies.push_back(wps_ie(wps_payload_fixture()));
    const Bytes frame = make_frame(options);

    const cr::BeaconInfo info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.valid);
    CHECK(!info.probe_response);
    CHECK(!info.truncated);
    CHECK_STR(format_octets(info.bssid), "02:AA:BB:CC:DD:01");
    CHECK(info.ssid_present);
    CHECK(!info.hidden_ssid);
    CHECK_U(info.ssid_len, 7);
    CHECK_STR(std::string(info.ssid), "TestNet");
    CHECK(info.channel_known);
    CHECK_U(info.channel, 6);
    CHECK(info.privacy);
    CHECK_U(info.capability, 0x0011);
    CHECK(info.rsn_present);
    CHECK(!info.rsn_malformed);
    CHECK(info.mfp_known);
    CHECK(info.mfp_capable);
    CHECK(info.mfp_required);
    CHECK(info.auth == cr::AuthKind::Wpa2Psk);
    CHECK(info.auth_from_ie);
    CHECK(info.security_detail.find("RSN v1") != std::string::npos);
    CHECK(info.wps_present);
    CHECK_U(info.wps_ie_count, 1);
    CHECK(info.wps.valid_advertisement());
    CHECK_U(info.wps.attribute_count, 16);
    CHECK_U(info.ie_count, 4);
    CHECK_U(info.vendor_ie_count, 1);
    CHECK_U(info.ssid_ie_count, 1);

    FrameOptions probe = options;
    probe.subtype = 5;
    const Bytes probe_frame = make_frame(probe);
    const cr::BeaconInfo probe_info =
        cr::parse_beacon_frame(probe_frame.data(), probe_frame.size());
    CHECK(probe_info.valid);
    CHECK(probe_info.probe_response);

    FrameOptions open;
    const Bytes open_frame = make_frame(open);
    const cr::BeaconInfo open_info =
        cr::parse_beacon_frame(open_frame.data(), open_frame.size());
    CHECK(open_info.valid);
    CHECK(!open_info.privacy);
    CHECK(open_info.auth == cr::AuthKind::Open);
    CHECK_STR(open_info.security_detail, "no RSN/WPA IE, privacy bit clear");

    FrameOptions wep;
    wep.capability = 0x0010;
    const Bytes wep_frame = make_frame(wep);
    const cr::BeaconInfo wep_info =
        cr::parse_beacon_frame(wep_frame.data(), wep_frame.size());
    CHECK(wep_info.auth == cr::AuthKind::Wep);

    FrameOptions wpa;
    wpa.capability = 0x0011;
    wpa.ies.push_back(wpa_ie());
    const Bytes wpa_frame = make_frame(wpa);
    const cr::BeaconInfo wpa_info =
        cr::parse_beacon_frame(wpa_frame.data(), wpa_frame.size());
    CHECK(wpa_info.wpa_present);
    CHECK(!wpa_info.wpa_malformed);
    CHECK(wpa_info.auth == cr::AuthKind::WpaPsk);
    CHECK(wpa_info.security_detail.find("WPA v1") != std::string::npos);

    FrameOptions sae;
    sae.ies.push_back(rsn_ie(8));
    const Bytes sae_frame = make_frame(sae);
    const cr::BeaconInfo sae_info =
        cr::parse_beacon_frame(sae_frame.data(), sae_frame.size());
    CHECK(sae_info.auth == cr::AuthKind::Wpa3Sae);

    FrameOptions hidden;
    hidden.ssid.clear();
    const Bytes hidden_frame = make_frame(hidden);
    const cr::BeaconInfo hidden_info =
        cr::parse_beacon_frame(hidden_frame.data(), hidden_frame.size());
    CHECK(hidden_info.ssid_present);
    CHECK(hidden_info.hidden_ssid);
    CHECK_U(hidden_info.ssid_len, 0);

    cr::RouterRecord display;
    display.hidden_ssid = true;
    CHECK_STR(display.display_ssid(), "(hidden)");
    display.hidden_ssid = false;
    CHECK_STR(display.display_ssid(), "(unknown)");
    display.ssid = "Net";
    CHECK_STR(display.display_ssid(), "Net");
}

void test_beacon_malformed() {
    cr::BeaconInfo info = cr::parse_beacon_frame(nullptr, 0);
    CHECK(!info.valid);

    const Bytes short_frame(23, 0);
    info = cr::parse_beacon_frame(short_frame.data(), short_frame.size());
    CHECK(!info.valid);

    FrameOptions options;
    Bytes frame = make_frame(options);
    frame.resize(30);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(!info.valid);
    CHECK(info.truncated);

    frame = make_frame(options);
    frame[0] = 0x08;  // data frame, not management
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(!info.valid);

    options.ies.push_back(bytes({0x99, 0x05, 0x01}));
    frame = make_frame(options);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.valid);
    CHECK(info.truncated);
    CHECK_STR(std::string(info.ssid), "TestNet");

    FrameOptions dangling;
    dangling.ies.push_back(bytes({0x99}));
    frame = make_frame(dangling);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.valid);
    CHECK(info.truncated);

    FrameOptions many;
    many.include_ssid = false;
    for (int i = 0; i < 49; ++i) {
        many.ies.push_back(bytes({0x99, 0x00}));
    }
    frame = make_frame(many);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.ie_limit_hit);
    CHECK(info.truncated);
    CHECK_U(info.ie_count, cr::kMaxBeaconIes);

    FrameOptions overflow;
    overflow.ssid = ascii(std::string(33, 'S'));
    frame = make_frame(overflow);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.ssid_overflow);
    CHECK(info.truncated);
    CHECK_U(info.ssid_len, 32);
    CHECK_U(std::strlen(info.ssid), 32);

    FrameOptions bad_rsn;
    bad_rsn.capability = 0x0010;
    bad_rsn.ies.push_back(bytes({48, 0x02, 0x01, 0x00}));
    frame = make_frame(bad_rsn);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.rsn_present);
    CHECK(info.rsn_malformed);
    CHECK(info.auth == cr::AuthKind::Unknown);
    CHECK_STR(info.security_detail, "RSN malformed");

    FrameOptions bad_wps;
    bad_wps.ies.push_back(wps_ie(bytes({0x10, 0x4a, 0x00, 0x05, 0x10})));
    frame = make_frame(bad_wps);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.wps_present);
    CHECK(info.wps.malformed);
    CHECK(!info.wps.valid_advertisement());

    FrameOptions truncated_wps;
    Bytes wps = wps_ie(wps_payload_fixture());
    wps.resize(wps.size() - 3);
    truncated_wps.ies.push_back(wps);
    frame = make_frame(truncated_wps);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.truncated);
    CHECK(!info.wps_present);

    FrameOptions big;
    frame = make_frame(big);
    frame.resize(cr::kMaxFrameBytes + 76, 0);
    info = cr::parse_beacon_frame(frame.data(), frame.size());
    CHECK(info.truncated);
}

void test_akm_classification() {
    bool mixed = false;
    uint32_t suites[4] = {0x000fac02, 0, 0, 0};
    CHECK(cr::auth_from_akm_suites(suites, 1, mixed) == cr::AuthKind::Wpa2Psk);
    CHECK(!mixed);

    suites[0] = 0x000fac08;
    CHECK(cr::auth_from_akm_suites(suites, 1, mixed) == cr::AuthKind::Wpa3Sae);
    CHECK(!mixed);

    suites[0] = 0x000fac02;
    suites[1] = 0x000fac08;
    CHECK(cr::auth_from_akm_suites(suites, 2, mixed) ==
          cr::AuthKind::Wpa2Wpa3Psk);
    CHECK(!mixed);

    suites[0] = 0x000fac12;
    CHECK(cr::auth_from_akm_suites(suites, 1, mixed) == cr::AuthKind::Owe);

    suites[0] = 0x000fac01;
    CHECK(cr::auth_from_akm_suites(suites, 1, mixed) == cr::AuthKind::Enterprise);
    CHECK(!mixed);

    suites[0] = 0x000fac02;
    suites[1] = 0x000fac01;
    CHECK(cr::auth_from_akm_suites(suites, 2, mixed) == cr::AuthKind::Enterprise);
    CHECK(mixed);

    suites[0] = 0x000fac0b;
    CHECK(cr::auth_from_akm_suites(suites, 1, mixed) ==
          cr::AuthKind::Wpa3Enterprise);

    suites[0] = 0x000fac63;
    CHECK(cr::auth_from_akm_suites(suites, 1, mixed) == cr::AuthKind::Unknown);
    CHECK(cr::auth_from_akm_suites(nullptr, 0, mixed) == cr::AuthKind::Unknown);
}

void test_catalog_merge() {
    const cr::WpsInfo wps = valid_wps_info();
    cr::Catalog catalog;

    cr::Observation scan = make_obs("02:aa:bb:cc:dd:01", "Net", -70, 1, 100);
    scan.scan_seen = true;
    scan.auth = cr::AuthKind::Open;
    scan.auth_known = true;
    CHECK_U(catalog.upsert(scan), 0);
    CHECK_U(catalog.size(), 1);

    cr::Observation scan2 = make_obs("02:aa:bb:cc:dd:01", "Net", -40, 6, 200);
    scan2.scan_seen = true;
    CHECK_U(catalog.upsert(scan2), 0);

    cr::Observation beacon = make_obs("02:aa:bb:cc:dd:01", "Net", -45, 6, 300);
    beacon.beacon_seen = true;
    beacon.rsn_seen = true;
    beacon.wps_ie_seen = true;
    beacon.auth = cr::AuthKind::Wpa2Psk;
    beacon.auth_known = true;
    beacon.auth_from_ie = true;
    beacon.wps = wps;
    CHECK_U(catalog.upsert(beacon), 0);

    const cr::RouterRecord* record = catalog.find(make_bssid("02:aa:bb:cc:dd:01"));
    CHECK(record != nullptr);
    if (record == nullptr) {
        return;
    }
    CHECK_U(record->seen_count, 3);
    CHECK_U(record->scan_count, 2);
    CHECK_U(record->beacon_count, 1);
    CHECK_U(record->first_seen, 100);
    CHECK_U(record->last_seen, 300);
    CHECK(record->best_rssi == -40);
    CHECK(record->last_rssi == -45);
    CHECK_U(record->channel, 6);
    CHECK(record->auth == cr::AuthKind::Wpa2Psk);
    CHECK(record->auth_from_beacon);

    CHECK(record->wps_advert == cr::WpsAdvert::Advertised);
    CHECK_U(record->wps_ie_count, 1);
    CHECK(record->wps_confidence == cr::Confidence::Medium);
    CHECK(record->identity_confidence == cr::Confidence::High);
    CHECK(record->scan_seen);
    CHECK(record->beacon_seen);
    CHECK(record->rsn_seen);

    cr::Observation beacon2 = beacon;
    beacon2.at = 400;
    beacon2.rssi = -42;
    CHECK_U(catalog.upsert(beacon2), 0);
    CHECK_U(catalog.find(make_bssid("02:aa:bb:cc:dd:01"))->wps_ie_count, 2);
    CHECK(catalog.find(make_bssid("02:aa:bb:cc:dd:01"))->wps_confidence ==
          cr::Confidence::High);

    cr::Observation absent = make_obs("02:aa:bb:cc:dd:01", "Net", -46, 6, 500);
    absent.beacon_seen = true;
    CHECK_U(catalog.upsert(absent), 0);
    record = catalog.find(make_bssid("02:aa:bb:cc:dd:01"));
    CHECK(record->wps_conflict);
    CHECK(record->wps_confidence == cr::Confidence::Medium);
    CHECK_U(record->beacon_count, 3);

    cr::Observation renamed = make_obs("02:aa:bb:cc:dd:01", "Other", -47, 6, 600);
    renamed.beacon_seen = true;
    CHECK_U(catalog.upsert(renamed), 0);
    record = catalog.find(make_bssid("02:aa:bb:cc:dd:01"));
    CHECK(record->ssid_conflict);
    CHECK(record->identity_confidence == cr::Confidence::Medium);
    CHECK_STR(record->ssid, "Net");

    cr::Observation bad_wps = make_obs("02:aa:bb:cc:dd:02", "Bad", -60, 1, 100);
    bad_wps.beacon_seen = true;
    bad_wps.wps_ie_seen = true;
    bad_wps.wps.present = true;
    bad_wps.wps.malformed = true;
    bad_wps.wps.bad_attribute_length = true;
    CHECK_U(catalog.upsert(bad_wps), 1);
    record = catalog.find(make_bssid("02:aa:bb:cc:dd:02"));
    CHECK(record->wps_advert == cr::WpsAdvert::Malformed);
    CHECK(record->wps_confidence == cr::Confidence::Low);
    CHECK_STR(record->evidence_summary(), "beacon,wps-malformed");

    cr::Observation fixed = make_obs("02:aa:bb:cc:dd:02", "Bad", -59, 1, 200);
    fixed.beacon_seen = true;
    fixed.wps_ie_seen = true;
    fixed.wps = wps;
    CHECK_U(catalog.upsert(fixed), 1);
    record = catalog.find(make_bssid("02:aa:bb:cc:dd:02"));
    CHECK(record->wps_advert == cr::WpsAdvert::Advertised);
    CHECK(!record->wps.malformed);
    CHECK_U(record->wps_ie_count, 1);
    CHECK(record->wps_confidence == cr::Confidence::Medium);

    cr::Observation plain = make_obs("02:aa:bb:cc:dd:03", "Plain", -65, 11, 100);
    plain.beacon_seen = true;
    CHECK_U(catalog.upsert(plain), 2);
    record = catalog.find(make_bssid("02:aa:bb:cc:dd:03"));
    CHECK(record->wps_advert == cr::WpsAdvert::NotAdvertised);
    CHECK(record->wps_confidence == cr::Confidence::Low);
    CHECK_STR(record->evidence_summary(), "beacon,wps-absent");

    cr::Observation plain2 = plain;
    plain2.at = 200;
    CHECK_U(catalog.upsert(plain2), 2);
    CHECK(catalog.find(make_bssid("02:aa:bb:cc:dd:03"))->wps_confidence ==
          cr::Confidence::Medium);

    CHECK_U(catalog.size(), 3);
    CHECK_U(catalog.wps_advertised_count(), 2);
    CHECK_U(catalog.wps_unknown_count(), 0);

    cr::Observation zero;
    zero.ssid_present = true;
    CHECK(catalog.upsert(zero) == -1);
    CHECK_U(catalog.size(), 3);

    CHECK(catalog.remove(make_bssid("02:aa:bb:cc:dd:03")));
    CHECK(!catalog.remove(make_bssid("02:aa:bb:cc:dd:03")));
    CHECK_U(catalog.size(), 2);
    catalog.clear();
    CHECK(catalog.empty());

    cr::Catalog security_catalog;
    CHECK_U(security_catalog.upsert(beacon), 0);
    cr::Observation sparse_security = beacon;
    sparse_security.at = 350;
    sparse_security.auth = cr::AuthKind::Open;
    sparse_security.auth_from_ie = false;
    sparse_security.auth_known = true;
    sparse_security.rsn_seen = false;
    sparse_security.wps_ie_seen = false;
    CHECK_U(security_catalog.upsert(sparse_security), 0);
    record = security_catalog.find(make_bssid("02:aa:bb:cc:dd:01"));
    CHECK(record->auth == cr::AuthKind::Wpa2Psk);
    CHECK(record->auth_from_beacon);
}

void test_catalog_order_and_bounds() {
    cr::Catalog catalog;
    cr::Observation a = make_obs("02:00:00:00:00:0A", "A", -50, 1, 10);
    cr::Observation b = make_obs("02:00:00:00:00:0B", "B", -30, 1, 10);
    cr::Observation c = make_obs("02:00:00:00:00:0C", "C", -30, 1, 10);
    catalog.upsert(a);
    catalog.upsert(b);
    catalog.upsert(c);

    const std::vector<size_t> order = catalog.order_by_rssi();
    CHECK_U(order.size(), 3);
    if (order.size() == 3) {
        CHECK(catalog.records()[order[0]].bssid ==
              make_bssid("02:00:00:00:00:0B"));
        CHECK(catalog.records()[order[1]].bssid ==
              make_bssid("02:00:00:00:00:0C"));
        CHECK(catalog.records()[order[2]].bssid ==
              make_bssid("02:00:00:00:00:0A"));
    }

    cr::Catalog full;
    for (unsigned i = 1; i <= cr::kCatalogCapacity; ++i) {
        cr::Observation observation =
            make_obs(bssid_text(i).c_str(), "AP", -70, 1, i);
        observation.scan_seen = true;
        CHECK(full.upsert(observation) >= 0);
    }
    CHECK_U(full.size(), cr::kCatalogCapacity);

    cr::Observation extra =
        make_obs(bssid_text(0x61).c_str(), "AP", -20, 1, 1000);
    extra.scan_seen = true;
    CHECK(full.upsert(extra) >= 0);
    CHECK_U(full.size(), cr::kCatalogCapacity);
    CHECK(full.find(make_bssid(bssid_text(1).c_str())) == nullptr);
    CHECK(full.find(make_bssid(bssid_text(0x61).c_str())) != nullptr);

    cr::Observation update =
        make_obs(bssid_text(0x30).c_str(), "AP", -25, 1, 2000);
    update.scan_seen = true;
    CHECK(full.upsert(update) >= 0);
    CHECK_U(full.size(), cr::kCatalogCapacity);
}

void test_catalog_synthetic_provenance() {
    cr::Catalog catalog;
    cr::Observation demo = make_obs("02:aa:bb:cc:dd:70", "DEMO", -40, 6, 10);
    demo.synthetic = true;
    demo.beacon_seen = true;  // synthetic fixtures carry scan-like flags
    demo.wps_ie_seen = true;
    demo.wps = valid_wps_info();
    catalog.upsert(demo);
    demo.at = 11;
    demo.rssi = -50;
    catalog.upsert(demo);
    const cr::RouterRecord* record = catalog.find(demo.bssid);
    CHECK(record->synthetic);
    CHECK_U(record->seen_count, 2);
    CHECK(record->wps_advert == cr::WpsAdvert::Advertised);

    cr::Observation real = make_obs("02:aa:bb:cc:dd:70", "REAL", -35, 1, 20);
    real.scan_seen = true;
    catalog.upsert(real);
    record = catalog.find(real.bssid);
    CHECK(!record->synthetic);
    CHECK_STR(record->ssid, "REAL");
    CHECK(record->wps_advert == cr::WpsAdvert::Unknown);

    cr::Observation duplicate_demo = demo;
    duplicate_demo.ssid = "MUTATED DEMO";
    duplicate_demo.at = 99;
    catalog.upsert(duplicate_demo);
    record = catalog.find(real.bssid);
    CHECK(!record->synthetic);
    CHECK_STR(record->ssid, "REAL");
    CHECK_U(record->seen_count, 1);
}

void test_catalog_serialization() {
    const cr::WpsInfo wps = valid_wps_info();
    cr::Catalog source;
    cr::Observation observed =
        make_obs("02:aa:bb:cc:dd:01", "Round\tTrip\nSSID\\X", -44, 11, 111);
    observed.scan_seen = true;
    observed.beacon_seen = true;
    observed.rsn_seen = true;
    observed.wps_ie_seen = true;
    observed.auth = cr::AuthKind::Wpa2Psk;
    observed.auth_known = true;
    observed.auth_from_ie = true;
    observed.wps = wps;
    source.upsert(observed);

    cr::Observation scanned =
        make_obs("02:aa:bb:cc:dd:02", "Plain", -70, 1, 222);
    scanned.scan_seen = true;
    scanned.auth = cr::AuthKind::Open;
    scanned.auth_known = true;
    source.upsert(scanned);

    const std::string text = source.serialize_tsv();
    const std::vector<std::string> lines = split_text_lines(text);
    CHECK_U(lines.size(), 3);
    CHECK_STR(lines[0], "CARDREAVER-CATALOG\t1");
    CHECK_U(field_count(lines[1]), 21);

    cr::Catalog parsed;
    const cr::Catalog::LoadReport report = cr::Catalog::parse_tsv(text, parsed);
    CHECK(report.ok);
    CHECK_U(report.loaded, 2);
    CHECK_U(report.skipped, 0);
    CHECK_U(report.duplicates, 0);
    CHECK_U(parsed.size(), 2);

    const cr::RouterRecord* record =
        parsed.find(make_bssid("02:aa:bb:cc:dd:01"));
    CHECK(record != nullptr);
    if (record != nullptr) {
        CHECK_STR(record->ssid, "Round\tTrip\nSSID\\X");
        CHECK_U(record->channel, 11);
        CHECK(record->best_rssi == -44);
        CHECK(record->auth == cr::AuthKind::Wpa2Psk);
        CHECK(record->wps_advert == cr::WpsAdvert::Advertised);
        CHECK(record->wps.has_state);
        CHECK_U(record->wps.state, 2);
        CHECK(record->wps.has_device_name);
        CHECK_STR(std::string(record->wps.device_name), "CardReaver-Test-AP");
        CHECK_U(record->wps_ie_count, 1);
        CHECK(record->wps_confidence == cr::Confidence::Medium);
        CHECK(record->scan_seen);
        CHECK(record->beacon_seen);
        CHECK(record->rsn_seen);
    }

    const std::string duplicate_text =
        std::string("CARDREAVER-CATALOG\t1\n") + lines[1] + "\n" +
        replace_field(lines[1], 1, "Replaced") + "\n";
    cr::Catalog duplicate;
    const cr::Catalog::LoadReport duplicate_report =
        cr::Catalog::parse_tsv(duplicate_text, duplicate);
    CHECK(duplicate_report.ok);
    CHECK_U(duplicate_report.loaded, 2);
    CHECK_U(duplicate_report.duplicates, 1);
    CHECK_U(duplicate.size(), 1);
    CHECK_STR(duplicate.find(make_bssid("02:aa:bb:cc:dd:01"))->ssid, "Replaced");

    cr::Catalog empty;
    const cr::Catalog::LoadReport empty_report =
        cr::Catalog::parse_tsv("", empty);
    CHECK(!empty_report.ok);
    CHECK_STR(empty_report.message, "empty catalog file");

    cr::Catalog bad_header;
    const cr::Catalog::LoadReport bad_header_report =
        cr::Catalog::parse_tsv("BOGUS\nx\n", bad_header);
    CHECK(!bad_header_report.ok);
    CHECK_STR(bad_header_report.message, "unsupported catalog header");

    cr::Catalog comment_only;
    const cr::Catalog::LoadReport comment_report =
        cr::Catalog::parse_tsv("# only comments\n", comment_only);
    CHECK(!comment_report.ok);
    CHECK_STR(comment_report.message, "missing catalog header");

    const std::string good = lines[1];
    std::vector<std::string> bad_lines;
    bad_lines.push_back(replace_field(good, 0, "nope"));
    bad_lines.push_back(replace_field(good, 2, "999"));
    bad_lines.push_back(replace_field(good, 3, "abc"));
    bad_lines.push_back(replace_field(good, 5, "bogus"));
    bad_lines.push_back(replace_field(good, 6, "bogus"));
    bad_lines.push_back(replace_field(good, 16, "bogus"));
    bad_lines.push_back(replace_field(good, 18, "2"));
    bad_lines.push_back(drop_last_field(good));
    std::string bad_text = "CARDREAVER-CATALOG\t1\n";
    for (const std::string& line : bad_lines) {
        bad_text += line + "\n";
    }
    cr::Catalog bad;
    const cr::Catalog::LoadReport bad_report =
        cr::Catalog::parse_tsv(bad_text, bad);
    CHECK(bad_report.ok);
    CHECK_U(bad_report.loaded, 0);
    CHECK_U(bad_report.skipped, bad_lines.size());
    CHECK_U(bad.size(), 0);

    cr::Catalog capacity_source;
    for (unsigned i = 1; i <= cr::kCatalogCapacity; ++i) {
        cr::Observation observation =
            make_obs(bssid_text(i).c_str(), "AP", -70, 1, i);
        observation.scan_seen = true;
        capacity_source.upsert(observation);
    }
    std::string capacity_text = capacity_source.serialize_tsv();
    const std::vector<std::string> capacity_lines =
        split_text_lines(capacity_text);
    CHECK_U(capacity_lines.size(), cr::kCatalogCapacity + 1);
    for (unsigned i = 0; i < 4; ++i) {
        capacity_text += replace_field(capacity_lines.back(), 0,
                                       bssid_text(0x61 + i)) +
                          "\n";
    }
    cr::Catalog capacity;
    const cr::Catalog::LoadReport capacity_report =
        cr::Catalog::parse_tsv(capacity_text, capacity);
    CHECK(capacity_report.ok);
    CHECK_U(capacity_report.loaded, cr::kCatalogCapacity);
    CHECK_U(capacity_report.skipped, 4);
    CHECK_U(capacity.size(), cr::kCatalogCapacity);

    // A stored synthetic record is replaced by a real observation.
    cr::Catalog stored;
    CHECK(cr::Catalog::parse_tsv(text, stored).ok);
    cr::RouterRecord* demo = stored.find_mutable(make_bssid("02:aa:bb:cc:dd:01"));
    demo->synthetic = true;
    demo->ssid = "DEMO-SSID";
    demo->wps_advert = cr::WpsAdvert::Advertised;
    demo->wps.present = true;
    demo->wps.has_device_name = true;
    std::snprintf(demo->wps.device_name, sizeof(demo->wps.device_name), "%s",
                  "Demo device");
    cr::Observation real =
        make_obs("02:aa:bb:cc:dd:01", "Round\tTrip\nSSID\\X", -40, 11, 500);
    real.scan_seen = true;
    stored.upsert(real);
    const cr::RouterRecord* replaced = stored.find(make_bssid("02:aa:bb:cc:dd:01"));
    CHECK(!replaced->synthetic);
    CHECK_STR(replaced->ssid, "Round\tTrip\nSSID\\X");
    CHECK(replaced->wps_advert == cr::WpsAdvert::Unknown);
    CHECK(!replaced->wps.has_device_name);
}

class FakeStore : public cr::FileStore {
public:
    std::map<std::string, std::string> files;
    std::set<std::string> dirs;
    bool fail_make_dirs = false;
    bool fail_read = false;
    bool fail_write = false;
    bool fail_append = false;
    bool fail_list = false;
    bool fail_remove = false;
    int write_fail_at = -1;
    int write_calls = 0;
    std::string fail_message = "synthetic storage failure";

    bool read_file(const std::string& path, size_t max_bytes, std::string& out,
                   std::string& error) override {
        out.clear();
        if (fail_read) {
            error = fail_message;
            return false;
        }
        const std::map<std::string, std::string>::const_iterator it =
            files.find(path);
        if (it == files.end()) {
            error = "missing file";
            return false;
        }
        if (it->second.size() > max_bytes) {
            error = "file too large";
            return false;
        }
        out = it->second;
        return true;
    }

    bool write_file(const std::string& path, const std::string& data, bool,
                    std::string& error) override {
        const int call = write_calls++;
        if (fail_write || call == write_fail_at) {
            error = fail_message;
            return false;
        }
        files[path] = data;
        return true;
    }

    bool append_file(const std::string& path, const std::string& data,
                     std::string& error) override {
        if (fail_append) {
            error = fail_message;
            return false;
        }
        files[path] += data;
        return true;
    }

    bool exists(const std::string& path) override {
        return files.count(path) != 0 || dirs.count(path) != 0;
    }

    bool make_dirs(const std::string& path, std::string& error) override {
        if (fail_make_dirs) {
            error = fail_message;
            return false;
        }
        dirs.insert(path);
        return true;
    }

    std::vector<std::string> list_dir(const std::string& path, size_t max_entries,
                                      std::string& error) override {
        std::vector<std::string> entries;
        if (fail_list) {
            error = fail_message;
            return entries;
        }
        const std::string prefix = path + "/";
        for (std::map<std::string, std::string>::const_iterator it = files.begin();
             it != files.end(); ++it) {
            if (it->first.compare(0, prefix.size(), prefix) == 0) {
                entries.push_back(it->first);
                if (entries.size() >= max_entries) {
                    break;
                }
            }
        }
        return entries;
    }

    bool remove_file(const std::string& path, std::string& error) override {
        if (fail_remove) {
            error = fail_message;
            return false;
        }
        if (files.erase(path) == 0) {
            error = "missing file";
            return false;
        }
        return true;
    }
};

void test_storage() {
    FakeStore store;
    cr::CatalogStore catalog_store(store, "/cardreaver/");
    CHECK_STR(catalog_store.root(), "/cardreaver");
    CHECK_STR(catalog_store.catalog_path(), "/cardreaver/catalog.tsv");
    CHECK_STR(catalog_store.history_dir(), "/cardreaver/history");
    CHECK_STR(catalog_store.reports_dir(), "/cardreaver/reports");

    cr::StorageResult result = catalog_store.ensure_layout();
    CHECK(result.ok);
    CHECK_STR(result.message, "SD layout ready");
    CHECK(store.dirs.count("/cardreaver") != 0);
    CHECK(store.dirs.count("/cardreaver/history") != 0);
    CHECK(store.dirs.count("/cardreaver/reports") != 0);

    store.fail_make_dirs = true;
    result = catalog_store.ensure_layout();
    CHECK(!result.ok);
    CHECK_STR(result.message, "synthetic storage failure");
    store.fail_make_dirs = false;

    cr::Catalog catalog;
    cr::Observation observation =
        make_obs("02:aa:bb:cc:dd:01", "Net", -40, 6, 100);
    observation.beacon_seen = true;
    observation.wps_ie_seen = true;
    observation.auth = cr::AuthKind::Wpa2Psk;
    observation.auth_known = true;
    observation.wps = valid_wps_info();
    catalog.upsert(observation);

    result = catalog_store.save(catalog);
    CHECK(result.ok);
    CHECK_U(result.bytes, catalog.serialize_tsv().size());
    CHECK_STR(result.message, "catalog saved");
    CHECK(store.files.count("/cardreaver/catalog.tsv") != 0);

    store.fail_write = true;
    result = catalog_store.save(catalog);
    CHECK(!result.ok);
    CHECK_U(result.bytes, 0);
    CHECK_STR(result.message, "synthetic storage failure");
    store.fail_write = false;

    cr::Catalog loaded;
    result = catalog_store.load(loaded);
    CHECK(result.ok);
    CHECK_U(result.bytes, catalog.serialize_tsv().size());
    CHECK(result.message.find("loaded 1 record(s)") == 0);
    CHECK_U(loaded.size(), 1);

    store.fail_read = true;
    result = catalog_store.load(loaded);
    CHECK(!result.ok);
    CHECK_STR(result.message, "synthetic storage failure");
    store.fail_read = false;

    cr::Catalog missing_catalog;
    cr::CatalogStore missing_store(store, "/missing");
    result = missing_store.load(missing_catalog);
    CHECK(result.ok);
    CHECK_U(result.bytes, 0);
    CHECK_STR(result.message, "no catalog on SD");

    store.files["/cardreaver/catalog.tsv"] = "BOGUS\n";
    cr::Catalog broken;
    result = catalog_store.load(broken);
    CHECK(!result.ok);
    CHECK_STR(result.message, "unsupported catalog header");

    result = catalog_store.append_history("{\"id\":\"s1\"}\n", "s1");
    CHECK(result.ok);
    CHECK_STR(result.message, "history appended");
    CHECK_U(result.bytes, 12);
    CHECK_STR(store.files["/cardreaver/history/session-s1.jsonl"],
              "{\"id\":\"s1\"}\n");
    CHECK_U(result.bytes, 12);

    result = catalog_store.append_history("{\"id\":\"s1b\"}\n", "s1");
    CHECK(result.ok);
    CHECK_STR(store.files["/cardreaver/history/session-s1.jsonl"],
              "{\"id\":\"s1\"}\n{\"id\":\"s1b\"}\n");

    result = catalog_store.append_history("{\"id\":\"s2\"}", "s2");
    CHECK(!result.ok);
    CHECK_STR(result.message, "history line must end with newline");

    result = catalog_store.append_history(std::string(4097, 'x') + "\n", "s3");
    CHECK(!result.ok);
    CHECK_STR(result.message, "history line too large");

    result = catalog_store.append_history(std::string(4095, 'x') + "\n", "s3");
    CHECK(result.ok);

    store.fail_append = true;
    result = catalog_store.append_history("{\"id\":\"s4\"}\n", "s1");
    CHECK(!result.ok);
    CHECK_STR(result.message, "synthetic storage failure");
    store.fail_append = false;

    store.fail_list = true;
    result = catalog_store.append_history("{\"id\":\"s5\"}\n", "s5");
    CHECK(result.ok);
    CHECK(result.message.find("prune skipped") != std::string::npos);
    store.fail_list = false;

    cr::CatalogStore prune_store(store, "/prune");
    for (int i = 1; i <= 5; ++i) {
        char id[8];
        std::snprintf(id, sizeof(id), "s%d", i);
        result = prune_store.append_history(std::string("{\"id\":\"") + id +
                                                "\"}\n",
                                            id, 2);
        CHECK(result.ok);
    }
    CHECK_U(prune_store.history_count(), 2);
    const std::vector<std::string> history = prune_store.history_files();
    CHECK_U(history.size(), 2);
    if (history.size() == 2) {
        CHECK_STR(history[0], "/prune/history/session-s4.jsonl");
        CHECK_STR(history[1], "/prune/history/session-s5.jsonl");
    }

    cr::CatalogStore remove_store(store, "/remove");
    CHECK(remove_store.append_history("{\"id\":\"a\"}\n", "a", 1).ok);
    store.fail_remove = true;
    result = remove_store.append_history("{\"id\":\"b\"}\n", "b", 1);
    CHECK(result.ok);
    CHECK(result.message.find("prune incomplete") != std::string::npos);
    store.fail_remove = false;

    cr::CatalogStore report_store(store, "/reports-root");
    result = report_store.write_reports("sess/01", "{\"a\":1}\n", "text\n");
    CHECK(result.ok);
    CHECK_STR(result.message, "/reports-root/reports/report-sess01.json");
    CHECK_U(result.bytes, 13);
    CHECK(store.files.count("/reports-root/reports/report-sess01.txt") != 0);

    store.write_calls = 0;
    store.write_fail_at = 1;
    result = report_store.write_reports("sess02", "{\"b\":2}\n", "text\n");
    CHECK(!result.ok);
    CHECK_STR(result.message, "synthetic storage failure");
    CHECK_U(result.bytes, 8);
    store.write_fail_at = -1;

    store.fail_make_dirs = true;
    result = report_store.write_reports("sess03", "{}", "");
    CHECK(!result.ok);
    CHECK_STR(result.message, "synthetic storage failure");
    store.fail_make_dirs = false;

    cr::CatalogStore empty_root(store, "");
    CHECK_STR(empty_root.root(), "/cardreaver");
}

void test_reports() {
    cr::Catalog catalog;
    cr::Observation observation =
        make_obs("02:aa:bb:cc:dd:01", "Report\"Net", -41, 6, 1000);
    observation.beacon_seen = true;
    observation.rsn_seen = true;
    observation.wps_ie_seen = true;
    observation.auth = cr::AuthKind::Wpa2Psk;
    observation.auth_known = true;
    observation.auth_from_ie = true;
    observation.wps = valid_wps_info();
    catalog.upsert(observation);
    catalog.find_mutable(make_bssid("02:aa:bb:cc:dd:01"))->synthetic = true;

    cr::SessionSummary session;
    session.id = "sess/01 a";
    session.board = "test-board";
    session.started_at = 1000;
    session.ended_at = 1060;
    session.channels_scanned = 3;
    session.scan_aps = 1;
    session.beacons_captured = 1;
    session.probe_responses = 0;
    session.frames_dropped = 2;
    session.parse_errors = 0;
    session.sd_mounted = true;
    session.clock_valid = true;
    session.scan_completed = true;

    const std::string json = cr::build_report_json(catalog, session);
    CHECK_STR(cr::build_report_json(catalog, session), json);
    CHECK(json.find("\"schema\":\"cardreaver.report/1\"") != std::string::npos);
    CHECK(json.find("\"scope\":\"passive_receive_only\"") != std::string::npos);
    CHECK(json.find("\"wps_vulnerability\":\"not_assessed\"") !=
          std::string::npos);
    CHECK(json.find("\"wps_advertisement\":\"advertised\"") !=
          std::string::npos);
    CHECK(json.find("\"wps_advertised\":true") != std::string::npos);
    CHECK(json.find("\"auth\":\"wpa2-psk\"") != std::string::npos);
    CHECK(json.find("\"synthetic\":true") != std::string::npos);
    CHECK(json.find("\"wps_state\":\"configured\"") != std::string::npos);
    CHECK(json.find("\"device_password_id\":\"PushButton\"") !=
          std::string::npos);
    CHECK(json.find("\"board\":\"test-board\"") != std::string::npos);
    CHECK(json.find("Report\\\"Net") != std::string::npos);
    CHECK(json.find("\"records\":[") != std::string::npos);
    CHECK_U(json.find("\"bssid\":\"02:AA:BB:CC:DD:01\"") != std::string::npos, 1);

    const std::string text = cr::build_report_text(catalog, session);
    CHECK_STR(cr::build_report_text(catalog, session), text);
    CHECK(text.find("WPS vulnerability:\nNOT ASSESSED.") != std::string::npos);
    CHECK(text.find("SYNTHETIC") != std::string::npos);
    CHECK(text.find("ADVERTISED") != std::string::npos);
    CHECK(text.find("Config methods: Display|UFD|PushButton") !=
          std::string::npos);
    CHECK(text.find("WPS device name: CardReaver-Test-AP") !=
          std::string::npos);

    const std::string history = cr::build_history_json_line(catalog, session);
    CHECK(!history.empty());
    CHECK(history.back() == '\n');
    CHECK(history.find("\"schema\":\"cardreaver.history/1\"") !=
          std::string::npos);
    CHECK(history.find("\"records\":1") != std::string::npos);
    CHECK(history.find("\"wps_vulnerability\":\"not_assessed\"") !=
          std::string::npos);

    CHECK_STR(cr::report_filename_stem(session), "sess01a");
    cr::SessionSummary unsafe;
    unsafe.id = "***";
    CHECK_STR(cr::report_filename_stem(unsafe), "session");
    unsafe.id = std::string(60, 'x');
    CHECK_U(cr::report_filename_stem(unsafe).size(), 48);
}

void test_util() {
    cr::Bssid bssid;
    CHECK(cr::parse_bssid("02:aa:BB:00:11:ff", bssid));
    CHECK_STR(cr::format_bssid(bssid), "02:AA:BB:00:11:FF");
    CHECK(!cr::parse_bssid("02:aa:bb:00:11", bssid));
    CHECK(!cr::parse_bssid("02:aa:bb:00:11:gg", bssid));
    CHECK(!cr::parse_bssid("02-aa-bb-00-11-ff", bssid));
    CHECK(!bssid.is_zero());
    CHECK(cr::Bssid().is_zero());

    CHECK_STR(cr::sanitize_text("a\tb\x7f", 4), "a?b?");
    CHECK_STR(cr::sanitize_text("abcdef", 3), "abc");

    CHECK_STR(cr::escape_tsv_field("a\tb\nc\\d"), "a\\tb\\nc\\\\d");
    std::string decoded;
    CHECK(cr::unescape_tsv_field("a\\tb\\nc\\\\d", decoded));
    CHECK_STR(decoded, "a\tb\nc\\d");
    CHECK(!cr::unescape_tsv_field("bad\\q", decoded));
    CHECK(!cr::unescape_tsv_field("trailing\\", decoded));

    CHECK_STR(cr::escape_json_string("a\"b\\c\n"), "a\\\"b\\\\c\\n");
    CHECK_STR(cr::escape_json_string(std::string(1, '\x01')), "\\u0001");

    const std::vector<std::string> lines =
        cr::split_lines("one\r\ntwo\n\nthree", 16);
    CHECK_U(lines.size(), 3);
    if (lines.size() == 3) {
        CHECK_STR(lines[0], "one");
        CHECK_STR(lines[1], "two");
        CHECK_STR(lines[2], "three");
    }
    CHECK_U(cr::split_lines(std::string(20, 'x'), 4).size(), 0);

    CHECK_STR(cr::trim_ascii("  x \t"), "x");
    CHECK(cr::starts_with("prefix-body", "prefix"));
    CHECK(!cr::starts_with("pre", "prefix"));

    const uint8_t raw[2] = {0x0a, 0xff};
    CHECK_STR(cr::hex_encode(raw, 2, ':'), "0A:FF");
    CHECK_STR(cr::hex_encode(raw, 2), "0AFF");
    uint8_t out[2] = {0, 0};
    CHECK(cr::parse_hex_bytes("0aFf", out, 2));
    CHECK_U(out[0], 0x0a);
    CHECK_U(out[1], 0xff);
    CHECK(!cr::parse_hex_bytes("0a", out, 2));
    CHECK(!cr::parse_hex_bytes("zzzz", out, 2));
    CHECK_STR(cr::to_hex_u16(0x00af), "0x00AF");

    uint32_t u32 = 0;
    CHECK(cr::parse_u32("4294967295", u32));
    CHECK_U(u32, 4294967295U);
    CHECK(!cr::parse_u32("4294967296", u32));
    CHECK(!cr::parse_u32("-1", u32));
    uint16_t u16 = 0;
    CHECK(cr::parse_u16("65535", u16));
    CHECK_U(u16, 65535);
    CHECK(!cr::parse_u16("65536", u16));
    int8_t i8 = 0;
    CHECK(cr::parse_i8("-128", i8));
    CHECK(i8 == -128);
    CHECK(cr::parse_i8("127", i8));
    CHECK(i8 == 127);
    CHECK(!cr::parse_i8("128", i8));
    CHECK(!cr::parse_i8("-", i8));
}

}  // namespace

int main() {
    std::printf("CardReaverCore host tests (synthetic fixtures)\n");

    test_wps_valid();
    test_wps_malformed();
    test_beacon_valid();
    test_beacon_malformed();
    test_akm_classification();
    test_catalog_merge();
    test_catalog_order_and_bounds();
    test_catalog_synthetic_provenance();
    test_catalog_serialization();
    test_storage();
    test_reports();
    test_util();

    std::printf("checks: %d, failures: %d\n", g_checks, g_failures);
    if (g_failures == 0) {
        std::printf("RESULT: PASS\n");
        return 0;
    }
    std::printf("RESULT: FAIL\n");
    return 1;
}
