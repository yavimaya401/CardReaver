#include "cr/beacon.h"

#include <cstdio>
#include <cstring>

#include "cr/util.h"

namespace cr {
namespace {

constexpr uint8_t kElementSsid = 0;
constexpr uint8_t kElementDsParameter = 3;
constexpr uint8_t kElementRsn = 48;
constexpr uint8_t kElementVendor = 221;

constexpr uint8_t kWpaVendorType = 1;
constexpr uint8_t kWpsVendorType = 4;
const uint8_t kVendorOui[3] = {0x00, 0x50, 0xf2};

struct Cursor {
    const uint8_t* data;
    size_t length;
    size_t offset;

    bool remaining(size_t bytes) const { return offset + bytes <= length; }

    bool read_u8(uint8_t& value) {
        if (!remaining(1)) {
            return false;
        }
        value = data[offset++];
        return true;
    }

    bool read_u16(uint16_t& value) {
        if (!remaining(2)) {
            return false;
        }
        value = static_cast<uint16_t>(data[offset] |
                                      (static_cast<uint16_t>(data[offset + 1]) << 8));
        offset += 2;
        return true;
    }

    bool read_suite(uint32_t& suite) {
        if (!remaining(4)) {
            return false;
        }
        suite = (static_cast<uint32_t>(data[offset]) << 24) |
                (static_cast<uint32_t>(data[offset + 1]) << 16) |
                (static_cast<uint32_t>(data[offset + 2]) << 8) |
                static_cast<uint32_t>(data[offset + 3]);
        offset += 4;
        return true;
    }

    void skip(size_t bytes) { offset += bytes; }
};

const char* cipher_label(uint32_t suite) {
    const uint8_t type = static_cast<uint8_t>(suite & 0xff);
    switch (type) {
        case 1:
            return "WEP-40";
        case 2:
            return "TKIP";
        case 4:
            return "CCMP";
        case 5:
            return "WEP-104";
        case 8:
            return "GCMP";
        case 9:
            return "GCMP-256";
        case 10:
            return "CCMP-256";
        default:
            return "unknown";
    }
}

const char* akm_label(uint32_t suite) {
    const uint8_t type = static_cast<uint8_t>(suite & 0xff);
    switch (type) {
        case 1:
            return "802.1X";
        case 2:
            return "PSK";
        case 3:
            return "FT-802.1X";
        case 4:
            return "FT-PSK";
        case 5:
            return "802.1X-SHA256";
        case 6:
            return "PSK-SHA256";
        case 8:
            return "SAE";
        case 9:
            return "FT-SAE";
        case 11:
            return "SuiteB-192";
        case 12:
            return "SuiteB-256";
        case 18:
            return "OWE";
        default:
            return "unknown";
    }
}

uint8_t suite_type(uint32_t suite) {
    return static_cast<uint8_t>(suite & 0xff);
}

void append_detail(std::string& detail, const char* text) {
    if (!detail.empty()) {
        detail += "; ";
    }
    detail += text;
}

// Parse a WPA/RSN cipher list and AKM list. Both formats share this shape after
// the version field. Returns false on truncation or an implausible count.
bool parse_suite_lists(Cursor& cursor, const char* prefix, uint16_t version,
                       uint32_t group_cipher, uint32_t* pairwise,
                       size_t& pairwise_count, uint32_t* akms, size_t& akm_count,
                       std::string& detail) {
    uint16_t count = 0;
    if (!cursor.read_u16(count)) {
        return false;
    }
    if (count > 16) {
        return false;
    }
    pairwise_count = count < 4 ? count : 4;
    for (uint16_t i = 0; i < count; ++i) {
        uint32_t suite = 0;
        if (!cursor.read_suite(suite)) {
            return false;
        }
        if (i < pairwise_count) {
            pairwise[i] = suite;
        }
    }

    if (!cursor.read_u16(count)) {
        return false;
    }
    if (count > 16) {
        return false;
    }
    akm_count = count < 8 ? count : 8;
    for (uint16_t i = 0; i < count; ++i) {
        uint32_t suite = 0;
        if (!cursor.read_suite(suite)) {
            return false;
        }
        if (i < akm_count) {
            akms[i] = suite;
        }
    }

    char buffer[64];
    std::snprintf(buffer, sizeof(buffer), "%s v%u; group %s", prefix,
                  static_cast<unsigned>(version), cipher_label(group_cipher));
    append_detail(detail, buffer);

    std::string pairwise_text = "pairwise ";
    for (size_t i = 0; i < pairwise_count; ++i) {
        if (i != 0) {
            pairwise_text += "/";
        }
        pairwise_text += cipher_label(pairwise[i]);
    }
    append_detail(detail, pairwise_text.c_str());

    std::string akm_text = "AKM ";
    for (size_t i = 0; i < akm_count; ++i) {
        if (i != 0) {
            akm_text += "/";
        }
        akm_text += akm_label(akms[i]);
    }
    append_detail(detail, akm_text.c_str());
    return true;
}

void parse_rsn(const uint8_t* data, size_t len, BeaconInfo& info) {
    info.rsn_present = true;
    info.security_detail.clear();

    Cursor cursor{data, len, 0};
    uint16_t version = 0;
    uint32_t group_cipher = 0;
    uint32_t pairwise[4] = {0, 0, 0, 0};
    uint32_t akms[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    size_t pairwise_count = 0;
    size_t akm_count = 0;

    if (!cursor.read_u16(version) || !cursor.read_suite(group_cipher) ||
        !parse_suite_lists(cursor, "RSN", version, group_cipher, pairwise,
                           pairwise_count, akms, akm_count,
                           info.security_detail)) {
        info.rsn_malformed = true;
        info.security_detail = "RSN malformed";
        return;
    }

    if (cursor.remaining(2)) {
        uint8_t cap0 = 0;
        uint8_t cap1 = 0;
        if (cursor.read_u8(cap0) && cursor.read_u8(cap1)) {
            const uint16_t capabilities =
                static_cast<uint16_t>((static_cast<uint16_t>(cap0) << 8) | cap1);
            info.mfp_known = true;
            info.mfp_capable = (capabilities & 0x0040) != 0;
            info.mfp_required = (capabilities & 0x0080) != 0;
            if (info.mfp_required) {
                append_detail(info.security_detail, "PMF required");
            } else if (info.mfp_capable) {
                append_detail(info.security_detail, "PMF capable");
            }
        }
    }

    bool enterprise_mixed = false;
    info.auth = auth_from_akm_suites(akms, akm_count, enterprise_mixed);
    info.auth_from_ie = info.auth != AuthKind::Unknown;
    if (enterprise_mixed) {
        append_detail(info.security_detail, "mixed enterprise/PSK AKM");
    }
}

void parse_wpa_vendor(const uint8_t* data, size_t len, BeaconInfo& info) {
    info.wpa_present = true;

    Cursor cursor{data, len, 0};
    uint16_t version = 0;
    uint32_t group_cipher = 0;
    uint32_t pairwise[4] = {0, 0, 0, 0};
    uint32_t akms[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    size_t pairwise_count = 0;
    size_t akm_count = 0;
    std::string detail;

    if (!cursor.read_u16(version) || !cursor.read_suite(group_cipher) ||
        !parse_suite_lists(cursor, "WPA", version, group_cipher, pairwise,
                           pairwise_count, akms, akm_count, detail)) {
        info.wpa_malformed = true;
        if (!info.rsn_present) {
            info.security_detail = "WPA malformed";
        }
        return;
    }

    if (!info.rsn_present) {
        info.security_detail = detail;
    }

    bool has_psk = false;
    bool has_eap = false;
    for (size_t i = 0; i < akm_count; ++i) {
        const uint8_t type = suite_type(akms[i]);
        if (type == 2 || type == 4 || type == 6) {
            has_psk = true;
        } else if (type == 1 || type == 3 || type == 5) {
            has_eap = true;
        }
    }
    if (!info.auth_from_ie) {
        if (has_psk && !has_eap) {
            info.auth = AuthKind::WpaPsk;
            info.auth_from_ie = true;
        } else if (has_eap && !has_psk) {
            info.auth = AuthKind::Enterprise;
            info.auth_from_ie = true;
        } else if (has_psk && has_eap) {
            info.auth = AuthKind::Enterprise;
            info.auth_from_ie = true;
        }
    }
}

void parse_ssid(const uint8_t* data, size_t len, BeaconInfo& info) {
    ++info.ssid_ie_count;
    if (info.ssid_present) {
        return;
    }
    info.ssid_present = true;
    size_t copy_len = len;
    if (copy_len > 32) {
        copy_len = 32;
        info.ssid_overflow = true;
        info.truncated = true;
    }
    if (copy_len > 0) {
        std::memcpy(info.ssid, data, copy_len);
    }
    info.ssid[copy_len] = '\0';
    info.ssid_len = static_cast<uint8_t>(copy_len);
    info.hidden_ssid = copy_len == 0;
}

void parse_vendor_ie(const uint8_t* data, size_t len, BeaconInfo& info) {
    ++info.vendor_ie_count;
    if (len < 4 || std::memcmp(data, kVendorOui, sizeof(kVendorOui)) != 0) {
        return;
    }
    const uint8_t vendor_type = data[3];
    if (vendor_type == kWpsVendorType) {
        info.wps_present = true;
        ++info.wps_ie_count;
        const WpsInfo candidate = parse_wps_payload(data + 4, len - 4);
        if (!info.wps.present ||
            (info.wps.malformed && !candidate.malformed) ||
            (!candidate.malformed &&
             candidate.attribute_count > info.wps.attribute_count)) {
            info.wps = candidate;
        }
        return;
    }
    if (vendor_type == kWpaVendorType) {
        parse_wpa_vendor(data + 4, len - 4, info);
    }
}

}  // namespace

AuthKind auth_from_akm_suites(const uint32_t* akm_types, size_t count,
                              bool& enterprise_mixed) {
    enterprise_mixed = false;
    if (akm_types == nullptr || count == 0) {
        return AuthKind::Unknown;
    }

    bool owe = false;
    bool sae = false;
    bool psk = false;
    bool eap = false;
    bool suite_b = false;

    for (size_t i = 0; i < count; ++i) {
        switch (suite_type(akm_types[i])) {
            case 18:
                owe = true;
                break;
            case 8:
            case 9:
                sae = true;
                break;
            case 2:
            case 4:
            case 6:
                psk = true;
                break;
            case 1:
            case 3:
            case 5:
                eap = true;
                break;
            case 11:
            case 12:
                suite_b = true;
                break;
            default:
                break;
        }
    }

    if (suite_b) {
        return AuthKind::Wpa3Enterprise;
    }
    if (owe && !sae && !psk && !eap) {
        return AuthKind::Owe;
    }
    if (sae && psk) {
        return AuthKind::Wpa2Wpa3Psk;
    }
    if (sae) {
        return AuthKind::Wpa3Sae;
    }
    if (psk && eap) {
        enterprise_mixed = true;
        return AuthKind::Enterprise;
    }
    if (psk) {
        return AuthKind::Wpa2Psk;
    }
    if (eap) {
        return AuthKind::Enterprise;
    }
    return AuthKind::Unknown;
}

BeaconInfo parse_beacon_frame(const uint8_t* frame, size_t len) {
    BeaconInfo info;
    if (frame == nullptr || len < 24) {
        return info;
    }

    if (len > kMaxFrameBytes) {
        len = kMaxFrameBytes;
        info.truncated = true;
    }

    const uint16_t frame_control =
        static_cast<uint16_t>(frame[0] | (static_cast<uint16_t>(frame[1]) << 8));
    const uint8_t type = static_cast<uint8_t>((frame_control >> 2) & 0x03);
    const uint8_t subtype = static_cast<uint8_t>((frame_control >> 4) & 0x0f);
    if (type != 0 || (subtype != 8 && subtype != 5)) {
        return info;
    }
    info.probe_response = subtype == 5;

    std::memcpy(info.bssid, frame + 16, 6);

    if (len < 36) {
        info.truncated = true;
        return info;
    }
    info.valid = true;
    info.capability =
        static_cast<uint16_t>(frame[34] | (static_cast<uint16_t>(frame[35]) << 8));
    info.privacy = (info.capability & 0x0010) != 0;

    size_t offset = 36;
    while (offset < len) {
        if (info.ie_count >= kMaxBeaconIes) {
            info.ie_limit_hit = true;
            info.truncated = true;
            return info;
        }
        if (len - offset < 2) {
            info.truncated = true;
            return info;
        }
        const uint8_t element_id = frame[offset];
        const uint8_t element_len = frame[offset + 1];
        offset += 2;
        if (element_len > len - offset) {
            info.truncated = true;
            return info;
        }
        const uint8_t* value = frame + offset;
        ++info.ie_count;

        switch (element_id) {
            case kElementSsid:
                parse_ssid(value, element_len, info);
                break;
            case kElementDsParameter:
                if (element_len == 1) {
                    info.channel_known = value[0] >= 1 && value[0] <= 196;
                    info.channel = value[0];
                }
                break;
            case kElementRsn:
                parse_rsn(value, element_len, info);
                break;
            case kElementVendor:
                parse_vendor_ie(value, element_len, info);
                break;
            default:
                break;
        }

        offset += element_len;
    }

    if (!info.rsn_present && !info.wpa_present) {
        info.auth = info.privacy ? AuthKind::Wep : AuthKind::Open;
        info.auth_from_ie = false;
        info.security_detail = info.privacy ? "privacy bit set, no RSN/WPA IE"
                                            : "no RSN/WPA IE, privacy bit clear";
    } else if (info.rsn_malformed && !info.wpa_present) {
        info.auth = AuthKind::Unknown;
        info.auth_from_ie = false;
    }

    return info;
}

}  // namespace cr
