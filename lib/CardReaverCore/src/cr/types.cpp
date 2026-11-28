#include "cr/types.h"

#include <cctype>
#include <cstdio>
#include <cstring>

namespace cr {
namespace {

struct NamedValue {
    const char* name;
    const char* label;
};

const NamedValue kAuthKinds[] = {
    {"unknown", "Unknown"},
    {"open", "Open"},
    {"wep", "WEP"},
    {"wpa-psk", "WPA-PSK"},
    {"wpa2-psk", "WPA2-PSK"},
    {"wpa2/wpa3-psk", "WPA2/WPA3 transition"},
    {"wpa3-sae", "WPA3-SAE"},
    {"owe", "OWE"},
    {"enterprise", "Enterprise (802.1X)"},
    {"wpa3-enterprise", "WPA3-Enterprise"},
    {"wapi", "WAPI"},
};

const NamedValue kWpsAdvert[] = {
    {"unknown", "UNKNOWN (no IE captured)"},
    {"not_advertised", "NOT ADVERTISED"},
    {"advertised", "ADVERTISED"},
    {"malformed", "MALFORMED IE"},
};

const NamedValue kConfidence[] = {
    {"none", "none"},
    {"low", "low"},
    {"medium", "medium"},
    {"high", "high"},
};

template <size_t N>
const char* lookup_name(const NamedValue (&table)[N], size_t index) {
    return index < N ? table[index].name : table[0].name;
}

template <size_t N>
const char* lookup_label(const NamedValue (&table)[N], size_t index) {
    return index < N ? table[index].label : table[0].label;
}

template <size_t N>
bool lookup_index(const NamedValue (&table)[N], const std::string& name, size_t& out) {
    for (size_t i = 0; i < N; ++i) {
        if (name == table[i].name) {
            out = i;
            return true;
        }
    }
    return false;
}

}  // namespace

bool Bssid::is_zero() const {
    for (uint8_t octet : octets) {
        if (octet != 0) {
            return false;
        }
    }
    return true;
}

bool Bssid::operator==(const Bssid& other) const {
    return std::memcmp(octets, other.octets, sizeof(octets)) == 0;
}

const char* auth_kind_name(AuthKind kind) {
    return lookup_name(kAuthKinds, static_cast<size_t>(kind));
}

const char* auth_kind_label(AuthKind kind) {
    return lookup_label(kAuthKinds, static_cast<size_t>(kind));
}

bool auth_kind_from_name(const std::string& name, AuthKind& out) {
    size_t index = 0;
    if (!lookup_index(kAuthKinds, name, index)) {
        return false;
    }
    out = static_cast<AuthKind>(index);
    return true;
}

const char* wps_advert_name(WpsAdvert value) {
    return lookup_name(kWpsAdvert, static_cast<size_t>(value));
}

const char* wps_advert_label(WpsAdvert value) {
    return lookup_label(kWpsAdvert, static_cast<size_t>(value));
}

bool wps_advert_from_name(const std::string& name, WpsAdvert& out) {
    size_t index = 0;
    if (!lookup_index(kWpsAdvert, name, index)) {
        return false;
    }
    out = static_cast<WpsAdvert>(index);
    return true;
}

const char* confidence_name(Confidence value) {
    return lookup_name(kConfidence, static_cast<size_t>(value));
}

const char* confidence_label(Confidence value) {
    return lookup_label(kConfidence, static_cast<size_t>(value));
}

bool confidence_from_name(const std::string& name, Confidence& out) {
    size_t index = 0;
    if (!lookup_index(kConfidence, name, index)) {
        return false;
    }
    out = static_cast<Confidence>(index);
    return true;
}

bool parse_bssid(const std::string& text, Bssid& out) {
    if (text.size() != 17) {
        return false;
    }
    Bssid parsed;
    for (size_t i = 0; i < 6; ++i) {
        const size_t offset = i * 3;
        if (i < 5 && text[offset + 2] != ':') {
            return false;
        }
        int value = 0;
        for (size_t nibble = 0; nibble < 2; ++nibble) {
            const char c = text[offset + nibble];
            int digit = -1;
            if (c >= '0' && c <= '9') {
                digit = c - '0';
            } else if (c >= 'a' && c <= 'f') {
                digit = c - 'a' + 10;
            } else if (c >= 'A' && c <= 'F') {
                digit = c - 'A' + 10;
            } else {
                return false;
            }
            value = (value << 4) | digit;
        }
        parsed.octets[i] = static_cast<uint8_t>(value);
    }
    out = parsed;
    return true;
}

std::string format_bssid(const Bssid& bssid) {
    char buffer[18];
    std::snprintf(buffer, sizeof(buffer), "%02X:%02X:%02X:%02X:%02X:%02X",
                  bssid.octets[0], bssid.octets[1], bssid.octets[2],
                  bssid.octets[3], bssid.octets[4], bssid.octets[5]);
    return std::string(buffer);
}

}  // namespace cr
