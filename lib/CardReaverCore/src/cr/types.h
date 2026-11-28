#pragma once

#include <cstdint>
#include <string>

namespace cr {

// Authentication/security label derived from captured RSN/WPA information
// elements, with a fallback to the ESP32 scan record. This is a description of
// what was advertised, not a statement that the security is strong.
enum class AuthKind : uint8_t {
    Unknown = 0,
    Open,
    Wep,
    WpaPsk,
    Wpa2Psk,
    Wpa2Wpa3Psk,
    Wpa3Sae,
    Owe,
    Enterprise,
    Wpa3Enterprise,
    Wapi,
};

const char* auth_kind_name(AuthKind kind);
bool auth_kind_from_name(const std::string& name, AuthKind& out);
const char* auth_kind_label(AuthKind kind);

// What was observed about the WPS information element. "Advertised" means a
// syntactically valid WPS IE appeared in a captured beacon or probe response.
// It does not mean WPS is enabled, usable, or vulnerable.
enum class WpsAdvert : uint8_t {
    Unknown = 0,        // no management frame carrying IEs was captured
    NotAdvertised,      // at least one captured frame had no WPS vendor IE
    Advertised,         // at least one captured frame had a valid WPS IE
    Malformed,          // a WPS vendor IE was present but could not be parsed
};

const char* wps_advert_name(WpsAdvert value);
const char* wps_advert_label(WpsAdvert value);
bool wps_advert_from_name(const std::string& name, WpsAdvert& out);

// Confidence in an observation (completeness/corroboration), never a
// vulnerability score.
enum class Confidence : uint8_t {
    None = 0,
    Low,
    Medium,
    High,
};

const char* confidence_name(Confidence value);
const char* confidence_label(Confidence value);
bool confidence_from_name(const std::string& name, Confidence& out);

struct Bssid {
    uint8_t octets[6] = {0, 0, 0, 0, 0, 0};

    bool is_zero() const;
    bool operator==(const Bssid& other) const;
    bool operator!=(const Bssid& other) const { return !(*this == other); }
};

bool parse_bssid(const std::string& text, Bssid& out);
std::string format_bssid(const Bssid& bssid);

}  // namespace cr
