#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "cr/types.h"
#include "cr/wps.h"

namespace cr {

constexpr size_t kMaxBeaconIes = 48;
constexpr size_t kMaxFrameBytes = 1024;

struct BeaconInfo {
    bool valid = false;
    bool probe_response = false;
    bool truncated = false;
    bool ie_limit_hit = false;

    uint8_t bssid[6] = {0, 0, 0, 0, 0, 0};
    char ssid[33] = {0};
    uint8_t ssid_len = 0;
    bool ssid_present = false;
    bool hidden_ssid = false;
    bool ssid_overflow = false;

    uint16_t capability = 0;
    bool privacy = false;

    bool channel_known = false;
    uint8_t channel = 0;

    bool rsn_present = false;
    bool wpa_present = false;
    bool rsn_malformed = false;
    bool wpa_malformed = false;
    bool mfp_known = false;
    bool mfp_capable = false;
    bool mfp_required = false;

    AuthKind auth = AuthKind::Unknown;
    bool auth_from_ie = false;
    std::string security_detail;

    bool wps_present = false;
    uint8_t wps_ie_count = 0;
    WpsInfo wps;

    uint8_t ie_count = 0;
    uint8_t vendor_ie_count = 0;
    uint8_t ssid_ie_count = 0;
};

// Parse a complete 802.11 management frame (beacon subtype 8 or probe response
// subtype 5). The parser is bounded and tolerates truncation; it never reads
// beyond `len`. RSSI is not part of the frame and is supplied by the caller.
BeaconInfo parse_beacon_frame(const uint8_t* frame, size_t len);

// Exposed for host tests and for the beacon IE walker.
AuthKind auth_from_akm_suites(const uint32_t* akm_types, size_t count,
                              bool& enterprise_mixed);

}  // namespace cr
