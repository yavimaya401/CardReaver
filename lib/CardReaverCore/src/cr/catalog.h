#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "cr/types.h"
#include "cr/wps.h"

namespace cr {

constexpr size_t kCatalogCapacity = 96;

// One observation from either the passive scan record or a captured beacon /
// probe response. Multiple observations are merged by BSSID.
struct Observation {
    Bssid bssid;
    std::string ssid;
    bool ssid_present = false;
    bool hidden_ssid = false;
    uint8_t channel = 0;
    int8_t rssi = -127;
    AuthKind auth = AuthKind::Unknown;
    bool auth_known = false;
    bool auth_from_ie = false;
    bool scan_seen = false;
    bool beacon_seen = false;
    bool wps_ie_seen = false;
    bool rsn_seen = false;
    bool synthetic = false;
    WpsInfo wps;
    uint32_t at = 0;
};

struct RouterRecord {
    Bssid bssid;
    std::string ssid;
    bool ssid_present = false;
    bool hidden_ssid = false;
    uint8_t channel = 0;
    int8_t best_rssi = -127;
    int8_t last_rssi = -127;
    AuthKind auth = AuthKind::Unknown;
    bool auth_from_beacon = false;

    WpsAdvert wps_advert = WpsAdvert::Unknown;
    WpsInfo wps;
    uint8_t wps_ie_count = 0;
    uint8_t beacon_count = 0;
    uint16_t scan_count = 0;

    bool scan_seen = false;
    bool beacon_seen = false;
    bool rsn_seen = false;
    bool wps_conflict = false;
    bool ssid_conflict = false;
    bool synthetic = false;

    uint32_t first_seen = 0;
    uint32_t last_seen = 0;
    uint16_t seen_count = 0;

    Confidence wps_confidence = Confidence::None;
    Confidence identity_confidence = Confidence::None;

    std::string display_ssid() const;
    std::string evidence_summary() const;
    void recompute_confidence();
};

class Catalog {
public:
    int upsert(const Observation& observation);
    const RouterRecord* find(const Bssid& bssid) const;
    RouterRecord* find_mutable(const Bssid& bssid);
    bool remove(const Bssid& bssid);
    void clear();

    std::vector<RouterRecord>& records() { return records_; }
    const std::vector<RouterRecord>& records() const { return records_; }
    size_t size() const { return records_.size(); }
    bool empty() const { return records_.empty(); }

    size_t wps_advertised_count() const;
    size_t wps_unknown_count() const;
    size_t synthetic_count() const;

    // Stable ordered view: strongest RSSI first, BSSID ascending on ties.
    std::vector<size_t> order_by_rssi() const;

    std::string serialize_tsv() const;

    struct LoadReport {
        bool ok = false;
        size_t loaded = 0;
        size_t skipped = 0;
        size_t duplicates = 0;
        std::string message;
    };

    static LoadReport parse_tsv(const std::string& text, Catalog& catalog);

private:
    std::vector<RouterRecord> records_;
    int evict_slot() const;
};

}  // namespace cr
