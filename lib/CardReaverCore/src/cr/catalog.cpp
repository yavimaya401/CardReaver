#include "cr/catalog.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <limits>

#include "cr/util.h"
#include "cr/version.h"

namespace cr {
namespace {

constexpr size_t kMaxCatalogLine = 1024;

std::vector<std::string> split_tabs(const std::string& line) {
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
    return fields;
}

bool parse_hex_u16(const std::string& text, uint16_t& out) {
    if (text.empty()) {
        return false;
    }
    size_t index = 0;
    int base = 10;
    if (text.size() > 2 && text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) {
        index = 2;
        base = 16;
    }
    if (index >= text.size()) {
        return false;
    }
    uint32_t value = 0;
    for (; index < text.size(); ++index) {
        int digit = -1;
        const char c = text[index];
        if (c >= '0' && c <= '9') {
            digit = c - '0';
        } else if (base == 16 && c >= 'a' && c <= 'f') {
            digit = c - 'a' + 10;
        } else if (base == 16 && c >= 'A' && c <= 'F') {
            digit = c - 'A' + 10;
        } else {
            return false;
        }
        if (digit >= base) {
            return false;
        }
        value = value * static_cast<uint32_t>(base) + static_cast<uint32_t>(digit);
        if (value > 0xffffU) {
            return false;
        }
    }
    out = static_cast<uint16_t>(value);
    return true;
}

Confidence downgrade(Confidence value) {
    switch (value) {
        case Confidence::High:
            return Confidence::Medium;
        case Confidence::Medium:
            return Confidence::Low;
        default:
            return Confidence::Low;
    }
}

std::string evidence_flags(const RouterRecord& record) {
    std::string flags;
    if (record.scan_seen) {
        flags.push_back('s');
    }
    if (record.beacon_seen) {
        flags.push_back('b');
    }
    if (record.rsn_seen) {
        flags.push_back('r');
    }
    if (record.wps_advert == WpsAdvert::Advertised) {
        flags.push_back('w');
    }
    if (record.wps_advert == WpsAdvert::Malformed) {
        flags.push_back('m');
    }
    if (record.wps_conflict) {
        flags.push_back('x');
    }
    if (record.ssid_conflict) {
        flags.push_back('S');
    }
    if (record.hidden_ssid) {
        flags.push_back('h');
    }
    return flags.empty() ? "-" : flags;
}

}  // namespace

std::string RouterRecord::display_ssid() const {
    if (ssid.empty()) {
        return hidden_ssid ? "(hidden)" : "(unknown)";
    }
    return ssid;
}

std::string RouterRecord::evidence_summary() const {
    std::string out;
    auto add = [&out](const char* text) {
        if (!out.empty()) {
            out += ",";
        }
        out += text;
    };
    if (scan_seen) {
        add("scan");
    }
    if (beacon_seen) {
        add("beacon");
    }
    if (wps_advert == WpsAdvert::Advertised) {
        add("wps-ie");
    } else if (wps_advert == WpsAdvert::Malformed) {
        add("wps-malformed");
    } else if (wps_advert == WpsAdvert::NotAdvertised) {
        add("wps-absent");
    }
    if (rsn_seen) {
        add("rsn");
    }
    if (wps_conflict) {
        add("wps-conflict");
    }
    if (ssid_conflict) {
        add("ssid-conflict");
    }
    return out.empty() ? "none" : out;
}

void RouterRecord::recompute_confidence() {
    switch (wps_advert) {
        case WpsAdvert::Advertised:
            wps_confidence = wps_ie_count >= 2 ? Confidence::High : Confidence::Medium;
            if (wps_conflict || wps.malformed || wps.truncated) {
                wps_confidence = downgrade(wps_confidence);
            }
            break;
        case WpsAdvert::NotAdvertised:
            wps_confidence = beacon_count >= 2 ? Confidence::Medium : Confidence::Low;
            break;
        case WpsAdvert::Malformed:
            wps_confidence = Confidence::Low;
            break;
        case WpsAdvert::Unknown:
        default:
            wps_confidence = Confidence::None;
            break;
    }

    if (scan_seen && beacon_seen) {
        identity_confidence = ssid_conflict ? Confidence::Medium : Confidence::High;
    } else if (scan_seen || beacon_seen) {
        identity_confidence = Confidence::Low;
    } else {
        identity_confidence = Confidence::None;
    }
}

int Catalog::evict_slot() const {
    if (records_.size() < kCatalogCapacity) {
        return -1;
    }
    size_t best = 0;
    for (size_t i = 1; i < records_.size(); ++i) {
        if (records_[i].last_seen < records_[best].last_seen ||
            (records_[i].last_seen == records_[best].last_seen &&
             records_[i].seen_count < records_[best].seen_count)) {
            best = i;
        }
    }
    return static_cast<int>(best);
}

int Catalog::upsert(const Observation& observation) {
    if (observation.bssid.is_zero()) {
        return -1;
    }

    int index = -1;
    for (size_t i = 0; i < records_.size(); ++i) {
        if (records_[i].bssid == observation.bssid) {
            index = static_cast<int>(i);
            break;
        }
    }
    if (index < 0) {
        index = evict_slot();
        if (index < 0) {
            index = static_cast<int>(records_.size());
            records_.push_back(RouterRecord());
        }
        RouterRecord& fresh = records_[static_cast<size_t>(index)];
        fresh = RouterRecord();
        fresh.bssid = observation.bssid;
        fresh.synthetic = observation.synthetic;
    } else {
        RouterRecord& existing = records_[static_cast<size_t>(index)];
        if (!existing.synthetic && observation.synthetic) {
            // Keep real evidence authoritative when the UI refreshes its demo
            // fixture list with a colliding BSSID.
            return index;
        }
        if (existing.synthetic && !observation.synthetic) {
            // Replace demo content wholesale before merging real evidence.
            existing = RouterRecord();
            existing.bssid = observation.bssid;
        }
    }

    RouterRecord& record = records_[static_cast<size_t>(index)];
    record.synthetic = observation.synthetic;
    if (record.first_seen == 0) {
        record.first_seen = observation.at;
    }
    if (observation.at > record.last_seen) {
        record.last_seen = observation.at;
    }
    if (record.seen_count < std::numeric_limits<uint16_t>::max()) {
        ++record.seen_count;
    }

    if (observation.channel != 0) {
        record.channel = observation.channel;
    }
    if (observation.rssi > record.best_rssi) {
        record.best_rssi = observation.rssi;
    }
    record.last_rssi = observation.rssi;

    if (observation.ssid_present) {
        std::string candidate = observation.ssid.substr(0, 32);
        if (candidate.empty()) {
            if (record.ssid.empty()) {
                record.hidden_ssid = true;
                record.ssid_present = true;
            }
        } else if (record.ssid.empty() || record.hidden_ssid || !record.ssid_present) {
            record.ssid = candidate;
            record.ssid_present = true;
            record.hidden_ssid = false;
        } else if (record.ssid != candidate) {
            record.ssid_conflict = true;
        }
    }

    if (observation.auth_known && observation.auth != AuthKind::Unknown) {
        if (observation.beacon_seen) {
            // A beacon-derived IE classification is stronger than a later
            // sparse/privacy-only observation. Keep the former so repeated
            // captures cannot erase security metadata when an IE is omitted.
            if (observation.auth_from_ie || !record.auth_from_beacon) {
                record.auth = observation.auth;
                record.auth_from_beacon = observation.auth_from_ie;
            }
        } else if (!record.auth_from_beacon && record.auth == AuthKind::Unknown) {
            record.auth = observation.auth;
        }
    }

    if (observation.scan_seen) {
        record.scan_seen = true;
        if (record.scan_count < std::numeric_limits<uint16_t>::max()) {
            ++record.scan_count;
        }
    }

    if (observation.beacon_seen) {
        record.beacon_seen = true;
        if (record.beacon_count < std::numeric_limits<uint8_t>::max()) {
            ++record.beacon_count;
        }
        if (observation.rsn_seen) {
            record.rsn_seen = true;
        }

        if (observation.wps_ie_seen) {
            if (observation.wps.malformed) {
                if (record.wps_advert != WpsAdvert::Advertised) {
                    record.wps_advert = WpsAdvert::Malformed;
                    record.wps = observation.wps;
                }
            } else {
                if (record.wps_advert == WpsAdvert::NotAdvertised) {
                    record.wps_conflict = true;
                }
                record.wps_advert = WpsAdvert::Advertised;
                if (record.wps_ie_count < std::numeric_limits<uint8_t>::max()) {
                    ++record.wps_ie_count;
                }
                if (observation.wps.attribute_count >= record.wps.attribute_count) {
                    record.wps = observation.wps;
                }
            }
        } else if (record.wps_advert == WpsAdvert::Unknown) {
            record.wps_advert = WpsAdvert::NotAdvertised;
        } else if (record.wps_advert == WpsAdvert::Advertised) {
            record.wps_conflict = true;
        }
    }

    record.recompute_confidence();
    return index;
}

const RouterRecord* Catalog::find(const Bssid& bssid) const {
    for (const RouterRecord& record : records_) {
        if (record.bssid == bssid) {
            return &record;
        }
    }
    return nullptr;
}

RouterRecord* Catalog::find_mutable(const Bssid& bssid) {
    for (RouterRecord& record : records_) {
        if (record.bssid == bssid) {
            return &record;
        }
    }
    return nullptr;
}

bool Catalog::remove(const Bssid& bssid) {
    for (auto it = records_.begin(); it != records_.end(); ++it) {
        if (it->bssid == bssid) {
            records_.erase(it);
            return true;
        }
    }
    return false;
}

void Catalog::clear() {
    records_.clear();
}

size_t Catalog::wps_advertised_count() const {
    size_t count = 0;
    for (const RouterRecord& record : records_) {
        if (record.wps_advert == WpsAdvert::Advertised) {
            ++count;
        }
    }
    return count;
}

size_t Catalog::wps_unknown_count() const {
    size_t count = 0;
    for (const RouterRecord& record : records_) {
        if (record.wps_advert == WpsAdvert::Unknown) {
            ++count;
        }
    }
    return count;
}

size_t Catalog::synthetic_count() const {
    size_t count = 0;
    for (const RouterRecord& record : records_) {
        if (record.synthetic) {
            ++count;
        }
    }
    return count;
}

std::vector<size_t> Catalog::order_by_rssi() const {
    std::vector<size_t> order;
    order.reserve(records_.size());
    for (size_t i = 0; i < records_.size(); ++i) {
        order.push_back(i);
    }
    std::sort(order.begin(), order.end(), [this](size_t lhs, size_t rhs) {
        const RouterRecord& a = records_[lhs];
        const RouterRecord& b = records_[rhs];
        if (a.best_rssi != b.best_rssi) {
            return a.best_rssi > b.best_rssi;
        }
        return format_bssid(a.bssid) < format_bssid(b.bssid);
    });
    return order;
}

std::string Catalog::serialize_tsv() const {
    std::string out;
    out.reserve(256 + records_.size() * 180);
    out += kSchemaCatalog;
    out += "\t1\n";

    for (const RouterRecord& record : records_) {
        const WpsInfo& wps = record.wps;
        auto add = [&out](const std::string& value) {
            out += value;
            out += '\t';
        };

        add(format_bssid(record.bssid));
        add(escape_tsv_field(record.ssid));
        add(std::to_string(record.channel));
        add(std::to_string(static_cast<int>(record.best_rssi)));
        add(std::to_string(static_cast<int>(record.last_rssi)));
        add(auth_kind_name(record.auth));
        add(wps_advert_name(record.wps_advert));
        add(wps.has_version ? to_hex_u16(wps.version) : "-");
        add(wps.has_state ? std::to_string(wps.state) : "-");
        add(wps.has_ap_setup_locked ? std::to_string(wps.ap_setup_locked) : "-");
        add(wps.has_selected_registrar ? std::to_string(wps.selected_registrar) : "-");
        add(wps.has_device_password_id
                ? std::to_string(wps.device_password_id)
                : "-");
        add(wps.has_config_methods ? to_hex_u16(wps.config_methods) : "-");
        add(std::to_string(record.first_seen));
        add(std::to_string(record.last_seen));
        add(std::to_string(record.seen_count));
        add(confidence_name(record.wps_confidence));
        add(confidence_name(record.identity_confidence));
        add(record.synthetic ? "1" : "0");
        add(escape_tsv_field(wps.has_device_name ? std::string(wps.device_name)
                                                 : std::string()));
        add(evidence_flags(record));

        // Replace the final tab with a newline.
        out.back() = '\n';
    }
    return out;
}

Catalog::LoadReport Catalog::parse_tsv(const std::string& text, Catalog& catalog) {
    LoadReport report;
    const std::vector<std::string> lines = split_lines(text, kMaxCatalogLine);
    if (lines.empty()) {
        report.message = "empty catalog file";
        return report;
    }

    const std::string expected_header = std::string(kSchemaCatalog) + "\t1";
    bool header_seen = false;
    for (const std::string& line : lines) {
        if (!header_seen) {
            if (starts_with(line, "#")) {
                continue;
            }
            if (line != expected_header) {
                report.message = "unsupported catalog header";
                return report;
            }
            header_seen = true;
            continue;
        }
        if (line.empty() || starts_with(line, "#")) {
            continue;
        }

        const std::vector<std::string> fields = split_tabs(line);
        if (fields.size() != 21) {
            ++report.skipped;
            continue;
        }

        bool valid = true;
        RouterRecord record;
        valid = parse_bssid(fields[0], record.bssid) && !record.bssid.is_zero();
        if (valid) {
            if (!unescape_tsv_field(fields[1], record.ssid)) {
                valid = false;
            }
        }

        uint16_t channel = 0;
        if (valid) {
            valid = parse_u16(fields[2], channel) && channel <= 196;
            record.channel = static_cast<uint8_t>(channel);
        }
        if (valid) {
            valid = parse_i8(fields[3], record.best_rssi) &&
                    parse_i8(fields[4], record.last_rssi);
        }
        if (valid) {
            valid = auth_kind_from_name(fields[5], record.auth);
        }
        if (valid) {
            valid = wps_advert_from_name(fields[6], record.wps_advert);
        }

        WpsInfo& wps = record.wps;
        if (valid && fields[7] != "-") {
            uint16_t version = 0;
            valid = parse_hex_u16(fields[7], version) && version <= 0xff;
            if (valid) {
                wps.version = static_cast<uint8_t>(version);
                wps.has_version = true;
            }
        }
        auto parse_optional_u8 = [&valid](const std::string& field, bool& has,
                                          uint8_t& value) {
            if (field == "-") {
                has = false;
                return;
            }
            uint16_t parsed = 0;
            if (!parse_u16(field, parsed) || parsed > 0xff) {
                valid = false;
                return;
            }
            has = true;
            value = static_cast<uint8_t>(parsed);
        };
        if (valid) {
            parse_optional_u8(fields[8], wps.has_state, wps.state);
            parse_optional_u8(fields[9], wps.has_ap_setup_locked,
                              wps.ap_setup_locked);
            parse_optional_u8(fields[10], wps.has_selected_registrar,
                              wps.selected_registrar);
        }
        if (valid && fields[11] != "-") {
            valid = parse_u16(fields[11], wps.device_password_id);
            wps.has_device_password_id = valid;
        }
        if (valid && fields[12] != "-") {
            valid = parse_hex_u16(fields[12], wps.config_methods);
            wps.has_config_methods = valid;
        }
        if (valid) {
            valid = parse_u32(fields[13], record.first_seen) &&
                    parse_u32(fields[14], record.last_seen) &&
                    parse_u16(fields[15], record.seen_count);
        }
        if (valid) {
            valid = confidence_from_name(fields[16], record.wps_confidence) &&
                    confidence_from_name(fields[17], record.identity_confidence);
        }
        if (valid) {
            record.synthetic = fields[18] == "1";
            if (fields[18] != "0" && fields[18] != "1") {
                valid = false;
            }
        }
        if (valid) {
            std::string device_name;
            if (!unescape_tsv_field(fields[19], device_name)) {
                valid = false;
            } else if (!device_name.empty()) {
                wps.has_device_name = true;
                std::snprintf(wps.device_name, sizeof(wps.device_name), "%s",
                              device_name.substr(0, kMaxWpsStringLength).c_str());
            }
        }

        const std::string& flags = fields[20];
        if (valid) {
            record.scan_seen = flags.find('s') != std::string::npos;
            record.beacon_seen = flags.find('b') != std::string::npos;
            record.rsn_seen = flags.find('r') != std::string::npos;
            record.wps_conflict = flags.find('x') != std::string::npos;
            record.ssid_conflict = flags.find('S') != std::string::npos;
            record.hidden_ssid = flags.find('h') != std::string::npos;
            if (record.wps_advert == WpsAdvert::Advertised) {
                record.wps_ie_count =
                    record.wps_confidence == Confidence::High ? 2 : 1;
                record.beacon_seen = true;
            } else if (record.wps_advert == WpsAdvert::NotAdvertised) {
                record.beacon_count =
                    record.wps_confidence == Confidence::High ? 2 : 1;
            } else if (record.wps_advert == WpsAdvert::Malformed) {
                wps.present = true;
                wps.malformed = true;
                record.beacon_seen = true;
            }
            wps.present =
                wps.present || record.wps_advert == WpsAdvert::Advertised ||
                record.wps_advert == WpsAdvert::Malformed;
            record.ssid_present = !record.ssid.empty() || record.hidden_ssid;
        }

        if (!valid) {
            ++report.skipped;
            continue;
        }

        const RouterRecord* existing = catalog.find(record.bssid);
        if (existing != nullptr) {
            ++report.duplicates;
            *catalog.find_mutable(record.bssid) = record;
        } else if (catalog.size() >= kCatalogCapacity) {
            ++report.skipped;
            continue;
        } else {
            catalog.records().push_back(record);
        }
        ++report.loaded;
    }

    report.ok = header_seen;
    if (!header_seen) {
        report.message = "missing catalog header";
    }
    return report;
}

}  // namespace cr
