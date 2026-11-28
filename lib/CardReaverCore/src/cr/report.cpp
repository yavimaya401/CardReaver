#include "cr/report.h"

#include <cstdio>

#include "cr/util.h"
#include "cr/version.h"

namespace cr {
namespace {

void append_indent(std::string& out, int spaces) {
    out.append(static_cast<size_t>(spaces), ' ');
}

void append_json_string(std::string& out, const std::string& value) {
    out += '"';
    out += escape_json_string(value);
    out += '"';
}

void append_json_nullable_string(std::string& out, bool present,
                                 const std::string& value) {
    if (present) {
        append_json_string(out, value);
    } else {
        out += "null";
    }
}

struct WpsAdvertCounts {
    size_t advertised = 0;
    size_t not_advertised = 0;
    size_t malformed = 0;
    size_t unknown = 0;
};

WpsAdvertCounts observed_wps_advert_counts(const Catalog& catalog) {
    WpsAdvertCounts counts;
    for (const RouterRecord& record : catalog.records()) {
        if (record.synthetic) {
            continue;
        }
        switch (record.wps_advert) {
            case WpsAdvert::Advertised: ++counts.advertised; break;
            case WpsAdvert::NotAdvertised: ++counts.not_advertised; break;
            case WpsAdvert::Malformed: ++counts.malformed; break;
            case WpsAdvert::Unknown: ++counts.unknown; break;
        }
    }
    return counts;
}

void append_evidence_array(std::string& out, const RouterRecord& record) {
    out += '[';
    bool first = true;
    auto add = [&out, &first](const char* text) {
        if (!first) {
            out += ',';
        }
        first = false;
        append_json_string(out, text);
    };
    if (record.scan_seen) {
        add("scan");
    }
    if (record.beacon_seen) {
        add("beacon");
    }
    if (record.wps_advert == WpsAdvert::Advertised) {
        add("wps-ie");
    } else if (record.wps_advert == WpsAdvert::Malformed) {
        add("wps-malformed-ie");
    } else if (record.wps_advert == WpsAdvert::NotAdvertised) {
        add("wps-absent");
    }
    if (record.rsn_seen) {
        add("rsn");
    }
    if (record.wps_conflict) {
        add("wps-conflict");
    }
    if (record.ssid_conflict) {
        add("ssid-conflict");
    }
    if (record.synthetic) {
        add("synthetic");
    }
    out += ']';
}

void append_record_json(std::string& out, const RouterRecord& record,
                        bool last) {
    const WpsInfo& wps = record.wps;
    out += "    {\n";
    append_indent(out, 6);
    out += "\"bssid\":";
    append_json_string(out, format_bssid(record.bssid));
    out += ",\n";
    append_indent(out, 6);
    out += "\"ssid\":";
    append_json_string(out, record.ssid);
    out += ",\n";
    append_indent(out, 6);
    out += "\"hidden_ssid\":";
    out += record.hidden_ssid ? "true" : "false";
    out += ",\n";
    append_indent(out, 6);
    out += "\"ssid_conflict\":";
    out += record.ssid_conflict ? "true" : "false";
    out += ",\n";
    append_indent(out, 6);
    out += "\"channel\":";
    out += std::to_string(record.channel);
    out += ",\n";
    append_indent(out, 6);
    out += "\"rssi_best_dbm\":";
    out += std::to_string(static_cast<int>(record.best_rssi));
    out += ",\n";
    append_indent(out, 6);
    out += "\"rssi_last_dbm\":";
    out += std::to_string(static_cast<int>(record.last_rssi));
    out += ",\n";
    append_indent(out, 6);
    out += "\"auth\":";
    append_json_string(out, auth_kind_name(record.auth));
    out += ",\n";
    append_indent(out, 6);
    out += "\"auth_label\":";
    append_json_string(out, auth_kind_label(record.auth));
    out += ",\n";
    append_indent(out, 6);
    out += "\"auth_from_beacon_ie\":";
    out += record.auth_from_beacon ? "true" : "false";
    out += ",\n";
    append_indent(out, 6);
    out += "\"wps_advertisement\":";
    append_json_string(out, wps_advert_name(record.wps_advert));
    out += ",\n";
    append_indent(out, 6);
    out += "\"wps_advertised\":";
    out += record.wps_advert == WpsAdvert::Advertised ? "true" : "false";
    out += ",\n";
    append_indent(out, 6);
    out += "\"wps_fields_known\":";
    out += record.wps_advert == WpsAdvert::Advertised ? "true" : "false";
    out += ",\n";
    append_indent(out, 6);
    out += "\"wps_state\":";
    append_json_nullable_string(
        out, wps.has_state,
        wps_state_label(wps.state));
    out += ",\n";
    append_indent(out, 6);
    out += "\"ap_setup_locked\":";
    if (wps.has_ap_setup_locked) {
        out += wps.ap_setup_locked != 0 ? "true" : "false";
    } else {
        out += "null";
    }
    out += ",\n";
    append_indent(out, 6);
    out += "\"selected_registrar\":";
    if (wps.has_selected_registrar) {
        out += wps.selected_registrar != 0 ? "true" : "false";
    } else {
        out += "null";
    }
    out += ",\n";
    append_indent(out, 6);
    out += "\"device_password_id\":";
    append_json_nullable_string(
        out, wps.has_device_password_id,
        wps_device_password_id_label(wps.device_password_id));
    out += ",\n";
    append_indent(out, 6);
    out += "\"config_methods\":";
    append_json_nullable_string(
        out, wps.has_config_methods,
        wps.has_config_methods ? to_hex_u16(wps.config_methods) : std::string());
    out += ",\n";
    append_indent(out, 6);
    out += "\"config_methods_labels\":";
    append_json_nullable_string(
        out, wps.has_config_methods,
        wps.has_config_methods ? wps_config_methods_labels(wps.config_methods)
                               : std::string());
    out += ",\n";
    append_indent(out, 6);
    out += "\"wps_version\":";
    append_json_nullable_string(
        out, wps.has_version,
        wps.has_version ? wps_version_label(wps.version) : std::string());
    out += ",\n";
    append_indent(out, 6);
    out += "\"wps_ie_observations\":";
    out += std::to_string(record.wps_ie_count);
    out += ",\n";
    append_indent(out, 6);
    out += "\"confidence\":{\"wps_observation\":";
    append_json_string(out, confidence_name(record.wps_confidence));
    out += ",\"identity\":";
    append_json_string(out, confidence_name(record.identity_confidence));
    out += "},\n";
    append_indent(out, 6);
    out += "\"evidence\":";
    append_evidence_array(out, record);
    out += ",\n";
    append_indent(out, 6);
    out += "\"synthetic\":";
    out += record.synthetic ? "true" : "false";
    out += ",\n";
    append_indent(out, 6);
    out += "\"first_seen\":";
    out += std::to_string(record.first_seen);
    out += ",\n";
    append_indent(out, 6);
    out += "\"last_seen\":";
    out += std::to_string(record.last_seen);
    out += ",\n";
    append_indent(out, 6);
    out += "\"seen_count\":";
    out += std::to_string(record.seen_count);
    out += "\n";
    append_indent(out, 4);
    out += last ? "}\n" : "},\n";
}

std::string safe_token(const std::string& input) {
    std::string out;
    for (char c : input) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_') {
            out.push_back(c);
        }
    }
    if (out.empty()) {
        out = "session";
    }
    if (out.size() > 48) {
        out.resize(48);
    }
    return out;
}

}  // namespace

std::string build_report_json(const Catalog& catalog,
                              const SessionSummary& session) {
    const WpsAdvertCounts wps_counts = observed_wps_advert_counts(catalog);
    std::string out;
    out.reserve(1024 + catalog.size() * 900);
    out += "{\n  \"schema\":";
    append_json_string(out, kSchemaReport);
    out += ",\n  \"firmware\":";
    append_json_string(out, kVersion);
    out += ",\n  \"board\":";
    append_json_string(out, session.board);
    out += ",\n  \"scope\":\"passive_receive_only\",\n";
    out += "  \"wps_vulnerability\":\"not_assessed\",\n";
    out += "  \"generated_at\":";
    out += std::to_string(session.ended_at);
    out += ",\n  \"clock\":";
    append_json_string(out, session.clock_valid ? "epoch_seconds" : "boot_seconds");
    out += ",\n  \"session\":{\n    \"id\":";
    append_json_string(out, session.id);
    out += ",\n    \"scan_completed\":";
    out += session.scan_completed ? "true" : "false";
    out += ",\n    \"started_at\":";
    out += std::to_string(session.started_at);
    out += ",\n    \"ended_at\":";
    out += std::to_string(session.ended_at);
    out += ",\n    \"channels_scanned\":";
    out += std::to_string(session.channels_scanned);
    out += ",\n    \"scan_aps\":";
    out += std::to_string(session.scan_aps);
    out += ",\n    \"beacons_captured\":";
    out += std::to_string(session.beacons_captured);
    out += ",\n    \"probe_responses_captured\":";
    out += std::to_string(session.probe_responses);
    out += ",\n    \"frames_dropped\":";
    out += std::to_string(session.frames_dropped);
    out += ",\n    \"parse_errors\":";
    out += std::to_string(session.parse_errors);
    out += ",\n    \"sd_mounted\":";
    out += session.sd_mounted ? "true" : "false";
    out += "\n  },\n  \"notes\":[\n";
    out += "    \"Passive observations only. The device did not associate, authenticate, transmit probe requests, capture credentials, or attempt WPS PINs.\",\n";
    out += "    \"WPS status means only whether a WPS information element was advertised in captured management frames. It is not a statement that WPS is enabled or vulnerable.\",\n";
    out += "    \"Confidence describes observation completeness/corroboration, not exploitability. No vulnerability assessment was performed.\"\n";
    out += "  ],\n  \"summary\":{\n    \"records\":";
    out += std::to_string(catalog.size());
    out += ",\n    \"wps_advertised\":";
    out += std::to_string(catalog.wps_advertised_count());
    out += ",\n    \"wps_unknown\":";
    out += std::to_string(catalog.wps_unknown_count());
    out += ",\n    \"wps_advertisement_breakdown\":{\"advertised\":";
    out += std::to_string(wps_counts.advertised);
    out += ",\"not_advertised\":";
    out += std::to_string(wps_counts.not_advertised);
    out += ",\"malformed\":";
    out += std::to_string(wps_counts.malformed);
    out += ",\"unknown\":";
    out += std::to_string(wps_counts.unknown);
    out += "}";
    out += ",\n    \"synthetic_records\":";
    out += std::to_string(catalog.synthetic_count());
    out += "\n  },\n  \"records\":[\n";

    const std::vector<size_t> order = catalog.order_by_rssi();
    for (size_t i = 0; i < order.size(); ++i) {
        append_record_json(out, catalog.records()[order[i]], i + 1 == order.size());
    }
    out += "  ]\n}\n";
    return out;
}

std::string build_report_text(const Catalog& catalog,
                              const SessionSummary& session) {
    const WpsAdvertCounts wps_counts = observed_wps_advert_counts(catalog);
    std::string out;
    out += "CardReaver passive Wi-Fi observation report\n";
    out += "Firmware " + std::string(kVersion) + " | board " + session.board + "\n";
    char buffer[160];
    std::snprintf(buffer, sizeof(buffer),
                  "Session %s | generated %u | clock %s\n", session.id.c_str(),
                  static_cast<unsigned>(session.ended_at),
                  session.clock_valid ? "epoch seconds" : "boot seconds");
    out += buffer;
    std::snprintf(buffer, sizeof(buffer),
                  "WPS advertisement (observed records): Advertised %u, Not advertised %u, Malformed %u, Unknown %u\n\n",
                  static_cast<unsigned>(wps_counts.advertised),
                  static_cast<unsigned>(wps_counts.not_advertised),
                  static_cast<unsigned>(wps_counts.malformed),
                  static_cast<unsigned>(wps_counts.unknown));
    out += buffer;
    out += "Scope: passive receive only. No association, authentication, active\n";
    out += "probe requests, credential capture, or WPS PIN activity.\n";
    out += "WPS field: advertised information element only. WPS vulnerability:\n";
    out += "NOT ASSESSED. Confidence is about observation quality, not exploitability.\n\n";

    std::snprintf(buffer, sizeof(buffer),
                  "Sweep: %u channel(s), %u scan AP(s), %u beacon(s), %u probe response(s)\n",
                  static_cast<unsigned>(session.channels_scanned),
                  static_cast<unsigned>(session.scan_aps),
                  static_cast<unsigned>(session.beacons_captured),
                  static_cast<unsigned>(session.probe_responses));
    out += buffer;
    std::snprintf(buffer, sizeof(buffer),
                  "Capture: %u frame(s) dropped, %u parse error(s), completed=%s, SD=%s\n",
                  static_cast<unsigned>(session.frames_dropped),
                  static_cast<unsigned>(session.parse_errors),
                  session.scan_completed ? "yes" : "no",
                  session.sd_mounted ? "mounted" : "unavailable");
    out += buffer;
    std::snprintf(buffer, sizeof(buffer),
                  "Catalog: %u record(s), %u WPS advertised, %u WPS unknown, %u synthetic\n\n",
                  static_cast<unsigned>(catalog.size()),
                  static_cast<unsigned>(catalog.wps_advertised_count()),
                  static_cast<unsigned>(catalog.wps_unknown_count()),
                  static_cast<unsigned>(catalog.synthetic_count()));
    out += buffer;

    const std::vector<size_t> order = catalog.order_by_rssi();
    size_t index = 1;
    for (size_t slot : order) {
        const RouterRecord& record = catalog.records()[slot];
        std::snprintf(buffer, sizeof(buffer),
                      "[%u] %s | %s | ch %u | RSSI %d/%d dBm | %s%s\n",
                      static_cast<unsigned>(index++),
                      record.display_ssid().substr(0, 32).c_str(),
                      format_bssid(record.bssid).c_str(),
                      static_cast<unsigned>(record.channel),
                      static_cast<int>(record.best_rssi),
                      static_cast<int>(record.last_rssi),
                      auth_kind_label(record.auth),
                      record.synthetic ? " | SYNTHETIC" : "");
        out += buffer;
        std::snprintf(buffer, sizeof(buffer),
                      "    WPS: %s | confidence %s | evidence %s\n",
                      wps_advert_label(record.wps_advert),
                      confidence_label(record.wps_confidence),
                      record.evidence_summary().c_str());
        out += buffer;
        if (record.wps_advert == WpsAdvert::Advertised) {
            std::snprintf(
                buffer, sizeof(buffer),
                "    WPS state: %s | locked: %s | selected registrar: %s | DP id: %s\n",
                record.wps.has_state ? wps_state_label(record.wps.state) : "unknown",
                !record.wps.has_ap_setup_locked
                    ? "unknown"
                    : (record.wps.ap_setup_locked ? "yes" : "no"),
                !record.wps.has_selected_registrar
                    ? "unknown"
                    : (record.wps.selected_registrar ? "yes" : "no"),
                record.wps.has_device_password_id
                    ? wps_device_password_id_label(record.wps.device_password_id)
                    : "unknown");
            out += buffer;
            if (record.wps.has_config_methods) {
                out += "    Config methods: " +
                       wps_config_methods_labels(record.wps.config_methods) + "\n";
            }
            if (record.wps.has_device_name) {
                out += "    WPS device name: " +
                       sanitize_text(record.wps.device_name, kMaxWpsStringLength) +
                       "\n";
            }
        }
        out += "\n";
    }

    out += "Disclaimer: absence of a WPS IE in a captured frame is not proof that\n";
    out += "WPS is disabled. An advertised WPS IE is not proof that WPS is enabled,\n";
    out += "usable, or vulnerable. This report contains no credentials.\n";
    return out;
}

std::string build_history_json_line(const Catalog& catalog,
                                    const SessionSummary& session) {
    std::string out = "{\"schema\":\"cardreaver.history/1\",\"id\":";
    append_json_string(out, session.id);
    out += ",\"started_at\":";
    out += std::to_string(session.started_at);
    out += ",\"ended_at\":";
    out += std::to_string(session.ended_at);
    out += ",\"clock\":";
    append_json_string(out, session.clock_valid ? "epoch_seconds" : "boot_seconds");
    out += ",\"channels_scanned\":";
    out += std::to_string(session.channels_scanned);
    out += ",\"scan_aps\":";
    out += std::to_string(session.scan_aps);
    out += ",\"beacons_captured\":";
    out += std::to_string(session.beacons_captured);
    out += ",\"probe_responses_captured\":";
    out += std::to_string(session.probe_responses);
    out += ",\"frames_dropped\":";
    out += std::to_string(session.frames_dropped);
    out += ",\"parse_errors\":";
    out += std::to_string(session.parse_errors);
    out += ",\"records\":";
    out += std::to_string(catalog.size());
    out += ",\"wps_advertised\":";
    out += std::to_string(catalog.wps_advertised_count());
    out += ",\"wps_unknown\":";
    out += std::to_string(catalog.wps_unknown_count());
    out += ",\"synthetic_records\":";
    out += std::to_string(catalog.synthetic_count());
    out += ",\"scope\":\"passive_receive_only\",\"wps_vulnerability\":\"not_assessed\"}\n";
    return out;
}

std::string report_filename_stem(const SessionSummary& session) {
    return safe_token(session.id);
}

}  // namespace cr
