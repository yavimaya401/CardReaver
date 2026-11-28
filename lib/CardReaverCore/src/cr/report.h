#pragma once

#include <cstdint>
#include <string>

#include "cr/catalog.h"

namespace cr {

struct SessionSummary {
    std::string id;
    std::string board;
    uint32_t started_at = 0;
    uint32_t ended_at = 0;
    uint16_t channels_scanned = 0;
    uint16_t scan_aps = 0;
    uint16_t beacons_captured = 0;
    uint16_t probe_responses = 0;
    uint16_t frames_dropped = 0;
    uint16_t parse_errors = 0;
    bool sd_mounted = false;
    bool clock_valid = false;
    bool scan_completed = false;
};

// All report builders are deterministic and bounded. They describe passive
// observations; they never assign a vulnerability rating.
std::string build_report_json(const Catalog& catalog,
                              const SessionSummary& session);
std::string build_report_text(const Catalog& catalog,
                              const SessionSummary& session);
std::string build_history_json_line(const Catalog& catalog,
                                    const SessionSummary& session);
std::string report_filename_stem(const SessionSummary& session);

}  // namespace cr
