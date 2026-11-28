#include "cr/audit_report.h"

#include <cstdio>

namespace cr {
namespace {
constexpr size_t kMaxReportBytes = 16 * 1024;
constexpr unsigned kMaxNameAttempts = 1000;

const char* kind_name(AuditEventKind kind) {
    switch (kind) {
        case AuditEventKind::SessionStarted: return "session-started";
        case AuditEventKind::Step: return "step";
        case AuditEventKind::SessionEnded: return "session-ended";
    }
    return "unknown";
}

const char* step_name(AuditStep step) {
    switch (step) {
        case AuditStep::Continue: return "continue";
        case AuditStep::Finding: return "finding";
        case AuditStep::Done: return "done";
        case AuditStep::Failed: return "failed";
        case AuditStep::Disconnected: return "disconnected";
        case AuditStep::LockedOut: return "locked-out";
        case AuditStep::Unsupported: return "unsupported";
        case AuditStep::Error: return "error";
    }
    return "unknown";
}

bool add_line(std::string& out, const std::string& line) {
    if (line.size() + 1 > kMaxReportBytes - out.size()) return false;
    out += line;
    out += '\n';
    return true;
}

std::string safe_detail(const std::string& value) {
    std::string out;
    const size_t n = value.size() < 80 ? value.size() : 80;
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(value[i]);
        out += (c >= 0x20 && c <= 0x7e) ? static_cast<char>(c) : '?';
    }
    return out;
}

std::string target_token(const Bssid& target) {
    char buffer[13];
    std::snprintf(buffer, sizeof(buffer), "%02X%02X%02X%02X%02X%02X",
                  target.octets[0], target.octets[1], target.octets[2],
                  target.octets[3], target.octets[4], target.octets[5]);
    return buffer;
}
}  // namespace

StorageResult save_simulated_audit(FileStore& store, const Bssid& target,
                                   const AuditSummary& summary,
                                   const SimulatedAuditTransport& transport) {
    StorageResult result;
    if (target.is_zero()) { result.message = "invalid target"; return result; }
    std::string error;
    if (!store.make_dirs("/cardreaver", error) ||
        !store.make_dirs("/cardreaver/audits", error)) {
        result.message = error.empty() ? "audit directory unavailable" : error;
        return result;
    }

    std::string report;
    if (!add_line(report, "CARDREAVER SIMULATED AUDIT - NOT LIVE RF EVIDENCE") ||
        !add_line(report, "provenance=synthetic; transport=scripted; radio=not used") ||
        !add_line(report, "target=" + format_bssid(target)) ||
        !add_line(report, std::string("status=") + audit_status_label(summary.status)) ||
        !add_line(report, "attempts=" + std::to_string(summary.attempts)) ||
        !add_line(report, "findings=" + std::to_string(summary.findings)) ||
        !add_line(report, "detail=" + safe_detail(summary.detail))) {
        result.message = "audit report exceeds size limit";
        return result;
    }
    const size_t event_count = transport.event_count();
    if (event_count > kMaxAuditEvents) {
        result.message = "invalid simulation event count";
        return result;
    }
    char line[112];
    for (size_t i = 0; i < event_count; ++i) {
        const AuditEvent* event = transport.event(i);
        if (!event) { result.message = "simulation event unavailable"; return result; }
        std::snprintf(line, sizeof(line), "event=%03u kind=%s status=%s attempt=%u step=%s",
                      static_cast<unsigned>(i), kind_name(event->kind),
                      audit_status_label(event->status),
                      static_cast<unsigned>(event->attempt), step_name(event->step));
        if (!add_line(report, line)) {
            result.message = "audit report exceeds size limit";
            return result;
        }
    }
    if (!add_line(report, "events_dropped=" + std::to_string(transport.dropped_events()))) {
        result.message = "audit report exceeds size limit";
        return result;
    }

    const std::string prefix = "/cardreaver/audits/simulated-" + target_token(target) + "-";
    for (unsigned i = 0; i < kMaxNameAttempts; ++i) {
        char suffix[8] = {
            static_cast<char>('0' + (i / 100) % 10),
            static_cast<char>('0' + (i / 10) % 10),
            static_cast<char>('0' + i % 10), '.', 't', 'x', 't', '\0'};
        const std::string path = prefix + suffix;
        if (store.exists(path)) continue;
        error.clear();
        if (!store.write_file(path, report, true, error)) {
            result.message = error.empty() ? "audit report write failed" : error;
            return result;
        }
        result.ok = true;
        result.bytes = report.size();
        result.message = path;
        return result;
    }
    result.message = "no unused audit report filename";
    return result;
}

}  // namespace cr
