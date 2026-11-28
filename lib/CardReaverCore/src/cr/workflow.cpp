#include "cr/workflow.h"

#include <cstdio>

namespace cr {
namespace {
const size_t kMaxReportBytes = 256 * 1024;
const size_t kMaxHistoryFileBytes = kMaxHistoryLineBytes;
const unsigned kMaxCollisionAttempts = 1000;

bool valid_history_name(const std::string& name) {
    if (name.size() < 15 || name.size() > 64 || name.compare(0, 8, "session-") != 0 ||
        name.compare(name.size() - 6, 6, ".jsonl") != 0) return false;
    for (size_t i = 8; i < name.size() - 6; ++i) {
        const char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
    }
    return true;
}

std::string token_for(const std::string& input) {
    std::string token;
    for (char c : input) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_') token.push_back(c);
    }
    if (token.empty()) token = "session";
    if (token.size() > 40) token.resize(40);
    return token;
}

std::string join(const std::string& dir, const std::string& name) {
    return dir + (dir.empty() || dir[dir.size() - 1] == '/' ? "" : "/") + name;
}
}  // namespace

SessionWorkflow::SessionWorkflow(FileStore& store) : store_(store), catalog_store_(store) {}

StorageResult SessionWorkflow::save(const Catalog& catalog,
                                   const SessionSummary& session,
                                   size_t max_sessions) {
    StorageResult result;
    StorageResult layout = catalog_store_.ensure_layout();
    if (!layout.ok) return layout;

    const std::string base = token_for(report_filename_stem(session));
    std::string stem;
    for (unsigned i = 0; i < kMaxCollisionAttempts; ++i) {
        char suffix[16] = {};
        if (i) std::snprintf(suffix, sizeof(suffix), "-%u", i);
        stem = base + suffix;
        const std::string history_name = "session-" + stem + ".jsonl";
        if (!store_.exists(join(catalog_store_.reports_dir(), "report-" + stem + ".json")) &&
            !store_.exists(join(catalog_store_.reports_dir(), "report-" + stem + ".txt")) &&
            !store_.exists(join(catalog_store_.history_dir(), history_name))) break;
        stem.clear();
    }
    if (stem.empty()) {
        result.message = "no collision-free session filename available";
        return result;
    }

    const std::string history_name = "session-" + stem + ".jsonl";
    const std::string json_path = join(catalog_store_.reports_dir(), "report-" + stem + ".json");
    const std::string text_path = join(catalog_store_.reports_dir(), "report-" + stem + ".txt");
    const std::string history_path = join(catalog_store_.history_dir(), history_name);
    std::string error;
    {
        const std::string json = build_report_json(catalog, session);
        if (json.size() > kMaxReportBytes) {
            result.message = "session artifacts exceed size limit";
            return result;
        }
        if (!store_.write_file(json_path, json, true, error)) {
            result.message = (error.empty() ? "JSON report write failed" : error) + std::string("; nothing saved, retry is safe");
            return result;
        }
        result.bytes = json.size();
    }
    {
        const std::string text = build_report_text(catalog, session);
        if (text.size() > kMaxReportBytes) {
            result.message = "session artifacts exceed size limit; JSON saved at " + json_path + "; retry will use a new filename";
            return result;
        }
        if (!store_.write_file(text_path, text, true, error)) {
            result.message = (error.empty() ? "text report write failed" : error) + std::string("; JSON saved at ") + json_path + "; retry will use a new filename";
            return result;
        }
        result.bytes += text.size();
    }
    StorageResult history_result;
    {
        const std::string history = build_history_json_line(catalog, session);
        if (history.size() > kMaxHistoryLineBytes) {
            result.message = "session artifacts exceed size limit; reports saved at " + json_path + " and " + text_path + "; retry will use a new filename";
            return result;
        }
        history_result = catalog_store_.append_history(history, stem, max_sessions);
    }
    if (!history_result.ok) {
        result.message = (history_result.message.empty() ? "history write failed"
                                                         : history_result.message) +
                         std::string("; reports saved at ") + json_path +
                         " and " + text_path + "; retry will use a new filename";
        return result;
    }
    result.bytes += history_result.bytes;
    result.ok = true;
    result.message = "saved " + history_name + "; reports report-" + stem + ".json and report-" + stem + ".txt";
    return result;
}

std::vector<std::string> SessionWorkflow::history_files() {
    const std::vector<std::string> listed = catalog_store_.history_files();
    std::vector<std::string> safe;
    const std::string prefix = catalog_store_.history_dir() + "/";
    for (const std::string& entry : listed) {
        std::string name = entry;
        if (name.compare(0, prefix.size(), prefix) == 0) name.erase(0, prefix.size());
        if (valid_history_name(name)) safe.push_back(name);
    }
    return safe;
}

StorageResult SessionWorkflow::read_history(const std::string& filename, std::string& out) {
    StorageResult result;
    if (!valid_history_name(filename)) {
        result.message = "invalid history filename";
        return result;
    }
    std::string data, error;
    if (!store_.read_file(join(catalog_store_.history_dir(), filename), kMaxHistoryFileBytes, data, error)) {
        result.message = error.empty() ? "history read failed" : error;
        return result;
    }
    if (data.size() > kMaxHistoryFileBytes) {
        result.message = "history file exceeds size limit";
        return result;
    }
    out.swap(data);
    result.ok = true;
    result.bytes = out.size();
    result.message = "history loaded";
    return result;
}
}  // namespace cr
