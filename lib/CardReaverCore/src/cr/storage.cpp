#include "cr/storage.h"

#include <algorithm>
#include <cstdio>
#include <utility>

#include "cr/version.h"

namespace cr {
namespace {

std::string join_path(const std::string& root, const std::string& child) {
    if (root.empty()) {
        return child;
    }
    if (!root.empty() && root.back() == '/') {
        return root + child;
    }
    return root + "/" + child;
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

bool history_session_basename(const std::string& entry, const std::string& dir,
                              std::string& basename) {
    std::string name = entry;
    const std::string prefix = dir + "/";
    if (name.compare(0, prefix.size(), prefix) == 0) {
        name.erase(0, prefix.size());
    }
    // list_dir implementations may return names or full paths. Accept only a
    // direct child in our generated session filename format; never pass an
    // arbitrary entry (including ../ paths or sidecars) to remove_file().
    if (name.empty() || name.find('/') != std::string::npos ||
        name.find('\\') != std::string::npos ||
        name.compare(0, 8, "session-") != 0 || name.size() < 15 ||
        name.compare(name.size() - 6, 6, ".jsonl") != 0) {
        return false;
    }
    for (size_t i = 8; i < name.size() - 6; ++i) {
        const char c = name[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return false;
        }
    }
    basename = name;
    return true;
}

}  // namespace

CatalogStore::CatalogStore(FileStore& store, std::string root)
    : store_(store), root_(std::move(root)) {
    if (root_.empty()) {
        root_ = "/cardreaver";
    }
    while (root_.size() > 1 && root_.back() == '/') {
        root_.pop_back();
    }
}

std::string CatalogStore::catalog_path() const {
    return join_path(root_, "catalog.tsv");
}

std::string CatalogStore::history_dir() const {
    return join_path(root_, "history");
}

std::string CatalogStore::reports_dir() const {
    return join_path(root_, "reports");
}

StorageResult CatalogStore::ensure_layout() {
    StorageResult result;
    std::string error;
    if (!store_.make_dirs(root_, error) ||
        !store_.make_dirs(history_dir(), error) ||
        !store_.make_dirs(reports_dir(), error)) {
        result.message = error.empty() ? "could not create SD layout" : error;
        return result;
    }
    result.ok = true;
    result.message = "SD layout ready";
    return result;
}

StorageResult CatalogStore::load(Catalog& catalog) {
    StorageResult result;
    if (!store_.exists(catalog_path())) {
        result.ok = true;
        result.message = "no catalog on SD";
        return result;
    }

    std::string text;
    std::string error;
    if (!store_.read_file(catalog_path(), kMaxCatalogFileBytes, text, error)) {
        result.message = error.empty() ? "catalog read failed" : error;
        return result;
    }
    result.bytes = text.size();

    const Catalog::LoadReport report = Catalog::parse_tsv(text, catalog);
    result.ok = report.ok;
    if (report.ok) {
        char buffer[96];
        std::snprintf(buffer, sizeof(buffer),
                      "loaded %u record(s), skipped %u, duplicates %u",
                      static_cast<unsigned>(report.loaded),
                      static_cast<unsigned>(report.skipped),
                      static_cast<unsigned>(report.duplicates));
        result.message = buffer;
    } else {
        result.message = report.message.empty() ? "catalog parse failed"
                                                : report.message;
    }
    return result;
}

StorageResult CatalogStore::save(const Catalog& catalog) {
    StorageResult result;
    const std::string text = catalog.serialize_tsv();
    if (text.size() > kMaxCatalogFileBytes) {
        result.message = "catalog exceeds size limit";
        return result;
    }
    std::string error;
    if (!store_.make_dirs(root_, error)) {
        result.message = error.empty() ? "SD directory unavailable" : error;
        return result;
    }
    if (!store_.write_file(catalog_path(), text, true, error)) {
        result.message = error.empty() ? "catalog write failed" : error;
        return result;
    }
    result.ok = true;
    result.bytes = text.size();
    result.message = "catalog saved";
    return result;
}

StorageResult CatalogStore::append_history(const std::string& json_line,
                                           const std::string& session_id,
                                           size_t max_sessions) {
    StorageResult result;
    if (json_line.size() > kMaxHistoryLineBytes) {
        result.message = "history line too large";
        return result;
    }
    if (json_line.empty() || json_line.back() != '\n') {
        result.message = "history line must end with newline";
        return result;
    }

    std::string error;
    if (!store_.make_dirs(history_dir(), error)) {
        result.message = error.empty() ? "history directory unavailable" : error;
        return result;
    }

    const std::string path =
        join_path(history_dir(), "session-" + safe_token(session_id) + ".jsonl");
    const bool existed = store_.exists(path);
    const bool written = existed ? store_.append_file(path, json_line, error)
                                 : store_.write_file(path, json_line, true, error);
    if (!written) {
        result.message = error.empty() ? "history write failed" : error;
        return result;
    }
    result.ok = true;
    result.bytes = json_line.size();
    result.message = "history appended";

    // Prune oldest session files. Failure here does not invalidate the append.
    std::string list_error;
    std::vector<std::string> entries =
        store_.list_dir(history_dir(), max_sessions + 32, list_error);
    if (!list_error.empty()) {
        result.message += "; prune skipped: " + list_error;
        return result;
    }
    std::vector<std::string> files;
    files.reserve(entries.size());
    for (const std::string& entry : entries) {
        std::string basename;
        if (history_session_basename(entry, history_dir(), basename)) {
            files.push_back(basename);
        }
    }
    std::sort(files.begin(), files.end());
    const size_t retention = max_sessions == 0 ? 1 : max_sessions;
    size_t remaining = files.size();
    for (size_t i = 0; i < files.size() && remaining > retention; ++i) {
        const std::string full_path = join_path(history_dir(), files[i]);
        if (full_path == path) {
            continue;
        }
        {
            std::string remove_error;
            if (!store_.remove_file(full_path, remove_error)) {
                result.message += "; prune incomplete";
                break;
            }
            --remaining;
        }
    }
    return result;
}

StorageResult CatalogStore::write_reports(const std::string& stem,
                                          const std::string& json_report,
                                          const std::string& text_report) {
    StorageResult result;
    std::string error;
    if (!store_.make_dirs(reports_dir(), error)) {
        result.message = error.empty() ? "reports directory unavailable" : error;
        return result;
    }

    const std::string token = safe_token(stem);
    const std::string json_path =
        join_path(reports_dir(), "report-" + token + ".json");
    const std::string text_path =
        join_path(reports_dir(), "report-" + token + ".txt");

    if (!store_.write_file(json_path, json_report, true, error)) {
        result.message = error.empty() ? "JSON report write failed" : error;
        return result;
    }
    if (!store_.write_file(text_path, text_report, true, error)) {
        result.message = error.empty() ? "text report write failed" : error;
        result.bytes = json_report.size();
        return result;
    }
    result.ok = true;
    result.bytes = json_report.size() + text_report.size();
    result.message = json_path;
    return result;
}

std::vector<std::string> CatalogStore::history_files() {
    std::string error;
    std::vector<std::string> files =
        store_.list_dir(history_dir(), kMaxHistorySessions + 32, error);
    std::sort(files.begin(), files.end());
    return files;
}

size_t CatalogStore::history_count() {
    return history_files().size();
}

}  // namespace cr
