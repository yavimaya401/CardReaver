#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "cr/catalog.h"

namespace cr {

// Storage is abstracted so catalog/history/report logic can be tested on the
// host without SD hardware. Implementations must bound reads and writes.
class FileStore {
public:
    virtual ~FileStore() = default;

    virtual bool read_file(const std::string& path, size_t max_bytes,
                           std::string& out, std::string& error) = 0;
    virtual bool write_file(const std::string& path, const std::string& data,
                            bool atomic, std::string& error) = 0;
    virtual bool append_file(const std::string& path, const std::string& data,
                             std::string& error) = 0;
    virtual bool exists(const std::string& path) = 0;
    virtual bool make_dirs(const std::string& path, std::string& error) = 0;
    virtual std::vector<std::string> list_dir(const std::string& path,
                                              size_t max_entries,
                                              std::string& error) = 0;
    virtual bool remove_file(const std::string& path, std::string& error) = 0;
};

struct StorageResult {
    bool ok = false;
    size_t bytes = 0;
    std::string message;
};

constexpr size_t kMaxCatalogFileBytes = 64 * 1024;
constexpr size_t kMaxHistoryLineBytes = 4096;
constexpr size_t kMaxHistorySessions = 24;

class CatalogStore {
public:
    explicit CatalogStore(FileStore& store, std::string root = "/cardreaver");

    StorageResult ensure_layout();
    StorageResult load(Catalog& catalog);
    StorageResult save(const Catalog& catalog);
    StorageResult append_history(const std::string& json_line,
                                 const std::string& session_id,
                                 size_t max_sessions = kMaxHistorySessions);
    StorageResult write_reports(const std::string& stem,
                                const std::string& json_report,
                                const std::string& text_report);
    size_t history_count();
    std::vector<std::string> history_files();

    const std::string& root() const { return root_; }
    std::string catalog_path() const;
    std::string history_dir() const;
    std::string reports_dir() const;

private:
    FileStore& store_;
    std::string root_;
};

}  // namespace cr
