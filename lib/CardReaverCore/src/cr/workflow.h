#pragma once

#include <string>
#include <vector>

#include "cr/report.h"
#include "cr/storage.h"

namespace cr {

class SessionWorkflow {
public:
    explicit SessionWorkflow(FileStore& store);
    StorageResult save(const Catalog& catalog, const SessionSummary& session,
                       size_t max_sessions = kMaxHistorySessions);
    std::vector<std::string> history_files();
    StorageResult read_history(const std::string& filename, std::string& out);

private:
    FileStore& store_;
    CatalogStore catalog_store_;
};

}  // namespace cr
