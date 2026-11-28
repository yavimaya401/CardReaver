#pragma once

#include "cr/audit.h"
#include "cr/storage.h"

namespace cr {

// Save a deterministic text record of a scripted simulation. It has no live
// transport path and selects a fresh filename rather than replacing a report.
StorageResult save_simulated_audit(FileStore& store, const Bssid& target,
                                   const AuditSummary& summary,
                                   const SimulatedAuditTransport& transport);

}  // namespace cr
