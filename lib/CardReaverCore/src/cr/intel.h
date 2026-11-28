#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace cr {

// Versioned, bounded router intelligence database. Unknown fields are empty;
// records describe cited evidence, not guesses based on vendor identity.
constexpr size_t kIntelMaxBytes = 32768;
constexpr size_t kIntelMaxRecords = 128;
constexpr size_t kIntelMaxLineBytes = 1024;

enum class IntelConfidence { None = 0, Low, Medium, High };
enum class IntelHintSource { None = 0, Ssid, AdvertisedModel, ConfirmedModel };
struct IntelRecord {
    std::string id, manufacturer, model, hardware, firmware, oui;
    std::string match_kind;  // model-exact, model-prefix, ssid-exact, ssid-prefix, none
    std::string match_value;
    std::string wps_pin_characteristic;
    std::string vulnerability, affected_versions, reference, evidence;
};
struct IntelLoadReport {
    bool ok = false;
    size_t loaded = 0, skipped = 0;
    std::string message;
};
struct IntelMatch {
    const IntelRecord* record = 0;
    IntelConfidence confidence = IntelConfidence::None;
    bool ambiguous = false;
};

enum class IntelFirmwareComparison { Unknown = 0, Unavailable, ExactMatch, Different };

class RouterIntel {
public:
    IntelLoadReport load_text(const std::string& text);
    IntelLoadReport load_file(class FileStore& store,
                              const std::string& path = "/cardreaver/intel.tsv");
    IntelMatch match(const std::string& oui, const std::string& hint,
                     IntelHintSource source) const;
    // Literal equality only. Empty/unknown firmware or a non-exact affected
    // version expression cannot establish applicability.
    static IntelFirmwareComparison compare_firmware(const IntelRecord& record,
                                                    const std::string& reported_firmware,
                                                    bool firmware_known);
    const std::vector<IntelRecord>& records() const { return records_; }
    static std::string bundled_seed();
private:
    std::vector<IntelRecord> records_;
};

} // namespace cr
