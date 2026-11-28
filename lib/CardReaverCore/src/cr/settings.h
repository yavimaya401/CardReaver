#pragma once

#include <cstdint>
#include <string>

#include "cr/storage.h"

namespace cr {

constexpr uint16_t kMinScanDwellMs = 100;
constexpr uint16_t kMaxScanDwellMs = 2000;
constexpr uint8_t kMinBrightnessPercent = 10;
constexpr uint8_t kMaxBrightnessPercent = 100;
constexpr uint8_t kMinHistoryLimit = 1;
constexpr uint8_t kMaxHistoryLimit = 24;
constexpr size_t kMaxSettingsFileBytes = 128;

struct Settings {
    uint16_t scan_dwell_ms;
    uint8_t brightness_percent;
    uint8_t history_limit;

    Settings()
        : scan_dwell_ms(350), brightness_percent(70), history_limit(24) {}
};

bool settings_valid(const Settings& settings);

class SettingsStore {
public:
    explicit SettingsStore(FileStore& store,
                           std::string path = "/cardreaver/settings.ini");

    // A missing file is a successful first-run condition and leaves settings
    // unchanged, allowing callers to initialize with defaults. Invalid files
    // and I/O errors also leave settings unchanged.
    StorageResult load(Settings& settings);
    StorageResult save(const Settings& settings);

    const std::string& path() const { return path_; }

private:
    FileStore& store_;
    std::string path_;
};

}  // namespace cr
