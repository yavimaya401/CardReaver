#include "cr/settings.h"

#include <cstdio>
#include <utility>

namespace cr {
namespace {

const char kHeader[] = "CARDREAVER-SETTINGS\t1\n";

bool parse_decimal(const std::string& text, size_t& offset, unsigned maximum,
                   unsigned& value) {
    if (offset >= text.size() || text[offset] < '0' || text[offset] > '9') {
        return false;
    }
    unsigned parsed = 0;
    do {
        const unsigned digit = static_cast<unsigned>(text[offset] - '0');
        if (parsed > (maximum - digit) / 10) {
            return false;
        }
        parsed = parsed * 10 + digit;
        ++offset;
    } while (offset < text.size() && text[offset] >= '0' &&
             text[offset] <= '9');
    value = parsed;
    return true;
}

bool read_setting(const std::string& text, size_t& offset, const char* name,
                  unsigned minimum, unsigned maximum, unsigned& value) {
    const size_t name_length = std::char_traits<char>::length(name);
    if (text.compare(offset, name_length, name) != 0) {
        return false;
    }
    offset += name_length;
    if (offset >= text.size() || text[offset++] != '=') {
        return false;
    }
    unsigned parsed = 0;
    if (!parse_decimal(text, offset, maximum, parsed) || parsed < minimum ||
        parsed > maximum || offset >= text.size() || text[offset++] != '\n') {
        return false;
    }
    value = parsed;
    return true;
}

bool parse_settings(const std::string& text, Settings& settings) {
    size_t offset = sizeof(kHeader) - 1;
    if (text.compare(0, offset, kHeader) != 0) {
        return false;
    }

    unsigned dwell = 0;
    unsigned brightness = 0;
    unsigned history = 0;
    if (!read_setting(text, offset, "scan_dwell_ms", kMinScanDwellMs,
                      kMaxScanDwellMs, dwell) ||
        !read_setting(text, offset, "brightness_percent",
                      kMinBrightnessPercent, kMaxBrightnessPercent,
                      brightness) ||
        !read_setting(text, offset, "history_limit", kMinHistoryLimit,
                      kMaxHistoryLimit, history) ||
        offset != text.size()) {
        return false;
    }

    Settings parsed;
    parsed.scan_dwell_ms = static_cast<uint16_t>(dwell);
    parsed.brightness_percent = static_cast<uint8_t>(brightness);
    parsed.history_limit = static_cast<uint8_t>(history);
    settings = parsed;
    return true;
}

std::string serialize_settings(const Settings& settings) {
    char buffer[96];
    const int count = std::snprintf(
        buffer, sizeof(buffer),
        "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=%u\nbrightness_percent=%u\nhistory_limit=%u\n",
        static_cast<unsigned>(settings.scan_dwell_ms),
        static_cast<unsigned>(settings.brightness_percent),
        static_cast<unsigned>(settings.history_limit));
    return count > 0 && static_cast<size_t>(count) < sizeof(buffer)
               ? std::string(buffer, static_cast<size_t>(count))
               : std::string();
}

}  // namespace

bool settings_valid(const Settings& settings) {
    return settings.scan_dwell_ms >= kMinScanDwellMs &&
           settings.scan_dwell_ms <= kMaxScanDwellMs &&
           settings.brightness_percent >= kMinBrightnessPercent &&
           settings.brightness_percent <= kMaxBrightnessPercent &&
           settings.history_limit >= kMinHistoryLimit &&
           settings.history_limit <= kMaxHistoryLimit;
}

SettingsStore::SettingsStore(FileStore& store, std::string path)
    : store_(store), path_(std::move(path)) {
    if (path_.empty()) {
        path_ = "/cardreaver/settings.ini";
    }
}

StorageResult SettingsStore::load(Settings& settings) {
    StorageResult result;
    if (!store_.exists(path_)) {
        result.ok = true;
        result.message = "settings missing; using current settings";
        return result;
    }

    std::string text;
    std::string error;
    if (!store_.read_file(path_, kMaxSettingsFileBytes, text, error)) {
        result.message = error.empty() ? "settings read failed" : error;
        return result;
    }
    result.bytes = text.size();
    if (text.size() > kMaxSettingsFileBytes) {
        result.message = "settings file exceeds size limit";
        return result;
    }

    Settings parsed;
    if (!parse_settings(text, parsed)) {
        result.message = "invalid settings file; current settings preserved";
        return result;
    }
    settings = parsed;
    result.ok = true;
    result.message = "settings loaded";
    return result;
}

StorageResult SettingsStore::save(const Settings& settings) {
    StorageResult result;
    if (!settings_valid(settings)) {
        result.message = "settings out of range";
        return result;
    }
    const std::string text = serialize_settings(settings);
    if (text.empty() || text.size() > kMaxSettingsFileBytes) {
        result.message = "settings serialization failed";
        return result;
    }
    const size_t slash = path_.find_last_of('/');
    if (slash != std::string::npos && slash > 0) {
        std::string error;
        if (!store_.make_dirs(path_.substr(0, slash), error)) {
            result.message = error.empty() ? "settings directory unavailable"
                                           : error;
            return result;
        }
    }
    std::string error;
    if (!store_.write_file(path_, text, true, error)) {
        result.message = error.empty() ? "settings write failed" : error;
        return result;
    }
    result.ok = true;
    result.bytes = text.size();
    result.message = "settings saved";
    return result;
}

}  // namespace cr
