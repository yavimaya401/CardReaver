#include <cstdio>
#include <map>
#include <string>
#include <vector>

#include "cr/settings.h"

namespace {

class MemoryStore : public cr::FileStore {
public:
    std::map<std::string, std::string> files;
    bool fail_read = false;
    bool fail_write = false;
    bool fail_dirs = false;
    bool last_atomic = false;

    bool read_file(const std::string& path, size_t max_bytes,
                   std::string& out, std::string& error) override {
        if (fail_read) {
            error = "read failure";
            return false;
        }
        const auto found = files.find(path);
        if (found == files.end()) {
            error = "missing";
            return false;
        }
        if (found->second.size() > max_bytes) {
            error = "too large";
            return false;
        }
        out = found->second;
        return true;
    }

    bool write_file(const std::string& path, const std::string& data,
                    bool atomic, std::string& error) override {
        last_atomic = atomic;
        if (fail_write) {
            error = "write failure";
            return false;
        }
        files[path] = data;
        return true;
    }

    bool append_file(const std::string&, const std::string&,
                     std::string&) override { return false; }
    bool exists(const std::string& path) override {
        return files.find(path) != files.end();
    }
    bool make_dirs(const std::string&, std::string& error) override {
        if (fail_dirs) error = "directory failure";
        return !fail_dirs;
    }
    std::vector<std::string> list_dir(const std::string&, size_t,
                                      std::string&) override {
        return std::vector<std::string>();
    }
    bool remove_file(const std::string&, std::string&) override { return false; }
};

int failures = 0;

void check(bool condition, const char* label) {
    if (!condition) {
        ++failures;
        std::fprintf(stderr, "FAIL: %s\n", label);
    }
}

bool same(const cr::Settings& a, const cr::Settings& b) {
    return a.scan_dwell_ms == b.scan_dwell_ms &&
           a.brightness_percent == b.brightness_percent &&
           a.history_limit == b.history_limit;
}

void test_defaults_and_round_trip() {
    cr::Settings defaults;
    check(defaults.scan_dwell_ms == 350, "default scan dwell");
    check(defaults.brightness_percent == 70, "default brightness");
    check(defaults.history_limit == 24, "default history limit");
    check(cr::settings_valid(defaults), "defaults valid");

    MemoryStore store;
    cr::SettingsStore settings_store(store);
    cr::Settings saved;
    saved.scan_dwell_ms = 2000;
    saved.brightness_percent = 10;
    saved.history_limit = 1;
    cr::StorageResult result = settings_store.save(saved);
    check(result.ok, "save boundary settings");
    check(result.bytes == store.files[settings_store.path()].size(),
          "save byte count");
    check(store.last_atomic, "save requested atomic write");
    check(store.files[settings_store.path()] ==
              "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=2000\n"
              "brightness_percent=10\nhistory_limit=1\n",
          "versioned canonical format");

    cr::Settings loaded;
    loaded.scan_dwell_ms = 123;
    result = settings_store.load(loaded);
    check(result.ok, "load saved settings");
    check(same(loaded, saved), "round trip values");
}

void test_missing_and_corrupt_preserve_values() {
    MemoryStore store;
    cr::SettingsStore settings_store(store);
    cr::Settings active;
    active.scan_dwell_ms = 600;
    active.brightness_percent = 85;
    active.history_limit = 7;
    const cr::Settings before = active;

    cr::StorageResult result = settings_store.load(active);
    check(result.ok, "missing settings is first-run success");
    check(same(active, before), "missing file preserves current settings");

    const std::string valid =
        "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=700\n"
        "brightness_percent=80\nhistory_limit=8\n";
    const std::string corruptions[] = {
        "CARDREAVER-SETTINGS\t2\nscan_dwell_ms=700\n"
        "brightness_percent=80\nhistory_limit=8\n",
        "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=99\n"
        "brightness_percent=80\nhistory_limit=8\n",
        "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=700\n"
        "brightness_percent=101\nhistory_limit=8\n",
        "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=700\n"
        "brightness_percent=80\nhistory_limit=0\n",
        "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=700\n"
        "scan_dwell_ms=800\nbrightness_percent=80\nhistory_limit=8\n",
        "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=700\n"
        "brightness_percent=80\nhistory_limit=8\nextra=1\n",
        "CARDREAVER-SETTINGS\t1\nscan_dwell_ms=700\n"
        "brightness_percent=80\nhistory_limit=8"
    };
    for (size_t i = 0; i < sizeof(corruptions) / sizeof(corruptions[0]); ++i) {
        store.files[settings_store.path()] = corruptions[i];
        result = settings_store.load(active);
        check(!result.ok, "corrupt file rejected");
        check(same(active, before), "corrupt file preserves active settings");
    }

    store.files[settings_store.path()] = std::string(cr::kMaxSettingsFileBytes + 1, 'x');
    result = settings_store.load(active);
    check(!result.ok, "oversized file rejected");
    check(same(active, before), "oversized file preserves settings");

    store.fail_read = true;
    result = settings_store.load(active);
    check(!result.ok, "read error reported");
    check(same(active, before), "read error preserves settings");
    store.fail_read = false;

    store.files[settings_store.path()] = valid;
    result = settings_store.load(active);
    check(result.ok, "valid file recovers after corrupt data");
    check(active.scan_dwell_ms == 700 && active.brightness_percent == 80 &&
              active.history_limit == 8,
          "recovery loads all values together");
}

void test_invalid_save_and_io_recovery() {
    MemoryStore store;
    cr::SettingsStore settings_store(store);
    cr::Settings good;
    check(settings_store.save(good).ok, "initial save");
    const std::string original = store.files[settings_store.path()];

    cr::Settings bad = good;
    bad.scan_dwell_ms = 99;
    check(!settings_store.save(bad).ok, "reject invalid dwell on save");
    bad = good;
    bad.brightness_percent = 101;
    check(!settings_store.save(bad).ok, "reject invalid brightness on save");
    bad = good;
    bad.history_limit = 0;
    check(!settings_store.save(bad).ok, "reject invalid history on save");
    check(store.files[settings_store.path()] == original,
          "invalid save preserves prior file");

    store.fail_write = true;
    cr::Settings changed = good;
    changed.scan_dwell_ms = 1000;
    cr::StorageResult result = settings_store.save(changed);
    check(!result.ok, "write error reported");
    check(store.files[settings_store.path()] == original,
          "failed atomic write preserves prior file");
    store.fail_write = false;
    store.fail_dirs = true;
    result = settings_store.save(changed);
    check(!result.ok, "directory error reported");
    store.fail_dirs = false;
    check(settings_store.save(changed).ok, "save recovers after I/O errors");
}

}  // namespace

int main() {
    test_defaults_and_round_trip();
    test_missing_and_corrupt_preserve_values();
    test_invalid_save_and_io_recovery();
    std::printf("settings tests: %s (%d failures)\n",
                failures == 0 ? "PASS" : "FAIL", failures);
    return failures == 0 ? 0 : 1;
}
