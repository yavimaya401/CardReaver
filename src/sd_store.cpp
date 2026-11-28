#include "sd_store.h"

#include <Arduino.h>
#include <FS.h>
#include <SD.h>
#include <SPI.h>
#include <cstdio>

namespace cr {

namespace {
// Cardputer ADV microSD SPI pins documented by M5Stack.
constexpr int kSdClk = 40;
constexpr int kSdMiso = 39;
constexpr int kSdMosi = 14;
constexpr int kSdCs = 12;
constexpr const char* kMountPoint = "/sdcard";
// The pinned Cardputer ADV M5GFX profile uses SPI3_HOST for the display;
// Arduino-ESP32 maps FSPI (host 0) to SPI2_HOST, so storage stays separate.
SPIClass sd_spi(FSPI);

bool join_path(const std::string& path, std::string& out) {
    if (path.empty() || path.front() != '/') return false;
    // Reject NUL bytes and any ".." segment; keep the mount point rooted.
    size_t seg_start = 0;
    for (size_t i = 0; i <= path.size(); ++i) {
        if (i == path.size() || path[i] == '/') {
            size_t seg_len = i - seg_start;
            if ((seg_len == 2 && path[seg_start] == '.' &&
                 path[seg_start + 1] == '.') ||
                (seg_len == 1 && path[seg_start] == '.')) {
                return false;
            }
            seg_start = i + 1;
        } else if (path[i] == '\0') {
            return false;
        }
    }
    // Arduino-ESP32 FS methods take paths relative to the VFS mountpoint;
    // VFSFileImpl prepends /sdcard internally when opening the POSIX path.
    out = path;
    return true;
}

// Recover a two-rename atomic replacement after power loss. If the primary
// exists it is authoritative; otherwise restore the previous primary from
// .bak. A lone .tmp is never promoted because its completeness is unknown.
bool recover_atomic_file(const std::string& full, std::string& error) {
    const std::string tmp = full + ".tmp";
    const std::string bak = full + ".bak";
    if (SD.exists(full.c_str())) {
        // The committed primary is usable even if an orphan cannot be removed.
        if (SD.exists(tmp.c_str())) SD.remove(tmp.c_str());
        if (SD.exists(bak.c_str())) SD.remove(bak.c_str());
        return true;
    }
    if (SD.exists(bak.c_str())) {
        if (SD.exists(tmp.c_str())) SD.remove(tmp.c_str());
        if (!SD.rename(bak.c_str(), full.c_str())) {
            error = "backup recovery failed";
            return false;
        }
        return true;
    }
    if (SD.exists(tmp.c_str()) && !SD.remove(tmp.c_str())) {
        error = "orphan temp cleanup failed";
        return false;
    }
    return true;
}
}  // namespace

bool SdFileStore::begin() {
    if (mounted_) return true;
    sd_spi.begin(kSdClk, kSdMiso, kSdMosi, kSdCs);
    mounted_ = SD.begin(kSdCs, sd_spi, 25000000, kMountPoint);
    if (!mounted_) sd_spi.end();
    return mounted_;
}

void SdFileStore::end() {
    reset_mount();
}

void SdFileStore::reset_mount() {
    if (mounted_) SD.end();
    sd_spi.end();
    mounted_ = false;
}

void SdFileStore::recover_mount() {
    reset_mount();
    // There is no card-detect switch on this slot. A failed filesystem call is
    // the removal signal; retry once now, and let later operations retry again.
    (void)begin();
}

bool SdFileStore::ensure_mounted(std::string& error) {
    if (mounted_) return true;
    if (!begin()) {
        error = "sd not mounted";
        return false;
    }
    return true;
}

bool SdFileStore::read_file(const std::string& path, size_t max_bytes,
                            std::string& out, std::string& error) {
    error.clear();
    out.clear();
    if (!ensure_mounted(error)) return false;
    std::string full;
    if (!join_path(path, full)) {
        error = "bad path";
        return false;
    }
    if (!recover_atomic_file(full, error)) return false;
    File f = SD.open(full.c_str(), FILE_READ);
    if (!f) {
        recover_mount();
        error = "open failed";
        return false;
    }
    size_t size = f.size();
    if (size > max_bytes) {
        f.close();
        error = "file too large";
        return false;
    }
    out.resize(size);
    size_t got = size ? f.read(reinterpret_cast<uint8_t*>(&out[0]), size) : 0;
    f.close();
    if (got != size) {
        recover_mount();
        out.clear();
        error = "short read";
        return false;
    }
    return true;
}

bool SdFileStore::write_file(const std::string& path, const std::string& data,
                             bool atomic, std::string& error) {
    error.clear();
    if (!ensure_mounted(error)) return false;
    std::string full;
    if (!join_path(path, full)) {
        error = "bad path";
        return false;
    }
    if (atomic) {
        if (!recover_atomic_file(full, error)) return false;
        std::string tmp = full + ".tmp";
        std::string bak = full + ".bak";
        if (SD.exists(tmp.c_str()) && !SD.remove(tmp.c_str())) {
            error = "stale temp cleanup failed";
            return false;
        }
        File f = SD.open(tmp.c_str(), FILE_WRITE);
        if (!f) {
            recover_mount();
            error = "open failed";
            return false;
        }
        size_t put = f.write(reinterpret_cast<const uint8_t*>(data.data()),
                             data.size());
        f.flush();
        f.close();
        if (put != data.size()) {
            SD.remove(tmp.c_str());
            recover_mount();
            error = "short write";
            return false;
        }
        const bool had_primary = SD.exists(full.c_str());
        if (had_primary) {
            if (SD.exists(bak.c_str()) && !SD.remove(bak.c_str())) {
                SD.remove(tmp.c_str());
                error = "stale backup cleanup failed";
                return false;
            }
            if (!SD.rename(full.c_str(), bak.c_str())) {
                SD.remove(tmp.c_str());
                error = "backup rename failed";
                return false;
            }
        }
        if (!SD.rename(tmp.c_str(), full.c_str())) {
            if (had_primary && !SD.rename(bak.c_str(), full.c_str()))
                error = "replace failed; backup retained for recovery";
            else
                error = "replace rename failed";
            recover_mount();
            return false;
        }
        // If power fails before this removal, the primary remains complete and
        // recovery treats it as authoritative then removes the stale backup.
        if (had_primary) SD.remove(bak.c_str());
        return true;
    }
    File f = SD.open(full.c_str(), FILE_WRITE, true);
    if (!f) {
        recover_mount();
        error = "open failed";
        return false;
    }
    size_t put = f.write(reinterpret_cast<const uint8_t*>(data.data()),
                         data.size());
    f.close();
    if (put != data.size()) {
        recover_mount();
        error = "short write";
        return false;
    }
    return true;
}

bool SdFileStore::append_file(const std::string& path, const std::string& data,
                              std::string& error) {
    error.clear();
    if (!ensure_mounted(error)) return false;
    std::string full;
    if (!join_path(path, full)) {
        error = "bad path";
        return false;
    }
    File f = SD.open(full.c_str(), FILE_APPEND);
    if (!f) {
        recover_mount();
        error = "open failed";
        return false;
    }
    size_t put = f.write(reinterpret_cast<const uint8_t*>(data.data()),
                         data.size());
    f.close();
    if (put != data.size()) {
        recover_mount();
        error = "short write";
        return false;
    }
    return true;
}

bool SdFileStore::exists(const std::string& path) {
    if (!mounted_) return false;
    std::string full;
    if (!join_path(path, full)) return false;
    std::string ignored;
    if (!recover_atomic_file(full, ignored)) return false;
    return SD.exists(full.c_str());
}

bool SdFileStore::make_dirs(const std::string& path, std::string& error) {
    error.clear();
    if (!ensure_mounted(error)) return false;
    std::string full;
    if (!join_path(path, full)) {
        error = "bad path";
        return false;
    }
    if (SD.exists(full.c_str())) return true;
    if (!SD.mkdir(full.c_str())) {
        error = "mkdir failed";
        return false;
    }
    return true;
}

std::vector<std::string> SdFileStore::list_dir(const std::string& path,
                                               size_t max_entries,
                                               std::string& error) {
    std::vector<std::string> entries;
    error.clear();
    if (!ensure_mounted(error)) return entries;
    std::string full;
    if (!join_path(path, full)) {
        error = "bad path";
        return entries;
    }
    File dir = SD.open(full.c_str(), FILE_READ);
    if (!dir || !dir.isDirectory()) {
        if (!dir) recover_mount();
        error = "not a directory";
        return entries;
    }
    if (max_entries == 0) {
        dir.close();
        return entries;
    }
    entries.reserve(max_entries < 64 ? max_entries : 64);
    File entry = dir.openNextFile();
    while (entry) {
        entries.push_back(entry.name());
        entry.close();
        if (entries.size() >= max_entries) break;
        entry = dir.openNextFile();
    }
    dir.close();
    return entries;
}

bool SdFileStore::remove_file(const std::string& path, std::string& error) {
    error.clear();
    if (!ensure_mounted(error)) return false;
    std::string full;
    if (!join_path(path, full)) {
        error = "bad path";
        return false;
    }
    if (!SD.remove(full.c_str())) {
        recover_mount();
        error = "remove failed";
        return false;
    }
    return true;
}

}  // namespace cr
