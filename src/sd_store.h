#pragma once

// SD-over-SPI implementation of the CardReaverCore FileStore interface.
// Reads and writes are size-bounded; the root directory is fixed at /cardreaver.

#include <string>
#include <vector>

#include "cr/storage.h"

namespace cr {

class SdFileStore : public FileStore {
public:
    // Mount microSD over the Cardputer ADV SPI pins (SCK 40, MISO 39,
    // MOSI 14, CS 12). Returns false when no card is present.
    bool begin();
    bool mounted() const { return mounted_; }
    void end();

    // FileStore interface
    bool read_file(const std::string& path, size_t max_bytes, std::string& out,
                   std::string& error) override;
    bool write_file(const std::string& path, const std::string& data,
                    bool atomic, std::string& error) override;
    bool append_file(const std::string& path, const std::string& data,
                     std::string& error) override;
    bool exists(const std::string& path) override;
    bool make_dirs(const std::string& path, std::string& error) override;
    std::vector<std::string> list_dir(const std::string& path,
                                      size_t max_entries,
                                      std::string& error) override;
    bool remove_file(const std::string& path, std::string& error) override;

private:
    bool ensure_mounted(std::string& error);
    void reset_mount();
    void recover_mount();
    bool mounted_ = false;
};

}  // namespace cr
