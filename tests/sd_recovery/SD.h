#pragma once
#include <stdint.h>
#include <map>
#include <set>
#include <string>
#include "Arduino.h"
#include "FS.h"
#include "SPI.h"

class FakeSd {
public:
    bool begin(int cs, SPIClass& spi, uint32_t frequency, const char*) {
        last_cs = cs; last_frequency = frequency; last_host = spi.host();
        mounted = true; return true;
    }
    void end() { mounted = false; }
    File open(const char* path, const char* mode, bool create = false);
    bool exists(const char* path) const;
    bool remove(const char* path);
    bool rename(const char* from, const char* to);
    bool mkdir(const char* path);
    void fail_rename(const std::string& from, const std::string& to) {
        fail_from = from; fail_to = to; fail_rename_once = true;
    }
    void clear() { files.clear(); dirs.clear(); fail_rename_once = false; mounted = false; }
    std::map<std::string, std::string> files;
    std::set<std::string> dirs;
    std::string fail_from, fail_to;
    bool fail_rename_once = false;
    bool mounted = false;
    int last_cs = -1, last_host = -1;
    uint32_t last_frequency = 0;
};

extern FakeSd SD;
