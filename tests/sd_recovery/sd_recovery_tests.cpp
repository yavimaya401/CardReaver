#include "sd_store.h"
#include "SD.h"
#include <cassert>
#include <iostream>

using namespace cr;

int main() {
    SD.clear();
    SdFileStore store;
    std::string value, error;
    assert(store.begin());
    assert(SD.last_cs == 12 && SD.last_host == FSPI);
    assert(SD.last_frequency == 25000000);

    // Simulate power loss after primary -> .bak and before .tmp -> primary.
    SD.files["/sdcard/catalog.bak"] = "known-good";
    SD.files["/sdcard/catalog.tmp"] = "partial-new-data";
    assert(store.read_file("/catalog", 64, value, error));
    assert(value == "known-good");
    assert(SD.files.count("/sdcard/catalog.bak") == 0);
    assert(SD.files.count("/sdcard/catalog.tmp") == 0);

    // Inject failure promoting temp after moving the old primary. The store
    // must restore the backup and return failure without destroying old data.
    SD.files["/sdcard/catalog"] = "previous";
    SD.fail_rename("/catalog.tmp", "/catalog");
    assert(!store.write_file("/catalog", "replacement", true, error));
    assert(SD.files["/sdcard/catalog"] == "previous");
    assert(store.read_file("/catalog", 64, value, error) && value == "previous");
    assert(SD.files.count("/sdcard/catalog.tmp") == 0);

    // A lone temp is unverifiable and must not be promoted.
    SD.files["/sdcard/orphan.tmp"] = "partial";
    assert(!store.read_file("/orphan", 64, value, error));
    assert(SD.files.count("/sdcard/orphan") == 0);
    assert(SD.files.count("/sdcard/orphan.tmp") == 0);

    SD.files["/sdcard/bounded"] = "12345";
    assert(!store.read_file("/bounded", 4, value, error));
    assert(error == "file too large");
    assert(store.read_file("/bounded", 5, value, error) && value == "12345");
    assert(!store.read_file("/../escape", 64, value, error) && error == "bad path");
    assert(!store.read_file("/./dot", 64, value, error) && error == "bad path");

    // Arduino FS paths are relative to /sdcard. The fake maps API path
    // /cardreaver/example to the underlying /sdcard/cardreaver/example.
    assert(store.write_file("/cardreaver/example", "saved", false, error));
    assert(SD.files["/sdcard/cardreaver/example"] == "saved");
    assert(SD.files.count("/sdcard/sdcard/cardreaver/example") == 0);
    assert(store.read_file("/cardreaver/example", 16, value, error));
    assert(value == "saved");

    std::cout << "SD recovery fault-injection tests passed\n";
    return 0;
}
