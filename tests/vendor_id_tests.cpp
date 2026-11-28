#include "cr/vendor_id.h"

#include <cassert>
#include <cstring>

using namespace cr;

namespace {

Bssid bssid(uint8_t a, uint8_t b, uint8_t c, uint8_t d = 0, uint8_t e = 0, uint8_t f = 0) {
    Bssid x;
    x.octets[0] = a; x.octets[1] = b; x.octets[2] = c;
    x.octets[3] = d; x.octets[4] = e; x.octets[5] = f;
    return x;
}

void oui_match() {
    const auto r = identify_vendor_by_oui(bssid(0x40, 0x5d, 0x82, 1, 2, 3));
    assert(r.known && r.source == VendorIdSource::Oui);
    assert(std::strcmp(r.vendor, "NETGEAR") == 0);
}

void oui_unknown() {
    const auto r = identify_vendor_by_oui(bssid(0xaa, 0xbb, 0xcc));
    assert(!r.known);
    assert(r.vendor[0] == '\0');
}

void wps_manufacturer_preferred_over_oui() {
    // Even though this OUI matches NETGEAR, an explicit WPS-advertised
    // manufacturer string must win -- it's the device's own self-report.
    const auto r = identify_vendor(bssid(0x40, 0x5d, 0x82), "Acme Router Co", true);
    assert(r.known && r.source == VendorIdSource::WpsManufacturer);
    assert(std::strcmp(r.vendor, "Acme Router Co") == 0);
}

void falls_back_to_oui_when_no_wps_manufacturer() {
    const auto r = identify_vendor(bssid(0xbc, 0x22, 0x28), nullptr, false);
    assert(r.known && r.source == VendorIdSource::Oui);
    assert(std::strcmp(r.vendor, "D-Link") == 0);
}

void empty_wps_manufacturer_falls_back() {
    const auto r = identify_vendor(bssid(0xbc, 0x22, 0x28), "", true);
    assert(r.known && r.source == VendorIdSource::Oui);
}

}  // namespace

int main() {
    oui_match();
    oui_unknown();
    wps_manufacturer_preferred_over_oui();
    falls_back_to_oui_when_no_wps_manufacturer();
    empty_wps_manufacturer_falls_back();
    return 0;
}
