#include "cr/vendor_id.h"

#include <cstring>

namespace cr {
namespace {

struct OuiEntry {
    uint8_t oui[3];
    const char* vendor;
};

// Each prefix below was read directly (grep, not summarized) from IEEE's
// live public OUI registry at https://standards-oui.ieee.org/oui/oui.txt
// on 2026-11-28. Companies hold many more OUIs than listed here; this is a
// small, illustrative subset covering common home-router/networking
// vendors, not an exhaustive registry. Matching only identifies the OUI's
// registrant, which may be a Wi-Fi chipset/module maker rather than the
// router's own brand.
constexpr OuiEntry kKnownOuis[] = {
    {{0x40, 0x5d, 0x82}, "NETGEAR"},
    {{0xdc, 0xef, 0x09}, "NETGEAR"},
    {{0x10, 0x0c, 0x6b}, "NETGEAR"},
    {{0x34, 0xf7, 0x16}, "TP-Link"},
    {{0x54, 0xa7, 0x03}, "TP-Link"},
    {{0xb0, 0xbe, 0x76}, "TP-Link"},
    {{0xbc, 0x22, 0x28}, "D-Link"},
    {{0xa0, 0xa3, 0xf0}, "D-Link"},
    {{0xbc, 0x0f, 0x9a}, "D-Link"},
    {{0x00, 0x1d, 0x7e}, "Linksys (Cisco)"},
    {{0x00, 0x14, 0xbf}, "Linksys (Cisco)"},
    {{0x48, 0xf8, 0xb3}, "Linksys (Cisco)"},
    {{0xd8, 0xec, 0x5e}, "Belkin"},
    {{0xe8, 0x9f, 0x80}, "Belkin"},
    {{0x58, 0xef, 0x68}, "Belkin"},
    {{0x00, 0x26, 0x18}, "ASUS"},
    {{0x04, 0x92, 0x26}, "ASUS"},
    {{0x18, 0x31, 0xbf}, "ASUS"},
    {{0x78, 0x2d, 0x7e}, "TRENDnet"},
    {{0x00, 0x14, 0xd1}, "TRENDnet"},
    {{0xd8, 0xeb, 0x97}, "TRENDnet"},
    {{0xb4, 0x0f, 0x3b}, "Tenda"},
    {{0xcc, 0x2d, 0x21}, "Tenda"},
    {{0xb8, 0x3a, 0x08}, "Tenda"},
    {{0x2c, 0x30, 0x1a}, "Technicolor"},
    {{0x1c, 0xe4, 0xdd}, "Technicolor"},
    {{0xf0, 0x16, 0x28}, "Technicolor"},
    {{0x58, 0x1d, 0xd8}, "Sagemcom"},
    {{0xc0, 0x3c, 0x04}, "Sagemcom"},
    {{0x8c, 0xfd, 0xde}, "Sagemcom"},
    {{0xfc, 0x2b, 0xb2}, "Actiontec"},
    {{0xa0, 0xa3, 0xe2}, "Actiontec"},
    {{0x18, 0x1b, 0xeb}, "Actiontec"},
    {{0x04, 0x09, 0x86}, "Arcadyan"},
    {{0x18, 0xa5, 0xff}, "Arcadyan"},
    {{0x84, 0x90, 0x0a}, "Arcadyan"},
    {{0xf8, 0x0d, 0xa9}, "Zyxel"},
    {{0xf0, 0x9f, 0xc2}, "Ubiquiti"},
    {{0x80, 0x2a, 0xa8}, "Ubiquiti"},
    {{0x78, 0x8a, 0x20}, "Ubiquiti"},
    {{0xe0, 0x06, 0x30}, "Huawei"},
    {{0xd8, 0xda, 0xf1}, "Huawei"},
    {{0x70, 0x66, 0xb9}, "Huawei"},
    {{0xcc, 0xeb, 0x5e}, "Xiaomi"},
    {{0xb8, 0xea, 0x98}, "Xiaomi"},
    {{0xd4, 0x8a, 0xfc}, "Espressif (this project's own chip vendor)"},
    {{0xe4, 0x65, 0xb8}, "Espressif (this project's own chip vendor)"},
};

}  // namespace

VendorIdResult identify_vendor_by_oui(const Bssid& bssid) {
    for (const auto& entry : kKnownOuis) {
        if (std::memcmp(bssid.octets, entry.oui, 3) == 0) {
            return VendorIdResult{true, VendorIdSource::Oui, entry.vendor};
        }
    }
    return VendorIdResult{false, VendorIdSource::Unknown, ""};
}

VendorIdResult identify_vendor(const Bssid& bssid, const char* wps_manufacturer,
                               bool wps_manufacturer_present) {
    if (wps_manufacturer_present && wps_manufacturer != nullptr && wps_manufacturer[0] != '\0') {
        return VendorIdResult{true, VendorIdSource::WpsManufacturer, wps_manufacturer};
    }
    return identify_vendor_by_oui(bssid);
}

}  // namespace cr
