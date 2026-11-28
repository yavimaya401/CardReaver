#pragma once

#include "cr/types.h"

namespace cr {

enum class VendorIdSource {
    Unknown,
    WpsManufacturer,  // Taken directly from the WPS IE's advertised Manufacturer string.
    Oui,              // Matched the BSSID's first 3 bytes against a known OUI table.
};

// Plain aggregate (no default member initializers, so brace-init works
// under this project's pinned -std=c++11); identify_vendor_by_oui's
// not-found path returns {false, VendorIdSource::Unknown, ""} explicitly.
struct VendorIdResult {
    bool known;
    VendorIdSource source;
    const char* vendor;  // Static storage; empty when !known.
};

// Looks up only the BSSID's OUI (first 3 octets) against a small, manually
// curated table (see vendor_id.cpp) checked against the live IEEE public
// registry (https://standards-oui.ieee.org/oui/oui.txt) on 2026-11-28. This
// identifies the chipset/NIC *manufacturer* registrant for that OUI, which
// is frequently but not always the same company as the router's brand
// (many "vendor" routers use another company's Wi-Fi module). It is
// identity information only, never a vulnerability or default-credential
// claim.
VendorIdResult identify_vendor_by_oui(const Bssid& bssid);

// Prefers an already-parsed WPS IE Manufacturer string (from cr::WpsInfo,
// see wps.h) when present and non-empty -- that is the device's own
// self-reported identity, a stronger signal than an OUI table lookup -- and
// falls back to identify_vendor_by_oui otherwise.
VendorIdResult identify_vendor(const Bssid& bssid, const char* wps_manufacturer,
                               bool wps_manufacturer_present);

}  // namespace cr
