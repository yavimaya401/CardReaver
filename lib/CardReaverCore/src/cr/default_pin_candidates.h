#pragma once

#include <string>
#include <vector>

#include "cr/types.h"

namespace cr {

struct DefaultPinCandidate {
    std::string pin;        // 8 ASCII digits, valid WPS checksum.
    const char* algorithm;  // Short slug, e.g. "generic-computepin".
    const char* source;     // Citation; see default_pin_candidates.cpp for full detail.
};

// Computes default-WPS-PIN candidates purely from a BSSID, using named,
// individually-sourced published algorithms (full citations in
// default_pin_candidates.cpp). This is candidate GENERATION only: no RF,
// no live PIN submission, no verification that a candidate is correct for
// any specific device. These are algorithms some real devices are
// documented to use -- not a guarantee about the device in front of you.
// Always check a candidate against the cited primary source, and this
// project's router-intel (cr/intel.h) model identification, before
// treating it as anything more than a lead to try by hand.
std::vector<DefaultPinCandidate> default_pin_candidates(const Bssid& bssid);

}  // namespace cr
