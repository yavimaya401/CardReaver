// Cross-checks cr::default_pin_candidates against independently computed
// reference values. The EasyBox and generic-computepin reference PINs
// below were computed by a from-scratch Python reimplementation of each
// published algorithm (SEC Consult's advisory PoC; bertof/WPS-pin-
// generator's Generator.cpp), run for the advisory's own example BSSID
// (38:22:9D:11:22:33), independently of this C++ port -- not copied from
// either upstream source's own output (neither publishes one for this
// exact BSSID).

#include "cr/default_pin_candidates.h"

#include <cassert>
#include <cstring>

using namespace cr;

namespace {

Bssid bssid(uint8_t a, uint8_t b, uint8_t c, uint8_t d, uint8_t e, uint8_t f) {
    Bssid x;
    x.octets[0] = a; x.octets[1] = b; x.octets[2] = c;
    x.octets[3] = d; x.octets[4] = e; x.octets[5] = f;
    return x;
}

void known_answer_example_bssid() {
    const auto candidates = default_pin_candidates(bssid(0x38, 0x22, 0x9d, 0x11, 0x22, 0x33));
    assert(candidates.size() == 2);
    bool found_generic = false, found_easybox = false;
    for (const auto& c : candidates) {
        assert(c.pin.size() == 8);
        for (char digit : c.pin) assert(digit >= '0' && digit <= '9');
        if (std::strcmp(c.algorithm, "generic-computepin") == 0) {
            found_generic = true;
            assert(c.pin == "11228677");
        } else if (std::strcmp(c.algorithm, "arcadyan-easybox") == 0) {
            found_easybox = true;
            assert(c.pin == "08413147");
        }
    }
    assert(found_generic && found_easybox);
}

void generic_left_pads_short_results() {
    // Last 3 bytes = 0x0000AB = 171; mod 10,000,000 is well under 7
    // digits, exercising the left-zero-pad path.
    const auto candidates = default_pin_candidates(bssid(0, 0, 0, 0, 0, 0xab));
    bool checked = false;
    for (const auto& c : candidates) {
        if (std::strcmp(c.algorithm, "generic-computepin") == 0) {
            assert(c.pin == "00001717");
            checked = true;
        }
    }
    assert(checked);
}

void checksum_is_always_valid() {
    // The 8th digit must always satisfy the standard WPS checksum,
    // regardless of input -- a basic structural invariant independent of
    // the known-answer checks above.
    for (int trial = 0; trial < 50; ++trial) {
        const auto candidates = default_pin_candidates(bssid(
            static_cast<uint8_t>(trial), static_cast<uint8_t>(trial * 3),
            static_cast<uint8_t>(trial * 7), static_cast<uint8_t>(trial * 11),
            static_cast<uint8_t>(trial * 13), static_cast<uint8_t>(trial * 17)));
        for (const auto& c : candidates) {
            unsigned sum = 0;
            for (size_t i = 0; i < 7; ++i)
                sum += static_cast<unsigned>(c.pin[i] - '0') * ((i % 2) ? 1u : 3u);
            const unsigned expected = (10 - sum % 10) % 10;
            assert(static_cast<unsigned>(c.pin[7] - '0') == expected);
        }
    }
}

}  // namespace

int main() {
    known_answer_example_bssid();
    generic_left_pads_short_results();
    checksum_is_always_valid();
    return 0;
}
