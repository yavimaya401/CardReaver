#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

#include "cr/wsc_wire.h"

namespace {

int failures = 0;

void check(bool condition, const char* description) {
    if (!condition) {
        ++failures;
        std::fprintf(stderr, "FAIL: %s\n", description);
    }
}

// Construct a synthetic EAPOL/EAP Expanded WSC packet. No radio data is used.
std::vector<uint8_t> frame(uint8_t code, uint8_t id, uint8_t opcode,
                           uint8_t flags, const std::vector<uint8_t>& body,
                           bool length_field = false, uint16_t declared = 0) {
    std::vector<uint8_t> eap;
    eap.push_back(code); eap.push_back(id);
    const size_t expanded_header = length_field ? 16 : 14;
    const uint16_t eap_len = static_cast<uint16_t>(expanded_header + body.size());
    eap.push_back(static_cast<uint8_t>((eap_len >> 8) & 0xff));
    eap.push_back(static_cast<uint8_t>(eap_len & 0xff));
    eap.push_back(254); // EAP Expanded
    eap.push_back(0x00); eap.push_back(0x37); eap.push_back(0x2a); // Wi-Fi Alliance
    eap.push_back(0); eap.push_back(0); eap.push_back(0); eap.push_back(1); // Vendor type 1
    eap.push_back(opcode); eap.push_back(flags);
    if (length_field) {
        if (declared == 0) declared = static_cast<uint16_t>(body.size());
        eap.push_back(static_cast<uint8_t>((declared >> 8) & 0xff));
        eap.push_back(static_cast<uint8_t>(declared & 0xff));
    }
    eap.insert(eap.end(), body.begin(), body.end());

    std::vector<uint8_t> result;
    result.push_back(2); // EAPOL version
    result.push_back(0); // EAP packet
    result.push_back(static_cast<uint8_t>((eap.size() >> 8) & 0xff));
    result.push_back(static_cast<uint8_t>(eap.size() & 0xff));
    result.insert(result.end(), eap.begin(), eap.end());
    return result;
}

bool decodes(const std::vector<uint8_t>& bytes, cr::WscFrame& out) {
    return cr::decode_wsc_eapol(bytes.empty() ? 0 : &bytes[0], bytes.size(), out)
        == cr::WscDecodeStatus::Ok;
}

void expect_status(const std::vector<uint8_t>& bytes, cr::WscDecodeStatus status,
                   const char* description) {
    cr::WscFrame out = {};
    check(cr::decode_wsc_eapol(bytes.empty() ? 0 : &bytes[0], bytes.size(), out) == status,
          description);
}

void valid_directions_and_sequence() {
    const uint8_t opcodes[] = {1, 2, 4, 4, 4, 4, 4, 4, 4, 4, 4, 5};
    const uint8_t codes[] = {1, 2, 1, 2, 1, 2, 1, 2, 1, 2, 1, 2};
    for (size_t i = 0; i < sizeof(opcodes); ++i) {
        std::vector<uint8_t> payload;
        payload.push_back(static_cast<uint8_t>(0x40 + i));
        std::vector<uint8_t> bytes = frame(codes[i], static_cast<uint8_t>(i + 1), opcodes[i], 0, payload);
        cr::WscFrame out = {};
        check(decodes(bytes, out), "synthetic WSC sequence frame decodes");
        if (decodes(bytes, out)) {
            check(out.eap_code == codes[i], "EAP direction/code preserved");
            check(out.eap_id == static_cast<uint8_t>(i + 1), "EAP identifier preserved");
            check(static_cast<uint8_t>(out.opcode) == opcodes[i], "WSC opcode preserved");
            check(out.payload_size == 1 && out.payload[0] == payload[0], "payload view preserved");
        }
    }
    const uint8_t opcodes2[] = {3, 6};
    for (size_t i = 0; i < 2; ++i) {
        std::vector<uint8_t> bytes = frame(2, 40 + static_cast<uint8_t>(i), opcodes2[i], 0,
                                          std::vector<uint8_t>());
        expect_status(bytes, opcodes2[i] == 6 ? cr::WscDecodeStatus::Fragmented
                                             : cr::WscDecodeStatus::Ok,
                      "NACK and FragAck decode");
    }
}

void fragmentation_and_output_reset() {
    std::vector<uint8_t> body(8, 0x5a);
    std::vector<uint8_t> fragmented = frame(1, 3, 4, 3, body, true, 256);
    expect_status(fragmented, cr::WscDecodeStatus::Fragmented, "MF fragment reported as fragmented");
    std::vector<uint8_t> first = frame(1, 3, 4, 3, body, true, 256);
    expect_status(first, cr::WscDecodeStatus::Fragmented, "LF first fragment reported as fragmented");

    cr::WscFrame out = {};
    std::vector<uint8_t> valid = frame(1, 1, 4, 0, body);
    check(decodes(valid, out), "valid frame decodes before reset check");
    std::vector<uint8_t> bad = frame(1, 1, 4, 0x80, body);
    check(cr::decode_wsc_eapol(&bad[0], bad.size(), out) == cr::WscDecodeStatus::Invalid,
          "invalid frame rejected");
    check(out.payload == 0 && out.payload_size == 0, "output reset after failed decode");
}

void malformed_and_non_wsc() {
    std::vector<uint8_t> base = frame(1, 1, 4, 0, std::vector<uint8_t>(3, 7));
    std::vector<uint8_t> bad = base;
    bad[3]--; // EAPOL declared length inconsistent
    expect_status(bad, cr::WscDecodeStatus::Invalid, "inconsistent EAPOL length rejected");
    bad = base; bad[8] = 1; // EAP expanded type mismatch
    expect_status(bad, cr::WscDecodeStatus::NotWsc, "different EAP type is not WSC");
    bad = base; bad[9] = 1; // vendor mismatch
    expect_status(bad, cr::WscDecodeStatus::NotWsc, "different vendor is not WSC");
    bad = base; bad[15] = 2; // vendor type mismatch
    expect_status(bad, cr::WscDecodeStatus::NotWsc, "different vendor type is not WSC");
    bad = base; bad[16] = 7; // unsupported opcode
    expect_status(bad, cr::WscDecodeStatus::Invalid, "unsupported opcode rejected");
    bad = base; bad[17] = 0x80; // reserved flags
    expect_status(bad, cr::WscDecodeStatus::Invalid, "reserved WSC flags rejected");
    bad = base; bad[17] = 2; // LF on non-Start
    expect_status(bad, cr::WscDecodeStatus::Invalid, "LF on non-Start rejected");

    std::vector<uint8_t> with_length = frame(1, 2, 1, 3, std::vector<uint8_t>(2, 0x11), true, 20);
    expect_status(with_length, cr::WscDecodeStatus::Fragmented, "Start with LF identified as fragment");
    with_length = frame(1, 2, 1, 2, std::vector<uint8_t>(2, 0x11), true, 1);
    expect_status(with_length, cr::WscDecodeStatus::Invalid, "LF total smaller than fragment rejected");
}

void truncation_and_null() {
    std::vector<uint8_t> bytes = frame(1, 7, 4, 0, std::vector<uint8_t>(5, 9));
    for (size_t n = 0; n < bytes.size(); ++n) {
        cr::WscFrame out = {};
        const cr::WscDecodeStatus status = cr::decode_wsc_eapol(&bytes[0], n, out);
        check(status == cr::WscDecodeStatus::Truncated,
              "every proper prefix of WSC packet is truncated");
        check(out.payload == 0 && out.payload_size == 0,
              "truncated decode leaves output reset");
    }
    cr::WscFrame out = {};
    check(cr::decode_wsc_eapol(0, bytes.size(), out) == cr::WscDecodeStatus::Invalid,
          "null input rejected");
    check(out.payload == 0 && out.payload_size == 0, "null decode resets output");
}

void deterministic_bounded_fuzz() {
    uint32_t state = 0x91e10da5u;
    for (size_t trial = 0; trial < 12000; ++trial) {
        state = state * 1664525u + 1013904223u;
        const size_t n = (state >> 24) % 80;
        std::vector<uint8_t> bytes(n);
        for (size_t i = 0; i < n; ++i) {
            state = state * 1664525u + 1013904223u;
            bytes[i] = static_cast<uint8_t>(state >> 24);
        }
        cr::WscFrame out = {};
        const cr::WscDecodeStatus status = cr::decode_wsc_eapol(
            bytes.empty() ? 0 : &bytes[0], bytes.size(), out);
        if (status != cr::WscDecodeStatus::Ok && status != cr::WscDecodeStatus::Fragmented) {
            check(out.payload == 0 && out.payload_size == 0,
                  "fuzz failure path leaves output reset");
        } else {
            check(out.payload_size == 0 || out.payload != 0,
                  "fuzz success payload pointer is coherent");
            check(out.payload_size <= n, "fuzz success payload is bounded by input");
        }
    }
}

} // namespace

int main() {
    valid_directions_and_sequence();
    fragmentation_and_output_reset();
    malformed_and_non_wsc();
    truncation_and_null();
    deterministic_bounded_fuzz();
    std::printf("WSC wire tests: %s (%d failures)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
