#pragma once

#include <cstddef>
#include <cstdint>

namespace cr {

enum class WscDecodeStatus {
    Ok,
    NotWsc,
    Truncated,
    Invalid,
    Fragmented
};

enum class WscOpcode : uint8_t {
    Start = 1,
    Ack = 2,
    Nack = 3,
    Message = 4,
    Done = 5,
    FragAck = 6
};

struct WscFrame {
    uint8_t eap_code = 0;
    uint8_t eap_id = 0;
    WscOpcode opcode = WscOpcode::Start;
    const uint8_t* payload = nullptr;
    size_t payload_size = 0;
};

// Decode one EAPOL packet containing an EAP Expanded WSC frame.
// The input excludes Ethernet headers and link-layer padding. Payload bytes
// borrow storage from the input buffer and are not parsed as WSC attributes.
// This framing-only decoder cannot determine whether an isolated frame belongs
// to a preceding fragment or is the final fragment of a reassembled message.
WscDecodeStatus decode_wsc_eapol(const uint8_t* data, size_t size,
                                 WscFrame& out);

}  // namespace cr
