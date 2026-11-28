#include "cr/wsc_wire.h"

namespace cr {
namespace {

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

}  // namespace

WscDecodeStatus decode_wsc_eapol(const uint8_t* data, size_t size,
                                 WscFrame& out) {
    out = WscFrame{};
    if (data == nullptr) return WscDecodeStatus::Invalid;
    if (size < 4) return WscDecodeStatus::Truncated;

    const uint8_t version = data[0];
    const uint8_t packet_type = data[1];
    const uint16_t eapol_length = read_be16(data + 2);
    if (version < 1 || version > 3) return WscDecodeStatus::Invalid;
    if (packet_type != 0) return WscDecodeStatus::NotWsc;
    if (size < static_cast<size_t>(4) + eapol_length)
        return WscDecodeStatus::Truncated;
    if (size != static_cast<size_t>(4) + eapol_length)
        return WscDecodeStatus::Invalid;

    // EAP header: code, identifier, length, type.
    if (eapol_length < 4) return WscDecodeStatus::Truncated;
    const uint8_t* eap = data + 4;
    const uint8_t code = eap[0];
    if (code != 1 && code != 2) return WscDecodeStatus::NotWsc;
    const uint16_t eap_length = read_be16(eap + 2);
    if (eap_length < 5) return WscDecodeStatus::Truncated;
    if (eap_length != eapol_length) return WscDecodeStatus::Invalid;
    if (eap[4] != 254) return WscDecodeStatus::NotWsc;
    if (eap_length < 14) return WscDecodeStatus::Truncated;

    const uint8_t* expanded = eap + 5;
    if (expanded[0] != 0x00 || expanded[1] != 0x37 ||
        expanded[2] != 0x2a || read_be32(expanded + 3) != 1)
        return WscDecodeStatus::NotWsc;

    const uint8_t opcode_byte = expanded[7];
    if (opcode_byte < 1 || opcode_byte > 6) return WscDecodeStatus::Invalid;
    const uint8_t flags = expanded[8];
    if ((flags & static_cast<uint8_t>(~0x03)) != 0)
        return WscDecodeStatus::Invalid;

    const size_t wsc_header_size = 9;
    const size_t eap_data_size = static_cast<size_t>(eap_length) - 5;
    if (eap_data_size < wsc_header_size) return WscDecodeStatus::Truncated;
    size_t offset = wsc_header_size;
    const bool more_fragments = (flags & 0x01) != 0;
    const bool length_field = (flags & 0x02) != 0;
    uint16_t message_length = 0;
    if (length_field) {
        if (eap_data_size < wsc_header_size + 2)
            return WscDecodeStatus::Truncated;
        message_length = read_be16(expanded + offset);
        offset += 2;
        if (message_length == 0) return WscDecodeStatus::Invalid;
    }

    const size_t payload_size = eap_data_size - offset;
    if (opcode_byte == static_cast<uint8_t>(WscOpcode::FragAck)) {
        if (flags != 0 || payload_size != 0) return WscDecodeStatus::Invalid;
        return WscDecodeStatus::Fragmented;
    }
    if (more_fragments) {
        if (payload_size == 0 || (length_field && message_length <= payload_size))
            return WscDecodeStatus::Invalid;
        return WscDecodeStatus::Fragmented;
    }
    if (length_field && message_length != payload_size)
        return WscDecodeStatus::Invalid;

    out.eap_code = code;
    out.eap_id = eap[1];
    out.opcode = static_cast<WscOpcode>(opcode_byte);
    out.payload = expanded + offset;
    out.payload_size = payload_size;
    return WscDecodeStatus::Ok;
}

}  // namespace cr
