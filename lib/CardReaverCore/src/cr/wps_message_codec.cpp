#include "cr/wps_message_codec.h"

#include <cstring>
#include <limits>

namespace cr {
namespace {

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

void write_be16(uint8_t* p, uint16_t value) {
    p[0] = static_cast<uint8_t>(value >> 8);
    p[1] = static_cast<uint8_t>(value);
}

bool valid_type(uint8_t value) {
    switch (value) {
        case 4: case 5: case 7: case 8: case 9: case 10: case 11: case 12:
        case 13: case 14: case 15: return true;
        default: return false;
    }
}

bool response_opcode(WpsMessageType type, uint8_t& opcode) {
    switch (type) {
        case WpsMessageType::M1: case WpsMessageType::M2: case WpsMessageType::M3:
        case WpsMessageType::M4: case WpsMessageType::M5: case WpsMessageType::M6:
        case WpsMessageType::M7: case WpsMessageType::M8: opcode = 4; return true;
        case WpsMessageType::Ack: opcode = 2; return true;
        case WpsMessageType::Nack: opcode = 3; return true;
        case WpsMessageType::Done: opcode = 5; return true;
    }
    return false;
}

}  // namespace

bool parse_wps_message(WpsBytes input, WpsMessageView& out) {
    if (input.data == nullptr || input.size == 0 || input.size > kMaxWpsMessageBytes)
        return false;
    bool have_version = false, have_type = false;
    bool have_enrollee = false, have_registrar = false, have_auth = false;
    WpsMessageView parsed = {};
    parsed.authenticated_size = input.size;
    size_t offset = 0;
    while (offset < input.size) {
        if (input.size - offset < 4) return false;
        const uint16_t id = read_be16(input.data + offset);
        const uint16_t length = read_be16(input.data + offset + 2);
        const size_t value_offset = offset + 4;
        if (static_cast<size_t>(length) > input.size - value_offset) return false;
        const uint8_t* value = input.data + value_offset;
        if (have_auth) return false;
        switch (id) {
            case 0x104a:
                if (have_version || length != 1 || (value[0] != 0x10 && value[0] != 0x20)) return false;
                have_version = true;
                break;
            case 0x1022:
                if (have_type || length != 1 || !valid_type(value[0])) return false;
                parsed.type = static_cast<WpsMessageType>(value[0]);
                have_type = true;
                break;
            case 0x101a:
                if (have_enrollee || length != 16) return false;
                parsed.enrollee_nonce = WpsBytes(value, length); have_enrollee = true;
                break;
            case 0x1039:
                if (have_registrar || length != 16) return false;
                parsed.registrar_nonce = WpsBytes(value, length); have_registrar = true;
                break;
            case 0x1005:
                if (length != 8) return false;
                parsed.authenticator = WpsBytes(value, length);
                parsed.authenticated_size = offset;
                have_auth = true;
                break;
            default: break;
        }
        offset = value_offset + length;
    }
    if (!have_version || !have_type) return false;
    out = parsed;
    return true;
}

bool append_wps_tlv(WpsBuffer& buffer, uint16_t type, WpsBytes value) {
    if (buffer.size > kMaxWpsMessageBytes || value.size > 0xffff ||
        (value.size != 0 && value.data == nullptr) ||
        value.size > kMaxWpsMessageBytes - buffer.size ||
        kMaxWpsMessageBytes - buffer.size - value.size < 4) return false;
    uint8_t* dst = buffer.data + buffer.size;
    write_be16(dst, type);
    write_be16(dst + 2, static_cast<uint16_t>(value.size));
    if (value.size) std::memcpy(dst + 4, value.data, value.size);
    buffer.size += 4 + value.size;
    return true;
}

bool encode_wps_response(uint8_t id, WpsMessageType type, WpsBytes payload,
                         uint8_t* out, size_t capacity, size_t& written) {
    written = 0;
    uint8_t opcode = 0;
    if (!response_opcode(type, opcode) || out == nullptr ||
        (payload.size && payload.data == nullptr) || payload.size > kMaxWpsMessageBytes)
        return false;
    WpsMessageView parsed = {};
    if (payload.size == 0 || !parse_wps_message(payload, parsed) || parsed.type != type)
        return false;
    const size_t total = 4 + 5 + 8 + 1 + payload.size;
    if (total > capacity || total - 4 > 0xffff) return false;
    // Move before writing the EAPOL/EAP headers so payloads sourced from any
    // portion of the output buffer remain intact.
    if (payload.size) std::memmove(out + 18, payload.data, payload.size);
    out[0] = 2; out[1] = 0;
    write_be16(out + 2, static_cast<uint16_t>(total - 4));
    uint8_t* eap = out + 4;
    eap[0] = 2; eap[1] = id;
    write_be16(eap + 2, static_cast<uint16_t>(total - 4));
    eap[4] = 254;
    uint8_t* expanded = eap + 5;
    expanded[0] = 0x00; expanded[1] = 0x37; expanded[2] = 0x2a;
    expanded[3] = 0; expanded[4] = 0; expanded[5] = 0; expanded[6] = 1;
    expanded[7] = opcode; expanded[8] = 0;
    written = total;
    return true;
}

}  // namespace cr
