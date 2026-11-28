#include "cr/wps_session_wire.h"

#include "cr/wsc_wire.h"

namespace cr {
namespace {

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

WpsEventDecode map_status(WscDecodeStatus status) {
    switch (status) {
        case WscDecodeStatus::Truncated: return WpsEventDecode::Truncated;
        case WscDecodeStatus::Invalid: return WpsEventDecode::Invalid;
        case WscDecodeStatus::Fragmented: return WpsEventDecode::Fragmented;
        case WscDecodeStatus::NotWsc: return WpsEventDecode::Ignored;
        case WscDecodeStatus::Ok: return WpsEventDecode::Ok;
    }
    return WpsEventDecode::Invalid;
}

bool message_type(const uint8_t* payload, size_t size, uint8_t& type) {
    size_t offset = 0;
    bool found = false;
    while (offset < size) {
        if (size - offset < 4) return false;
        const uint16_t id = read_be16(payload + offset);
        const uint16_t length = read_be16(payload + offset + 2);
        offset += 4;
        if (static_cast<size_t>(length) > size - offset) return false;
        if (id == 0x1022) {
            if (found || length != 1) return false;
            found = true;
            type = payload[offset];
        }
        offset += length;
    }
    return found;
}

}  // namespace

WpsEventDecode decode_wps_registrar_event(const uint8_t* data, size_t size,
                                          WpsInboundEvent& out) {
    out = WpsInboundEvent{};
    if (data == nullptr) return WpsEventDecode::Invalid;
    if (size < 4) return WpsEventDecode::Truncated;
    const uint16_t eapol_length = read_be16(data + 2);
    if (data[0] < 1 || data[0] > 3) return WpsEventDecode::Invalid;
    if (data[1] != 0) return WpsEventDecode::Ignored;
    if (size < static_cast<size_t>(4) + eapol_length)
        return WpsEventDecode::Truncated;
    if (size != static_cast<size_t>(4) + eapol_length)
        return WpsEventDecode::Invalid;

    if (eapol_length >= 4) {
        const uint8_t* eap = data + 4;
        const uint16_t eap_length = read_be16(eap + 2);
        if (eap[0] == 1 && eap_length == eapol_length && eap_length >= 5 &&
            eap[4] == 1) {
            out.kind = WpsPeerEventKind::IdentityRequest;
            out.eap_id = eap[1];
            return WpsEventDecode::Ok;
        }
    }

    WscFrame frame;
    const WscDecodeStatus status = decode_wsc_eapol(data, size, frame);
    if (status != WscDecodeStatus::Ok) return map_status(status);
    if (frame.eap_code != 1) return WpsEventDecode::Ignored;
    if (frame.opcode != WscOpcode::Message && frame.opcode != WscOpcode::Done &&
        frame.opcode != WscOpcode::Nack)
        return WpsEventDecode::Ignored;

    uint8_t type = 0;
    if (!message_type(frame.payload, frame.payload_size, type))
        return WpsEventDecode::Invalid;
    WpsPeerEventKind kind;
    switch (frame.opcode) {
        case WscOpcode::Message:
            switch (type) {
                case 0x04: kind = WpsPeerEventKind::M1; break;
                case 0x07: kind = WpsPeerEventKind::M3; break;
                case 0x09: kind = WpsPeerEventKind::M5; break;
                case 0x0b: kind = WpsPeerEventKind::M7; break;
                default: return WpsEventDecode::Ignored;
            }
            break;
        case WscOpcode::Done:
            if (type != 0x0f) return WpsEventDecode::Ignored;
            kind = WpsPeerEventKind::Done;
            break;
        case WscOpcode::Nack:
            if (type != 0x0e) return WpsEventDecode::Ignored;
            kind = WpsPeerEventKind::Nack;
            break;
        default: return WpsEventDecode::Ignored;
    }

    out.kind = kind;
    out.eap_id = frame.eap_id;
    return WpsEventDecode::Ok;
}

}  // namespace cr
