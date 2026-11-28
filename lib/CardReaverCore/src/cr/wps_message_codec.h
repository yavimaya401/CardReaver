#pragma once

#include <cstddef>
#include <cstdint>

namespace cr {

constexpr size_t kMaxWpsMessageBytes = 1024;

enum class WpsMessageType : uint8_t {
    M1 = 4, M2 = 5, M3 = 7, M4 = 8, M5 = 9, M6 = 10, M7 = 11, M8 = 12,
    Ack = 13, Nack = 14, Done = 15
};

struct WpsBytes {
    const uint8_t* data;
    size_t size;
    WpsBytes(const uint8_t* p = nullptr, size_t n = 0) : data(p), size(n) {}
};

struct WpsBuffer {
    uint8_t data[kMaxWpsMessageBytes];
    size_t size = 0;
};

struct WpsMessageView {
    WpsMessageType type;
    WpsBytes enrollee_nonce, registrar_nonce, authenticator;
    size_t authenticated_size;
};

bool parse_wps_message(WpsBytes input, WpsMessageView& out);
bool append_wps_tlv(WpsBuffer& buffer, uint16_t type, WpsBytes value);
// payload must be one complete, valid WPS message matching type. Overlapping
// payload and output storage is supported.
bool encode_wps_response(uint8_t id, WpsMessageType type, WpsBytes payload,
                         uint8_t* out, size_t capacity, size_t& written);

}  // namespace cr
