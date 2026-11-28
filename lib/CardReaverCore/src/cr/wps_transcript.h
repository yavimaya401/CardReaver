#pragma once

#include <cstdint>

#include "cr/wps_protocol_crypto.h"

namespace cr {

// Stateful transcript binding for a pre-keyed, explicitly authorized WPS
// exchange. This verifies/builds only the Authenticator TLV in M2-M8. It does
// not perform DH/key derivation, PIN processing, transport, or full schema
// validation, and must not be treated as a live WPS implementation.
class WpsTranscript {
public:
    WpsTranscript();
    ~WpsTranscript();

    WpsTranscript(const WpsTranscript&) = delete;
    WpsTranscript& operator=(const WpsTranscript&) = delete;

    bool begin(const uint8_t auth_key[32], const uint8_t e_nonce[16],
               const uint8_t r_nonce[16], HmacSha256Fn hmac);
    bool accept(WpsBytes full);
    bool build(WpsBytes unsigned_message, WpsBuffer& out);
    void reset();
    bool complete() const;

private:
    uint8_t auth_key_[32];
    uint8_t e_nonce_[16];
    uint8_t r_nonce_[16];
    uint8_t previous_message_[kMaxWpsMessageBytes];
    size_t previous_size_;
    HmacSha256Fn hmac_;
    uint8_t step_;
    bool active_;
    void clear_material();
};

}  // namespace cr
