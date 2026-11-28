#pragma once

#include <cstdint>

#include "cr/audit.h"

namespace cr {

// Computes one WPS secret-nonce commitment using the hostap formula:
// HMAC-SHA256(AuthKey, secret_nonce || psk_half || PKE || PKR).
// PKE is the exact 192-byte enrollee public key and PKR is the exact 192-byte
// registrar public key, in that order. The PSK half is already derived; this
// function does not accept PINs, derive candidates, or perform RF operations.
bool wps_compute_commitment(const uint8_t auth_key[32],
                           const uint8_t secret_nonce[16],
                           const uint8_t psk_half[16], const uint8_t pke[192],
                           const uint8_t pkr[192], HmacSha256Fn hmac,
                           uint8_t commitment[32]);

// Computes and constant-time compares a commitment against a supplied value.
bool wps_verify_commitment(const uint8_t auth_key[32],
                           const uint8_t secret_nonce[16],
                           const uint8_t psk_half[16], const uint8_t pke[192],
                           const uint8_t pkr[192], HmacSha256Fn hmac,
                           const uint8_t expected[32]);

}  // namespace cr
