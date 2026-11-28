#include "cr/wps_commitment.h"

#include "cr/wps_protocol_crypto.h"

namespace cr {

bool wps_compute_commitment(const uint8_t auth_key[32],
                            const uint8_t secret_nonce[16],
                            const uint8_t psk_half[16], const uint8_t pke[192],
                            const uint8_t pkr[192], HmacSha256Fn hmac,
                            uint8_t commitment[32]) {
    if (commitment == nullptr) return false;
    wps_clear(commitment, 32);
    if (auth_key == nullptr || secret_nonce == nullptr || psk_half == nullptr ||
        pke == nullptr || pkr == nullptr || hmac == nullptr) return false;

    uint8_t input[16 + 16 + 192 + 192];
    size_t offset = 0;
    for (size_t i = 0; i != 16; ++i) input[offset++] = secret_nonce[i];
    for (size_t i = 0; i != 16; ++i) input[offset++] = psk_half[i];
    for (size_t i = 0; i != 192; ++i) input[offset++] = pke[i];
    for (size_t i = 0; i != 192; ++i) input[offset++] = pkr[i];
    const bool ok = hmac(auth_key, 32, input, sizeof(input), commitment);
    wps_clear(input, sizeof(input));
    if (!ok) wps_clear(commitment, 32);
    return ok;
}

bool wps_verify_commitment(const uint8_t auth_key[32],
                           const uint8_t secret_nonce[16],
                           const uint8_t psk_half[16], const uint8_t pke[192],
                           const uint8_t pkr[192], HmacSha256Fn hmac,
                           const uint8_t expected[32]) {
    if (expected == nullptr) return false;
    uint8_t calculated[32];
    const bool computed = wps_compute_commitment(auth_key, secret_nonce, psk_half,
                                                 pke, pkr, hmac, calculated);
    const bool matches = computed && wps_constant_equal(calculated, expected, sizeof(calculated));
    wps_clear(calculated, sizeof(calculated));
    return matches;
}

}  // namespace cr
