#pragma once

#include <cstddef>
#include <cstdint>

namespace cr {

bool wps_mbedtls_hmac_sha256(const uint8_t* key, size_t key_size,
                             const uint8_t* message, size_t message_size,
                             uint8_t out[32]);
bool wps_mbedtls_aes_cbc(bool encrypt, const uint8_t key[16],
                         const uint8_t iv[16], const uint8_t* in,
                         size_t size, uint8_t* out);

using WpsMbedtlsRngFn = int (*)(void*, unsigned char*, size_t);
// Generates a fresh Group 5 key pair, derives a zero-padded 192-byte shared
// secret from the exact 192-byte peer key, then hashes all 192 bytes. The
// public_key and dh_key outputs must be writable and must not overlap inputs
// or one another.
bool wps_mbedtls_dh_group5_sha256(const uint8_t peer_public[192],
                                  WpsMbedtlsRngFn rng, void* rng_context,
                                  uint8_t public_key[192], uint8_t dh_key[32]);

}  // namespace cr
