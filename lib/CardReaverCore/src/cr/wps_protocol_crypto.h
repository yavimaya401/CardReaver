#pragma once

#include <cstddef>
#include <cstdint>

#include "cr/audit.h"
#include "cr/wps_message_codec.h"

namespace cr {

struct WpsKeys {
    uint8_t auth_key[32];
    uint8_t key_wrap_key[16];
    uint8_t emsk[32];
};

// Derives WPS AuthKey, KeyWrapKey, and EMSK from an already-hashed 32-byte
// DHKey. The caller supplies the audited HMAC-SHA-256 implementation.
bool derive_wps_keys(const uint8_t dh_key[32], const uint8_t enrollee_nonce[16],
                     const uint8_t mac[6], const uint8_t registrar_nonce[16],
                     HmacSha256Fn hmac, WpsKeys& out);

// Computes the first eight bytes of HMAC-SHA-256 over the concatenation of
// the previous full WPS message and current message prefix (before Authenticator).
bool wps_authenticator(const uint8_t auth_key[32], WpsBytes previous,
                       WpsBytes current_without_auth, HmacSha256Fn hmac,
                       uint8_t out[8]);

using WpsAesCbcFn = bool (*)(bool encrypt, const uint8_t key[16],
                             const uint8_t iv[16], const uint8_t* in,
                             size_t size, uint8_t* out);

// Wraps attribute TLVs by appending the mandatory Key Wrap Authenticator
// (0x101e), applying PKCS#7 padding and AES-128-CBC, and prefixing the IV.
// Inputs must not overlap out's storage; out is cleared before processing.
bool wrap_wps_settings(const uint8_t auth_key[32], const uint8_t wrap_key[16],
                       const uint8_t iv[16], WpsBytes attrs, HmacSha256Fn hmac,
                       WpsAesCbcFn aes_cbc, WpsBuffer& out);

// Decrypts the IV-prefixed AES-128-CBC settings blob, removes PKCS#7 padding,
// then verifies and removes the mandatory terminal Key Wrap Authenticator
// before releasing attributes.
// Inputs must not overlap out's storage; out is cleared before processing.
bool unwrap_wps_settings(const uint8_t auth_key[32], const uint8_t wrap_key[16],
                         WpsBytes wrapped, HmacSha256Fn hmac,
                         WpsAesCbcFn aes_cbc, WpsBuffer& out);

bool wps_constant_equal(const uint8_t* a, const uint8_t* b, size_t size);
void wps_clear(void* data, size_t size);

// Derives one WPS PSK half from a device password (PIN digits, ASCII) per
// the hostap formula confirmed in src/wps/wps_common.c:wps_derive_psk --
// PSK_half = first 16 bytes of HMAC-SHA256(AuthKey, ascii_half), where the
// ASCII PIN is split into a first half of length (len+1)/2 and a second
// half of length len/2 (for an 8-digit PIN: 4 + 4, with the checksum digit
// included in the second half). This is PIN-half derivation only -- it
// performs no PIN search, generation, or validation itself.
bool wps_derive_psk_half(const uint8_t auth_key[32], const uint8_t* ascii_half,
                         size_t ascii_half_len, HmacSha256Fn hmac, uint8_t out[16]);

}  // namespace cr
