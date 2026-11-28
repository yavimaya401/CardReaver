#include "cr/wps_protocol_crypto.h"

#include <cstring>

namespace cr {
namespace {

constexpr size_t kMaxWpsMessage = 1024;
constexpr char kKdfLabel[] = "Wi-Fi Easy and Secure Key Derivation";
constexpr uint16_t kKeyWrapAuthenticator = 0x101e;
constexpr size_t kAesBlockSize = 16;

bool valid_bytes(WpsBytes bytes) {
    return bytes.size <= kMaxWpsMessage && (bytes.size == 0 || bytes.data != nullptr);
}

uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

void write_be16(uint8_t* p, uint16_t value) {
    p[0] = static_cast<uint8_t>(value >> 8);
    p[1] = static_cast<uint8_t>(value);
}

bool valid_tlv_sequence(WpsBytes bytes, bool reject_kwa) {
    size_t pos = 0;
    while (pos < bytes.size) {
        if (bytes.size - pos < 4) return false;
        const uint16_t type = read_be16(bytes.data + pos);
        const size_t length = read_be16(bytes.data + pos + 2);
        if (length > bytes.size - pos - 4 || (reject_kwa && type == kKeyWrapAuthenticator))
            return false;
        pos += 4 + length;
    }
    return pos == bytes.size;
}

void put_be32(uint8_t* dst, uint32_t value) {
    dst[0] = static_cast<uint8_t>(value >> 24);
    dst[1] = static_cast<uint8_t>(value >> 16);
    dst[2] = static_cast<uint8_t>(value >> 8);
    dst[3] = static_cast<uint8_t>(value);
}

}  // namespace

void wps_clear(void* data, size_t size) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(data);
    if (!p) return;
    while (size--) *p++ = 0;
}

bool wps_constant_equal(const uint8_t* a, const uint8_t* b, size_t size) {
    if ((!a || !b) && size != 0) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < size; ++i) diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    return diff == 0;
}

bool derive_wps_keys(const uint8_t dh_key[32], const uint8_t enrollee_nonce[16],
                     const uint8_t mac[6], const uint8_t registrar_nonce[16],
                     HmacSha256Fn hmac, WpsKeys& out) {
    wps_clear(&out, sizeof(out));
    if (!dh_key || !enrollee_nonce || !mac || !registrar_nonce || !hmac) return false;

    uint8_t kdk_input[38];
    uint8_t kdk[32] = {};
    uint8_t block_input[sizeof(kKdfLabel) - 1 + 8];
    uint8_t block[32] = {};
    uint8_t derived[80] = {};
    memcpy(kdk_input, enrollee_nonce, 16);
    memcpy(kdk_input + 16, mac, 6);
    memcpy(kdk_input + 22, registrar_nonce, 16);
    bool ok = hmac(dh_key, 32, kdk_input, sizeof(kdk_input), kdk);
    if (ok) {
        memcpy(block_input + 4, kKdfLabel, sizeof(kKdfLabel) - 1);
        put_be32(block_input + 4 + sizeof(kKdfLabel) - 1, 640);
        for (uint32_t counter = 1; ok && counter <= 3; ++counter) {
            put_be32(block_input, counter);
            ok = hmac(kdk, sizeof(kdk), block_input, sizeof(block_input), block);
            if (ok) {
                const size_t offset = static_cast<size_t>(counter - 1) * sizeof(block);
                const size_t remaining = sizeof(derived) - offset;
                const size_t copy_size = remaining < sizeof(block) ? remaining : sizeof(block);
                memcpy(derived + offset, block, copy_size);
            }
        }
    }
    if (ok) {
        memcpy(out.auth_key, derived, sizeof(out.auth_key));
        memcpy(out.key_wrap_key, derived + sizeof(out.auth_key), sizeof(out.key_wrap_key));
        memcpy(out.emsk, derived + sizeof(out.auth_key) + sizeof(out.key_wrap_key), sizeof(out.emsk));
    } else {
        wps_clear(&out, sizeof(out));
    }
    wps_clear(kdk_input, sizeof(kdk_input));
    wps_clear(kdk, sizeof(kdk));
    wps_clear(block_input, sizeof(block_input));
    wps_clear(block, sizeof(block));
    wps_clear(derived, sizeof(derived));
    return ok;
}

bool wps_derive_psk_half(const uint8_t auth_key[32], const uint8_t* ascii_half,
                         size_t ascii_half_len, HmacSha256Fn hmac, uint8_t out[16]) {
    if (out) wps_clear(out, 16);
    if (!out || !auth_key || !hmac || (ascii_half_len != 0 && !ascii_half)) return false;
    uint8_t hash[32];
    const bool ok = hmac(auth_key, 32, ascii_half, ascii_half_len, hash);
    if (ok) memcpy(out, hash, 16);
    wps_clear(hash, sizeof(hash));
    return ok;
}

bool wps_authenticator(const uint8_t auth_key[32], WpsBytes previous,
                       WpsBytes current_without_auth, HmacSha256Fn hmac,
                       uint8_t out[8]) {
    if (out) wps_clear(out, 8);
    if (!out || !auth_key || !hmac || !valid_bytes(previous) ||
        !valid_bytes(current_without_auth)) return false;

    uint8_t message[kMaxWpsMessage * 2];
    uint8_t digest[32] = {};
    if (previous.size) memcpy(message, previous.data, previous.size);
    if (current_without_auth.size)
        memcpy(message + previous.size, current_without_auth.data, current_without_auth.size);
    const bool ok = hmac(auth_key, 32, message,
                         previous.size + current_without_auth.size, digest);
    if (ok) memcpy(out, digest, 8);
    wps_clear(message, sizeof(message));
    wps_clear(digest, sizeof(digest));
    if (!ok) wps_clear(out, 8);
    return ok;
}

bool wrap_wps_settings(const uint8_t auth_key[32], const uint8_t wrap_key[16],
                       const uint8_t iv[16], WpsBytes attrs, HmacSha256Fn hmac,
                       WpsAesCbcFn aes_cbc, WpsBuffer& out) {
    out.size = 0;
    wps_clear(out.data, sizeof(out.data));
    if (!auth_key || !wrap_key || !iv || !hmac || !aes_cbc || !valid_bytes(attrs) ||
        !valid_tlv_sequence(attrs, true)) return false;

    uint8_t plain[kMaxWpsMessage] = {};
    uint8_t digest[32] = {};
    uint8_t encrypted[kMaxWpsMessage] = {};
    const size_t kwa_pos = attrs.size;
    if (attrs.size) memcpy(plain, attrs.data, attrs.size);
    const size_t kwa_input_size = attrs.size;
    bool ok = hmac(auth_key, 32, plain, kwa_input_size, digest);
    if (!ok) goto cleanup;
    write_be16(plain + kwa_pos, kKeyWrapAuthenticator);
    write_be16(plain + kwa_pos + 2, 8);
    memcpy(plain + kwa_pos + 4, digest, 8);
    {
        const size_t unpadded_size = kwa_pos + 12;
        const uint8_t padding = static_cast<uint8_t>(kAesBlockSize - (unpadded_size % kAesBlockSize));
        const size_t padded_size = unpadded_size + padding;
        if (padded_size + 16 > sizeof(out.data)) {
            ok = false;
            goto cleanup;
        }
        memset(plain + unpadded_size, padding, padding);
        if (!aes_cbc(true, wrap_key, iv, plain, padded_size, encrypted)) {
            ok = false;
            goto cleanup;
        }
        memcpy(out.data, iv, 16);
        memcpy(out.data + 16, encrypted, padded_size);
        out.size = 16 + padded_size;
    }
cleanup:
    wps_clear(plain, sizeof(plain));
    wps_clear(digest, sizeof(digest));
    wps_clear(encrypted, sizeof(encrypted));
    if (!ok) {
        wps_clear(out.data, sizeof(out.data));
        out.size = 0;
    }
    return ok;
}

bool unwrap_wps_settings(const uint8_t auth_key[32], const uint8_t wrap_key[16],
                         WpsBytes wrapped, HmacSha256Fn hmac,
                         WpsAesCbcFn aes_cbc, WpsBuffer& out) {
    out.size = 0;
    wps_clear(out.data, sizeof(out.data));
    if (!auth_key || !wrap_key || !hmac || !aes_cbc || !valid_bytes(wrapped) ||
        wrapped.size < 32 || wrapped.size > kMaxWpsMessage ||
        ((wrapped.size - 16) % kAesBlockSize) != 0) return false;

    uint8_t plain[kMaxWpsMessage] = {};
    uint8_t digest[32] = {};
    const size_t cipher_size = wrapped.size - 16;
    bool ok = aes_cbc(false, wrap_key, wrapped.data, wrapped.data + 16, cipher_size, plain);
    if (!ok) goto cleanup_unwrap;
    {
        const uint8_t padding = plain[cipher_size - 1];
        uint8_t pad_diff = static_cast<uint8_t>((padding == 0 || padding > 16) ? 1 : 0);
        for (size_t i = 0; i < 16; ++i) {
            const uint8_t mask = static_cast<uint8_t>(i < padding ? 0xff : 0x00);
            pad_diff |= static_cast<uint8_t>((plain[cipher_size - 1 - i] ^ padding) & mask);
        }
        if (pad_diff != 0 || cipher_size < static_cast<size_t>(padding) + 12) {
            ok = false;
            goto cleanup_unwrap;
        }
        const size_t unpadded_size = cipher_size - padding;
        if (unpadded_size < 12) {
            ok = false;
            goto cleanup_unwrap;
        }
        const size_t kwa_pos = unpadded_size - 12;
        if (read_be16(plain + kwa_pos) != kKeyWrapAuthenticator ||
            read_be16(plain + kwa_pos + 2) != 8 ||
            !valid_tlv_sequence(WpsBytes(plain, kwa_pos), true)) {
            ok = false;
            goto cleanup_unwrap;
        }
        if (!hmac(auth_key, 32, plain, kwa_pos, digest) ||
            !wps_constant_equal(digest, plain + kwa_pos + 4, 8)) {
            ok = false;
            goto cleanup_unwrap;
        }
        memcpy(out.data, plain, kwa_pos);
        out.size = kwa_pos;
    }
cleanup_unwrap:
    wps_clear(plain, sizeof(plain));
    wps_clear(digest, sizeof(digest));
    if (!ok) {
        wps_clear(out.data, sizeof(out.data));
        out.size = 0;
    }
    return ok;
}

}  // namespace cr
