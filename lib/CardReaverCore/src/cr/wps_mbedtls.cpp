#include "cr/wps_mbedtls.h"

#if defined(ARDUINO_ARCH_ESP32)

#include <cstring>
#include <mbedtls/aes.h>
#include <mbedtls/bignum.h>
#include <mbedtls/dhm.h>
#include <mbedtls/md.h>

namespace cr {
namespace {

void wipe(void* ptr, size_t size) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(ptr);
    while (size--) *p++ = 0;
}

const char kGroup5Prime[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF";

}  // namespace

bool wps_mbedtls_hmac_sha256(const uint8_t* key, size_t key_size,
                             const uint8_t* message, size_t message_size,
                             uint8_t out[32]) {
    if ((key_size && key == nullptr) || (message_size && message == nullptr) || out == nullptr)
        return false;
    const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    const bool ok = info != nullptr &&
                    mbedtls_md_hmac(info, key, key_size, message, message_size, out) == 0;
    if (!ok) wipe(out, 32);
    return ok;
}

bool wps_mbedtls_aes_cbc(bool encrypt, const uint8_t key[16],
                         const uint8_t iv[16], const uint8_t* in,
                         size_t size, uint8_t* out) {
    if (key == nullptr || iv == nullptr || (size && (in == nullptr || out == nullptr)) ||
        (size % 16) != 0) return false;
    if (size == 0) return true;
    mbedtls_aes_context ctx;
    uint8_t local_iv[16];
    std::memcpy(local_iv, iv, sizeof(local_iv));
    mbedtls_aes_init(&ctx);
    const int key_status = encrypt ? mbedtls_aes_setkey_enc(&ctx, key, 128)
                                   : mbedtls_aes_setkey_dec(&ctx, key, 128);
    const int status = key_status == 0
        ? mbedtls_aes_crypt_cbc(&ctx, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT,
                                size, local_iv, in, out)
        : key_status;
    mbedtls_aes_free(&ctx);
    wipe(local_iv, sizeof(local_iv));
    if (status != 0) wipe(out, size);
    return status == 0;
}

bool wps_mbedtls_dh_group5_sha256(const uint8_t peer_public[192],
                                  WpsMbedtlsRngFn rng, void* rng_context,
                                  uint8_t public_key[192], uint8_t dh_key[32]) {
    if (!peer_public || !rng || !public_key || !dh_key) return false;
    wipe(public_key, 192);
    wipe(dh_key, 32);
    mbedtls_dhm_context dhm;
    mbedtls_mpi p, g, q, two, upper, check;
    mbedtls_dhm_init(&dhm);
    mbedtls_mpi_init(&p); mbedtls_mpi_init(&g); mbedtls_mpi_init(&q);
    mbedtls_mpi_init(&two); mbedtls_mpi_init(&upper); mbedtls_mpi_init(&check);
    uint8_t secret[192];
    std::memset(secret, 0, sizeof(secret));
    size_t secret_size = 0;
    bool ok = mbedtls_mpi_read_string(&p, 16, kGroup5Prime) == 0 &&
              mbedtls_mpi_lset(&g, 2) == 0 &&
              mbedtls_mpi_sub_int(&q, &p, 1) == 0 && mbedtls_mpi_shift_r(&q, 1) == 0 &&
              mbedtls_mpi_lset(&two, 2) == 0 && mbedtls_mpi_sub_int(&upper, &p, 2) == 0 &&
              mbedtls_dhm_set_group(&dhm, &p, &g) == 0 &&
              mbedtls_dhm_read_public(&dhm, peer_public, 192) == 0;
    if (ok && (mbedtls_mpi_cmp_mpi(&dhm.GY, &two) < 0 ||
               mbedtls_mpi_cmp_mpi(&dhm.GY, &upper) > 0 ||
               mbedtls_mpi_exp_mod(&check, &dhm.GY, &q, &p, nullptr) != 0 ||
               mbedtls_mpi_cmp_int(&check, 1) != 0)) ok = false;
    // A fresh 32-byte exponent has ample entropy; DHM generates it and owns
    // the shared-secret calculation. RNG is passed to both calls.
    if (ok && (mbedtls_dhm_make_public(&dhm, 32, public_key, 192,
                                       rng, rng_context) != 0 ||
               mbedtls_dhm_calc_secret(&dhm, secret, sizeof(secret), &secret_size,
                                       rng, rng_context) != 0 ||
               secret_size == 0 || secret_size > sizeof(secret)))
        ok = false;
    if (ok && secret_size < sizeof(secret)) {
        std::memmove(secret + sizeof(secret) - secret_size, secret, secret_size);
        std::memset(secret, 0, sizeof(secret) - secret_size);
    }
    if (ok) {
        const mbedtls_md_info_t* info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        ok = info != nullptr && mbedtls_md(info, secret, sizeof(secret), dh_key) == 0;
    }
    if (!ok) { wipe(public_key, 192); wipe(dh_key, 32); }
    wipe(secret, sizeof(secret));
    mbedtls_mpi_free(&check); mbedtls_mpi_free(&upper); mbedtls_mpi_free(&two);
    mbedtls_mpi_free(&q); mbedtls_mpi_free(&g); mbedtls_mpi_free(&p);
    mbedtls_dhm_free(&dhm);
    return ok;
}

}  // namespace cr

#else

namespace cr {
bool wps_mbedtls_hmac_sha256(const uint8_t*, size_t, const uint8_t*, size_t, uint8_t[32]) { return false; }
bool wps_mbedtls_aes_cbc(bool, const uint8_t[16], const uint8_t[16], const uint8_t*, size_t, uint8_t*) { return false; }
bool wps_mbedtls_dh_group5_sha256(const uint8_t[192], WpsMbedtlsRngFn, void*, uint8_t[192], uint8_t[32]) { return false; }
}  // namespace cr

#endif
