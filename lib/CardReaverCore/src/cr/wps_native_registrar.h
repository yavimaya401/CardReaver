#pragma once

#include <cstddef>
#include <cstdint>

#include "cr/types.h"
#include "cr/wps_mbedtls.h"
#include "cr/wps_message_codec.h"
#include "cr/wps_protocol_crypto.h"
#include "cr/wps_session.h"
#include "cr/wps_transcript.h"

namespace cr {

// Live WPS registrar-side orchestrator: M1 through M7, then a deliberate
// stop at M8.
//
// Role and scope. In the standard WPS PIN exchange the AP being attacked
// plays the Enrollee and an external Registrar (this class) drives M2/M4/
// M6/M8. This class builds M2 (no PIN needed at all), M4 and M6 (each
// carrying a PIN-half GUESS that is never validated anywhere in this
// class's own logic -- see "Why a guess, not a search" below), and parses
// M1, M3, M5 and M7. It never builds M8: M8's AP-settings/Credential
// content was the one piece this project's research could not confirm
// precisely from hostap's registrar-mode source (see reaver-port.md), so
// this class stops once it has everything the offline recovery below
// needs, rather than guess that content.
//
// Why a guess, not a search. hostap's own registrar-side source
// (wps_registrar.c) only ever CHECKS the Enrollee's E-Hash1/E-Hash2 (from
// M3) against a later-revealed E-SNonce1/E-SNonce2 (from M5/M7) -- nothing
// in the registrar's own code validates the R-Hash1/R-Hash2 *we* send in
// M4/M6 before the far side decides whether to continue. Whether a given
// AP's Enrollee implementation checks that itself is exactly the
// well-documented "WPS PIN brute force" implementation flaw this whole
// class of attack (reaver, pixiewps) exploits: on a vulnerable AP, the
// Enrollee reveals E-SNonce1 in M5 and E-SNonce2 in M7 regardless of
// whether our guessed PIN half was correct. Once a secret nonce is
// revealed, this project's own code can test all 10,000 (first half) or
// 1,000 (second half, PIN-checksum-constrained) PIN-half candidates
// OFFLINE against the E-Hash already captured in M3 -- no further AP
// interaction needed for that half. See cr::ClassicPinRecovery
// (cr/wps_classic_pin_recovery.h) for that offline step; this class's own
// PIN-half guess (a fixed placeholder, never a search) exists only to
// produce a structurally valid M4/M6, and is cleared along with the rest
// of this exchange's material.
//
// What is unverified: whether a real AP's Enrollee implementation accepts
// M2 and proceeds at all, and separately whether it is vulnerable in the
// way above (reveals E-SNonce regardless of our guess), are both
// AP-implementation-dependent and have no software-only answer; only a lab
// run against a specific AP settles either. Sourcing: message builder
// order, the R-Hash/R-SNonce/Key-Wrap-Authenticator/Encrypted-Settings
// relationship, and the PSK-half derivation formula
// (PSK_half = first 16 bytes of HMAC-SHA256(AuthKey, ascii_half)) were
// confirmed against hostap's wps_registrar.c, wps_attr_build.c and
// wps_common.c source (https://w1.fi/hostapd/devel/); attribute ID values
// were confirmed against wps_defs.h
// (https://w1.fi/wpa_supplicant/devel/wps__defs_8h_source.html). These are
// public reference implementations, not evidence that this firmware's own
// transport (lab/native-registrar) can actually deliver or accept these
// frames on real hardware.
//
// This class performs no RF I/O itself; WpsNativeTransport::send_eapol is
// the only RF-facing hook, and the caller supplies it (see
// lab/native-registrar). Key material (auth_key()) and capture() both
// deliberately survive a terminal transition, so the caller can read them
// afterward (e.g. to feed cr::ClassicPinRecovery or the existing offline
// Pixie Dust path); both are cleared at the start of the next start() call
// and in the destructor.
class WpsNativeCapture {
public:
    bool have_pke = false;
    bool have_pkr = false;
    uint8_t pke[192] = {};
    uint8_t pkr[192] = {};
    bool have_enrollee_nonce = false;
    bool have_registrar_nonce = false;
    uint8_t enrollee_nonce[16] = {};
    uint8_t registrar_nonce[16] = {};
    bool have_e_hash1 = false;
    bool have_e_hash2 = false;
    uint8_t e_hash1[32] = {};
    uint8_t e_hash2[32] = {};
    // Revealed by a vulnerable AP in M5/M7, independent of whether this
    // class's own guessed PIN half was correct; see the class comment.
    bool have_e_snonce1 = false;
    bool have_e_snonce2 = false;
    uint8_t e_snonce1[16] = {};
    uint8_t e_snonce2[16] = {};
};

// The only RF-facing hook this orchestrator uses. Implementations own all
// link-layer addressing/framing below the EAPOL header they are given and
// all RF transport; see lab/associated-eapol-rx for the (physically
// unverified) primitives this is meant to be wired to.
class WpsNativeTransport {
public:
    virtual ~WpsNativeTransport() {}
    virtual bool send_eapol(const Bssid& peer, WpsBytes serialized_eapol) = 0;
};

// DH keypair-generation + shared-secret hash primitive, matching
// wps_mbedtls_dh_group5_sha256's exact signature. Injected rather than
// called directly so this class's protocol logic is host-testable against
// a fake implementation, the same way the rest of this library takes
// HmacSha256Fn as a parameter instead of calling a concrete HMAC backend.
using WpsDhGroup5Fn = bool (*)(const uint8_t peer_public[192], WpsMbedtlsRngFn rng,
                               void* rng_context, uint8_t public_key[192],
                               uint8_t dh_key[32]);

class WpsNativeRegistrar : private WpsSessionTransport {
public:
    WpsNativeRegistrar(WpsNativeTransport& transport, HmacSha256Fn hmac,
                       WpsDhGroup5Fn dh_group5, WpsMbedtlsRngFn rng, void* rng_context,
                       WpsAesCbcFn aes_cbc);
    ~WpsNativeRegistrar();

    WpsNativeRegistrar(const WpsNativeRegistrar&) = delete;
    WpsNativeRegistrar& operator=(const WpsNativeRegistrar&) = delete;

    // Call only once the caller's own transport has already completed a
    // normal 802.11 association to peer. deadline_ms bounds the whole M1-M3
    // exchange, same as WpsSession (max 30000).
    WpsSessionState start(const Bssid& peer, uint32_t now_ms, uint32_t deadline_ms);

    // eapol must begin at the EAPOL header (same framing decode_wps_registrar_event
    // and decode_wsc_eapol expect), i.e. with any lower-layer header already
    // stripped by the caller.
    WpsSessionState receive(const Bssid& peer, const uint8_t* eapol, size_t size,
                            uint32_t now_ms);
    WpsSessionState tick(uint32_t now_ms);
    WpsSessionState cancel();
    WpsSessionState state() const;
    const WpsNativeCapture& capture() const { return capture_; }
    // Valid only once capture().have_e_hash1/have_e_hash2 are both true
    // (i.e. after a successful M1->M2->M3 exchange); the offline Pixie Dust
    // path (cr::check_pixie_capture / cr::PixieRecovery) needs this
    // alongside the capture. This is derived key material, not a PIN, but
    // callers should still clear it from their own storage once used.
    const uint8_t* auth_key() const { return auth_key_; }

private:
    WpsNativeTransport& transport_;
    HmacSha256Fn hmac_;
    WpsDhGroup5Fn dh_group5_;
    WpsMbedtlsRngFn rng_;
    void* rng_context_;
    WpsAesCbcFn aes_cbc_;
    WpsSession session_;
    WpsTranscript transcript_;
    Bssid peer_;
    bool active_;
    uint8_t auth_key_[32];
    uint8_t key_wrap_key_[16];
    // R-S1/R-S2: generated together when M4 is built (both R-Hash1 and
    // R-Hash2 commit to them then), same as hostap's wps_build_r_hash;
    // R-S1 is revealed in M4's Encrypted Settings, R-S2 later in M6's, so
    // both must persist between the two calls.
    uint8_t r_s1_[16];
    uint8_t r_s2_[16];
    WpsNativeCapture capture_;

    bool command(const Bssid& peer, WpsSessionCommand command, uint8_t eap_id) override;
    void close(const Bssid& peer, WpsSessionEnd reason) override;

    bool send_eapol_start();
    bool send_identity_response(uint8_t eap_id);
    bool handle_m1(const uint8_t* payload, size_t size);
    bool handle_m3(const uint8_t* payload, size_t size);
    bool handle_m5(const uint8_t* payload, size_t size);
    bool handle_m7(const uint8_t* payload, size_t size);
    bool build_and_send_m2(uint8_t eap_id);
    bool build_and_send_m4(uint8_t eap_id);
    bool build_and_send_m6(uint8_t eap_id);
    // Extracts and decrypts ATTR_ENCR_SETTINGS (0x1018) from an M5/M7
    // payload via unwrap_wps_settings, then finds snonce_attr_id inside the
    // decrypted plaintext. Shared by handle_m5 (0x1016, E-SNonce1) and
    // handle_m7 (0x1017, E-SNonce2).
    bool extract_encrypted_snonce(const uint8_t* payload, size_t size,
                                  uint16_t snonce_attr_id, uint8_t out[16]);
    void clear_material();
};

}  // namespace cr
