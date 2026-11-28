#pragma once

#include <cstddef>
#include <cstdint>

#include "cr/wps_session.h"
#include "cr/wps_transcript.h"

namespace cr {

// Offline-only provider for a synthetic, pre-keyed protocol composition.
// Implementations must not perform RF I/O or re-enter the owning session.
// Response buffers are synchronous and borrowed only until each call returns.
// Responses are unsigned WPS message TLVs; WpsBoundSession authenticates and
// serializes them before passing complete EAPOL bytes to the provider.
class WpsBoundProvider {
public:
    virtual ~WpsBoundProvider() {}
    virtual bool semantic_command(const Bssid& peer, WpsSessionCommand command,
                                  uint8_t eap_id) = 0;
    virtual bool prepare_response(WpsSessionCommand command, uint8_t eap_id,
                                  WpsBuffer& unsigned_message) = 0;
    virtual bool send_eapol(const Bssid& peer, WpsBytes serialized_eapol) = 0;
    virtual void close(const Bssid& peer, WpsSessionEnd reason) = 0;
};

// BSSID- and association-epoch-bound composition. This is synthetic/offline
// only: it accepts caller-provided pre-keyed transcript material and delegates
// message preparation/framing to WpsBoundProvider.
// Epoch values must be unique for this object's lifetime; reusing the most
// recently accepted epoch is rejected, including for another BSSID.
class WpsBoundSession : private WpsSessionTransport {
public:
    explicit WpsBoundSession(WpsBoundProvider& provider);
    ~WpsBoundSession();

    WpsBoundSession(const WpsBoundSession&) = delete;
    WpsBoundSession& operator=(const WpsBoundSession&) = delete;

    WpsSessionState start(const Bssid& requested_peer, uint32_t association_epoch,
                          bool authorized, uint32_t now_ms, uint32_t deadline_ms,
                          const uint8_t auth_key[32], const uint8_t enrollee_nonce[16],
                          const uint8_t registrar_nonce[16], HmacSha256Fn hmac);
    WpsSessionState association_completed(const Bssid& peer, uint32_t association_epoch,
                                          uint32_t now_ms);
    WpsSessionState receive(const Bssid& peer, uint32_t association_epoch,
                            const uint8_t* eapol, size_t size, uint32_t now_ms);
    WpsSessionState disconnected(const Bssid& peer, uint32_t association_epoch,
                                 uint32_t now_ms);
    WpsSessionState tick(uint32_t association_epoch, uint32_t now_ms);
    WpsSessionState cancel();
    WpsSessionState state() const;

private:
    WpsBoundProvider& provider_;
    WpsSession session_;
    WpsTranscript transcript_;
    Bssid peer_;
    uint32_t epoch_;
    uint32_t last_epoch_;
    bool scoped_;
    bool has_epoch_;
    bool transcript_started_;
    bool transcript_cleared_;

    bool in_scope(const Bssid& peer, uint32_t epoch) const;
    void clear_transcript_once();
    bool command(const Bssid& peer, WpsSessionCommand command,
                 uint8_t eap_id) override;
    void close(const Bssid& peer, WpsSessionEnd reason) override;
};

}  // namespace cr
