#pragma once

#include <cstdint>

#include "cr/types.h"

namespace cr {

enum class WpsSessionState {
    Idle,
    AwaitAssociation,
    AwaitIdentity,
    AwaitM1,
    AwaitM3,
    AwaitM5,
    AwaitM7,
    AwaitDone,
    Complete,
    Timeout,
    Disconnected,
    Cancelled,
    InvalidInput,
    ProtocolError,
    TransportError,
};

enum class WpsPeerEventKind {
    Associated,
    IdentityRequest,
    M1,
    M3,
    M5,
    M7,
    Done,
    Nack,
    Disconnected,
};

enum class WpsSessionCommand {
    Associate,
    EapolStart,
    IdentityResponse,
    M2,
    M4,
    M6,
    M8,
    Ack,
};
enum class WpsSessionEnd {
    Complete,
    Timeout,
    Disconnected,
    Cancelled,
    InvalidInput,
    ProtocolError,
    TransportError,
};

// Implementations represent only a simulated/semantic exchange boundary.
// Calls must not re-enter the WpsSession that made them.
class WpsSessionTransport {
public:
    virtual ~WpsSessionTransport() {}
    virtual bool command(const Bssid& peer, WpsSessionCommand command,
                         uint8_t eap_id) = 0;
    virtual void close(const Bssid& peer, WpsSessionEnd reason) = 0;
};

// Orchestrates one externally authorized registrar event sequence. This does
// not construct frames or implement WPS cryptography, keys, PIN search, RF, or
// actual EAP closure. Complete means only that the modeled Done/Ack milestone
// was reached.
// The transport must outlive this session. Callers must discard events from
// an old association epoch before supplying events for a new exchange to the
// same BSSID. now_ms must advance monotonically modulo uint32_t.
class WpsSession {
public:
    explicit WpsSession(WpsSessionTransport& transport);
    ~WpsSession();

    WpsSession(const WpsSession&) = delete;
    WpsSession& operator=(const WpsSession&) = delete;

    // deadline_ms is a duration from now_ms and must be in [1, 30000].
    WpsSessionState start(const Bssid& peer, bool authorized,
                          uint32_t now_ms, uint32_t deadline_ms);
    WpsSessionState event(const Bssid& peer, WpsPeerEventKind kind,
                          uint32_t now_ms, uint8_t eap_id = 0);
    WpsSessionState tick(uint32_t now_ms);
    WpsSessionState cancel();
    WpsSessionState state() const;

private:
    WpsSessionTransport& transport_;
    Bssid peer_;
    WpsSessionState state_;
    uint32_t started_at_ms_;
    uint32_t deadline_ms_;
    bool transport_attempted_;
    bool closed_;

    bool active() const;
    bool expired(uint32_t now_ms) const;
    bool send(WpsSessionCommand command, uint8_t eap_id = 0);
    void finish(WpsSessionState state, WpsSessionEnd reason);
};

}  // namespace cr
