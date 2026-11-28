#include "cr/wps_session.h"

namespace cr {
namespace {

bool valid_peer(const Bssid& peer) {
    if (peer.is_zero() || (peer.octets[0] & 0x01u) != 0) return false;
    return true;
}

}  // namespace

WpsSession::WpsSession(WpsSessionTransport& transport)
    : transport_(transport), peer_(), state_(WpsSessionState::Idle),
      started_at_ms_(0), deadline_ms_(0), transport_attempted_(false),
      closed_(false) {}

WpsSession::~WpsSession() { cancel(); }

bool WpsSession::active() const {
    return state_ == WpsSessionState::AwaitAssociation ||
           state_ == WpsSessionState::AwaitIdentity ||
           state_ == WpsSessionState::AwaitM1 ||
           state_ == WpsSessionState::AwaitM3 ||
           state_ == WpsSessionState::AwaitM5 ||
           state_ == WpsSessionState::AwaitM7 ||
           state_ == WpsSessionState::AwaitDone;
}

bool WpsSession::expired(uint32_t now_ms) const {
    return active() && static_cast<uint32_t>(now_ms - started_at_ms_) >= deadline_ms_;
}

WpsSessionState WpsSession::start(const Bssid& peer, bool authorized,
                                  uint32_t now_ms, uint32_t deadline_ms) {
    // An in-flight exchange owns its peer and deadline until it terminates.
    if (active()) return state_;

    transport_attempted_ = false;
    closed_ = false;
    peer_ = peer;
    started_at_ms_ = now_ms;
    deadline_ms_ = deadline_ms;
    state_ = WpsSessionState::Idle;

    if (!valid_peer(peer) || !authorized || deadline_ms == 0 || deadline_ms > 30000) {
        finish(WpsSessionState::InvalidInput, WpsSessionEnd::InvalidInput);
        return state_;
    }

    state_ = WpsSessionState::AwaitAssociation;
    if (!send(WpsSessionCommand::Associate))
        finish(WpsSessionState::TransportError, WpsSessionEnd::TransportError);
    return state_;
}

WpsSessionState WpsSession::event(const Bssid& peer, WpsPeerEventKind kind,
                                 uint32_t now_ms, uint8_t eap_id) {
    if (!active()) return state_;
    if (expired(now_ms)) {
        finish(WpsSessionState::Timeout, WpsSessionEnd::Timeout);
        return state_;
    }
    if (peer != peer_) return state_;

    if (kind == WpsPeerEventKind::Disconnected) {
        finish(WpsSessionState::Disconnected, WpsSessionEnd::Disconnected);
        return state_;
    }
    if (kind == WpsPeerEventKind::Nack) {
        finish(WpsSessionState::ProtocolError, WpsSessionEnd::ProtocolError);
        return state_;
    }

    WpsSessionCommand response;
    WpsSessionState next;
    uint8_t response_eap_id = eap_id;
    switch (kind) {
        case WpsPeerEventKind::Associated:
            if (state_ != WpsSessionState::AwaitAssociation) goto wrong_order;
            response = WpsSessionCommand::EapolStart;
            response_eap_id = 0;
            next = WpsSessionState::AwaitIdentity;
            break;
        case WpsPeerEventKind::IdentityRequest:
            if (state_ != WpsSessionState::AwaitIdentity) goto wrong_order;
            response = WpsSessionCommand::IdentityResponse;
            next = WpsSessionState::AwaitM1;
            break;
        case WpsPeerEventKind::M1:
            if (state_ != WpsSessionState::AwaitM1) goto wrong_order;
            response = WpsSessionCommand::M2;
            next = WpsSessionState::AwaitM3;
            break;
        case WpsPeerEventKind::M3:
            if (state_ != WpsSessionState::AwaitM3) goto wrong_order;
            response = WpsSessionCommand::M4;
            next = WpsSessionState::AwaitM5;
            break;
        case WpsPeerEventKind::M5:
            if (state_ != WpsSessionState::AwaitM5) goto wrong_order;
            response = WpsSessionCommand::M6;
            next = WpsSessionState::AwaitM7;
            break;
        case WpsPeerEventKind::M7:
            if (state_ != WpsSessionState::AwaitM7) goto wrong_order;
            response = WpsSessionCommand::M8;
            next = WpsSessionState::AwaitDone;
            break;
        case WpsPeerEventKind::Done:
            if (state_ != WpsSessionState::AwaitDone) goto wrong_order;
            response = WpsSessionCommand::Ack;
            next = WpsSessionState::Complete;
            break;
        case WpsPeerEventKind::Nack:
        case WpsPeerEventKind::Disconnected:
            // Handled above.
            return state_;
        default:
            goto wrong_order;
    }

    // Publish the next semantic state before invoking external transport code.
    state_ = next;
    if (!send(response, response_eap_id)) {
        finish(WpsSessionState::TransportError, WpsSessionEnd::TransportError);
        return state_;
    }
    if (next == WpsSessionState::Complete) finish(next, WpsSessionEnd::Complete);
    return state_;

wrong_order:
    finish(WpsSessionState::ProtocolError, WpsSessionEnd::ProtocolError);
    return state_;
}

WpsSessionState WpsSession::tick(uint32_t now_ms) {
    if (expired(now_ms)) finish(WpsSessionState::Timeout, WpsSessionEnd::Timeout);
    return state_;
}

WpsSessionState WpsSession::cancel() {
    if (active()) finish(WpsSessionState::Cancelled, WpsSessionEnd::Cancelled);
    return state_;
}

WpsSessionState WpsSession::state() const { return state_; }

bool WpsSession::send(WpsSessionCommand command, uint8_t eap_id) {
    transport_attempted_ = true;
    return transport_.command(peer_, command, eap_id);
}

void WpsSession::finish(WpsSessionState state, WpsSessionEnd reason) {
    state_ = state;
    if (transport_attempted_ && !closed_) {
        closed_ = true;
        transport_.close(peer_, reason);
    }
}

}  // namespace cr
