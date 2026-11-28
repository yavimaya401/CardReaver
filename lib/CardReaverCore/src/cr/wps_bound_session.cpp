#include "cr/wps_bound_session.h"

#include "cr/wps_session_wire.h"
#include "cr/wsc_wire.h"

namespace cr {
namespace {

bool valid_unicast_peer(const Bssid& peer) {
    return !peer.is_zero() && (peer.octets[0] & 1u) == 0;
}

bool response_command(WpsSessionCommand command) {
    return command == WpsSessionCommand::M2 || command == WpsSessionCommand::M4 ||
           command == WpsSessionCommand::M6 || command == WpsSessionCommand::M8 ||
           command == WpsSessionCommand::Ack;
}

}  // namespace

WpsBoundSession::WpsBoundSession(WpsBoundProvider& provider)
    : provider_(provider), session_(*this), peer_(), epoch_(0), last_epoch_(0),
      scoped_(false), has_epoch_(false), transcript_started_(false),
      transcript_cleared_(true) {}

WpsBoundSession::~WpsBoundSession() { cancel(); }

WpsSessionState WpsBoundSession::start(
    const Bssid& requested_peer, uint32_t association_epoch, bool authorized,
    uint32_t now_ms, uint32_t deadline_ms, const uint8_t auth_key[32],
    const uint8_t enrollee_nonce[16], const uint8_t registrar_nonce[16],
    HmacSha256Fn hmac) {
    if (scoped_ && (session_.state() == WpsSessionState::AwaitAssociation ||
                    session_.state() == WpsSessionState::AwaitIdentity ||
                    session_.state() == WpsSessionState::AwaitM1 ||
                    session_.state() == WpsSessionState::AwaitM3 ||
                    session_.state() == WpsSessionState::AwaitM5 ||
                    session_.state() == WpsSessionState::AwaitM7 ||
                    session_.state() == WpsSessionState::AwaitDone))
        return session_.state();

    scoped_ = false;
    if (has_epoch_ && association_epoch == last_epoch_) {
        transcript_.reset();
        return session_.start(requested_peer, false, now_ms, deadline_ms);
    }
    last_epoch_ = association_epoch;
    has_epoch_ = true;
    transcript_started_ = false;
    transcript_cleared_ = false;
    transcript_.reset();
    peer_ = requested_peer;
    epoch_ = association_epoch;
    if (!valid_unicast_peer(requested_peer) || !authorized || !auth_key ||
        !enrollee_nonce || !registrar_nonce || !hmac ||
        !transcript_.begin(auth_key, enrollee_nonce, registrar_nonce, hmac)) {
        clear_transcript_once();
        return session_.start(requested_peer, false, now_ms, deadline_ms);
    }
    transcript_started_ = true;
    scoped_ = true;
    const WpsSessionState result = session_.start(requested_peer, true, now_ms, deadline_ms);
    if (result == WpsSessionState::InvalidInput || result == WpsSessionState::TransportError)
        clear_transcript_once();
    return result;
}

WpsSessionState WpsBoundSession::association_completed(
    const Bssid& peer, uint32_t association_epoch, uint32_t now_ms) {
    if (!in_scope(peer, association_epoch)) return session_.state();
    return session_.event(peer, WpsPeerEventKind::Associated, now_ms);
}

WpsSessionState WpsBoundSession::receive(const Bssid& peer, uint32_t association_epoch,
                                         const uint8_t* eapol, size_t size,
                                         uint32_t now_ms) {
    if (!in_scope(peer, association_epoch)) return session_.state();
    session_.tick(now_ms);
    if (!scoped_) return session_.state();
    WpsInboundEvent inbound;
    const WpsEventDecode decoded = decode_wps_registrar_event(eapol, size, inbound);
    if (decoded != WpsEventDecode::Ok) {
        if (decoded == WpsEventDecode::Ignored) return session_.state();
        return session_.event(peer, WpsPeerEventKind::Nack, now_ms);
    }

    if (inbound.kind == WpsPeerEventKind::M1 || inbound.kind == WpsPeerEventKind::M3 ||
        inbound.kind == WpsPeerEventKind::M5 || inbound.kind == WpsPeerEventKind::M7 ||
        inbound.kind == WpsPeerEventKind::Done) {
        WscFrame frame;
        if (decode_wsc_eapol(eapol, size, frame) != WscDecodeStatus::Ok ||
            frame.payload == nullptr || frame.payload_size == 0 ||
            !transcript_.accept(WpsBytes(frame.payload, frame.payload_size))) {
            // WpsTranscript resets itself on a rejected message.
            transcript_started_ = false;
            transcript_cleared_ = true;
            return session_.event(peer, WpsPeerEventKind::Nack, now_ms);
        }
    }
    return session_.event(peer, inbound.kind, now_ms, inbound.eap_id);
}

WpsSessionState WpsBoundSession::disconnected(const Bssid& peer,
                                              uint32_t association_epoch,
                                              uint32_t now_ms) {
    if (!in_scope(peer, association_epoch)) return session_.state();
    return session_.event(peer, WpsPeerEventKind::Disconnected, now_ms);
}

WpsSessionState WpsBoundSession::tick(uint32_t association_epoch, uint32_t now_ms) {
    if (!scoped_ || association_epoch != epoch_) return session_.state();
    return session_.tick(now_ms);
}

WpsSessionState WpsBoundSession::cancel() { return session_.cancel(); }

WpsSessionState WpsBoundSession::state() const { return session_.state(); }

bool WpsBoundSession::in_scope(const Bssid& peer, uint32_t epoch) const {
    return scoped_ && epoch == epoch_ && peer == peer_;
}

void WpsBoundSession::clear_transcript_once() {
    if (transcript_started_ && !transcript_cleared_) {
        transcript_.reset();
        transcript_cleared_ = true;
        transcript_started_ = false;
    }
    scoped_ = false;
}

bool WpsBoundSession::command(const Bssid& peer, WpsSessionCommand command,
                              uint8_t eap_id) {
    if (!scoped_ || peer != peer_) return false;
    if (!response_command(command))
        return provider_.semantic_command(peer, command, eap_id);

    WpsBuffer message;
    if (!provider_.prepare_response(command, eap_id, message)) {
        wps_clear(message.data, sizeof(message.data));
        return false;
    }
    const size_t unsigned_size = message.size;
    if (!transcript_.build(WpsBytes(message.data, unsigned_size), message)) {
        // A failed build resets the transcript internally; a provider failure
        transcript_started_ = false;
        transcript_cleared_ = true;
        wps_clear(message.data, sizeof(message.data));
        return false;
    }
    WpsMessageView view;
    uint8_t serialized[kMaxWpsMessageBytes];
    size_t serialized_size = 0;
    const bool encoded = parse_wps_message(WpsBytes(message.data, message.size), view) &&
        encode_wps_response(eap_id, view.type, WpsBytes(message.data, message.size),
                            serialized, sizeof(serialized), serialized_size);
    const bool sent = encoded && provider_.send_eapol(
        peer, WpsBytes(serialized, serialized_size));
    wps_clear(serialized, sizeof(serialized));
    wps_clear(message.data, sizeof(message.data));
    return sent;
}

void WpsBoundSession::close(const Bssid& peer, WpsSessionEnd reason) {
    clear_transcript_once();
    provider_.close(peer, reason);
}

}  // namespace cr
