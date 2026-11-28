#pragma once

#include <cstddef>
#include <cstdint>

#include "cr/wps_session.h"

namespace cr {

enum class WpsEventDecode { Ok, Ignored, Truncated, Invalid, Fragmented };

struct WpsInboundEvent {
    WpsPeerEventKind kind = WpsPeerEventKind::Disconnected;
    uint8_t eap_id = 0;
};

// Structurally dispatches one borrowed EAPOL packet into a registrar event.
// This does not establish peer identity, authenticate a frame, parse credential
// data, or generate protocol messages. Callers must establish peer/BSSID trust
// independently before applying the event to a session.
WpsEventDecode decode_wps_registrar_event(const uint8_t* data, size_t size,
                                          WpsInboundEvent& out);

}  // namespace cr
