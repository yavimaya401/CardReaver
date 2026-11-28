#include "cr/wps_session.h"
#include "cr/wps_session_wire.h"

#include <cassert>
#include <cstdint>
#include <vector>

using namespace cr;

struct CommandRecord { Bssid peer; WpsSessionCommand command; uint8_t eap_id; };
struct CloseRecord { Bssid peer; WpsSessionEnd reason; };

class FakeTransport : public WpsSessionTransport {
public:
    std::vector<CommandRecord> commands;
    std::vector<CloseRecord> closes;
    int fail_at;

    FakeTransport() : fail_at(-1) {}
    bool command(const Bssid& peer, WpsSessionCommand command, uint8_t eap_id) override {
        commands.push_back(CommandRecord{peer, command, eap_id});
        return static_cast<int>(commands.size()) != fail_at;
    }
    void close(const Bssid& peer, WpsSessionEnd reason) override {
        closes.push_back(CloseRecord{peer, reason});
    }
};

static Bssid peer(uint8_t last) {
    Bssid b;
    b.octets[0] = 0x02; b.octets[1] = 0x11; b.octets[2] = 0x22;
    b.octets[3] = 0x33; b.octets[4] = 0x44; b.octets[5] = last;
    return b;
}

static void assert_commands(const FakeTransport& t,
                            const WpsSessionCommand* expected, size_t count) {
    assert(t.commands.size() == count);
    for (size_t i = 0; i < count; ++i) assert(t.commands[i].command == expected[i]);
}

static void finish_normally(WpsSession& s, const Bssid& b, uint32_t t = 20) {
    assert(s.event(b, WpsPeerEventKind::Associated, t) == WpsSessionState::AwaitIdentity);
    assert(s.event(b, WpsPeerEventKind::IdentityRequest, t, 1) == WpsSessionState::AwaitM1);
    assert(s.event(b, WpsPeerEventKind::M1, t, 2) == WpsSessionState::AwaitM3);
    assert(s.event(b, WpsPeerEventKind::M3, t, 3) == WpsSessionState::AwaitM5);
    assert(s.event(b, WpsPeerEventKind::M5, t, 4) == WpsSessionState::AwaitM7);
    assert(s.event(b, WpsPeerEventKind::M7, t, 5) == WpsSessionState::AwaitDone);
    assert(s.event(b, WpsPeerEventKind::Done, t, 6) == WpsSessionState::Complete);
}

static void normal_exchange_and_reuse() {
    FakeTransport t;
    WpsSession s(t);
    const Bssid b = peer(1);
    assert(s.start(b, true, 10, 100) == WpsSessionState::AwaitAssociation);
    assert(t.commands.size() == 1 && t.commands[0].command == WpsSessionCommand::Associate);
    finish_normally(s, b);
    const WpsSessionCommand expected[] = {WpsSessionCommand::Associate, WpsSessionCommand::EapolStart,
        WpsSessionCommand::IdentityResponse, WpsSessionCommand::M2, WpsSessionCommand::M4,
        WpsSessionCommand::M6, WpsSessionCommand::M8,
        WpsSessionCommand::Ack};
    assert_commands(t, expected, 8);
    const uint8_t expected_ids[] = {0, 0, 1, 2, 3, 4, 5, 6};
    for (size_t i = 0; i < 8; ++i) assert(t.commands[i].eap_id == expected_ids[i]);
    assert(t.closes.size() == 1 && t.closes[0].reason == WpsSessionEnd::Complete);
    assert(s.start(b, true, 30, 100) == WpsSessionState::AwaitAssociation);
    assert(t.commands.size() == 9);
    assert(s.cancel() == WpsSessionState::Cancelled);
    assert(t.closes.size() == 2 && t.closes[1].reason == WpsSessionEnd::Cancelled);
}

static void invalid_input_and_duplicate_start() {
    FakeTransport t;
    WpsSession s(t);
    const Bssid b = peer(2);
    assert(s.start(b, false, 0, 100) == WpsSessionState::InvalidInput);
    assert(t.commands.empty() && t.closes.empty());
    assert(s.start(b, true, 0, 30001) == WpsSessionState::InvalidInput);
    assert(t.commands.empty() && t.closes.empty());
    Bssid zero;
    assert(s.start(zero, true, 0, 1) == WpsSessionState::InvalidInput);
    assert(t.commands.empty() && t.closes.empty());
    Bssid multicast = b; multicast.octets[0] = 0x01;
    assert(s.start(multicast, true, 0, 10) == WpsSessionState::InvalidInput);
    assert(t.commands.empty() && t.closes.empty());

    assert(s.start(b, true, 1, 100) == WpsSessionState::AwaitAssociation);
    assert(s.start(peer(3), true, 2, 100) == WpsSessionState::AwaitAssociation);
    assert(t.commands.size() == 1 && t.commands[0].peer == b);
    assert(s.cancel() == WpsSessionState::Cancelled);
    assert(t.closes.size() == 1 && t.closes[0].peer == b);
}

static void deadlines_wraparound_and_race() {
    FakeTransport t;
    WpsSession s(t);
    const Bssid b = peer(4);
    const uint32_t start = 0xfffffff0u;
    assert(s.start(b, true, start, 20) == WpsSessionState::AwaitAssociation);
    assert(s.tick(start + 19u) == WpsSessionState::AwaitAssociation);
    assert(s.tick(start + 20u) == WpsSessionState::Timeout);
    assert(t.closes.size() == 1 && t.closes[0].reason == WpsSessionEnd::Timeout);
    assert(s.tick(start + 30u) == WpsSessionState::Timeout);
    assert(t.closes.size() == 1);

    FakeTransport t2;
    WpsSession s2(t2);
    assert(s2.start(b, true, 100, 20) == WpsSessionState::AwaitAssociation);
    assert(s2.event(b, WpsPeerEventKind::Associated, 119) == WpsSessionState::AwaitIdentity);
    assert(s2.event(b, WpsPeerEventKind::M1, 120, 2) == WpsSessionState::Timeout);
    assert(t2.closes.size() == 1 && t2.closes[0].reason == WpsSessionEnd::Timeout);

    FakeTransport t3;
    WpsSession s3(t3);
    assert(s3.start(b, true, 100, 20) == WpsSessionState::AwaitAssociation);
    finish_normally(s3, b, 119); // event at the last in-deadline millisecond wins
    assert(t3.closes.size() == 1 && t3.closes[0].reason == WpsSessionEnd::Complete);
}

static void wrong_peer_order_nack_and_disconnect() {
    FakeTransport t;
    WpsSession s(t);
    const Bssid b = peer(5);
    assert(s.start(b, true, 0, 500) == WpsSessionState::AwaitAssociation);
    const size_t n = t.commands.size();
    assert(s.event(peer(6), WpsPeerEventKind::Associated, 1) == WpsSessionState::AwaitAssociation);
    assert(t.commands.size() == n && t.closes.empty());
    assert(s.event(b, WpsPeerEventKind::M1, 1, 2) == WpsSessionState::ProtocolError);
    assert(t.closes.size() == 1 && t.closes[0].reason == WpsSessionEnd::ProtocolError);

    FakeTransport t2;
    WpsSession s2(t2);
    assert(s2.start(b, true, 0, 500) == WpsSessionState::AwaitAssociation);
    assert(s2.event(b, WpsPeerEventKind::Nack, 1, 3) == WpsSessionState::ProtocolError);
    assert(t2.closes.size() == 1 && t2.commands.size() == 1);

    FakeTransport t3;
    WpsSession s3(t3);
    assert(s3.start(b, true, 0, 500) == WpsSessionState::AwaitAssociation);
    assert(s3.event(b, WpsPeerEventKind::Disconnected, 1, 0) == WpsSessionState::Disconnected);
    assert(t3.closes.size() == 1 && t3.closes[0].reason == WpsSessionEnd::Disconnected);
}

static void cancel_at_each_active_stage() {
    const WpsPeerEventKind progress[] = {WpsPeerEventKind::Associated, WpsPeerEventKind::IdentityRequest,
        WpsPeerEventKind::M1, WpsPeerEventKind::M3, WpsPeerEventKind::M5, WpsPeerEventKind::M7};
    const WpsSessionState stages[] = {WpsSessionState::AwaitIdentity, WpsSessionState::AwaitM1,
        WpsSessionState::AwaitM3, WpsSessionState::AwaitM5, WpsSessionState::AwaitM7,
        WpsSessionState::AwaitDone};
    for (size_t i = 0; i <= 6; ++i) {
        FakeTransport t;
        WpsSession s(t);
        const Bssid b = peer(static_cast<uint8_t>(10 + i));
        assert(s.start(b, true, 0, 500) == WpsSessionState::AwaitAssociation);
        for (size_t j = 0; j < i; ++j) assert(s.event(b, progress[j], 1) == stages[j]);
        assert(s.cancel() == WpsSessionState::Cancelled);
        assert(t.closes.size() == 1 && t.closes[0].reason == WpsSessionEnd::Cancelled);
        assert(s.cancel() == WpsSessionState::Cancelled && t.closes.size() == 1);
    }
}

static void disconnect_at_each_active_stage() {
    const WpsPeerEventKind progress[] = {WpsPeerEventKind::Associated, WpsPeerEventKind::IdentityRequest,
        WpsPeerEventKind::M1, WpsPeerEventKind::M3, WpsPeerEventKind::M5, WpsPeerEventKind::M7};
    for (size_t i = 0; i <= 6; ++i) {
        FakeTransport t;
        WpsSession s(t);
        const Bssid b = peer(static_cast<uint8_t>(40 + i));
        assert(s.start(b, true, 0, 500) == WpsSessionState::AwaitAssociation);
        for (size_t j = 0; j < i; ++j) {
            const uint8_t id = static_cast<uint8_t>(j + 1);
            assert(s.event(b, progress[j], 1, id) != WpsSessionState::ProtocolError);
        }
        assert(s.event(b, WpsPeerEventKind::Disconnected, 2) == WpsSessionState::Disconnected);
        assert(t.closes.size() == 1 && t.closes[0].reason == WpsSessionEnd::Disconnected);
    }
}

static void transmit_failure_has_no_retry() {
    for (int failed = 1; failed <= 4; ++failed) {
        FakeTransport t;
        t.fail_at = failed;
        WpsSession s(t);
        const Bssid b = peer(20);
        const WpsSessionState started = s.start(b, true, 0, 500);
        assert(started == (failed == 1 ? WpsSessionState::TransportError : WpsSessionState::AwaitAssociation));
        if (failed == 1) assert(s.state() == WpsSessionState::TransportError);
        else {
            const WpsSessionState associated = s.event(b, WpsPeerEventKind::Associated, 1);
            assert(associated == (failed == 2 ? WpsSessionState::TransportError : WpsSessionState::AwaitIdentity));
            if (failed > 2) {
                const WpsSessionState identity = s.event(b, WpsPeerEventKind::IdentityRequest, 1, 1);
                assert(identity == (failed == 3 ? WpsSessionState::TransportError : WpsSessionState::AwaitM1));
            }
            if (failed > 3)
                assert(s.event(b, WpsPeerEventKind::M1, 1, 2) == WpsSessionState::TransportError);
        }
        const size_t count = t.commands.size();
        assert(s.tick(2) == WpsSessionState::TransportError);
        assert(s.event(b, WpsPeerEventKind::M1, 2, 2) == WpsSessionState::TransportError);
        assert(t.commands.size() == count);
        assert(t.closes.size() == 1 && t.closes[0].reason == WpsSessionEnd::TransportError);
    }
}

static std::vector<uint8_t> request_packet(uint8_t id, uint8_t opcode,
                                          uint8_t type, bool has_tlv = true) {
    std::vector<uint8_t> eap;
    eap.push_back(1); eap.push_back(id); // AP EAP Request
    const uint16_t payload_size = has_tlv ? 5 : 0;
    const uint16_t eap_size = static_cast<uint16_t>(14 + payload_size);
    eap.push_back(static_cast<uint8_t>(eap_size >> 8)); eap.push_back(static_cast<uint8_t>(eap_size));
    eap.push_back(254); // Expanded
    eap.push_back(0); eap.push_back(0x37); eap.push_back(0x2a); // WFA
    eap.push_back(0); eap.push_back(0); eap.push_back(0); eap.push_back(1); // WSC
    eap.push_back(opcode); eap.push_back(0); // opcode, flags
    if (has_tlv) {
        eap.push_back(0x10); eap.push_back(0x22); // Message Type
        eap.push_back(0); eap.push_back(1); eap.push_back(type);
    }
    std::vector<uint8_t> packet;
    packet.push_back(2); packet.push_back(0);
    packet.push_back(static_cast<uint8_t>(eap.size() >> 8));
    packet.push_back(static_cast<uint8_t>(eap.size()));
    packet.insert(packet.end(), eap.begin(), eap.end());
    return packet;
}

static std::vector<uint8_t> identity_request(uint8_t id) {
    const uint8_t bytes[] = {2, 0, 0, 5, 1, id, 0, 5, 1};
    return std::vector<uint8_t>(bytes, bytes + sizeof(bytes));
}

static void wire_sequence_and_malformed_packets() {
    FakeTransport transport;
    WpsSession session(transport);
    const Bssid b = peer(30);
    assert(session.start(b, true, 0, 1000) == WpsSessionState::AwaitAssociation);
    assert(session.event(b, WpsPeerEventKind::Associated, 1) == WpsSessionState::AwaitIdentity);
    WpsInboundEvent decoded;
    std::vector<uint8_t> packet = identity_request(1);
    assert(decode_wps_registrar_event(&packet[0], packet.size(), decoded) == WpsEventDecode::Ok);
    assert(decoded.kind == WpsPeerEventKind::IdentityRequest && decoded.eap_id == 1);
    assert(session.event(b, decoded.kind, 2, decoded.eap_id) == WpsSessionState::AwaitM1);
    const uint8_t types[] = {0x04, 0x07, 0x09, 0x0b};
    const WpsSessionState states[] = {WpsSessionState::AwaitM3, WpsSessionState::AwaitM5,
        WpsSessionState::AwaitM7, WpsSessionState::AwaitDone};
    const WpsPeerEventKind kinds[] = {WpsPeerEventKind::M1, WpsPeerEventKind::M3,
        WpsPeerEventKind::M5, WpsPeerEventKind::M7};
    for (size_t i = 0; i < 4; ++i) {
        packet = request_packet(static_cast<uint8_t>(2 + i), 4, types[i]);
        assert(decode_wps_registrar_event(&packet[0], packet.size(), decoded) == WpsEventDecode::Ok);
        assert(decoded.kind == kinds[i]);
        assert(session.event(b, decoded.kind, 3 + static_cast<uint32_t>(i), decoded.eap_id) == states[i]);
    }
    packet = request_packet(6, 5, 0x0f);
    assert(decode_wps_registrar_event(&packet[0], packet.size(), decoded) == WpsEventDecode::Ok);
    assert(decoded.kind == WpsPeerEventKind::Done);
    assert(session.event(b, decoded.kind, 8, decoded.eap_id) == WpsSessionState::Complete);

    packet = request_packet(7, 4, 0x04, false);
    assert(decode_wps_registrar_event(&packet[0], packet.size(), decoded) == WpsEventDecode::Invalid);
    packet = request_packet(7, 4, 0x04);
    packet[packet.size() - 2] = 0x02; // declare a two-byte value with only one byte present
    assert(decode_wps_registrar_event(&packet[0], packet.size(), decoded) == WpsEventDecode::Invalid);
    packet = request_packet(7, 4, 0x04);
    const uint8_t duplicate_tlv[] = {0x10, 0x22, 0, 1, 0x04};
    packet.insert(packet.end(), duplicate_tlv, duplicate_tlv + sizeof(duplicate_tlv));
    packet[2] = 0; packet[3] = static_cast<uint8_t>(packet.size() - 4);
    packet[6] = 0; packet[7] = static_cast<uint8_t>(packet.size() - 4);
    assert(decode_wps_registrar_event(&packet[0], packet.size(), decoded) == WpsEventDecode::Invalid);
    packet = request_packet(8, 4, 0x04);
    packet[4] = 2; // EAP Response, not AP Request
    assert(decode_wps_registrar_event(&packet[0], packet.size(), decoded) == WpsEventDecode::Ignored);
}

int main() {
    normal_exchange_and_reuse();
    invalid_input_and_duplicate_start();
    deadlines_wraparound_and_race();
    wrong_peer_order_nack_and_disconnect();
    cancel_at_each_active_stage();
    disconnect_at_each_active_stage();
    transmit_failure_has_no_retry();
    wire_sequence_and_malformed_packets();
    return 0;
}
