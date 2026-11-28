#include "sim_support.h"
#include "cr/catalog.h"
#include "cr/storage.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

static bool saw(const std::string& text) {
    for (const auto& line : sim::drawn) if (line.find(text) != std::string::npos) return true;
    return false;
}
static bool serial_saw(const std::string& text) {
    for (const auto& line : sim::serial_lines) if (line == text) return true;
    return false;
}
static void serial_command(const std::string& command) {
    sim::serial_lines.clear();
    sim::queue_serial(command + "\r\n");
    for (int i = 0; i < 8; ++i) loop();
}
static void key(char c) { sim::drawn.clear(); sim::queue_key(c); loop(); }
static std::string file_with_prefix(const std::string& prefix) {
    for (const auto& file : sim::files)
        if (file.first.find(prefix) == 0) return file.second;
    return std::string();
}
static std::string wsc_frame(uint8_t code, uint8_t identifier, uint8_t opcode,
                             size_t payload_size = 0) {
    // Synthetic EAPOL + EAP Expanded + WSC frame. The payload is marker data;
    // it is never a captured radio frame or credential.
    const size_t eap_length = 14 + payload_size;
    std::vector<uint8_t> bytes(4 + eap_length, 0);
    bytes[0] = 2; bytes[1] = 0;
    bytes[2] = static_cast<uint8_t>(eap_length >> 8);
    bytes[3] = static_cast<uint8_t>(eap_length);
    bytes[4] = code; bytes[5] = identifier;
    bytes[6] = static_cast<uint8_t>(eap_length >> 8);
    bytes[7] = static_cast<uint8_t>(eap_length);
    bytes[8] = 254;
    bytes[9] = 0; bytes[10] = 0x37; bytes[11] = 0x2a;
    bytes[12] = 0; bytes[13] = 0; bytes[14] = 0; bytes[15] = 1;
    bytes[16] = opcode; bytes[17] = 0;
    for (size_t i = 18; i < bytes.size(); ++i) bytes[i] = 0xa5;
    static const char hex[] = "0123456789abcdef";
    std::string encoded;
    for (uint8_t byte : bytes) {
        encoded += hex[byte >> 4]; encoded += hex[byte & 0x0f];
    }
    return encoded;
}
static void wsc_key(const std::string& hex, const std::string& expected) {
    sim::files["/cardreaver/wsc-frame.hex"] = hex;
    sim::serial_lines.clear();
    key('j');
    assert(saw(expected));
    // The decoder reports only direction and opcode/status, never frame
    // bytes, EAP identifiers, or payload markers to the serial log.
    assert(sim::serial_lines.empty());
}
static wifi_promiscuous_pkt_t beacon_packet(const char* ssid, uint8_t subtype,
                                             uint8_t channel, uint8_t rx_state = 0) {
    wifi_promiscuous_pkt_t packet{};
    std::vector<uint8_t> body(36, 0);
    body[0] = subtype;
    const uint8_t bssid[6] = {0x02, 0x11, 0x22, 0x33, 0x44,
                              static_cast<uint8_t>(subtype == 0x50 ? 0x56 : 0x55)};
    for (int i = 0; i < 6; ++i) body[10 + i] = body[16 + i] = bssid[i];
    body.push_back(0);  // SSID IE
    body.push_back(static_cast<uint8_t>(std::strlen(ssid)));
    body.insert(body.end(), ssid, ssid + std::strlen(ssid));
    body.push_back(3); body.push_back(1); body.push_back(channel); // DS channel IE
    std::memcpy(packet.payload, body.data(), body.size());
    // Deliberately malformed bytes in the FCS: if sig_len is passed through
    // unchanged, the parser sees a truncated TLV after the real IEs.
    packet.payload[body.size()] = 0;
    packet.payload[body.size() + 1] = 50;
    packet.payload[body.size() + 2] = 0;
    packet.payload[body.size() + 3] = 0;
    packet.rx_ctrl.sig_len = static_cast<uint16_t>(body.size() + 4);
    packet.rx_ctrl.channel = channel;
    packet.rx_ctrl.rssi = -42;
    packet.rx_ctrl.rx_state = rx_state;
    return packet;
}

static int run_board_guard_test() {
    sim::reset();
    sim::board_is_adv = false;
    setup();
    sim::queue_key('g');
    loop();
    assert(sim::cardputer_begin_calls == 0);
    assert(sim::sd_begin_calls == 0);
    assert(sim::wifi_mode_calls == 0);
    assert(sim::radio_setup_calls == 0);
    assert(sim::last_tuned_channel == 0);
    std::puts("simulator board guard: PASS");
    return 0;
}

int main(int argc, char**) {
    if (argc > 1) return run_board_guard_test();
    sim::reset();
    sim::files["/cardreaver/intel.tsv"] =
        "cardreaver-intel-v1\tid\tmanufacturer\tmodel\thardware\tfirmware\toui\tkind\tvalue\twps_pin\tvulnerability\taffected\treference\tevidence\n"
        "sim-ssid-fixture\tSimCorp\tSynthetic AP\t\t\t\tssid-exact\tCR-SIM-WPS-ON\tunknown\tSynthetic WPS test advisory\t\thttps://example.invalid/cr\tSynthetic fixture evidence\n";
    setup();
    serial_command("PING");
    assert(serial_saw("CRCTL OK PONG"));
    serial_command("STATE");
    assert(serial_saw("CRCTL OK STATE screen=scan records=0 synthetic=0 cursor=0"));
    serial_command("KEY ENTER");
    assert(serial_saw("CRCTL OK KEY"));
    serial_command("STATE");
    assert(serial_saw("CRCTL OK STATE screen=scan records=0 synthetic=0 cursor=0"));
    serial_command("KEY BACK");
    assert(serial_saw("CRCTL OK KEY"));
    serial_command("KEY xx");
    assert(serial_saw("CRCTL ERR invalid KEY syntax"));
    serial_command("THIS COMMAND IS DELIBERATELY MUCH TOO LONG TO ACCEPT");
    assert(serial_saw("CRCTL ERR line too long"));
    serial_command("PING");
    assert(serial_saw("CRCTL OK PONG"));  // overflow recovery starts at next line
    serial_command("KEY D");
    assert(serial_saw("CRCTL OK KEY"));
    serial_command("STATE");
    assert(serial_saw("CRCTL OK STATE screen=scan records=6 synthetic=6 cursor=0"));
    serial_command("KEY J");
    assert(serial_saw("CRCTL OK KEY"));
    serial_command("STATE");
    assert(serial_saw("CRCTL OK STATE screen=scan records=6 synthetic=6 cursor=1"));
    serial_command("KEY ENTER");
    assert(serial_saw("CRCTL OK KEY"));
    serial_command("STATE");
    assert(serial_saw("CRCTL OK STATE screen=detail records=6 synthetic=6 cursor=1"));
    serial_command("KEY BACK");
    assert(serial_saw("CRCTL OK KEY"));
    serial_command("KEY X");  // return the real simulator to an empty baseline
    assert(serial_saw("CRCTL OK KEY"));
    // Exercise the real passive callback/queue/parser path. Country config
    // limits hopping to channels 6–8; failed-RX and out-of-range frames drop.
    sim::country_start = 6; sim::country_count = 3;
    key('g');
    assert(sim::last_tuned_channel == 6);
    wifi_promiscuous_pkt_t good = beacon_packet("PassiveReal", 0x80, 6);
    wifi_promiscuous_pkt_t good_probe = beacon_packet("PassiveProbe", 0x50, 7);
    wifi_promiscuous_pkt_t failed = beacon_packet("BadRx", 0x80, 6, 1);
    wifi_promiscuous_pkt_t wrong_channel = beacon_packet("WrongChannel", 0x80, 1);
    wifi_promiscuous_pkt_t wrong_subtype = beacon_packet("WrongSubtype", 0x00, 6);
    sim::deliver_wifi_packet(good, WIFI_PKT_MGMT);
    sim::deliver_wifi_packet(good_probe, WIFI_PKT_MGMT);
    sim::deliver_wifi_packet(failed, WIFI_PKT_MGMT);
    sim::deliver_wifi_packet(wrong_channel, WIFI_PKT_MGMT);
    sim::deliver_wifi_packet(wrong_subtype, WIFI_PKT_MGMT);
    loop();
    sim::advance_clock(400); loop(); assert(sim::last_tuned_channel == 7);
    sim::advance_clock(400); loop(); assert(sim::last_tuned_channel == 8);
    sim::advance_clock(400); loop(); assert(sim::last_tuned_channel == 6);
    key('g');
    key('c');
    const std::string captured_catalog = sim::files["/cardreaver/catalog.tsv"];
    assert(captured_catalog.find("PassiveReal") != std::string::npos);
    assert(captured_catalog.find("PassiveProbe") != std::string::npos);
    assert(captured_catalog.find("BadRx") == std::string::npos);
    assert(captured_catalog.find("WrongChannel") == std::string::npos);
    assert(captured_catalog.find("WrongSubtype") == std::string::npos);
    sim::country_start = 1; sim::country_count = 13;
    key('x');  // isolate the legacy synthetic-only expectations below
    key('d');
    assert(saw("CR-SIM-WPS-ON") || saw("WPS adv:"));

    // Scan's W toggle narrows the six synthetic rows to WPS advertisements,
    // while still allowing Enter to open a valid filtered detail record.
    assert(saw("FILTER ALL"));
    key('w');
    assert(saw("FILTER WPS"));
    assert(saw("CR-SIM-WPS-ON"));
    assert(saw("CR-SIM-WPS-LOCKED"));
    assert(!saw("CR-SIM-WPS-BADIE"));
    assert(!saw("CR-SIM-OPEN"));
    key('\n');
    assert(saw("WPS: advertised"));
    key('q');
    key('w');
    assert(saw("FILTER ALL"));

    key('c');
    assert(sim::files.count("/cardreaver/catalog.tsv"));
    cr::Catalog restored;
    assert(cr::Catalog::parse_tsv(sim::files["/cardreaver/catalog.tsv"], restored).ok);
    assert(restored.size() == 6 && restored.synthetic_count() == 6);

    // Match the selected synthetic SSID against a valid SD-cited intel row.
    key('i');
    assert(saw("Source: SD /cardreaver/intel.tsv"));
    assert(saw("SimCorp Synthetic AP"));
    assert(saw("Confidence: medium"));
    assert(saw("Synthetic fixture evidence"));
    key('j');
    assert(saw("https://example.invalid/cr"));
    key('k');
    key('q'); key('u');
    assert(saw("Y start offline SIM audit"));
    key('n');
    assert(saw("audit cancelled"));

    // Decode only the fixed synthetic SD fixture from idle Audit. The maximum
    // accepted 512-byte EAPOL packet exercises the decoded-byte bound.
    wsc_key(wsc_frame(1, 0x7b, 1, 494), "WSC: Request Start");
    wsc_key(wsc_frame(2, 0x6c, 4), "WSC: Response Message");
    wsc_key(wsc_frame(1, 0x01, 1) + "0", "WSC: odd hex length");
    wsc_key("zz", "WSC: invalid hex");
    wsc_key(std::string(1026, '0'), "WSC: too large");
    wsc_key("01020304", "WSC: not WSC");
    wsc_key("020000", "WSC: truncated");
    std::string fragmented = wsc_frame(1, 0x22, 4, 1);
    fragmented.replace(34, 2, "01"); // WSC More Fragments flag
    wsc_key(fragmented, "WSC: fragmented");
    std::string invalid_opcode = wsc_frame(1, 0x33, 1);
    invalid_opcode.replace(32, 2, "09");
    wsc_key(invalid_opcode, "WSC: invalid frame");
    sim::files.erase("/cardreaver/wsc-frame.hex");
    sim::serial_lines.clear(); key('j');
    assert(saw("WSC: file unavailable"));
    assert(sim::serial_lines.empty());

    // Capture storage failures stay offline and leave the audit screen usable.
    // Missing and over-limit files exercise the actual SD adapter's bounded
    // read path; no crypto claim is made by this simulator.
    sim::files.erase("/cardreaver/pixie-capture.txt");
    key('l');
    assert(saw("capture file missing"));
    sim::files["/cardreaver/pixie-capture.txt"] = std::string(1201, 'x');
    key('l');
    assert(saw("capture too large"));
    sim::fail_reads = true;
    key('l');
    assert(saw("capture read failed"));
    sim::fail_reads = false;

    // The B/Y path is an authorized offline-capture action: it must require
    // confirmation, accept cancellation, and leave no state/log artifacts
    // when the SD fixture is invalid.  Use the real crypto callback path;
    // this fixture is rejected by the production parser before any recovery.
    sim::files["/cardreaver/pixie-capture.txt"] = "not-a-pixie-capture\n";
    const auto files_before_recovery = sim::files;
    const auto serial_before_recovery = sim::serial_lines;
    key('b');
    assert(saw("AUTHORIZED OFFLINE RECOVERY?"));
    key('n');
    assert(!saw("AUTHORIZED OFFLINE RECOVERY?"));
    key('b');
    assert(saw("AUTHORIZED OFFLINE RECOVERY?"));
    key('y');
    assert(saw("recovery: invalid capture"));
    assert(sim::files == files_before_recovery);
    assert(sim::serial_lines.size() >= serial_before_recovery.size());
    for (size_t i = serial_before_recovery.size(); i < sim::serial_lines.size(); ++i) {
        assert(sim::serial_lines[i].find("recovery") == std::string::npos);
        assert(sim::serial_lines[i].find("capture") == std::string::npos);
        assert(sim::serial_lines[i].find("PIN") == std::string::npos);
    }

    // This opt-in simulator callback returns a fixed synthetic digest. It
    // checks recovery state transitions and UI clearing only, never HMAC.
    const auto repeated_hex = [](size_t bytes, const char* pair) {
        std::string value;
        for (size_t i = 0; i < bytes; ++i) value += pair;
        return value;
    };
    sim::files["/cardreaver/pixie-capture.txt"] =
        "CARDREAVER-PIXIE-CAPTURE-1\n" +
        std::string("auth_key=") + repeated_hex(32, "01") + "\n" +
        "pke=" + repeated_hex(192, "01") + "\n" +
        "pkr=" + repeated_hex(192, "01") + "\n" +
        "e_hash1=" + repeated_hex(32, "a5") + "\n" +
        "e_hash2=" + repeated_hex(32, "a5") + "\n";
    sim::deterministic_hmac = true;
    key('b');
    assert(saw("AUTHORIZED OFFLINE RECOVERY?"));
    key('y');
    assert(saw("RECOVERY MATCH (local only)"));
    key('q');
    assert(saw("FILTER ALL"));  // Q exits and clears the synthetic result
    sim::deterministic_hmac = false;

    key('u'); key('y');
    assert(saw("SIMULATION RUNNING (offline)"));

    // Advance the deterministic clock through the scripted terminal result.
    for (int i = 0; i < 3; ++i) {
        sim::advance_clock(710);
        sim::drawn.clear();
        loop();
    }
    assert(saw("SIMULATION RESULT (offline)"));
    assert(saw("complete"));
    key('e');
    const std::string audit =
        file_with_prefix("/cardreaver/audits/simulated-021122334401-");
    assert(!audit.empty());
    assert(audit.find("CARDREAVER SIMULATED AUDIT - NOT LIVE RF EVIDENCE") == 0);
    assert(audit.find("provenance=synthetic; transport=scripted; radio=not used") != std::string::npos);
    assert(audit.find("status=complete") != std::string::npos);
    assert(audit.find("event=") != std::string::npos);

    // Edit and save settings through the UI, then verify the persisted file.
    key('q');
    key('s'); key('p'); key(']'); key('s');
    assert(saw("saved to SD"));
    assert(sim::files["/cardreaver/settings.ini"].find("scan_dwell_ms=400") != std::string::npos);
    assert(sim::files["/cardreaver/settings.ini"].find("brightness_percent=70") != std::string::npos);
    key('q'); key('q');

    // Export through the real UI and inspect JSON, text, and history content.
    key('e');
    bool has_history=false;
    for(const auto& f:sim::files) if(f.first.find("/cardreaver/history/session-")==0) has_history=true;
    assert(has_history);
    bool has_report=false;
    for(const auto& f:sim::files) if(f.first.find("/cardreaver/reports/report-")==0) has_report=true;
    assert(has_report);
    const std::string exported_json = file_with_prefix("/cardreaver/reports/report-");
    assert(exported_json.find("\"synthetic_records\":6") != std::string::npos);
    assert(exported_json.find("\"synthetic\":true") != std::string::npos);
    std::string exported_text;
    for (const auto& f : sim::files)
        if (f.first.find("/cardreaver/reports/report-") == 0 &&
            f.first.find(".txt") != std::string::npos) exported_text = f.second;
    assert(exported_text.find("CardReaver passive Wi-Fi observation report") == 0);
    assert(exported_text.find("6 synthetic") != std::string::npos);
    const std::string history = file_with_prefix("/cardreaver/history/session-");
    assert(history.find("\"synthetic_records\":6") != std::string::npos);
    key('h'); assert(saw("scan history"));
    key('\n'); assert(saw("session-"));
    key('q'); key('x'); key('l');
    assert(saw("loaded 6"));

    // Physical-card failure routes through actual action handlers.
    sim::mount_ok=false; key('e');
    assert(saw("SD: missing / mount failed"));

    sim::mount_ok=true; sim::fail_write_path="*"; key('e');
    assert(saw("save failed:"));
    std::puts("simulator tests: PASS");
}
