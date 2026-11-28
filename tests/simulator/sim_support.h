#pragma once
#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include "esp_wifi.h"

namespace sim {
void queue_key(char key);
void queue_serial(const std::string& bytes);
void reset();
uint32_t advance_clock(uint32_t amount);
extern bool mount_ok;
extern bool fail_reads;
extern std::string fail_write_path;
extern std::map<std::string, std::string> files;
extern std::vector<std::string> drawn;
extern std::vector<std::string> serial_lines;
extern uint8_t country_start;
extern uint8_t country_count;
extern uint8_t last_tuned_channel;
extern int cardputer_begin_calls;
extern int sd_begin_calls;
extern int wifi_mode_calls;
extern int radio_setup_calls;
extern bool board_is_adv;
extern bool deterministic_hmac;
void deliver_wifi_packet(wifi_promiscuous_pkt_t& packet, wifi_promiscuous_pkt_type_t type = WIFI_PKT_MGMT);
}
void setup();
void loop();
