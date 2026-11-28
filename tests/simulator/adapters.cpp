#include "sim_support.h"
#include "M5Cardputer.h"
#include "WiFi.h"
#include "sd_store.h"

#include <algorithm>
#include <deque>
#include <string>

wifi_promiscuous_cb_t sim_wifi_callback = nullptr;

M5Type M5;
SerialType Serial;
CardputerType M5Cardputer;
WiFiType WiFi;

namespace sim {
bool mount_ok = true, fail_reads = false;
uint8_t country_start = 1, country_count = 13, last_tuned_channel = 0;
int cardputer_begin_calls = 0, sd_begin_calls = 0, wifi_mode_calls = 0, radio_setup_calls = 0;
bool board_is_adv = true;
bool deterministic_hmac = false;
std::string fail_write_path;
std::map<std::string, std::string> files;
std::vector<std::string> drawn;
std::vector<std::string> serial_lines;
static std::deque<char> keys;
static std::deque<char> serial_input;
static std::string serial_partial;
static uint32_t clock_ms = 1000;
void queue_key(char c) { keys.push_back(c); }
void queue_serial(const std::string& bytes) { for (char c : bytes) serial_input.push_back(c); }
void reset() { keys.clear(); serial_input.clear(); serial_partial.clear(); files.clear(); drawn.clear(); serial_lines.clear(); mount_ok=true; fail_reads=false; fail_write_path.clear(); deterministic_hmac=false; clock_ms=1000; country_start=1; country_count=13; last_tuned_channel=0; cardputer_begin_calls=sd_begin_calls=wifi_mode_calls=radio_setup_calls=0; board_is_adv=true; sim_wifi_callback=nullptr; }
char next_key() { if(keys.empty()) return 0; char c=keys.front(); keys.pop_front(); return c; }
uint32_t advance_clock(uint32_t amount) { clock_ms += amount; return clock_ms; }
void deliver_wifi_packet(wifi_promiscuous_pkt_t& packet, wifi_promiscuous_pkt_type_t type) { if(sim_wifi_callback) sim_wifi_callback(&packet,type); }
}

int simulator_hmac_sha256(const unsigned char* key, size_t key_len,
                          const unsigned char* message, size_t message_len,
                          unsigned char* output) {
    (void)key; (void)key_len; (void)message; (void)message_len;
    std::fill(output, output + 32, 0);
    if (!sim::deterministic_hmac) return -1;
    std::fill(output, output + 32, 0xa5);
    return 0;
}

uint32_t millis() { return sim::advance_clock(10); }
void delay(unsigned long ms) { sim::advance_clock(static_cast<uint32_t>(ms)); }

void CardputerType::update() { char c=sim::next_key(); if(c) Keyboard.inject(c); }

void SerialType::print(const char* text) { if (text) sim::serial_partial += text; }
void SerialType::println(const char* text) { if (text) sim::serial_partial += text; sim::serial_lines.push_back(sim::serial_partial); sim::serial_partial.clear(); }
int SerialType::available() const { return static_cast<int>(sim::serial_input.size()); }
int SerialType::read() { if (sim::serial_input.empty()) return -1; char c=sim::serial_input.front(); sim::serial_input.pop_front(); return static_cast<unsigned char>(c); }

namespace cr {
bool SdFileStore::begin() { ++sim::sd_begin_calls; mounted_ = sim::mount_ok; return mounted_; }
void SdFileStore::end() { mounted_ = false; }
bool SdFileStore::read_file(const std::string& p,size_t max,std::string& out,std::string& e) {
    if(!mounted_) { e="sd not mounted"; return false; }
    if(!sim::files.count(p)) { e="open failed"; return false; }
    if(sim::fail_reads) { e="simulated read failure"; return false; }
    if(sim::files[p].size()>max) { e="file too large"; return false; } out=sim::files[p]; return true;
}
bool SdFileStore::write_file(const std::string& p,const std::string& d,bool,std::string& e) {
    if(!mounted_ || p==sim::fail_write_path || sim::fail_write_path=="*") { e="simulated write failure"; return false; }
    sim::files[p]=d; return true;
}
bool SdFileStore::append_file(const std::string& p,const std::string& d,std::string& e) {
    if(!mounted_ || p==sim::fail_write_path || sim::fail_write_path=="*") { e="simulated append failure"; return false; } sim::files[p]+=d; return true;
}
bool SdFileStore::exists(const std::string& p) { return mounted_ && sim::files.count(p); }
bool SdFileStore::make_dirs(const std::string&,std::string& e) { if(!mounted_) { e="SD not mounted"; return false; } return true; }
std::vector<std::string> SdFileStore::list_dir(const std::string& p,size_t max,std::string&) {
    std::vector<std::string> out; std::string prefix=p+"/";
    for(const auto& f:sim::files) if(f.first.compare(0,prefix.size(),prefix)==0) { std::string x=f.first.substr(prefix.size()); if(x.find('/')==std::string::npos) {out.push_back(x); if(out.size()>=max) break;} }
    return out;
}
bool SdFileStore::remove_file(const std::string& p,std::string&) { return sim::files.erase(p)!=0; }
}
