#pragma once
#include <cstdint>
typedef int esp_err_t;
constexpr int ESP_OK=0;
enum wifi_promiscuous_pkt_type_t { WIFI_PKT_MGMT=0 };
typedef void (*wifi_promiscuous_cb_t)(void*,wifi_promiscuous_pkt_type_t);
struct wifi_promiscuous_pkt_t { struct { uint16_t sig_len; int8_t rssi; uint8_t channel; uint8_t rx_state; } rx_ctrl; uint8_t payload[1024]; };
struct wifi_promiscuous_filter_t { uint32_t filter_mask; };
struct wifi_country_t { uint8_t cc[3]; uint8_t schan; uint8_t nchan; int policy; };
enum { WIFI_PROMIS_FILTER_MASK_MGMT=1, WIFI_SECOND_CHAN_NONE=0 };
extern wifi_promiscuous_cb_t sim_wifi_callback;
namespace sim { extern uint8_t country_start; extern uint8_t country_count; extern uint8_t last_tuned_channel; extern int radio_setup_calls; }
inline int esp_wifi_set_promiscuous(bool){++sim::radio_setup_calls; return 0;} inline int esp_wifi_set_promiscuous_rx_cb(wifi_promiscuous_cb_t cb){sim_wifi_callback=cb; return 0;}
inline int esp_wifi_set_promiscuous_filter(wifi_promiscuous_filter_t*){return 0;} inline int esp_wifi_set_channel(uint8_t ch,int){sim::last_tuned_channel=ch; return 0;}
inline int esp_wifi_get_country(wifi_country_t* country){country->schan=sim::country_start; country->nchan=sim::country_count; return 0;}
