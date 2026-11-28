#pragma once
enum { WIFI_STA=1, WIFI_OFF=0 };
namespace sim { extern int wifi_mode_calls; }
struct WiFiType { void persistent(bool){} bool mode(int){++sim::wifi_mode_calls; return true;} bool setAutoReconnect(bool){return true;} void disconnect(){} };
extern WiFiType WiFi;
