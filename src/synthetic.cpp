#include "synthetic.h"

#include <cstring>
#include <cstdio>

namespace cr {

namespace {

Observation base_obs(const uint8_t mac[6], const char* ssid, uint8_t channel,
                     int8_t rssi) {
    Observation o;
    std::memcpy(o.bssid.octets, mac, 6);
    o.ssid = ssid;
    o.ssid_present = true;
    o.channel = channel;
    o.rssi = rssi;
    o.at = 1000;  // fixed synthetic timestamp, independent of the clock
    o.synthetic = true;
    return o;
}

}  // namespace

void push_synthetic_observations(std::vector<Observation>& out) {
    // Notional WPS-advertised AP (WPA2-PSK + WPS IE).
    {
        const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x01};
        Observation o = base_obs(mac, "CR-SIM-WPS-ON", 6, -41);
        o.beacon_seen = true;
        o.auth = AuthKind::Wpa2Psk;
        o.auth_known = true;
        o.auth_from_ie = true;
        o.rsn_seen = true;
        o.wps_ie_seen = true;
        o.wps = WpsInfo();
        o.wps.present = true;
        o.wps.has_version = true;
        o.wps.version = 0x10;
        o.wps.has_state = true;
        o.wps.state = 0x02;  // configured
        o.wps.has_ap_setup_locked = true;
        o.wps.ap_setup_locked = 0x00;  // unlocked (advertised state only)
        o.wps.has_device_password_id = true;
        o.wps.device_password_id = 0x0004;
        o.wps.attribute_count = 6;
        std::snprintf(o.wps.device_name, sizeof(o.wps.device_name), "%s", "CR-SIM-AP");
        std::snprintf(o.wps.manufacturer, sizeof(o.wps.manufacturer), "%s", "SimCorp");
        out.push_back(o);
    }
    // Second synthetic beacon from the same BSSID: weaker RSSI and a missing
    // WPS IE demonstrate duplicate merging plus contradictory observations.
    {
        const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x01};
        Observation o = base_obs(mac, "CR-SIM-WPS-ON", 6, -58);
        o.at = 1001;
        o.beacon_seen = true;
        o.auth = AuthKind::Wpa2Psk;
        o.auth_known = true;
        o.auth_from_ie = true;
        o.rsn_seen = true;
        o.wps_ie_seen = false;
        out.push_back(o);
    }
    // Notional AP with WPS locked (advertised locked state).
    {
        const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x02};
        Observation o = base_obs(mac, "CR-SIM-WPS-LOCKED", 11, -55);
        o.beacon_seen = true;
        o.auth = AuthKind::Wpa2Psk;
        o.auth_known = true;
        o.auth_from_ie = true;
        o.rsn_seen = true;
        o.wps_ie_seen = true;
        o.wps = WpsInfo();
        o.wps.present = true;
        o.wps.has_version = true;
        o.wps.version = 0x10;
        o.wps.has_state = true;
        o.wps.state = 0x02;
        o.wps.has_ap_setup_locked = true;
        o.wps.ap_setup_locked = 0x01;
        o.wps.attribute_count = 6;
        out.push_back(o);
    }
    // Notional AP with a malformed WPS IE.
    {
        const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x03};
        Observation o = base_obs(mac, "CR-SIM-WPS-BADIE", 1, -63);
        o.beacon_seen = true;
        o.auth = AuthKind::Wpa2Psk;
        o.auth_known = true;
        o.auth_from_ie = true;
        o.wps_ie_seen = true;
        o.wps = WpsInfo();
        o.wps.present = true;
        o.wps.malformed = true;
        o.wps.bad_attribute_length = true;
        out.push_back(o);
    }
    // Notional hidden SSID, WPA3-SAE, no WPS IE.
    {
        const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x04};
        Observation o = base_obs(mac, "", 3, -70);
        o.beacon_seen = true;
        o.auth = AuthKind::Wpa3Sae;
        o.auth_known = true;
        o.auth_from_ie = true;
        o.rsn_seen = true;
        o.wps = WpsInfo();
        out.push_back(o);
    }
    // Notional open network, no WPS IE.
    {
        const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x05};
        Observation o = base_obs(mac, "CR-SIM-OPEN", 6, -48);
        o.beacon_seen = true;
        o.auth = AuthKind::Open;
        o.auth_known = true;
        o.auth_from_ie = true;
        o.wps = WpsInfo();
        out.push_back(o);
    }
    // Notional AP whose frames were never captured (WPS state unknown).
    {
        const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x06};
        Observation o = base_obs(mac, "CR-SIM-UNSEEN", 9, -77);
        o.scan_seen = true;  // "seen" only in the sense of a list-based merge
        o.wps = WpsInfo();
        out.push_back(o);
    }
}

}  // namespace cr
