#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>

namespace cr {

// Bounded WPS information-element parser.
//
// Scope: extract what a beacon/probe response advertises. It deliberately does
// not implement WPS registration, PIN derivation, credential exchange, or any
// transmit path. "WPS advertised" is an observation, not a vulnerability.
constexpr size_t kMaxWpsAttributes = 48;
constexpr size_t kMaxWpsStringLength = 48;
constexpr size_t kMaxWpsPayloadLength = 512;

struct WpsInfo {
    bool present = false;
    bool malformed = false;
    bool truncated = false;
    bool attribute_limit_hit = false;
    bool string_truncated = false;
    bool duplicate_attributes = false;
    bool bad_attribute_length = false;

    uint8_t attribute_count = 0;
    uint8_t unknown_attribute_count = 0;
    uint8_t duplicate_attribute_count = 0;

    bool has_version = false;
    uint8_t version = 0;

    bool has_state = false;
    uint8_t state = 0;

    bool has_ap_setup_locked = false;
    uint8_t ap_setup_locked = 0;

    bool has_selected_registrar = false;
    uint8_t selected_registrar = 0;

    bool has_device_password_id = false;
    uint16_t device_password_id = 0;

    bool has_config_methods = false;
    uint16_t config_methods = 0;

    bool has_selected_registrar_config_methods = false;
    uint16_t selected_registrar_config_methods = 0;

    bool has_rf_bands = false;
    uint8_t rf_bands = 0;

    bool has_response_type = false;
    uint8_t response_type = 0;

    bool has_uuid_e = false;
    std::array<uint8_t, 16> uuid_e{};

    bool has_primary_device_type = false;
    std::array<uint8_t, 8> primary_device_type{};

    bool has_device_name = false;
    char device_name[kMaxWpsStringLength + 1] = {0};

    bool has_manufacturer = false;
    char manufacturer[kMaxWpsStringLength + 1] = {0};

    bool has_model_name = false;
    char model_name[kMaxWpsStringLength + 1] = {0};

    bool has_model_number = false;
    char model_number[kMaxWpsStringLength + 1] = {0};

    bool has_serial_number = false;
    char serial_number[kMaxWpsStringLength + 1] = {0};

    bool valid_advertisement() const { return present && !malformed; }
};

// Parse a complete information element beginning with 0xDD. Returns present ==
// false when the IE is not a WPS IE (wrong element ID or wrong vendor OUI).
WpsInfo parse_wps_ie(const uint8_t* data, size_t len);

// Parse the vendor payload after DD <len> 00:50:F2:04.
WpsInfo parse_wps_payload(const uint8_t* payload, size_t len);

const char* wps_state_label(uint8_t state);
const char* wps_device_password_id_label(uint16_t id);
const char* wps_response_type_label(uint8_t type);
std::string wps_config_methods_labels(uint16_t methods);
std::string wps_rf_bands_labels(uint8_t bands);
std::string wps_version_label(uint8_t version);

}  // namespace cr
