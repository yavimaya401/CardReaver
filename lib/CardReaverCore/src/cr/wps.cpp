#include "cr/wps.h"

#include <cstdio>
#include <cstring>

#include "cr/util.h"

namespace cr {
namespace {

constexpr uint16_t kWpsVersion = 0x104a;
constexpr uint16_t kWpsState = 0x1044;
constexpr uint16_t kWpsApSetupLocked = 0x1057;
constexpr uint16_t kWpsSelectedRegistrar = 0x1041;
constexpr uint16_t kWpsDevicePasswordId = 0x1012;
constexpr uint16_t kWpsSelectedRegistrarConfigMethods = 0x1053;
constexpr uint16_t kWpsConfigMethods = 0x1008;
constexpr uint16_t kWpsRfBands = 0x103c;
constexpr uint16_t kWpsResponseType = 0x103b;
constexpr uint16_t kWpsUuidE = 0x1047;
constexpr uint16_t kWpsPrimaryDeviceType = 0x1054;
constexpr uint16_t kWpsDeviceName = 0x1011;
constexpr uint16_t kWpsManufacturer = 0x1021;
constexpr uint16_t kWpsModelName = 0x1023;
constexpr uint16_t kWpsModelNumber = 0x1024;
constexpr uint16_t kWpsSerialNumber = 0x1042;

uint16_t read_u16(const uint8_t* data) {
    return static_cast<uint16_t>((static_cast<uint16_t>(data[0]) << 8) | data[1]);
}

void copy_string(char* destination, size_t capacity, const uint8_t* source,
                 size_t length, bool& truncated) {
    size_t copy_length = length;
    if (copy_length >= capacity) {
        copy_length = capacity - 1;
        truncated = true;
    }
    if (copy_length > 0) {
        std::memcpy(destination, source, copy_length);
    }
    destination[copy_length] = '\0';
}

bool expect_length(WpsInfo& info, uint16_t type, size_t actual, size_t expected) {
    if (actual == expected) {
        return true;
    }
    info.bad_attribute_length = true;
    info.malformed = true;
    (void)type;
    return false;
}

}  // namespace

WpsInfo parse_wps_ie(const uint8_t* data, size_t len) {
    WpsInfo info;
    if (data == nullptr || len == 0) {
        return info;
    }
    if (data[0] != 0xdd) {
        return info;
    }

    // A lone 0xDD byte is a truncated vendor element, not a WPS observation we
    // can use. Mark it present so the UI can say "malformed WPS IE".
    info.present = true;
    if (len < 2) {
        info.malformed = true;
        info.truncated = true;
        return info;
    }

    const size_t declared = data[1];
    const size_t actual_available = len - 2;
    if (actual_available < declared) {
        info.malformed = true;
        info.truncated = true;
    }
    const size_t available = actual_available < declared ? actual_available : declared;
    if (available < 4) {
        info.malformed = true;
        return info;
    }

    static const uint8_t kWpsOui[4] = {0x00, 0x50, 0xf2, 0x04};
    if (std::memcmp(data + 2, kWpsOui, sizeof(kWpsOui)) != 0) {
        // A vendor IE, but not WPS (for example the Microsoft WPA IE).
        info.present = false;
        info.malformed = false;
        info.truncated = false;
        return info;
    }
    if (declared < 4) {
        info.malformed = true;
        return info;
    }
    WpsInfo payload_info = parse_wps_payload(data + 6, available - 4);
    if (info.truncated) {
        payload_info.truncated = true;
        payload_info.malformed = true;
    }
    return payload_info;
}

WpsInfo parse_wps_payload(const uint8_t* payload, size_t len) {
    WpsInfo info;
    info.present = true;

    if (payload == nullptr || len == 0) {
        info.malformed = true;
        return info;
    }
    if (len > kMaxWpsPayloadLength) {
        len = kMaxWpsPayloadLength;
        info.truncated = true;
    }

    size_t offset = 0;
    uint16_t seen_types[kMaxWpsAttributes];
    size_t seen_count = 0;

    while (offset < len) {
        if (len - offset < 4) {
            info.malformed = true;
            info.truncated = true;
            break;
        }
        const uint16_t type = read_u16(payload + offset);
        const uint16_t attribute_length = read_u16(payload + offset + 2);
        offset += 4;

        if (attribute_length > len - offset) {
            info.malformed = true;
            info.truncated = true;
            break;
        }
        if (info.attribute_count >= kMaxWpsAttributes) {
            info.attribute_limit_hit = true;
            info.truncated = true;
            break;
        }
        ++info.attribute_count;

        bool duplicate = false;
        for (size_t i = 0; i < seen_count; ++i) {
            if (seen_types[i] == type) {
                duplicate = true;
                break;
            }
        }
        if (seen_count < kMaxWpsAttributes) {
            seen_types[seen_count++] = type;
        }
        if (duplicate) {
            info.duplicate_attributes = true;
            if (info.duplicate_attribute_count < 255) {
                ++info.duplicate_attribute_count;
            }
        }

        const uint8_t* value = payload + offset;

        switch (type) {
            case kWpsVersion:
                if (!info.has_version &&
                    expect_length(info, type, attribute_length, 1)) {
                    info.has_version = true;
                    info.version = value[0];
                }
                break;
            case kWpsState:
                if (!info.has_state &&
                    expect_length(info, type, attribute_length, 1)) {
                    info.has_state = true;
                    info.state = value[0];
                }
                break;
            case kWpsApSetupLocked:
                if (!info.has_ap_setup_locked &&
                    expect_length(info, type, attribute_length, 1)) {
                    info.has_ap_setup_locked = true;
                    info.ap_setup_locked = value[0];
                }
                break;
            case kWpsSelectedRegistrar:
                if (!info.has_selected_registrar &&
                    expect_length(info, type, attribute_length, 1)) {
                    info.has_selected_registrar = true;
                    info.selected_registrar = value[0];
                }
                break;
            case kWpsDevicePasswordId:
                if (!info.has_device_password_id &&
                    expect_length(info, type, attribute_length, 2)) {
                    info.has_device_password_id = true;
                    info.device_password_id = read_u16(value);
                }
                break;
            case kWpsConfigMethods:
                if (!info.has_config_methods &&
                    expect_length(info, type, attribute_length, 2)) {
                    info.has_config_methods = true;
                    info.config_methods = read_u16(value);
                }
                break;
            case kWpsSelectedRegistrarConfigMethods:
                if (!info.has_selected_registrar_config_methods &&
                    expect_length(info, type, attribute_length, 2)) {
                    info.has_selected_registrar_config_methods = true;
                    info.selected_registrar_config_methods = read_u16(value);
                }
                break;
            case kWpsRfBands:
                if (!info.has_rf_bands &&
                    expect_length(info, type, attribute_length, 1)) {
                    info.has_rf_bands = true;
                    info.rf_bands = value[0];
                }
                break;
            case kWpsResponseType:
                if (!info.has_response_type &&
                    expect_length(info, type, attribute_length, 1)) {
                    info.has_response_type = true;
                    info.response_type = value[0];
                }
                break;
            case kWpsUuidE:
                if (!info.has_uuid_e &&
                    expect_length(info, type, attribute_length, 16)) {
                    info.has_uuid_e = true;
                    std::memcpy(info.uuid_e.data(), value, 16);
                }
                break;
            case kWpsPrimaryDeviceType:
                if (!info.has_primary_device_type &&
                    expect_length(info, type, attribute_length, 8)) {
                    info.has_primary_device_type = true;
                    std::memcpy(info.primary_device_type.data(), value, 8);
                }
                break;
            case kWpsDeviceName:
                if (!info.has_device_name) {
                    info.has_device_name = true;
                    copy_string(info.device_name, sizeof(info.device_name), value,
                                attribute_length, info.string_truncated);
                }
                break;
            case kWpsManufacturer:
                if (!info.has_manufacturer) {
                    info.has_manufacturer = true;
                    copy_string(info.manufacturer, sizeof(info.manufacturer), value,
                                attribute_length, info.string_truncated);
                }
                break;
            case kWpsModelName:
                if (!info.has_model_name) {
                    info.has_model_name = true;
                    copy_string(info.model_name, sizeof(info.model_name), value,
                                attribute_length, info.string_truncated);
                }
                break;
            case kWpsModelNumber:
                if (!info.has_model_number) {
                    info.has_model_number = true;
                    copy_string(info.model_number, sizeof(info.model_number), value,
                                attribute_length, info.string_truncated);
                }
                break;
            case kWpsSerialNumber:
                if (!info.has_serial_number) {
                    info.has_serial_number = true;
                    copy_string(info.serial_number, sizeof(info.serial_number), value,
                                attribute_length, info.string_truncated);
                }
                break;
            default:
                if (info.unknown_attribute_count < 255) {
                    ++info.unknown_attribute_count;
                }
                break;
        }

        offset += attribute_length;
    }

    return info;
}

const char* wps_state_label(uint8_t state) {
    switch (state) {
        case 1:
            return "not configured";
        case 2:
            return "configured";
        default:
            return "unknown";
    }
}

const char* wps_device_password_id_label(uint16_t id) {
    switch (id) {
        case 0x0000:
            return "Default (PIN)";
        case 0x0001:
            return "User-specified";
        case 0x0002:
            return "Machine-specified";
        case 0x0003:
            return "Re-key";
        case 0x0004:
            return "PushButton";
        case 0x0005:
            return "Registrar-specified";
        default:
            return "unknown";
    }
}

const char* wps_response_type_label(uint8_t type) {
    switch (type) {
        case 0x00:
            return "Enrollee";
        case 0x01:
            return "Registrar";
        case 0x02:
            return "AP";
        case 0x03:
            return "Registrar+AP";
        default:
            return "unknown";
    }
}

std::string wps_config_methods_labels(uint16_t methods) {
    if (methods == 0) {
        return "none";
    }
    struct Method {
        uint16_t mask;
        const char* label;
    };
    static const Method kMethods[] = {
        {0x0001, "USB-A"},
        {0x0002, "Ethernet"},
        {0x0004, "Label"},
        {0x0008, "Display"},
        {0x0010, "Ext-NFC-token"},
        {0x0020, "Int-NFC-token"},
        {0x0040, "NFC-interface"},
        {0x0080, "UFD"},
        {0x0100, "PushButton"},
        {0x0200, "VirtualPushButton"},
    };

    std::string out;
    uint16_t remaining = methods;
    auto append = [&out](const char* label) {
        if (!out.empty()) {
            out += "|";
        }
        out += label;
    };

    // 0x0280 is the WSC "Physical PushButton" combination. Label it as a unit
    // instead of double-counting UFD and VirtualPushButton.
    if ((methods & 0x0280) == 0x0280) {
        append("PhysicalPushButton");
        remaining &= static_cast<uint16_t>(~0x0280);
    }
    for (const Method& method : kMethods) {
        if ((remaining & method.mask) != 0) {
            append(method.label);
            remaining &= static_cast<uint16_t>(~method.mask);
        }
    }
    if (remaining != 0) {
        char buffer[24];
        std::snprintf(buffer, sizeof(buffer), "other-%s",
                      to_hex_u16(remaining).c_str());
        append(buffer);
    }
    return out;
}

std::string wps_rf_bands_labels(uint8_t bands) {
    if (bands == 0) {
        return "none";
    }
    std::string out;
    auto append = [&out](const char* label) {
        if (!out.empty()) {
            out += "|";
        }
        out += label;
    };
    if ((bands & 0x01) != 0) {
        append("2.4GHz");
    }
    if ((bands & 0x02) != 0) {
        append("5GHz");
    }
    if ((bands & 0x04) != 0) {
        append("60GHz");
    }
    if ((bands & 0xf8) != 0) {
        append("other");
    }
    return out;
}

std::string wps_version_label(uint8_t version) {
    switch (version) {
        case 0x10:
            return "1.0";
        case 0x20:
            return "2.0";
        default: {
            char buffer[16];
            std::snprintf(buffer, sizeof(buffer), "0x%02X", version);
            return std::string(buffer);
        }
    }
}

}  // namespace cr
