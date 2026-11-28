#include "cr/util.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <limits>

namespace cr {
namespace {

int hex_digit(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

}  // namespace

std::string sanitize_text(const std::string& input, size_t max_len) {
    const size_t length = input.size() < max_len ? input.size() : max_len;
    std::string out;
    out.reserve(length);
    for (size_t i = 0; i < length; ++i) {
        const unsigned char c = static_cast<unsigned char>(input[i]);
        if (c >= 0x20 && c <= 0x7e) {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('?');
        }
    }
    return out;
}

std::string escape_tsv_field(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (char c : input) {
        switch (c) {
            case '\\':
                out += "\\\\";
                break;
            case '\t':
                out += "\\t";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\n':
                out += "\\n";
                break;
            default:
                out.push_back(c);
                break;
        }
    }
    return out;
}

bool unescape_tsv_field(const std::string& input, std::string& out) {
    std::string decoded;
    decoded.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        const char c = input[i];
        if (c != '\\') {
            decoded.push_back(c);
            continue;
        }
        if (i + 1 >= input.size()) {
            return false;
        }
        const char escaped = input[++i];
        switch (escaped) {
            case '\\':
                decoded.push_back('\\');
                break;
            case 't':
                decoded.push_back('\t');
                break;
            case 'r':
                decoded.push_back('\r');
                break;
            case 'n':
                decoded.push_back('\n');
                break;
            default:
                return false;
        }
    }
    out = decoded;
    return true;
}

std::string escape_json_string(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (char raw : input) {
        const unsigned char c = static_cast<unsigned char>(raw);
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\b':
                out += "\\b";
                break;
            case '\f':
                out += "\\f";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                if (c < 0x20) {
                    char buffer[7];
                    std::snprintf(buffer, sizeof(buffer), "\\u%04x", c);
                    out += buffer;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::vector<std::string> split_lines(const std::string& text, size_t max_line_length) {
    std::vector<std::string> lines;
    std::string current;
    current.reserve(128);
    bool overlong = false;
    for (char c : text) {
        if (c == '\n') {
            if (!current.empty() && current.back() == '\r') {
                current.pop_back();
            }
            if (!overlong && !current.empty()) {
                lines.push_back(current);
            }
            current.clear();
            overlong = false;
            continue;
        }
        if (current.size() < max_line_length) {
            current.push_back(c);
        } else {
            overlong = true;
        }
    }
    if (!current.empty() && !overlong) {
        if (!current.empty() && current.back() == '\r') {
            current.pop_back();
        }
        if (!current.empty()) {
            lines.push_back(current);
        }
    }
    return lines;
}

std::string trim_ascii(const std::string& input) {
    size_t begin = 0;
    size_t end = input.size();
    while (begin < end && std::isspace(static_cast<unsigned char>(input[begin])) != 0) {
        ++begin;
    }
    while (end > begin && std::isspace(static_cast<unsigned char>(input[end - 1])) != 0) {
        --end;
    }
    return input.substr(begin, end - begin);
}

bool starts_with(const std::string& input, const std::string& prefix) {
    return input.size() >= prefix.size() &&
           input.compare(0, prefix.size(), prefix) == 0;
}

std::string hex_encode(const uint8_t* data, size_t len, char separator) {
    static const char kDigits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * (separator == '\0' ? 2 : 3));
    for (size_t i = 0; i < len; ++i) {
        if (separator != '\0' && i != 0) {
            out.push_back(separator);
        }
        out.push_back(kDigits[(data[i] >> 4) & 0x0f]);
        out.push_back(kDigits[data[i] & 0x0f]);
    }
    return out;
}

bool parse_hex_bytes(const std::string& text, uint8_t* out, size_t out_len) {
    if (out == nullptr || text.size() != out_len * 2) {
        return false;
    }
    for (size_t i = 0; i < out_len; ++i) {
        const int hi = hex_digit(text[i * 2]);
        const int lo = hex_digit(text[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return true;
}

std::string to_hex_u16(uint16_t value) {
    char buffer[7];
    std::snprintf(buffer, sizeof(buffer), "0x%04X", value);
    return std::string(buffer);
}

bool parse_u32(const std::string& text, uint32_t& out) {
    if (text.empty()) {
        return false;
    }
    unsigned long long value = 0;
    for (char c : text) {
        if (c < '0' || c > '9') {
            return false;
        }
        value = value * 10ULL + static_cast<unsigned>(c - '0');
        if (value > std::numeric_limits<uint32_t>::max()) {
            return false;
        }
    }
    out = static_cast<uint32_t>(value);
    return true;
}

bool parse_u16(const std::string& text, uint16_t& out) {
    uint32_t value = 0;
    if (!parse_u32(text, value) || value > 0xffffU) {
        return false;
    }
    out = static_cast<uint16_t>(value);
    return true;
}

bool parse_i8(const std::string& text, int8_t& out) {
    if (text.empty()) {
        return false;
    }
    size_t index = 0;
    bool negative = false;
    if (text[0] == '-') {
        negative = true;
        index = 1;
        if (text.size() == 1) {
            return false;
        }
    }
    int value = 0;
    for (; index < text.size(); ++index) {
        const char c = text[index];
        if (c < '0' || c > '9') {
            return false;
        }
        value = value * 10 + (c - '0');
        if (value > 200) {
            return false;
        }
    }
    if (negative) {
        value = -value;
    }
    if (value < -128 || value > 127) {
        return false;
    }
    out = static_cast<int8_t>(value);
    return true;
}

}  // namespace cr
