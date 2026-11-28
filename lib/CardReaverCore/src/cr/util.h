#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace cr {

// Replace non-printable and non-ASCII bytes with '?'. This keeps terminal and
// TFT output safe when an SSID contains control characters. The original bytes
// are never interpreted as commands.
std::string sanitize_text(const std::string& input, size_t max_len);

// TSV field escaping: backslash, tab, CR and LF are escaped. Escaping is
// reversible and bounded by the input size.
std::string escape_tsv_field(const std::string& input);
bool unescape_tsv_field(const std::string& input, std::string& out);

// JSON string content escaping (does not add surrounding quotes).
std::string escape_json_string(const std::string& input);

std::vector<std::string> split_lines(const std::string& text, size_t max_line_length);
std::string trim_ascii(const std::string& input);
bool starts_with(const std::string& input, const std::string& prefix);

std::string hex_encode(const uint8_t* data, size_t len, char separator = '\0');
bool parse_hex_bytes(const std::string& text, uint8_t* out, size_t out_len);
std::string to_hex_u16(uint16_t value);

bool parse_u32(const std::string& text, uint32_t& out);
bool parse_u16(const std::string& text, uint16_t& out);
bool parse_i8(const std::string& text, int8_t& out);

}  // namespace cr
