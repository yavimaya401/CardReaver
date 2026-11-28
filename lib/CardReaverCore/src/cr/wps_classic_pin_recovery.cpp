#include "cr/wps_classic_pin_recovery.h"

#include <cstring>

namespace cr {
namespace {

bool has_nonzero(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) if (p[i] != 0) return true;
    return false;
}

// Same standard WPS 8th-digit checksum formula as audit.cpp's wps_checksum
// (duplicated rather than shared, to keep this module independent; it is a
// small, stable, standard algorithm).
unsigned wps_checksum(const char* digits7) {
    unsigned sum = 0;
    for (size_t i = 0; i < 7; ++i)
        sum += static_cast<unsigned>(digits7[i] - '0') * ((i % 2) ? 1u : 3u);
    return (10 - sum % 10) % 10;
}

}  // namespace

bool parse_classic_pin_capture(const std::string& text, ClassicPinCapture& out) {
    static const char magic[] = "CARDREAVER-CLASSIC-CAPTURE-1";
    if (text.empty() || text.size() > kMaxClassicPinCaptureBytes) return false;
    for (size_t i = 0; i < text.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (c == 0 || c > 0x7f) return false;
    }
    ClassicPinCapture parsed = {};
    bool seen[7] = {false, false, false, false, false, false, false};
    size_t pos = 0, line_no = 0;
    while (pos < text.size()) {
        size_t end = text.find('\n', pos);
        if (end == std::string::npos) end = text.size();
        size_t stop = end;
        if (stop > pos && text[stop - 1] == '\r') --stop;
        if (end == text.size() && stop != end) return false;
        for (size_t i = pos; i < stop; ++i)
            if (text[i] == '\r') return false;
        const std::string line = text.substr(pos, stop - pos);
        if (line_no == 0) {
            if (line != magic) return false;
        } else {
            const size_t eq = line.find('=');
            if (eq == std::string::npos || eq == 0 || eq + 1 >= line.size()) return false;
            const std::string key = line.substr(0, eq), val = line.substr(eq + 1);
            size_t idx = 7, bytes = 0;
            uint8_t* dst = nullptr;
            if (key == "auth_key") { idx = 0; bytes = 32; dst = parsed.auth_key; }
            else if (key == "pke") { idx = 1; bytes = 192; dst = parsed.pke; }
            else if (key == "pkr") { idx = 2; bytes = 192; dst = parsed.pkr; }
            else if (key == "e_hash1") { idx = 3; bytes = 32; dst = parsed.e_hash1; }
            else if (key == "e_hash2") { idx = 4; bytes = 32; dst = parsed.e_hash2; }
            else if (key == "e_snonce1") { idx = 5; bytes = 16; dst = parsed.e_snonce1; }
            else if (key == "e_snonce2") { idx = 6; bytes = 16; dst = parsed.e_snonce2; }
            if (idx == 7 || seen[idx]) return false;
            seen[idx] = true;
            if (val.size() != bytes * 2) return false;
            const auto nibble = [](char c) -> int {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            };
            for (size_t i = 0; i < bytes; ++i) {
                const int hi = nibble(val[i * 2]), lo = nibble(val[i * 2 + 1]);
                if (hi < 0 || lo < 0) return false;
                dst[i] = static_cast<uint8_t>((hi << 4) | lo);
            }
        }
        ++line_no;
        if (end == text.size()) break;
        pos = end + 1;
        if (pos == text.size()) break;
    }
    for (size_t i = 0; i < 7; ++i) if (!seen[i]) return false;
    if (!has_nonzero(parsed.auth_key, 32) || !has_nonzero(parsed.pke, 192) ||
        !has_nonzero(parsed.pkr, 192) || !has_nonzero(parsed.e_hash1, 32) ||
        !has_nonzero(parsed.e_hash2, 32)) return false;
    // e_snonce1/e_snonce2 are legitimately allowed to be all-zero (that is
    // itself a valid, if weak, nonce value), so they are not checked here.
    out = parsed;
    return true;
}

ClassicPinRecovery::ClassicPinRecovery()
    : hmac_(nullptr), status_(ClassicPinRecoveryStatus::Invalid), first_(0), second_(0),
      first_matched_(false), pin_{0} {
    std::memset(&capture_, 0, sizeof(capture_));
}

void ClassicPinRecovery::clear_work() {
    std::memset(&capture_, 0, sizeof(capture_));
    hmac_ = nullptr;
    first_ = second_ = 0;
    first_matched_ = false;
}

ClassicPinRecoveryStatus ClassicPinRecovery::start(const std::string& text, HmacSha256Fn hmac) {
    clear_work();
    std::memset(pin_, 0, sizeof(pin_));
    status_ = ClassicPinRecoveryStatus::Invalid;
    ClassicPinCapture parsed = {};
    if (!parse_classic_pin_capture(text, parsed)) {
        std::memset(&parsed, 0, sizeof(parsed));
        return status_;
    }
    capture_ = parsed;
    std::memset(&parsed, 0, sizeof(parsed));
    if (!hmac) {
        clear_work();
        status_ = ClassicPinRecoveryStatus::CryptoError;
        return status_;
    }
    hmac_ = hmac;
    status_ = ClassicPinRecoveryStatus::Running;
    return status_;
}

ClassicPinRecoveryStatus ClassicPinRecovery::tick(size_t budget) {
    if (status_ != ClassicPinRecoveryStatus::Running) return status_;
    if (budget > 32) budget = 32;
    // commitment = HMAC-SHA256(auth_key, secret_nonce || psk_half || PKE || PKR);
    // msg layout mirrors cr::wps_compute_commitment's own concatenation order.
    uint8_t psk_half[32], commitment[32], msg[16 + 16 + 192 + 192];
    for (size_t done = 0; done < budget && status_ == ClassicPinRecoveryStatus::Running; ++done) {
        if (!first_matched_) {
            char first[4];
            first[0] = static_cast<char>('0' + first_ / 1000);
            first[1] = static_cast<char>('0' + (first_ / 100) % 10);
            first[2] = static_cast<char>('0' + (first_ / 10) % 10);
            first[3] = static_cast<char>('0' + first_ % 10);
            if (!hmac_(capture_.auth_key, 32, reinterpret_cast<const uint8_t*>(first), 4, psk_half)) {
                status_ = ClassicPinRecoveryStatus::CryptoError;
                break;
            }
            std::memcpy(msg, capture_.e_snonce1, 16);
            std::memcpy(msg + 16, psk_half, 16);
            std::memcpy(msg + 32, capture_.pke, 192);
            std::memcpy(msg + 224, capture_.pkr, 192);
            if (!hmac_(capture_.auth_key, 32, msg, sizeof(msg), commitment)) {
                status_ = ClassicPinRecoveryStatus::CryptoError;
                break;
            }
            if (std::memcmp(commitment, capture_.e_hash1, 32) == 0) {
                first_matched_ = true;
                second_ = 0;
            } else if (++first_ >= 10000) {
                status_ = ClassicPinRecoveryStatus::NoMatch;
                break;
            }
        } else {
            char pin[9];
            pin[0] = static_cast<char>('0' + first_ / 1000);
            pin[1] = static_cast<char>('0' + (first_ / 100) % 10);
            pin[2] = static_cast<char>('0' + (first_ / 10) % 10);
            pin[3] = static_cast<char>('0' + first_ % 10);
            pin[4] = static_cast<char>('0' + second_ / 100);
            pin[5] = static_cast<char>('0' + (second_ / 10) % 10);
            pin[6] = static_cast<char>('0' + second_ % 10);
            pin[7] = static_cast<char>('0' + wps_checksum(pin));
            pin[8] = '\0';
            if (!hmac_(capture_.auth_key, 32, reinterpret_cast<const uint8_t*>(pin + 4), 4, psk_half)) {
                status_ = ClassicPinRecoveryStatus::CryptoError;
                break;
            }
            std::memcpy(msg, capture_.e_snonce2, 16);
            std::memcpy(msg + 16, psk_half, 16);
            std::memcpy(msg + 32, capture_.pke, 192);
            std::memcpy(msg + 224, capture_.pkr, 192);
            if (!hmac_(capture_.auth_key, 32, msg, sizeof(msg), commitment)) {
                status_ = ClassicPinRecoveryStatus::CryptoError;
                break;
            }
            if (std::memcmp(commitment, capture_.e_hash2, 32) == 0) {
                std::memcpy(pin_, pin, 9);
                status_ = ClassicPinRecoveryStatus::Match;
                break;
            }
            if (++second_ >= 1000) {
                status_ = ClassicPinRecoveryStatus::NoMatch;
                break;
            }
        }
    }
    std::memset(psk_half, 0, sizeof(psk_half));
    std::memset(commitment, 0, sizeof(commitment));
    std::memset(msg, 0, sizeof(msg));
    if (status_ != ClassicPinRecoveryStatus::Running) clear_work();
    return status_;
}

void ClassicPinRecovery::cancel() {
    if (status_ == ClassicPinRecoveryStatus::Running || status_ == ClassicPinRecoveryStatus::Match)
        status_ = ClassicPinRecoveryStatus::Cancelled;
    clear_work();
    std::memset(pin_, 0, sizeof(pin_));
}

}  // namespace cr
