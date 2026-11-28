#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "cr/wps_protocol_crypto.h"

namespace cr {

// Offline recovery of the real 8-digit WPS PIN from a capture that includes
// E-SNonce1 (revealed in M5) and E-SNonce2 (revealed in M7), in addition to
// what the offline Pixie Dust path uses (AuthKey, PKE, PKR, E-Hash1,
// E-Hash2 from M1/M3).
//
// This exploits the documented "WPS PIN online brute force" implementation
// flaw (see cr/wps_native_registrar.h's class comment and
// docs/reaver-port.md): a vulnerable AP's Enrollee reveals E-SNonce1/
// E-SNonce2 regardless of whether the registrar's own PIN-half guess in
// M4/M6 was correct. Once a real E-SNonce half is known, this project's
// own HMAC-SHA256 implementation can test every PIN-half candidate against
// the already-captured E-HashN entirely offline: 10,000 candidates for the
// first half (digits 1-4), 1,000 for the second (digits 5-7, with digit 8
// the WPS checksum of digits 1-7). No RF, no live retry, and no PIN
// *submission* happens here -- it only tests candidates against data
// already captured on one earlier live exchange. Bounded worker, same
// tick(budget) pattern as cr::PixieRecovery (cr/audit.h), so it fits the
// same UI-driven, non-blocking usage.
//
// A capture with only one of the two E-SNonce halves cannot produce a full
// PIN; start() requires both to be present.
// Plain/trivial struct (no member initializers), matching cr::PixieFixture's
// style in audit.h: every constructor path below clears it explicitly via
// memset, and a non-trivial type (from default member initializers) would
// make that a compiler warning for no benefit here.
struct ClassicPinCapture {
    uint8_t auth_key[32];
    uint8_t pke[192];
    uint8_t pkr[192];
    uint8_t e_hash1[32];
    uint8_t e_hash2[32];
    uint8_t e_snonce1[16];
    uint8_t e_snonce2[16];
};

constexpr size_t kMaxClassicPinCaptureBytes = 1400;

// Parses the `CARDREAVER-CLASSIC-CAPTURE-1` text format: the same key=hex
// line style as the existing Pixie capture format (see audit.h /
// docs/active-wps-feasibility.md), with two extra required fields,
// e_snonce1 and e_snonce2 (16 bytes each). Kept as a distinct format/magic
// line from `CARDREAVER-PIXIE-CAPTURE-1` so the existing, already-tested
// Pixie parser is untouched.
bool parse_classic_pin_capture(const std::string& text, ClassicPinCapture& out);

enum class ClassicPinRecoveryStatus { Invalid, Running, NoMatch, Match, CryptoError, Cancelled };

class ClassicPinRecovery {
public:
    ClassicPinRecovery();
    ClassicPinRecoveryStatus start(const std::string& text, HmacSha256Fn hmac);
    ClassicPinRecoveryStatus tick(size_t budget);
    void cancel();
    ClassicPinRecoveryStatus status() const { return status_; }
    // 8 ASCII digits once status() == Match, else "".
    const char* pin() const { return status_ == ClassicPinRecoveryStatus::Match ? pin_ : ""; }

private:
    ClassicPinCapture capture_;
    HmacSha256Fn hmac_;
    ClassicPinRecoveryStatus status_;
    unsigned first_;
    unsigned second_;
    bool first_matched_;
    char pin_[9];
    void clear_work();
};

}  // namespace cr
