#include "cr/audit.h"

#include <cstring>
#include <string>

namespace cr {
namespace {
bool has_nonzero(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) if (p[i] != 0) return true;
    return false;
}

unsigned wps_checksum(const char* digits7) {
    unsigned sum = 0;
    for (size_t i = 0; i < 7; ++i)
        sum += static_cast<unsigned>(digits7[i] - '0') * ((i % 2) ? 1u : 3u);
    return (10 - sum % 10) % 10;
}

bool parse_pixie_capture(const std::string& text, PixieFixture& f,
                        std::string* known_pin) {
    static const char magic[] = "CARDREAVER-PIXIE-CAPTURE-1";
    if (text.empty() || text.size() > kMaxPixieCaptureBytes) return false;
    for (size_t i = 0; i < text.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (c == 0 || c > 0x7f) return false;
    }
    bool seen[6] = {false, false, false, false, false, false};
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
            size_t idx = 6, bytes = 0;
            uint8_t* dst = nullptr;
            if (key == "auth_key") { idx=0; bytes=32; dst=f.auth_key; }
            else if (key == "pke") { idx=1; bytes=192; dst=f.pke; }
            else if (key == "pkr") { idx=2; bytes=192; dst=f.pkr; }
            else if (key == "e_hash1") { idx=3; bytes=32; dst=f.e_hash1; }
            else if (key == "e_hash2") { idx=4; bytes=32; dst=f.e_hash2; }
            else if (key == "known_pin") idx=5;
            if (idx == 6 || seen[idx]) return false;
            seen[idx] = true;
            if (idx == 5) {
                if (!known_pin || val.size() != 8) return false;
                for (size_t i=0; i<8; ++i)
                    if (val[i] < '0' || val[i] > '9') return false;
                *known_pin = val;
            } else {
                if (val.size() != bytes * 2) return false;
                const auto nibble=[](char c)->int {
                    if(c>='0'&&c<='9') return c-'0';
                    if(c>='a'&&c<='f') return c-'a'+10;
                    if(c>='A'&&c<='F') return c-'A'+10;
                    return -1;
                };
                for (size_t i=0;i<bytes;++i) {
                    const int hi=nibble(val[i*2]), lo=nibble(val[i*2+1]);
                    if(hi<0||lo<0) return false;
                    dst[i]=static_cast<uint8_t>((hi<<4)|lo);
                }
            }
        }
        ++line_no;
        if (end == text.size()) break;
        pos = end + 1;
        if (pos == text.size()) break;
    }
    for (size_t i=0;i<5;++i) if(!seen[i]) return false;
    if (seen[5] != (known_pin != nullptr)) return false;
    if (known_pin && wps_checksum(known_pin->c_str()) !=
                     static_cast<unsigned>((*known_pin)[7]-'0')) return false;
    return has_nonzero(f.auth_key,32) && has_nonzero(f.pke,192) &&
           has_nonzero(f.pkr,192) && has_nonzero(f.e_hash1,32) &&
           has_nonzero(f.e_hash2,32);
}
}

AuditSession::AuditSession() : transport_(nullptr), started_ms_(0), terminal_(true) {}

AuditSummary AuditSession::finish(AuditStatus status, const char* detail) {
    summary_.status = status;
    summary_.detail = detail;
    if (transport_) transport_->session_event(AuditEventKind::SessionEnded, status, summary_.attempts);
    terminal_ = true;
    return summary_;
}

SimulatedAuditTransport::SimulatedAuditTransport(const Bssid& target)
    : authorized_target_(target), authorized_(true), supported_(true),
      script_count_(0), script_pos_(0), event_count_(0), dropped_events_(0) {}

bool SimulatedAuditTransport::set_script(const AuditStep* steps, size_t count) {
    if ((steps == nullptr && count != 0) || count > kMaxAuditScriptSteps) return false;
    script_count_ = count;
    script_pos_ = 0;
    if (count) std::memcpy(script_, steps, count * sizeof(AuditStep));
    return true;
}

bool SimulatedAuditTransport::authorized_for(const Bssid& target) const {
    return authorized_ && target == authorized_target_;
}

void SimulatedAuditTransport::log(AuditEventKind kind, AuditStatus status,
                                  AuditStep step, uint16_t attempt) {
    if (event_count_ >= kMaxAuditEvents) { ++dropped_events_; return; }
    AuditEvent& e = events_[event_count_++];
    e.kind = kind; e.status = status; e.step = step; e.attempt = attempt;
}

void SimulatedAuditTransport::session_event(AuditEventKind kind, AuditStatus status,
                                            uint16_t attempt) {
    log(kind, status, AuditStep::Continue, attempt);
}

AuditStep SimulatedAuditTransport::step(const Bssid& target, uint16_t attempt) {
    AuditStep outcome = AuditStep::Error;
    if (target != authorized_target_) outcome = AuditStep::Disconnected;
    else if (script_pos_ < script_count_) outcome = script_[script_pos_++];
    log(AuditEventKind::Step, AuditStatus::Running, outcome, attempt);
    return outcome;
}

const AuditEvent* SimulatedAuditTransport::event(size_t index) const {
    return index < event_count_ ? &events_[index] : nullptr;
}

AuditSummary AuditSession::start(const Bssid& target, const AuditLimits& limits,
                                AuditTransport& transport, uint32_t now_ms) {
    summary_ = AuditSummary();
    target_ = target;
    limits_ = limits;
    transport_ = &transport;
    started_ms_ = now_ms;
    terminal_ = false;
    if (target.is_zero() || limits.max_attempts == 0 || limits.deadline_ms == 0 ||
        limits.max_attempts > 100 || limits.deadline_ms > 600000) {
        return finish(AuditStatus::InvalidBounds, "invalid target or bounds");
    }
    transport.session_event(AuditEventKind::SessionStarted, AuditStatus::Running, 0);
    if (!transport.authorized_for(target))
        return finish(AuditStatus::Unauthorized, "exact-target authorization required");
    if (!transport.supported())
        return finish(AuditStatus::Unsupported, "transport unsupported");
    summary_.status = AuditStatus::Running;
    summary_.detail = "authorized session started";
    return summary_;
}

AuditSummary AuditSession::tick(uint32_t now_ms) {
    if (terminal_) return summary_;
    if (static_cast<uint32_t>(now_ms - started_ms_) >= limits_.deadline_ms)
        return finish(AuditStatus::Deadline, "deadline reached");
    if (summary_.attempts >= limits_.max_attempts)
        return finish(AuditStatus::AttemptLimit, "attempt limit reached");
    ++summary_.attempts;
    switch (transport_->step(target_, summary_.attempts)) {
        case AuditStep::Continue:
            if (summary_.attempts >= limits_.max_attempts)
                return finish(AuditStatus::AttemptLimit, "attempt limit reached");
            return summary_;
        case AuditStep::Finding:
            ++summary_.findings;
            if (summary_.attempts >= limits_.max_attempts)
                return finish(AuditStatus::AttemptLimit, "attempt limit reached");
            return summary_;
        case AuditStep::Done: return finish(AuditStatus::Complete, "audit complete");
        case AuditStep::Failed: return finish(AuditStatus::Failed, "scripted audit failure");
        case AuditStep::Disconnected: return finish(AuditStatus::UnexpectedDisconnect, "unexpected target disconnect");
        case AuditStep::LockedOut: return finish(AuditStatus::LockedOut, "target reports lockout");
        case AuditStep::Unsupported: return finish(AuditStatus::Unsupported, "operation unsupported");
        case AuditStep::Error: return finish(AuditStatus::TransportError, "transport error");
    }
    return finish(AuditStatus::TransportError, "unknown transport result");
}

AuditSummary AuditSession::cancel() {
    if (!terminal_) return finish(AuditStatus::Cancelled, "cancelled by caller");
    return summary_;
}

FixtureResult validate_pixie_fixture(const PixieFixture& fixture, HmacSha256Fn hmac) {
    FixtureResult result;
    if (!hmac) { result.label = "HMAC provider unavailable"; return result; }
    if (!has_nonzero(fixture.auth_key, sizeof(fixture.auth_key)) ||
        !has_nonzero(fixture.psk1, sizeof(fixture.psk1)) ||
        !has_nonzero(fixture.psk2, sizeof(fixture.psk2)) ||
        !has_nonzero(fixture.pke, sizeof(fixture.pke)) ||
        !has_nonzero(fixture.pkr, sizeof(fixture.pkr)) ||
        !has_nonzero(fixture.e_hash1, sizeof(fixture.e_hash1)) ||
        !has_nonzero(fixture.e_hash2, sizeof(fixture.e_hash2))) {
        result.label = "required fixture data missing";
        return result;
    }
    uint8_t msg[416], digest[32];
    std::memcpy(msg, fixture.e_snonce1, 16);
    std::memcpy(msg + 16, fixture.psk1, 16);
    std::memcpy(msg + 32, fixture.pke, 192);
    std::memcpy(msg + 224, fixture.pkr, 192);
    if (!hmac(fixture.auth_key, 32, msg, sizeof(msg), digest)) {
        result.label = "HMAC provider error"; return result;
    }
    result.hash1_matches = std::memcmp(digest, fixture.e_hash1, 32) == 0;
    std::memcpy(msg, fixture.e_snonce2, 16);
    std::memcpy(msg + 16, fixture.psk2, 16);
    std::memcpy(msg + 32, fixture.pke, 192);
    std::memcpy(msg + 224, fixture.pkr, 192);
    if (!hmac(fixture.auth_key, 32, msg, sizeof(msg), digest)) {
        result.label = "HMAC provider error"; return result;
    }
    result.hash2_matches = std::memcmp(digest, fixture.e_hash2, 32) == 0;
    result.valid = result.hash1_matches && result.hash2_matches;
    result.label = result.valid ? "synthetic fixture commitments match" :
                                  "synthetic fixture commitments do not match";
    return result;
}

PixieFixture synthetic_pixie_fixture() {
    PixieFixture f = {};
    for (size_t i = 0; i < 32; ++i) f.auth_key[i] = static_cast<uint8_t>(i + 1);
    for (size_t i = 0; i < 16; ++i) {
        f.e_snonce1[i] = static_cast<uint8_t>(i + 3);
        f.e_snonce2[i] = static_cast<uint8_t>(i + 40);
    }
    // PSK halves are HMAC-SHA256(AuthKey, "1234"/"5670")[:16].
    static const uint8_t psk1[16] = {0x2e,0xa5,0x56,0x46,0xe3,0x62,0x84,0x07,0x07,0x1a,0xef,0x11,0x85,0x92,0x4d,0xc8};
    static const uint8_t psk2[16] = {0xdc,0x99,0xa9,0x5e,0x3a,0xd2,0x86,0xbc,0x8b,0x55,0xb2,0xb4,0x86,0x44,0xc8,0xea};
    static const uint8_t eh1[32] = {0xf3,0xf5,0x54,0x32,0x9d,0xb9,0xf0,0xe7,0xc2,0xac,0x41,0x9e,0x16,0x82,0xe6,0xc1,0xef,0x87,0x21,0x85,0x7d,0xaa,0xf1,0x67,0x7a,0x0f,0x88,0x1b,0x01,0xc0,0x64,0xe9};
    static const uint8_t eh2[32] = {0x68,0xa2,0x87,0xf5,0xef,0x3c,0x9a,0x52,0xa2,0x0b,0x05,0x45,0x90,0xd0,0x08,0x0b,0x58,0xf0,0x7d,0x42,0x75,0xe0,0x22,0x99,0x8f,0xa2,0xee,0x32,0xd5,0x3f,0x84,0xe8};
    std::memcpy(f.psk1, psk1, 16); std::memcpy(f.psk2, psk2, 16);
    std::memcpy(f.e_hash1, eh1, 32); std::memcpy(f.e_hash2, eh2, 32);
    for (size_t i = 0; i < 192; ++i) {
        f.pke[i] = static_cast<uint8_t>(i);
        f.pkr[i] = static_cast<uint8_t>(i + 192);
    }
    return f;
}

PixieFixture synthetic_zero_nonce_fixture() {
    PixieFixture f = synthetic_pixie_fixture();
    std::memset(f.e_snonce1, 0, sizeof(f.e_snonce1));
    std::memset(f.e_snonce2, 0, sizeof(f.e_snonce2));
    static const uint8_t eh1[32] = {0x17,0x8b,0xc8,0x3a,0xd8,0xa1,0x85,0xcf,0x7e,0x59,0xa3,0xaa,0xdc,0xc5,0x1c,0xfb,0x20,0x23,0x65,0x0f,0xd4,0x84,0xe7,0xbe,0x29,0xb7,0x49,0xb6,0xbe,0xcf,0x80,0x32};
    static const uint8_t eh2[32] = {0xc1,0xd4,0xdc,0xa6,0x64,0xfa,0xc8,0x67,0xf2,0x70,0xe3,0xad,0x6a,0x94,0x46,0x01,0x84,0x2f,0x95,0x13,0xdc,0xdc,0x0e,0x8a,0xa0,0x92,0x00,0x08,0x94,0x40,0x81,0xd7};
    std::memcpy(f.e_hash1, eh1, 32); std::memcpy(f.e_hash2, eh2, 32);
    return f;
}

bool matches_zero_nonce_hypothesis(const PixieFixture& fixture, HmacSha256Fn hmac) {
    if (!hmac) return false;
    PixieFixture candidate = fixture;
    std::memset(candidate.e_snonce1, 0, sizeof(candidate.e_snonce1));
    std::memset(candidate.e_snonce2, 0, sizeof(candidate.e_snonce2));
    return validate_pixie_fixture(candidate, hmac).valid;
}

PixieCaptureStatus check_pixie_capture(const std::string& text,
                                       HmacSha256Fn hmac) {
    PixieFixture f = {};
    std::string pin;
    if (!parse_pixie_capture(text, f, &pin))
        return PixieCaptureStatus::Invalid;
    if (!hmac) return PixieCaptureStatus::CryptoError;

    uint8_t full[32];
    const char* first = pin.data();
    const char* last = pin.data()+4;
    if (!hmac(f.auth_key, 32, reinterpret_cast<const uint8_t*>(first), 4, full))
        return PixieCaptureStatus::CryptoError;
    std::memcpy(f.psk1, full, 16);
    if (!hmac(f.auth_key, 32, reinterpret_cast<const uint8_t*>(last), 4, full))
        return PixieCaptureStatus::CryptoError;
    std::memcpy(f.psk2, full, 16);
    std::memset(f.e_snonce1, 0, sizeof(f.e_snonce1));
    std::memset(f.e_snonce2, 0, sizeof(f.e_snonce2));
    const FixtureResult result = validate_pixie_fixture(f, hmac);
    // This second invocation can only fail due to crypto provider behavior;
    // mismatch is a completed cryptographic check and remains NoMatch.
    if (result.label && std::strcmp(result.label, "HMAC provider error") == 0)
        return PixieCaptureStatus::CryptoError;
    return result.valid ? PixieCaptureStatus::Match : PixieCaptureStatus::NoMatch;
}

PixieRecovery::PixieRecovery() : hmac_(nullptr), status_(PixieRecoveryStatus::Invalid),
    first_(0), second_(0), pin_{0}, first_matched_(false) { std::memset(&fixture_,0,sizeof(fixture_)); }

void PixieRecovery::clear_work() {
    std::memset(&fixture_,0,sizeof(fixture_)); hmac_=nullptr; first_=second_=0; first_matched_=false;
}

PixieRecoveryStatus PixieRecovery::start(const std::string& text, HmacSha256Fn hmac) {
    clear_work(); std::memset(pin_,0,sizeof(pin_)); status_=PixieRecoveryStatus::Invalid;
    PixieFixture parsed = {};
    if(!parse_pixie_capture(text, parsed, nullptr)) {
        std::memset(&parsed, 0, sizeof(parsed));
        return status_;
    }
    fixture_ = parsed;
    std::memset(&parsed, 0, sizeof(parsed));
    if(!hmac) { clear_work(); status_=PixieRecoveryStatus::CryptoError; return status_; }
    hmac_=hmac; status_=PixieRecoveryStatus::Running; return status_;
}

PixieRecoveryStatus PixieRecovery::tick(size_t budget) {
    if(status_!=PixieRecoveryStatus::Running) return status_;
    if(budget>32) budget=32;
    uint8_t full[32], msg[416];
    for(size_t done=0;done<budget && status_==PixieRecoveryStatus::Running;++done) {
        if(!first_matched_) {
            char first[4]; first[0]=static_cast<char>('0'+first_/1000); first[1]=static_cast<char>('0'+(first_/100)%10);
            first[2]=static_cast<char>('0'+(first_/10)%10); first[3]=static_cast<char>('0'+first_%10);
            if(!hmac_(fixture_.auth_key,32,reinterpret_cast<const uint8_t*>(first),4,full)) {status_=PixieRecoveryStatus::CryptoError;break;}
            std::memcpy(msg+16,full,16); std::memset(msg,0,16); std::memcpy(msg+32,fixture_.pke,192); std::memcpy(msg+224,fixture_.pkr,192);
            if(!hmac_(fixture_.auth_key,32,msg,sizeof(msg),full)) {status_=PixieRecoveryStatus::CryptoError;break;}
            if(std::memcmp(full,fixture_.e_hash1,32)==0) {first_matched_=true;second_=0;}
            else if(++first_>=10000) {status_=PixieRecoveryStatus::NoMatch;break;}
        } else {
            char pin[9];
            pin[0]=static_cast<char>('0'+first_/1000); pin[1]=static_cast<char>('0'+(first_/100)%10);
            pin[2]=static_cast<char>('0'+(first_/10)%10); pin[3]=static_cast<char>('0'+first_%10);
            pin[4]=static_cast<char>('0'+second_/100); pin[5]=static_cast<char>('0'+(second_/10)%10); pin[6]=static_cast<char>('0'+second_%10);
            pin[7]=static_cast<char>('0'+wps_checksum(pin)); pin[8]='\0';
            if(!hmac_(fixture_.auth_key,32,reinterpret_cast<const uint8_t*>(pin+4),4,full)) {status_=PixieRecoveryStatus::CryptoError;break;}
            std::memcpy(msg+16,full,16); std::memset(msg,0,16); std::memcpy(msg+32,fixture_.pke,192); std::memcpy(msg+224,fixture_.pkr,192);
            if(!hmac_(fixture_.auth_key,32,msg,sizeof(msg),full)) {status_=PixieRecoveryStatus::CryptoError;break;}
            if(std::memcmp(full,fixture_.e_hash2,32)==0) {std::memcpy(pin_,pin,9);status_=PixieRecoveryStatus::Match;break;}
            if(++second_>=1000) {status_=PixieRecoveryStatus::NoMatch;break;}
        }
    }
    std::memset(full, 0, sizeof(full));
    std::memset(msg, 0, sizeof(msg));
    if(status_!=PixieRecoveryStatus::Running) clear_work();
    return status_;
}

void PixieRecovery::cancel() {
    if(status_==PixieRecoveryStatus::Running || status_==PixieRecoveryStatus::Match)
        status_=PixieRecoveryStatus::Cancelled;
    clear_work();
    std::memset(pin_,0,sizeof(pin_));
}

const char* audit_status_label(AuditStatus status) {
    switch (status) {
        case AuditStatus::Idle: return "idle";
        case AuditStatus::Running: return "running";
        case AuditStatus::Complete: return "complete";
        case AuditStatus::Unauthorized: return "unauthorized";
        case AuditStatus::InvalidBounds: return "invalid bounds";
        case AuditStatus::Cancelled: return "cancelled";
        case AuditStatus::LockedOut: return "locked out";
        case AuditStatus::Unsupported: return "unsupported";
        case AuditStatus::Deadline: return "deadline";
        case AuditStatus::AttemptLimit: return "attempt limit";
        case AuditStatus::TransportError: return "transport error";
        case AuditStatus::Failed: return "failed";
        case AuditStatus::UnexpectedDisconnect: return "unexpected disconnect";
    }
    return "unknown";
}

}  // namespace cr
