#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "cr/types.h"

namespace cr {

// Active audit orchestration is transport-injected. This core contains no
// radio driver or packet construction; production integrations must provide
// an independently authorized transport.
enum class AuditStatus : uint8_t {
    Idle, Running, Complete, Unauthorized, InvalidBounds, Cancelled,
    LockedOut, Unsupported, Deadline, AttemptLimit, TransportError,
    Failed, UnexpectedDisconnect
};

struct AuditLimits {
    uint16_t max_attempts = 1;
    uint32_t deadline_ms = 1000;
};

struct AuditSummary {
    AuditStatus status = AuditStatus::Idle;
    uint16_t attempts = 0;
    uint16_t findings = 0;
    std::string detail;
};

enum class AuditStep : uint8_t { Continue, Finding, Done, Failed, Disconnected, LockedOut, Unsupported, Error };
enum class AuditEventKind : uint8_t { SessionStarted, Step, SessionEnded };

struct AuditEvent {
    AuditEventKind kind = AuditEventKind::Step;
    AuditStatus status = AuditStatus::Idle;
    AuditStep step = AuditStep::Continue;
    uint16_t attempt = 0;
};

constexpr size_t kMaxAuditScriptSteps = 100;
constexpr size_t kMaxAuditEvents = 128;

class AuditTransport {
public:
    virtual ~AuditTransport() {}
    // Authorization is scoped to the exact BSSID and must be confirmed by the
    // caller before the session can begin.
    virtual bool authorized_for(const Bssid& target) const = 0;
    virtual bool supported() const = 0;
    virtual AuditStep step(const Bssid& target, uint16_t attempt) = 0;
    virtual void session_event(AuditEventKind, AuditStatus, uint16_t) {}
};

// Deterministic scripted backend for host tests and UI previews. It never
// performs radio I/O. Every call/status is recorded in a fixed-size log.
class SimulatedAuditTransport : public AuditTransport {
public:
    explicit SimulatedAuditTransport(const Bssid& authorized_target);
    void set_authorized(bool authorized) { authorized_ = authorized; }
    void set_supported(bool supported) { supported_ = supported; }
    bool set_script(const AuditStep* steps, size_t count);
    bool authorized_for(const Bssid& target) const override;
    bool supported() const override { return supported_; }
    AuditStep step(const Bssid& target, uint16_t attempt) override;
    void session_event(AuditEventKind kind, AuditStatus status, uint16_t attempt) override;
    size_t event_count() const { return event_count_; }
    const AuditEvent* event(size_t index) const;
    size_t dropped_events() const { return dropped_events_; }
    size_t script_count() const { return script_count_; }
private:
    Bssid authorized_target_;
    bool authorized_;
    bool supported_;
    AuditStep script_[kMaxAuditScriptSteps];
    size_t script_count_;
    size_t script_pos_;
    AuditEvent events_[kMaxAuditEvents];
    size_t event_count_;
    size_t dropped_events_;
    void log(AuditEventKind kind, AuditStatus status, AuditStep step, uint16_t attempt);
};

class AuditSession {
public:
    AuditSession();
    AuditSummary start(const Bssid& target, const AuditLimits& limits,
                       AuditTransport& transport, uint32_t now_ms);
    AuditSummary tick(uint32_t now_ms);
    AuditSummary cancel();
    const AuditSummary& summary() const { return summary_; }
private:
    AuditTransport* transport_;
    Bssid target_;
    AuditLimits limits_;
    uint32_t started_ms_;
    AuditSummary summary_;
    bool terminal_;
    AuditSummary finish(AuditStatus status, const char* detail);
};

// Offline fixture-only commitment check. Inputs are synthetic WPS session
// values; this validates known commitments and never searches for or returns a
// PIN, password, or credential. HMAC-SHA256 callback must write 32 bytes.
typedef bool (*HmacSha256Fn)(const uint8_t* key, size_t key_len,
                             const uint8_t* message, size_t message_len,
                             uint8_t output[32]);

struct PixieFixture {
    uint8_t auth_key[32];
    uint8_t e_snonce1[16];
    uint8_t e_snonce2[16];
    uint8_t psk1[16];
    uint8_t psk2[16];
    // WPS default-group DH public values PKe and PKr (192 bytes each).
    uint8_t pke[192];
    uint8_t pkr[192];
    uint8_t e_hash1[32];
    uint8_t e_hash2[32];
};

struct FixtureResult {
    bool valid = false;
    bool hash1_matches = false;
    bool hash2_matches = false;
    const char* label = "invalid fixture";
};

FixtureResult validate_pixie_fixture(const PixieFixture& fixture, HmacSha256Fn hmac);
// Fixed, entirely synthetic known-answer fixture for offline validator checks.
PixieFixture synthetic_pixie_fixture();
// A single fixed zero-nonce hypothesis check for synthetic fixtures only;
// this is not a search or recovery routine.
PixieFixture synthetic_zero_nonce_fixture();
bool matches_zero_nonce_hypothesis(const PixieFixture& fixture, HmacSha256Fn hmac);

// Strict offline checker for a user-supplied authorized capture. It tests one
// explicitly supplied known PIN against the fixed zero-nonce hypothesis only.
constexpr size_t kMaxPixieCaptureBytes = 1200;
enum class PixieCaptureStatus { Invalid, NoMatch, Match, CryptoError };
PixieCaptureStatus check_pixie_capture(const std::string& text,
                                       HmacSha256Fn hmac);

enum class PixieRecoveryStatus { Invalid, Running, NoMatch, Match, CryptoError, Cancelled };
class PixieRecovery {
public:
    PixieRecovery();
    PixieRecoveryStatus start(const std::string& text, HmacSha256Fn hmac);
    PixieRecoveryStatus tick(size_t budget);
    void cancel();
    PixieRecoveryStatus status() const { return status_; }
    const char* pin() const { return status_ == PixieRecoveryStatus::Match ? pin_ : ""; }
private:
    PixieFixture fixture_;
    HmacSha256Fn hmac_;
    PixieRecoveryStatus status_;
    unsigned first_;
    unsigned second_;
    char pin_[9];
    bool first_matched_;
    void clear_work();
};

const char* audit_status_label(AuditStatus status);

}  // namespace cr
