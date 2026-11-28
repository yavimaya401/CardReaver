#include "cr/audit.h"

#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>

using namespace cr;

// Small standalone SHA-256/HMAC-SHA256 host provider; expected commitment
// values in synthetic_pixie_fixture() were independently generated with
// Python's hmac/hashlib standard library.
// Reproduce vectors in Python: key=bytes(range(1,33)); p1=hmac.new(key,b'1234',hashlib.sha256).digest()[:16];
// p2=hmac.new(key,b'5670',hashlib.sha256).digest()[:16]; pke=bytes(range(192));
// pkr=bytes((i+192)%256 for i in range(192)); hash1=hmac.new(key,nonce1+p1+pke+pkr,hashlib.sha256).digest().
// For zero-nonce controls substitute bytes(16) for nonce1 and nonce2.
struct Sha256 {
    uint32_t h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    uint8_t block[64] = {}; size_t used = 0; uint64_t bytes = 0;
    static uint32_t rotr(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }
    void transform(const uint8_t* p) {
        static const uint32_t k[64] = {0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
        uint32_t w[64]; for (unsigned i=0;i<16;++i) w[i]=(uint32_t(p[i*4])<<24)|(uint32_t(p[i*4+1])<<16)|(uint32_t(p[i*4+2])<<8)|p[i*4+3];
        for (unsigned i=16;i<64;++i) { uint32_t a=rotr(w[i-15],7)^rotr(w[i-15],18)^(w[i-15]>>3); uint32_t b=rotr(w[i-2],17)^rotr(w[i-2],19)^(w[i-2]>>10); w[i]=w[i-16]+a+w[i-7]+b; }
        uint32_t a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],q=h[7];
        for(unsigned i=0;i<64;++i){uint32_t s1=rotr(e,6)^rotr(e,11)^rotr(e,25),ch=(e&f)^(~e&g),t1=q+s1+ch+k[i]+w[i],s0=rotr(a,2)^rotr(a,13)^rotr(a,22),maj=(a&b)^(a&c)^(b&c),t2=s0+maj;q=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;}
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=q;
    }
    void update(const uint8_t* p,size_t n){bytes+=n;while(n){size_t take=64-used;if(take>n)take=n;std::memcpy(block+used,p,take);used+=take;p+=take;n-=take;if(used==64){transform(block);used=0;}}}
    void finish(uint8_t out[32]){uint64_t bits=bytes*8;block[used++]=0x80;if(used>56){while(used<64)block[used++]=0;transform(block);used=0;}while(used<56)block[used++]=0;for(int i=7;i>=0;--i)block[used++]=uint8_t(bits>>(i*8));transform(block);for(unsigned i=0;i<8;++i){out[i*4]=uint8_t(h[i]>>24);out[i*4+1]=uint8_t(h[i]>>16);out[i*4+2]=uint8_t(h[i]>>8);out[i*4+3]=uint8_t(h[i]);}}
};
static void sha256(const uint8_t* p,size_t n,uint8_t out[32]){Sha256 s;s.update(p,n);s.finish(out);}
static bool test_hmac(const uint8_t* key,size_t key_len,const uint8_t* msg,size_t msg_len,uint8_t out[32]){
    uint8_t k[64]={},inner[32],ipad[64],opad[64];if(key_len>64){sha256(key,key_len,k);key_len=32;}else std::memcpy(k,key,key_len);
    for(unsigned i=0;i<64;++i){ipad[i]=k[i]^0x36;opad[i]=k[i]^0x5c;}
    Sha256 a;a.update(ipad,64);a.update(msg,msg_len);a.finish(inner);Sha256 b;b.update(opad,64);b.update(inner,32);b.finish(out);return true;
}

// Imported capture KAT.  All fields and commitments below are fixed text,
// generated independently with Python hmac/hashlib (zero nonce, PIN 12345670).
static std::string known_capture() {
    return "CARDREAVER-PIXIE-CAPTURE-1\n"
        "auth_key=0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20\n"
        "pke=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\n"
        "pkr=c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\n"
        "e_hash1=178bc83ad8a185cf7e59a3aadcc51cfb2023650fd484e7be29b749b6becf8032\n"
        "e_hash2=c1d4dca664fac867f270e3ad6a944601842f9513dcdc0e8aa0920008944081d7\n"
        "known_pin=12345670\n";
}

static bool failing_hmac(const uint8_t*, size_t, const uint8_t*, size_t, uint8_t[32]) {
    return false;
}

static std::string recovery_capture() {
    std::string s = known_capture();
    const std::string pin_line = "known_pin=12345670\n";
    const size_t pos = s.find(pin_line);
    assert(pos != std::string::npos);
    s.erase(pos, pin_line.size());
    return s;
}

static Bssid target() { Bssid b; b.octets[0]=2; b.octets[5]=7; return b; }

int main() {
    const Bssid b = target();
    SimulatedAuditTransport tx(b);
    AuditLimits bounds; bounds.max_attempts = 3; bounds.deadline_ms = 100;
    AuditSession s;
    AuditStep success_script[] = {AuditStep::Finding, AuditStep::Done};
    assert(tx.set_script(success_script, 2));
    assert(s.start(b, bounds, tx, 10).status == AuditStatus::Running);
    assert(s.tick(11).status == AuditStatus::Running && s.summary().findings == 1);
    assert(s.tick(12).status == AuditStatus::Complete && s.summary().attempts == 2);
    assert(tx.event_count() == 4 && tx.event(0)->kind == AuditEventKind::SessionStarted);
    assert(tx.event(1)->step == AuditStep::Finding && tx.event(3)->status == AuditStatus::Complete);

    tx.set_authorized(false);
    assert(s.start(b, bounds, tx, 0).status == AuditStatus::Unauthorized);
    tx.set_authorized(true);
    Bssid other = b; other.octets[5]++;
    assert(s.start(other, bounds, tx, 0).status == AuditStatus::Unauthorized);
    tx.set_supported(false);
    assert(s.start(b, bounds, tx, 0).status == AuditStatus::Unsupported);
    tx.set_supported(true);
    bounds.max_attempts = 101;
    assert(s.start(b, bounds, tx, 0).status == AuditStatus::InvalidBounds);
    bounds.max_attempts = 3;

    const AuditStep terminal_steps[] = {AuditStep::Failed, AuditStep::Disconnected,
        AuditStep::LockedOut, AuditStep::Error, AuditStep::Unsupported};
    const AuditStatus terminal_statuses[] = {AuditStatus::Failed, AuditStatus::UnexpectedDisconnect,
        AuditStatus::LockedOut, AuditStatus::TransportError, AuditStatus::Unsupported};
    for (size_t i=0;i<5;++i) {
        assert(tx.set_script(&terminal_steps[i], 1));
        assert(s.start(b, bounds, tx, 20).status == AuditStatus::Running);
        assert(s.tick(21).status == terminal_statuses[i]);
        assert(s.tick(22).status == terminal_statuses[i]); // terminal state does not resume
    }
    AuditStep continued[] = {AuditStep::Continue, AuditStep::Continue, AuditStep::Done};
    assert(tx.set_script(continued, 3));
    bounds.max_attempts = 2;
    assert(s.start(b, bounds, tx, 0).status == AuditStatus::Running);
    assert(s.tick(1).status == AuditStatus::Running);
    assert(s.tick(2).status == AuditStatus::AttemptLimit);
    bounds.max_attempts = 3;
    assert(tx.set_script(continued, 3));
    assert(s.start(b, bounds, tx, 0).status == AuditStatus::Running);
    assert(s.tick(100).status == AuditStatus::Deadline);
    assert(s.start(b, bounds, tx, 0).status == AuditStatus::Running);
    assert(s.cancel().status == AuditStatus::Cancelled);
    assert(tx.event(tx.event_count()-1)->status == AuditStatus::Cancelled);
    assert(!tx.set_script(continued, kMaxAuditScriptSteps+1));
    for (size_t i=0;i<kMaxAuditEvents+10;++i)
        tx.session_event(AuditEventKind::Step, AuditStatus::Running, static_cast<uint16_t>(i));
    assert(tx.event_count() == kMaxAuditEvents && tx.dropped_events() >= 10);

    PixieFixture f = synthetic_pixie_fixture();
    FixtureResult result = validate_pixie_fixture(f, test_hmac);
    assert(result.valid && result.hash1_matches && result.hash2_matches);
    assert(!matches_zero_nonce_hypothesis(f, test_hmac));
    PixieFixture low_entropy = synthetic_zero_nonce_fixture();
    assert(validate_pixie_fixture(low_entropy, test_hmac).valid);
    assert(matches_zero_nonce_hypothesis(low_entropy, test_hmac));
    assert(!matches_zero_nonce_hypothesis(f, nullptr));
    f.e_hash2[0] ^= 1;
    result = validate_pixie_fixture(f, test_hmac);
    assert(!result.valid && result.hash1_matches && !result.hash2_matches);
    assert(!validate_pixie_fixture(f, nullptr).valid);
    PixieFixture missing = {};
    result = validate_pixie_fixture(missing, test_hmac);
    assert(!result.valid && std::strcmp(result.label, "required fixture data missing") == 0);
    PixieFixture bad_key = synthetic_pixie_fixture();
    std::memset(bad_key.auth_key, 0, sizeof(bad_key.auth_key));
    assert(!validate_pixie_fixture(bad_key, test_hmac).valid);

    // Regression coverage for the bounded, strict imported-capture parser.
    const std::string capture = known_capture();
    assert(capture.size() <= kMaxPixieCaptureBytes);
    assert(check_pixie_capture(capture, test_hmac) == PixieCaptureStatus::Match);
    // Line endings and field order are intentionally flexible; field identity
    // and framing remain strict.
    std::string crlf = capture;
    for (size_t at = 0; (at = crlf.find('\n', at)) != std::string::npos; at += 2)
        crlf.insert(at++, "\r");
    assert(check_pixie_capture(crlf, test_hmac) == PixieCaptureStatus::Match);
    std::string no_final_lf = capture;
    no_final_lf.pop_back();
    assert(check_pixie_capture(no_final_lf, test_hmac) == PixieCaptureStatus::Match);
    std::string reordered = capture.substr(0, capture.find('\n') + 1);
    const size_t first_field = capture.find('\n') + 1;
    std::vector<std::string> fields;
    size_t line_start = first_field;
    while (line_start < capture.size()) {
        size_t line_end = capture.find('\n', line_start);
        if (line_end == std::string::npos) line_end = capture.size();
        fields.push_back(capture.substr(line_start, line_end - line_start +
                                        (line_end < capture.size() ? 1 : 0)));
        line_start = line_end + 1;
    }
    for (auto it = fields.rbegin(); it != fields.rend(); ++it) reordered += *it;
    assert(check_pixie_capture(reordered, test_hmac) == PixieCaptureStatus::Match);
    std::string duplicate_field = capture + "auth_key=" + capture.substr(capture.find("auth_key=") + 9,
        capture.find('\n', capture.find("auth_key=")) - capture.find("auth_key=") - 9) + "\n";
    assert(check_pixie_capture(duplicate_field, test_hmac) == PixieCaptureStatus::Invalid);
    assert(check_pixie_capture(capture + "unknown=x\n", test_hmac) == PixieCaptureStatus::Invalid);
    std::string nul_field = capture; nul_field.insert(nul_field.find("pke=") + 3, 1, '\0');
    assert(check_pixie_capture(nul_field, test_hmac) == PixieCaptureStatus::Invalid);
    assert(check_pixie_capture(std::string(kMaxPixieCaptureBytes + 1, 'x'), test_hmac) == PixieCaptureStatus::Invalid);
    std::string no_match = capture;
    const std::string old_hash = "178bc83ad8a185cf7e59a3aadcc51cfb2023650fd484e7be29b749b6becf8032";
    no_match.replace(no_match.find(old_hash), old_hash.size(),
                     "b4be083c9305a54e926b0ec4296fd72074d0ab38e44578a44e216c222346fe26");
    assert(check_pixie_capture(no_match, test_hmac) == PixieCaptureStatus::NoMatch);
    std::string truncated = capture;
    const size_t final_digit = truncated.find("known_pin=12345670") + std::strlen("known_pin=12345670") - 1;
    truncated.erase(final_digit, 1); // remove a required hex/digit character, not the optional LF
    assert(check_pixie_capture(truncated, test_hmac) == PixieCaptureStatus::Invalid);
    assert(check_pixie_capture(capture, failing_hmac) == PixieCaptureStatus::CryptoError);
    std::string bad_checksum = capture;
    bad_checksum.replace(bad_checksum.find("known_pin=12345670") + 17, 1, "1");
    assert(check_pixie_capture(bad_checksum, test_hmac) == PixieCaptureStatus::Invalid);
    assert(PixieRecovery().start(capture, test_hmac) == PixieRecoveryStatus::Invalid); // recovery input forbids known_pin

    // Bounded offline recovery: only the synthetic zero-nonce fixture is used.
    PixieRecovery recovery;
    assert(recovery.start(recovery_capture(), test_hmac) == PixieRecoveryStatus::Running);
    assert(recovery.tick(1) == PixieRecoveryStatus::Running);
    assert(recovery.pin()[0] == '\0');
    PixieRecoveryStatus recovery_status = PixieRecoveryStatus::Running;
    for (size_t i = 0; i < 350 && recovery_status == PixieRecoveryStatus::Running; ++i)
        recovery_status = recovery.tick(1000000);
    assert(recovery_status == PixieRecoveryStatus::Match);
    assert(std::strcmp(recovery.pin(), "12345670") == 0);
    recovery.cancel();
    assert(recovery.status() == PixieRecoveryStatus::Cancelled && recovery.pin()[0] == '\0');
    assert(recovery.start(recovery_capture(), failing_hmac) == PixieRecoveryStatus::Running);
    assert(recovery.tick(1) == PixieRecoveryStatus::CryptoError && recovery.pin()[0] == '\0');

    std::string recovery_no_match = recovery_capture();
    const std::string recovery_hash = "178bc83ad8a185cf7e59a3aadcc51cfb2023650fd484e7be29b749b6becf8032";
    recovery_no_match.replace(recovery_no_match.find(recovery_hash), recovery_hash.size(),
                              "b4be083c9305a54e926b0ec4296fd72074d0ab38e44578a44e216c222346fe26");
    assert(recovery.start(recovery_no_match, test_hmac) == PixieRecoveryStatus::Running);
    assert(recovery.pin()[0] == '\0');
    recovery_status = PixieRecoveryStatus::Running;
    for (size_t i = 0; i < 350 && recovery_status == PixieRecoveryStatus::Running; ++i)
        recovery_status = recovery.tick(1000000);
    assert(recovery_status == PixieRecoveryStatus::NoMatch);
    assert(recovery.pin()[0] == '\0');
    assert(recovery.start(recovery_capture(), test_hmac) == PixieRecoveryStatus::Running);
    recovery.cancel();
    assert(recovery.status() == PixieRecoveryStatus::Cancelled);
    assert(recovery.pin()[0] == '\0');
    std::string bad_pin = recovery_capture() + "known_pin=12345671\n";
    assert(recovery.start(bad_pin, test_hmac) == PixieRecoveryStatus::Invalid);
    assert(recovery.pin()[0] == '\0');
    assert(check_pixie_capture(capture + "\r", test_hmac) == PixieCaptureStatus::Invalid);
    assert(check_pixie_capture(capture + "known_pin=12345670\n", test_hmac) == PixieCaptureStatus::Invalid);

    std::cout << "audit tests passed (simulated transport; SHA-256/HMAC known-answer fixture)\n";
    return 0;
}
