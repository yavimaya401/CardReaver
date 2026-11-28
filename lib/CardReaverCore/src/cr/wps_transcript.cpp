#include "cr/wps_transcript.h"

#include <cstring>

namespace cr {
namespace {

const uint16_t kAuthenticatorTlv = 0x1005;

bool needs_authenticator(WpsMessageType type) {
    return type == WpsMessageType::M2 || type == WpsMessageType::M3 ||
           type == WpsMessageType::M4 || type == WpsMessageType::M5 ||
           type == WpsMessageType::M6 || type == WpsMessageType::M7 ||
           type == WpsMessageType::M8;
}

bool has_nonce(const WpsBytes& nonce) { return nonce.data != nullptr && nonce.size == 16; }

}  // namespace

WpsTranscript::WpsTranscript()
    : previous_size_(0), hmac_(nullptr), step_(0), active_(false) {
    wps_clear(auth_key_, sizeof(auth_key_));
    wps_clear(e_nonce_, sizeof(e_nonce_));
    wps_clear(r_nonce_, sizeof(r_nonce_));
    wps_clear(previous_message_, sizeof(previous_message_));
}

WpsTranscript::~WpsTranscript() { reset(); }

void WpsTranscript::reset() {
    clear_material();
    step_ = 0;
    active_ = false;
}

void WpsTranscript::clear_material() {
    wps_clear(auth_key_, sizeof(auth_key_));
    wps_clear(e_nonce_, sizeof(e_nonce_));
    wps_clear(r_nonce_, sizeof(r_nonce_));
    wps_clear(previous_message_, sizeof(previous_message_));
    previous_size_ = 0;
    hmac_ = nullptr;
}

bool WpsTranscript::begin(const uint8_t auth_key[32], const uint8_t e_nonce[16],
                          const uint8_t r_nonce[16], HmacSha256Fn hmac) {
    reset();
    if (auth_key == nullptr || e_nonce == nullptr || r_nonce == nullptr || hmac == nullptr) {
        return false;
    }
    std::memcpy(auth_key_, auth_key, sizeof(auth_key_));
    std::memcpy(e_nonce_, e_nonce, sizeof(e_nonce_));
    std::memcpy(r_nonce_, r_nonce, sizeof(r_nonce_));
    hmac_ = hmac;
    active_ = true;
    return true;
}

bool WpsTranscript::accept(WpsBytes full) {
    if (!active_ || step_ > 8 || full.data == nullptr || full.size == 0 ||
        full.size > kMaxWpsMessageBytes) {
        reset();
        return false;
    }
    WpsMessageView view;
    if (!parse_wps_message(full, view)) {
        reset(); return false;
    }
    static const WpsMessageType expected[] = {
        WpsMessageType::M1, WpsMessageType::M3, WpsMessageType::M5,
        WpsMessageType::M7, WpsMessageType::Done
    };
    const uint8_t expected_step[] = {0, 2, 4, 6, 8};
    bool found = false;
    for (size_t i = 0; i != sizeof(expected) / sizeof(expected[0]); ++i) {
        if (step_ == expected_step[i] && view.type == expected[i]) found = true;
    }
    if (!found || view.authenticated_size > full.size) {
        reset(); return false;
    }

    bool need_e = view.type == WpsMessageType::M1 || view.type == WpsMessageType::M2 ||
                  view.type == WpsMessageType::M4 || view.type == WpsMessageType::M6 ||
                  view.type == WpsMessageType::M8 || view.type == WpsMessageType::Done ||
                  view.type == WpsMessageType::Ack;
    bool need_r = view.type == WpsMessageType::M2 || view.type == WpsMessageType::M3 ||
                  view.type == WpsMessageType::M5 || view.type == WpsMessageType::M7 ||
                  view.type == WpsMessageType::Done || view.type == WpsMessageType::Ack;
    if ((need_e && (!has_nonce(view.enrollee_nonce) ||
                    !wps_constant_equal(view.enrollee_nonce.data, e_nonce_, 16))) ||
        (need_r && (!has_nonce(view.registrar_nonce) ||
                    !wps_constant_equal(view.registrar_nonce.data, r_nonce_, 16))) ||
        (view.enrollee_nonce.data != nullptr &&
         (!has_nonce(view.enrollee_nonce) || !wps_constant_equal(view.enrollee_nonce.data, e_nonce_, 16))) ||
        (view.registrar_nonce.data != nullptr &&
         (!has_nonce(view.registrar_nonce) || !wps_constant_equal(view.registrar_nonce.data, r_nonce_, 16)))) {
        reset(); return false;
    }

    if (needs_authenticator(view.type)) {
        uint8_t calculated[8];
        if (view.authenticator.size != sizeof(calculated) || view.authenticator.data == nullptr ||
            view.authenticated_size > full.size || previous_size_ == 0 ||
            !wps_authenticator(auth_key_, WpsBytes(previous_message_, previous_size_),
                               WpsBytes(full.data, view.authenticated_size), hmac_, calculated) ||
            !wps_constant_equal(calculated, view.authenticator.data, sizeof(calculated))) {
            wps_clear(calculated, sizeof(calculated));
            reset(); return false;
        }
        wps_clear(calculated, sizeof(calculated));
    } else if (view.authenticator.data != nullptr || view.authenticator.size != 0) {
        reset(); return false;
    }

    std::memcpy(previous_message_, full.data, full.size);
    previous_size_ = full.size;
    ++step_;
    return true;
}

bool WpsTranscript::build(WpsBytes unsigned_message, WpsBuffer& out) {
    const auto fail_build = [&out]() {
        wps_clear(out.data, sizeof(out.data));
        out.size = 0;
        return false;
    };
    if (!active_ || step_ > 9 || unsigned_message.data == nullptr ||
        unsigned_message.size == 0 || unsigned_message.size > kMaxWpsMessageBytes) {
        reset(); return fail_build();
    }
    WpsMessageView view;
    if (!parse_wps_message(unsigned_message, view)) {
        reset(); return fail_build();
    }
    static const WpsMessageType expected[] = {
        WpsMessageType::M2, WpsMessageType::M4, WpsMessageType::M6,
        WpsMessageType::M8, WpsMessageType::Ack
    };
    const uint8_t expected_step[] = {1, 3, 5, 7, 9};
    bool found = false;
    for (size_t i = 0; i != sizeof(expected) / sizeof(expected[0]); ++i) {
        if (step_ == expected_step[i] && view.type == expected[i]) found = true;
    }
    if (!found || (view.authenticator.data != nullptr && view.authenticator.size != 0) ||
        view.authenticated_size != unsigned_message.size || previous_size_ == 0) {
        reset(); return fail_build();
    }
    bool need_e = view.type == WpsMessageType::M2 || view.type == WpsMessageType::M4 ||
                  view.type == WpsMessageType::M6 || view.type == WpsMessageType::M8 ||
                  view.type == WpsMessageType::Ack;
    bool need_r = view.type == WpsMessageType::M2 || view.type == WpsMessageType::Ack;
    if ((need_e && (!has_nonce(view.enrollee_nonce) || !wps_constant_equal(view.enrollee_nonce.data, e_nonce_, 16))) ||
        (need_r && (!has_nonce(view.registrar_nonce) || !wps_constant_equal(view.registrar_nonce.data, r_nonce_, 16))) ||
        (view.enrollee_nonce.data != nullptr && (!has_nonce(view.enrollee_nonce) || !wps_constant_equal(view.enrollee_nonce.data, e_nonce_, 16))) ||
        (view.registrar_nonce.data != nullptr && (!has_nonce(view.registrar_nonce) || !wps_constant_equal(view.registrar_nonce.data, r_nonce_, 16)))) {
        reset(); return fail_build();
    }

    WpsBuffer candidate;
    candidate.size = unsigned_message.size;
    std::memcpy(candidate.data, unsigned_message.data, unsigned_message.size);
    if (needs_authenticator(view.type)) {
        uint8_t value[8];
        if (!wps_authenticator(auth_key_, WpsBytes(previous_message_, previous_size_),
                               WpsBytes(unsigned_message.data, view.authenticated_size), hmac_, value) ||
            !append_wps_tlv(candidate, kAuthenticatorTlv, WpsBytes(value, sizeof(value)))) {
            wps_clear(value, sizeof(value)); reset(); return fail_build();
        }
        wps_clear(value, sizeof(value));
    }
    WpsMessageView complete_view;
    if (!parse_wps_message(WpsBytes(candidate.data, candidate.size), complete_view) ||
        complete_view.type != view.type) {
        reset(); return fail_build();
    }
    std::memcpy(previous_message_, candidate.data, candidate.size);
    previous_size_ = candidate.size;
    out = candidate;
    ++step_;
    if (view.type == WpsMessageType::Ack) clear_material();
    return true;
}

bool WpsTranscript::complete() const { return active_ && step_ == 10; }

}  // namespace cr
