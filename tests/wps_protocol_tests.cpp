#include "cr/wps_message_codec.h"
#include "cr/wps_protocol_crypto.h"
#include "cr/wps_transcript.h"
#include "cr/wps_bound_session.h"
#include "cr/wsc_wire.h"

#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <vector>

using namespace cr;

static bool openssl_hmac(const uint8_t* key, size_t key_len,
                         const uint8_t* message, size_t message_len,
                         uint8_t output[32]) {
    unsigned int n = 0;
    return HMAC(EVP_sha256(), key, static_cast<int>(key_len), message,
                message_len, output, &n) != nullptr && n == 32;
}

static bool openssl_aes_cbc(bool encrypt, const uint8_t key[16], const uint8_t iv[16],
                            const uint8_t* in, size_t size, uint8_t* out) {
    if (size > static_cast<size_t>(0x7fffffff)) return false;
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return false;
    int n1 = 0, n2 = 0;
    const bool ok = (encrypt ? EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, key, iv)
                             : EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), nullptr, key, iv)) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
        (encrypt ? EVP_EncryptUpdate(ctx,out,&n1,in,static_cast<int>(size))
                 : EVP_DecryptUpdate(ctx,out,&n1,in,static_cast<int>(size))) == 1 &&
        (encrypt ? EVP_EncryptFinal_ex(ctx,out+n1,&n2)
                 : EVP_DecryptFinal_ex(ctx,out+n1,&n2)) == 1 &&
        static_cast<size_t>(n1+n2) == size;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

static int nibble(char c) { return c <= '9' ? c - '0' : c - 'a' + 10; }
static void from_hex(const char* hex, uint8_t* out, size_t n) {
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>((nibble(hex[2*i]) << 4) | nibble(hex[2*i+1]));
}

static void codec_cases() {
    WpsBuffer b = {};
    const uint8_t ver = 0x10, typ = 4;
    assert(append_wps_tlv(b, 0x104a, WpsBytes(&ver, 1)));
    assert(append_wps_tlv(b, 0x1022, WpsBytes(&typ, 1)));
    uint8_t nonce[16] = {};
    assert(append_wps_tlv(b, 0x101a, WpsBytes(nonce, sizeof nonce)));
    WpsMessageView v = {};
    assert(parse_wps_message(WpsBytes(b.data, b.size), v));
    assert(v.type == WpsMessageType::M1 && v.enrollee_nonce.size == 16);
    assert(!parse_wps_message(WpsBytes(b.data, b.size - 1), v));

    WpsBuffer bad = {};
    assert(append_wps_tlv(bad, 0x104a, WpsBytes(&ver, 1)));
    assert(append_wps_tlv(bad, 0x1022, WpsBytes(&typ, 1)));
    assert(append_wps_tlv(bad, 0x1022, WpsBytes(&typ, 1)));
    assert(!parse_wps_message(WpsBytes(bad.data, bad.size), v));
    bad.size = 0;
    assert(append_wps_tlv(bad, 0x104a, WpsBytes(&ver, 1)));
    assert(!parse_wps_message(WpsBytes(bad.data, bad.size), v)); // missing type
    assert(!append_wps_tlv(b, 0xffff, WpsBytes(nonce, kMaxWpsMessageBytes)));

    uint8_t frame[128]; size_t written = 0;
    assert(encode_wps_response(7, WpsMessageType::M1, WpsBytes(b.data,b.size), frame,sizeof frame,written));
    assert(written > b.size && frame[0] == 2 && frame[5] == 7);
    assert(!encode_wps_response(7, WpsMessageType::M1, WpsBytes(b.data,b.size), frame,4,written));
    assert(!encode_wps_response(7, WpsMessageType::M2, WpsBytes(b.data,b.size), frame,sizeof frame,written));
    assert(!encode_wps_response(7, WpsMessageType::M1, WpsBytes(), frame,sizeof frame,written));
    std::memcpy(frame+2,b.data,b.size);
    assert(encode_wps_response(8,WpsMessageType::M1,WpsBytes(frame+2,b.size),frame,sizeof frame,written));
    WpsMessageView framed={};
    WscFrame decoded={};
    assert(decode_wsc_eapol(frame,written,decoded)==WscDecodeStatus::Ok);
    assert(parse_wps_message(WpsBytes(decoded.payload,decoded.payload_size),framed));
    assert(framed.type==WpsMessageType::M1);
}

static void kdf_known_answer() {
    uint8_t dh[32], e[16], r[16], mac[6];
    for (size_t i=0;i<32;++i) dh[i]=static_cast<uint8_t>(i);
    for (size_t i=0;i<16;++i) { e[i]=static_cast<uint8_t>(i); r[i]=static_cast<uint8_t>(0x10+i); }
    for (size_t i=0;i<6;++i) mac[i]=static_cast<uint8_t>(0xa0+i);
    const char* kat = "367a67ea3ce72377920b4ed8bb62e2226e4beca0a32d014c90155c9ac0b86075800758ae80a32fb38e2ca75d34c7d1833e732ea759688683fccd6694022589c0666cabc413eba4e18ecf9cc025620be0";
    uint8_t expected[80]; from_hex(kat,expected,sizeof expected);
    WpsKeys keys = {};
    assert(derive_wps_keys(dh,e,mac,r,openssl_hmac,keys));
    assert(wps_constant_equal(keys.auth_key,expected,32));
    assert(wps_constant_equal(keys.key_wrap_key,expected+32,16));
    assert(wps_constant_equal(keys.emsk,expected+48,32));
    wps_clear(&keys,sizeof keys);
}

static WpsBuffer unsigned_msg(WpsMessageType type, const uint8_t* e, const uint8_t* r) {
    WpsBuffer b = {};
    const uint8_t ver = 0x10, t = static_cast<uint8_t>(type);
    assert(append_wps_tlv(b, 0x104a, WpsBytes(&ver, 1)));
    assert(append_wps_tlv(b, 0x1022, WpsBytes(&t, 1)));
    if (e) assert(append_wps_tlv(b, 0x101a, WpsBytes(e, 16)));
    if (r) assert(append_wps_tlv(b, 0x1039, WpsBytes(r, 16)));
    return b;
}

// This peer-side signer uses OpenSSL directly, independently of the protocol
// helper under test, and signs the exact prior full message + current prefix.
static WpsBuffer peer_sign(const WpsBuffer& prior, const WpsBuffer& prefix,
                           const uint8_t key[32]) {
    uint8_t input[2*kMaxWpsMessageBytes], digest[32]; unsigned int n = 0;
    assert(prior.size + prefix.size <= sizeof input);
    std::memcpy(input, prior.data, prior.size);
    std::memcpy(input + prior.size, prefix.data, prefix.size);
    assert(HMAC(EVP_sha256(), key, 32, input, prior.size + prefix.size, digest, &n) && n == 32);
    WpsBuffer full = prefix;
    assert(append_wps_tlv(full, 0x1005, WpsBytes(digest, 8)));
    return full;
}

static bool independently_authenticates(const WpsBuffer& prior, const WpsBuffer& prefix,
                                        const WpsBuffer& full, const uint8_t key[32]) {
    uint8_t input[2*kMaxWpsMessageBytes], digest[32]; unsigned int n = 0;
    WpsMessageView parsed = {};
    if (!parse_wps_message(WpsBytes(full.data,full.size), parsed) || parsed.authenticator.size != 8 ||
        prior.size + prefix.size > sizeof input) return false;
    std::memcpy(input,prior.data,prior.size);
    std::memcpy(input+prior.size,prefix.data,prefix.size);
    return HMAC(EVP_sha256(),key,32,input,prior.size+prefix.size,digest,&n) && n == 32 &&
           wps_constant_equal(digest,parsed.authenticator.data,8);
}

static void transcript_exchange() {
    uint8_t key[32], e[16], r[16];
    for (size_t i=0;i<32;++i) key[i]=static_cast<uint8_t>(0x80+i);
    for (size_t i=0;i<16;++i) { e[i]=static_cast<uint8_t>(i+1); r[i]=static_cast<uint8_t>(0x40+i); }
    WpsTranscript tr;
    assert(tr.begin(key,e,r,openssl_hmac));
    WpsBuffer previous = unsigned_msg(WpsMessageType::M1,e,nullptr);
    assert(tr.accept(WpsBytes(previous.data,previous.size)));
    const WpsMessageType types[] = {WpsMessageType::M2,WpsMessageType::M3,WpsMessageType::M4,WpsMessageType::M5,
      WpsMessageType::M6,WpsMessageType::M7,WpsMessageType::M8,WpsMessageType::Done,WpsMessageType::Ack};
    for (size_t i=0;i<9;++i) {
        const bool outbound = (i%2)==0;
        const uint8_t* en = (types[i] == WpsMessageType::M2 || types[i] == WpsMessageType::M4 ||
          types[i] == WpsMessageType::M6 || types[i] == WpsMessageType::M8 || types[i] == WpsMessageType::Done || types[i] == WpsMessageType::Ack) ? e : nullptr;
        const uint8_t* rn = (types[i] == WpsMessageType::M2 || types[i] == WpsMessageType::M3 ||
          types[i] == WpsMessageType::M5 || types[i] == WpsMessageType::M7 || types[i] == WpsMessageType::Done || types[i] == WpsMessageType::Ack) ? r : nullptr;
        WpsBuffer prefix = unsigned_msg(types[i],en,rn), full = {};
        if (outbound) {
            assert(tr.build(WpsBytes(prefix.data,prefix.size),full));
            if (types[i] == WpsMessageType::M2 || types[i] == WpsMessageType::M4 ||
                types[i] == WpsMessageType::M6 || types[i] == WpsMessageType::M8)
                assert(independently_authenticates(previous,prefix,full,key));
        }
        else {
            full = types[i] == WpsMessageType::Done ? prefix : peer_sign(previous,prefix,key);
            if (!tr.accept(WpsBytes(full.data,full.size))) {
                std::fprintf(stderr, "transcript rejected peer message index %lu\n", static_cast<unsigned long>(i));
                assert(false);
            }
        }
        previous = full;
    }
    assert(tr.complete());

    // Authenticator tampering and nonce mismatch both fail closed and prevent
    // subsequent output until a fresh begin().
    assert(tr.begin(key,e,r,openssl_hmac));
    WpsBuffer m1 = unsigned_msg(WpsMessageType::M1,e,nullptr);
    assert(tr.accept(WpsBytes(m1.data,m1.size)));
    WpsBuffer m2 = unsigned_msg(WpsMessageType::M2,e,r), m2full;
    assert(tr.build(WpsBytes(m2.data,m2.size),m2full));
    WpsBuffer m3prefix = unsigned_msg(WpsMessageType::M3,nullptr,r);
    WpsBuffer m3 = peer_sign(m2full,m3prefix,key);
    m3.data[m3.size-1] ^= 1;
    assert(!tr.accept(WpsBytes(m3.data,m3.size)));
    WpsBuffer attempted = {};
    assert(!tr.build(WpsBytes(m2.data,m2.size),attempted));

    assert(tr.begin(key,e,r,openssl_hmac));
    assert(tr.accept(WpsBytes(m1.data,m1.size)));
    assert(!tr.accept(WpsBytes(m1.data,m1.size))); // replay / wrong role step
    assert(!tr.complete());

    assert(tr.begin(key,e,r,openssl_hmac));
    WpsBuffer wrong_nonce = unsigned_msg(WpsMessageType::M1,e,nullptr);
    wrong_nonce.data[wrong_nonce.size-1] ^= 1;
    assert(!tr.accept(WpsBytes(wrong_nonce.data,wrong_nonce.size)));

    assert(tr.begin(key,e,r,openssl_hmac));
    assert(tr.accept(WpsBytes(m1.data,m1.size)));
    assert(tr.build(WpsBytes(m2.data,m2.size),m2full));
    // A peer M3 with the correct nonce but no Authenticator is rejected.
    assert(!tr.accept(WpsBytes(m3prefix.data,m3prefix.size)));

    assert(tr.begin(key,e,r,openssl_hmac));
    WpsBuffer m1again = unsigned_msg(WpsMessageType::M1,e,nullptr);
    assert(tr.accept(WpsBytes(m1again.data,m1again.size)));
    // Outbound Authenticator TLVs may only be attached by the transcript.
    WpsBuffer signed_outbound = m2;
    const uint8_t dummy[8] = {};
    assert(append_wps_tlv(signed_outbound,0x1005,WpsBytes(dummy,sizeof dummy)));
    assert(!tr.build(WpsBytes(signed_outbound.data,signed_outbound.size),attempted));
}

static void settings_wrap_cases() {
    uint8_t auth[32], wrap[16], iv[16];
    for(size_t i=0;i<32;++i) auth[i]=static_cast<uint8_t>(0x31+i);
    for(size_t i=0;i<16;++i) { wrap[i]=static_cast<uint8_t>(0x51+i); iv[i]=static_cast<uint8_t>(0xa1+i); }
    const uint8_t attr[] = {0x10,0x20,0x00,0x03,0x01,0x02,0x03,0x10,0x21,0x00,0x02,0xaa,0xbb};
    WpsBuffer encrypted = {}, plain = {};
    assert(wrap_wps_settings(auth,wrap,iv,WpsBytes(attr,sizeof attr),openssl_hmac,openssl_aes_cbc,encrypted));
    assert(unwrap_wps_settings(auth,wrap,WpsBytes(encrypted.data,encrypted.size),openssl_hmac,openssl_aes_cbc,plain));
    assert(plain.size == sizeof attr && wps_constant_equal(plain.data,attr,sizeof attr));
    encrypted.data[encrypted.size-1] ^= 0x80;
    assert(!unwrap_wps_settings(auth,wrap,WpsBytes(encrypted.data,encrypted.size),openssl_hmac,openssl_aes_cbc,plain));
    assert(plain.size == 0);
}

class BoundFixtureProvider : public WpsBoundProvider {
public:
    uint8_t e[16], r[16], key[32];
    std::vector<WpsSessionCommand> commands;
    std::vector<uint8_t> ids;
    std::vector<WpsBuffer> sent;
    std::vector<uint8_t> sent_ids;
    std::vector<WpsSessionEnd> closes;
    BoundFixtureProvider() {
        for(size_t i=0;i<16;++i) { e[i]=static_cast<uint8_t>(i+1); r[i]=static_cast<uint8_t>(0x40+i); }
        for(size_t i=0;i<32;++i) key[i]=static_cast<uint8_t>(0x80+i);
    }
    bool semantic_command(const Bssid&, WpsSessionCommand c, uint8_t id) override {
        commands.push_back(c); ids.push_back(id); return true;
    }
    bool prepare_response(WpsSessionCommand c, uint8_t, WpsBuffer& out) override {
        WpsMessageType t;
        switch(c) {
            case WpsSessionCommand::M2: t=WpsMessageType::M2; break;
            case WpsSessionCommand::M4: t=WpsMessageType::M4; break;
            case WpsSessionCommand::M6: t=WpsMessageType::M6; break;
            case WpsSessionCommand::M8: t=WpsMessageType::M8; break;
            case WpsSessionCommand::Ack: t=WpsMessageType::Ack; break;
            default: return false;
        }
        out=unsigned_msg(t,e,(t==WpsMessageType::M2 || t==WpsMessageType::Ack)?r:nullptr);
        return true;
    }
    bool send_eapol(const Bssid&, WpsBytes bytes) override {
        WscFrame frame={};
        if (decode_wsc_eapol(bytes.data,bytes.size,frame)!=WscDecodeStatus::Ok || frame.eap_code!=2 ||
            !frame.payload || !frame.payload_size || frame.payload_size>kMaxWpsMessageBytes) return false;
        WpsBuffer b={}; std::memcpy(b.data,frame.payload,frame.payload_size); b.size=frame.payload_size;
        sent.push_back(b); sent_ids.push_back(frame.eap_id); return true;
    }
    void close(const Bssid&, WpsSessionEnd reason) override { closes.push_back(reason); }
};

static Bssid fixture_peer(uint8_t last) {
    Bssid b; b.octets[0]=0x02; b.octets[1]=0x11; b.octets[2]=0x22;
    b.octets[3]=0x33; b.octets[4]=0x44; b.octets[5]=last; return b;
}

static WpsBuffer inbound_packet(uint8_t id, const WpsBuffer& payload, WpsMessageType type) {
    uint8_t packet[2048]; size_t n=0;
    assert(encode_wps_response(id,type,WpsBytes(payload.data,payload.size),packet,sizeof packet,n));
    packet[4]=1; // synthetic registrar EAP Request
    WpsBuffer out={}; std::memcpy(out.data,packet,n); out.size=n; return out;
}

static WpsBuffer identity_request(uint8_t id) {
    WpsBuffer b={}; b.size=9;
    b.data[0]=2; b.data[1]=0; b.data[2]=0; b.data[3]=5;
    b.data[4]=1; b.data[5]=id; b.data[6]=0; b.data[7]=5; b.data[8]=1;
    return b;
}

static void bound_session_exchange() {
    BoundFixtureProvider provider;
    WpsBoundSession s(provider);
    const Bssid peer=fixture_peer(0x21), other=fixture_peer(0x22);
    assert(s.start(peer,77,true,10,100,provider.key,provider.e,provider.r,openssl_hmac)==WpsSessionState::AwaitAssociation);
    assert(s.association_completed(other,77,11)==WpsSessionState::AwaitAssociation);
    assert(s.association_completed(peer,78,11)==WpsSessionState::AwaitAssociation);
    assert(s.association_completed(peer,77,11)==WpsSessionState::AwaitIdentity);
    WpsBuffer idreq=identity_request(1);
    assert(s.receive(other,77,idreq.data,idreq.size,12)==WpsSessionState::AwaitIdentity);
    assert(s.receive(peer,78,idreq.data,idreq.size,12)==WpsSessionState::AwaitIdentity);
    assert(s.receive(peer,77,idreq.data,idreq.size,12)==WpsSessionState::AwaitM1);
    WpsBuffer prior=unsigned_msg(WpsMessageType::M1,provider.e,nullptr);
    for(size_t i=0;i<5;++i) {
        const WpsMessageType incoming[]={WpsMessageType::M1,WpsMessageType::M3,WpsMessageType::M5,WpsMessageType::M7,WpsMessageType::Done};
        const uint8_t* en=(i==0)?provider.e:((i==4)?provider.e:nullptr);
        const uint8_t* rn=(i==0)?nullptr:provider.r;
        WpsBuffer prefix=unsigned_msg(incoming[i],en,rn), full;
        if(i==0) full=prefix;
        else if(i==4) full=prefix;
        else full=peer_sign(prior,prefix,provider.key);
        WpsBuffer frame=inbound_packet(static_cast<uint8_t>(2+i),full,incoming[i]);
        const WpsSessionState next[]={WpsSessionState::AwaitM3,WpsSessionState::AwaitM5,WpsSessionState::AwaitM7,WpsSessionState::AwaitDone,WpsSessionState::Complete};
        const WpsSessionState got=s.receive(peer,77,frame.data,frame.size,13+static_cast<uint32_t>(i));
        assert(got==next[i]);
        const WpsMessageType response_types[]={WpsMessageType::M2,WpsMessageType::M4,WpsMessageType::M6,WpsMessageType::M8,WpsMessageType::Ack};
        WpsBuffer response_prefix=unsigned_msg(response_types[i],provider.e,
            (response_types[i]==WpsMessageType::M2 || response_types[i]==WpsMessageType::Ack)?provider.r:nullptr);
        assert(provider.sent.size()==i+1);
        if(i<4) {
            if(!independently_authenticates(full,response_prefix,provider.sent.back(),provider.key))
                std::fprintf(stderr,"bound outbound auth mismatch at %lu\n",static_cast<unsigned long>(i));
            assert(independently_authenticates(full,response_prefix,provider.sent.back(),provider.key));
        } else {
            WpsMessageView ack={};
            assert(parse_wps_message(WpsBytes(provider.sent.back().data,provider.sent.back().size),ack));
            assert(ack.type==WpsMessageType::Ack && ack.authenticator.size==0);
        }
        // The transcript chain includes the registrar's freshly built response.
        prior=provider.sent.back();
    }
    assert(provider.sent.size()==5 && provider.closes.size()==1 && provider.closes[0]==WpsSessionEnd::Complete);
    assert(provider.commands.size()==3);
    assert(provider.commands[0]==WpsSessionCommand::Associate && provider.ids[0]==0);
    assert(provider.commands[1]==WpsSessionCommand::EapolStart && provider.ids[1]==0);
    assert(provider.commands[2]==WpsSessionCommand::IdentityResponse && provider.ids[2]==1);
    for(size_t i=0;i<5;++i) {
        WpsMessageView view={};
        assert(parse_wps_message(WpsBytes(provider.sent[i].data,provider.sent[i].size),view));
        const WpsMessageType expected_types[]={WpsMessageType::M2,WpsMessageType::M4,WpsMessageType::M6,WpsMessageType::M8,WpsMessageType::Ack};
        assert(view.type==expected_types[i]);
        assert(view.authenticator.size==(i==4?0:8));
        assert(provider.sent_ids[i]==static_cast<uint8_t>(2+i));
    }
    // A second authorized fixture can be cancelled; it closes once and ignores
    // later packets from a different association epoch.
    assert(s.start(peer,79,true,30,100,provider.key,provider.e,provider.r,openssl_hmac)==WpsSessionState::AwaitAssociation);
    assert(s.cancel()==WpsSessionState::Cancelled);
    assert(provider.closes.size()==2 && provider.closes[1]==WpsSessionEnd::Cancelled);
}

int main() {
    codec_cases();
    kdf_known_answer();
    transcript_exchange();
    settings_wrap_cases();
    bound_session_exchange();
    std::cout << "WPS codec and crypto tests passed\n";
    return 0;
}
