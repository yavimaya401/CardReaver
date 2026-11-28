#include "cr/intel.h"

#include <sstream>

#include "cr/storage.h"

namespace cr {
namespace {
std::vector<std::string> fields(const std::string& line) {
    std::vector<std::string> out; size_t start = 0;
    for (;;) {
        size_t p = line.find('\t', start);
        out.push_back(line.substr(start, p == std::string::npos ? p : p-start));
        if (p == std::string::npos) break;
        start = p + 1;
    }
    return out;
}
bool valid_oui(const std::string& s) {
    if (s.empty()) return true;
    if (s.size()!=8) return false;
    for(size_t i=0;i<s.size();++i) if(i==2||i==5) { if(s[i]!=':') return false; }
        else if(!((s[i]>='0'&&s[i]<='9')||(s[i]>='a'&&s[i]<='f')||(s[i]>='A'&&s[i]<='F'))) return false;
    return true;
}
bool valid_kind(const std::string& s) {
    return s=="model-exact"||s=="model-prefix"||s=="ssid-exact"||s=="ssid-prefix"||s=="none";
}
std::string lower(std::string s) { for(size_t i=0;i<s.size();++i) if(s[i]>='A'&&s[i]<='Z') s[i]=char(s[i]-'A'+'a'); return s; }
} // namespace

IntelLoadReport RouterIntel::load_text(const std::string& text) {
    IntelLoadReport r; std::vector<IntelRecord> candidate;
    if(text.size()>kIntelMaxBytes) { r.message="database exceeds byte limit"; return r; }
    std::istringstream in(text); std::string line; bool header=false;
    while(std::getline(in,line)) {
        if(!line.empty()&&line[line.size()-1]=='\r') line.erase(line.size()-1);
        if(line.size()>kIntelMaxLineBytes) { r.message="line exceeds byte limit"; return r; }
        if(line.empty()||line[0]=='#') continue;
        std::vector<std::string> f=fields(line);
        if(!header) { header=true;
            const char* cols[]={"cardreaver-intel-v1","id","manufacturer","model","hardware","firmware","oui","kind","value","wps_pin","vulnerability","affected","reference","evidence"};
            if(f.size()!=14) { r.message="malformed header"; return r; }
            for(size_t i=0;i<14;++i) if(f[i]!=cols[i]) { r.message="unsupported or malformed header"; return r; }
            continue;
        }
        if(f.size()!=13 || candidate.size()>=kIntelMaxRecords || f[0].empty() || !valid_oui(f[5]) || !valid_kind(f[6]) || ((f[6]!="none")&&f[7].empty()) || (f[6]=="none"&&!f[7].empty())) { r.message="corrupt record"; return r; }
        for(size_t i=0;i<candidate.size();++i) if(candidate[i].id==f[0]) { r.message="duplicate record id"; return r; }
        IntelRecord x; x.id=f[0]; x.manufacturer=f[1]; x.model=f[2]; x.hardware=f[3]; x.firmware=f[4]; x.oui=lower(f[5]); x.match_kind=f[6]; x.match_value=f[7]; x.wps_pin_characteristic=f[8]; x.vulnerability=f[9]; x.affected_versions=f[10]; x.reference=f[11]; x.evidence=f[12];
        candidate.push_back(x);
    }
    if(!header) { r.message="missing header"; return r; }
    records_.swap(candidate); r.ok=true; r.loaded=records_.size(); r.message="loaded bounded intelligence database"; return r;
}

IntelLoadReport RouterIntel::load_file(FileStore& store,const std::string& path) {
    std::string data,error; if(!store.read_file(path,kIntelMaxBytes,data,error)) { IntelLoadReport r; r.message=error.empty()?"read failed":error; return r; }
    return load_text(data);
}

IntelMatch RouterIntel::match(const std::string& oui,const std::string& hint,IntelHintSource source) const {
    IntelMatch best; const IntelRecord* found=0; size_t ties=0; const std::string o=lower(oui);
    for(size_t i=0;i<records_.size();++i) {
        const IntelRecord& x=records_[i]; if(!x.oui.empty()&&(o.empty()||x.oui!=o)) continue;
        bool hit=false; IntelConfidence c=IntelConfidence::Low;
        const bool confirmed=source==IntelHintSource::ConfirmedModel;
        const std::string exact_kind=(source==IntelHintSource::Ssid)?"ssid-exact":"model-exact";
        const std::string prefix_kind=(source==IntelHintSource::Ssid)?"ssid-prefix":"model-prefix";
        if(!hint.empty()&&source!=IntelHintSource::None&&x.match_kind==exact_kind&&x.match_value==hint) { hit=true; c=confirmed?IntelConfidence::High:IntelConfidence::Medium; }
        else if(!hint.empty()&&source!=IntelHintSource::None&&x.match_kind==prefix_kind&&hint.compare(0,x.match_value.size(),x.match_value)==0) { hit=true; c=confirmed?IntelConfidence::Medium:IntelConfidence::Low; }
        else if(source==IntelHintSource::None&&hint.empty()&&x.match_kind=="none"&&!o.empty()&&!x.oui.empty()&&x.oui==o) { hit=true; c=IntelConfidence::Low; }
        if(hit) { if(!found||static_cast<int>(c)>static_cast<int>(best.confidence)) { found=&x; best.confidence=c; ties=1; }
            else if(c==best.confidence) ++ties; }
    }
    if(ties==1) best.record=found; else if(ties>1) best.ambiguous=true;
    return best;
}

IntelFirmwareComparison RouterIntel::compare_firmware(const IntelRecord& record,
                                                        const std::string& reported,
                                                        bool known) {
    if(!known || reported.empty()) return IntelFirmwareComparison::Unknown;
    const std::string& scope=record.affected_versions;
    if(record.firmware.empty() || scope!=record.firmware ||
       scope.find("before ")==0 || scope.find(" earlier")!=std::string::npos ||
       scope.find(" through ")!=std::string::npos || scope.find(" to ")!=std::string::npos ||
       scope.find('<')!=std::string::npos || scope.find('>')!=std::string::npos)
        return IntelFirmwareComparison::Unavailable;
    return reported==record.firmware ? IntelFirmwareComparison::ExactMatch
                                     : IntelFirmwareComparison::Different;
}

std::string RouterIntel::bundled_seed() {
    return "cardreaver-intel-v1\tid\tmanufacturer\tmodel\thardware\tfirmware\toui\tkind\tvalue\twps_pin\tvulnerability\taffected\treference\tevidence\n";
}
} // namespace cr
