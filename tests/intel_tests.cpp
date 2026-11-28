#include <cstdio>
#include <fstream>
#include <sstream>
#include <string>
#include "cr/intel.h"

int main() {
    int fails=0;
    cr::RouterIntel db;
    std::ifstream file("sd-card/intel.tsv");
    std::ostringstream data; data << file.rdbuf();
    cr::IntelLoadReport r=db.load_text(data.str());
    if(!r.ok||r.loaded!=8) ++fails;
    cr::IntelMatch m=db.match("", "WNR614", cr::IntelHintSource::ConfirmedModel);
    if(!m.record||m.confidence!=cr::IntelConfidence::High) ++fails;
    m=db.match("", "WNR614", cr::IntelHintSource::AdvertisedModel);
    if(!m.record||m.confidence!=cr::IntelConfidence::Medium) ++fails;
    if(cr::RouterIntel::compare_firmware(*m.record,"N300-V1.1.0.54_1.0.1",true)!=cr::IntelFirmwareComparison::ExactMatch) ++fails;
    if(cr::RouterIntel::compare_firmware(*m.record,"N300-V1.1.0.54_1.0.2",true)!=cr::IntelFirmwareComparison::Different) ++fails;
    if(cr::RouterIntel::compare_firmware(*m.record,"",false)!=cr::IntelFirmwareComparison::Unknown) ++fails;
    if(db.match("", "WNR614x", cr::IntelHintSource::ConfirmedModel).record) ++fails;
    if(db.match("", "WNR614", cr::IntelHintSource::Ssid).record) ++fails;
    if(!db.match("", "MR2600", cr::IntelHintSource::ConfirmedModel).record) ++fails;
    m=db.match("", "MR2600", cr::IntelHintSource::ConfirmedModel);
    if(cr::RouterIntel::compare_firmware(*m.record,"v1.0.18",true)!=cr::IntelFirmwareComparison::Unavailable) ++fails;
    if(!db.match("", "WN604", cr::IntelHintSource::ConfirmedModel).record) ++fails;
    if(db.load_text("bad\n").ok||db.records().size()!=8) ++fails;
    std::string corrupt=cr::RouterIntel::bundled_seed()+"id\tM\n";
    if(db.load_text(corrupt).ok||db.records().size()!=8) ++fails;
    if(db.load_text(std::string(cr::kIntelMaxBytes+1,'x')).ok||db.records().size()!=8) ++fails;
    std::string rows=cr::RouterIntel::bundled_seed();
    rows += "x\tM\tModel\t\t\t00:11:22\tnone\t\tunknown\tCVE-X\t\tref\tevidence\n";
    rows += "y\tM\tModel2\t\t\t00:11:22\tnone\t\tunknown\tCVE-Y\t\tref\tevidence\n";
    if(!db.load_text(rows).ok) ++fails;
    m=db.match("00:11:22", "", cr::IntelHintSource::None);
    if(m.record||!m.ambiguous) ++fails;
    std::printf("intel tests: %s\n",fails?"FAIL":"PASS");
    return fails?1:0;
}
