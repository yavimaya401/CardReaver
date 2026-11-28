#include "cr/audit_report.h"

#include <cassert>
#include <iostream>
#include <map>

using namespace cr;

class MemoryStore : public FileStore {
public:
    std::map<std::string, std::string> files;
    bool fail_write = false;
    bool fail_dirs = false;
    bool read_file(const std::string& p, size_t max, std::string& out, std::string& e) override {
        auto i=files.find(p); if(i==files.end()){e="missing";return false;}
        if(i->second.size()>max){e="large";return false;} out=i->second; return true;
    }
    bool write_file(const std::string& p,const std::string& d,bool,std::string& e) override {
        if(fail_write){e="injected write failure";return false;}
        if(files.count(p)){e="would overwrite";return false;} files[p]=d; return true;
    }
    bool append_file(const std::string&,const std::string&,std::string&) override { return false; }
    bool exists(const std::string& p) override { return files.count(p)!=0; }
    bool make_dirs(const std::string&,std::string& e) override { if(fail_dirs){e="injected mkdir failure";return false;}return true; }
    std::vector<std::string> list_dir(const std::string&,size_t,std::string&) override { return {}; }
    bool remove_file(const std::string&,std::string&) override { return false; }
};

static Bssid sample_target() { Bssid b; b.octets[0]=2; b.octets[5]=0x7a; return b; }

int main() {
    const Bssid target=sample_target();
    SimulatedAuditTransport sim(target);
    AuditStep script[]={AuditStep::Finding,AuditStep::Done};
    assert(sim.set_script(script,2));
    AuditLimits limits; limits.max_attempts=3; limits.deadline_ms=100;
    AuditSession session;
    assert(session.start(target,limits,sim,0).status==AuditStatus::Running);
    session.tick(1); session.tick(2);
    MemoryStore store;
    StorageResult a=save_simulated_audit(store,target,session.summary(),sim);
    assert(a.ok && a.bytes>0 && store.files.count(a.message)==1);
    const std::string& text=store.files[a.message];
    assert(text.find("NOT LIVE RF EVIDENCE")!=std::string::npos);
    assert(text.find("provenance=synthetic; transport=scripted; radio=not used")!=std::string::npos);
    assert(text.find("target=02:00:00:00:00:7A")!=std::string::npos);
    assert(text.find("status=complete")!=std::string::npos);
    assert(text.find("attempts=2")!=std::string::npos && text.find("findings=1")!=std::string::npos);
    assert(text.find("event=001 kind=step")!=std::string::npos);
    StorageResult b=save_simulated_audit(store,target,session.summary(),sim);
    assert(b.ok && b.message!=a.message && store.files.count(a.message)==1);

    MemoryStore failing; failing.fail_write=true;
    StorageResult fail=save_simulated_audit(failing,target,session.summary(),sim);
    assert(!fail.ok && fail.message=="injected write failure");
    MemoryStore no_dirs; no_dirs.fail_dirs=true;
    assert(!save_simulated_audit(no_dirs,target,session.summary(),sim).ok);
    Bssid zero;
    assert(!save_simulated_audit(store,zero,session.summary(),sim).ok);
    std::cout << "simulated audit report tests passed\n";
    return 0;
}
