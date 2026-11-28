#include "cr/workflow.h"
#include "cr/report.h"

#include <cassert>
#include <map>
#include <set>
#include <string>
#include <vector>

using namespace cr;

class MemoryStore : public FileStore {
public:
    std::map<std::string, std::string> files;
    std::set<std::string> dirs;
    std::string fail_write;
    bool fail_read = false;
    std::vector<std::string> extra_list_entries;

    bool read_file(const std::string& p, size_t max, std::string& out, std::string& error) override {
        if (fail_read || !files.count(p)) { error = "read error"; return false; }
        if (files[p].size() > max) { error = "too large"; return false; }
        out = files[p]; return true;
    }
    bool write_file(const std::string& p, const std::string& d, bool, std::string& error) override {
        if (p == fail_write) { error = "write error"; return false; }
        files[p] = d; return true;
    }
    bool append_file(const std::string& p, const std::string& d, std::string& error) override {
        if (p == fail_write) { error = "append error"; return false; }
        files[p] += d; return true;
    }
    bool exists(const std::string& p) override { return files.count(p) != 0; }
    bool make_dirs(const std::string& p, std::string&) override { dirs.insert(p); return true; }
    std::vector<std::string> list_dir(const std::string& p, size_t limit, std::string&) override {
        std::vector<std::string> out;
        const std::string prefix = p + "/";
        for (const auto& f : files) if (f.first.compare(0, prefix.size(), prefix) == 0) {
            std::string child = f.first.substr(prefix.size());
            if (child.find('/') == std::string::npos && out.size() < limit) out.push_back(child);
        }
        for (const std::string& entry : extra_list_entries) {
            if (out.size() < limit) out.push_back(entry);
        }
        return out;
    }
    bool remove_file(const std::string& p, std::string&) override { return files.erase(p) != 0; }
};

static Catalog sample_catalog() {
    Catalog c;
    Observation o;
    o.bssid.octets[0] = 2; o.bssid.octets[5] = 1;
    o.ssid = "observed"; o.ssid_present = true; o.scan_seen = true; o.at = 10;
    c.upsert(o);
    RouterRecord not_advertised;
    not_advertised.bssid.octets[0] = 2; not_advertised.bssid.octets[5] = 3;
    not_advertised.wps_advert = WpsAdvert::NotAdvertised;
    c.records().push_back(not_advertised);
    RouterRecord malformed;
    malformed.bssid.octets[0] = 2; malformed.bssid.octets[5] = 4;
    malformed.wps_advert = WpsAdvert::Malformed;
    c.records().push_back(malformed);
    RouterRecord unknown;
    unknown.bssid.octets[0] = 2; unknown.bssid.octets[5] = 5;
    unknown.wps_advert = WpsAdvert::Unknown;
    c.records().push_back(unknown);
    RouterRecord synthetic;
    synthetic.bssid.octets[0] = 2; synthetic.bssid.octets[5] = 2;
    synthetic.ssid = "fixture"; synthetic.ssid_present = true; synthetic.synthetic = true;
    c.records().push_back(synthetic);
    return c;
}

int main() {
    MemoryStore fs;
    SessionWorkflow workflow(fs);
    SessionSummary session; session.id = "same-id"; session.board = "host"; session.ended_at = 12;
    Catalog c = sample_catalog();
    const std::string report_json = build_report_json(c, session);
    const std::string report_text = build_report_text(c, session);
    assert(report_json.find("\"wps_advertisement_breakdown\":{\"advertised\":0,\"not_advertised\":1,\"malformed\":1,\"unknown\":2}") != std::string::npos);
    assert(report_text.find("WPS advertisement (observed records): Advertised 0, Not advertised 1, Malformed 1, Unknown 2") != std::string::npos);
    StorageResult saved = workflow.save(c, session);
    assert(saved.ok);
    std::vector<std::string> history = workflow.history_files();
    assert(history.size() == 1 && history[0] == "session-same-id.jsonl");
    std::string line;
    assert(workflow.read_history(history[0], line).ok);
    assert(line.find("\"synthetic_records\":1") != std::string::npos);
    assert(line.find("passive_receive_only") != std::string::npos);

    std::string unchanged = "keep";
    assert(!workflow.read_history("../catalog.tsv", unchanged).ok && unchanged == "keep");
    assert(!workflow.read_history("session-nope.jsonl", unchanged).ok && unchanged == "keep");

    // Existing artifacts survive a repeated id; the second save gets a suffix.
    assert(workflow.save(c, session).ok);
    history = workflow.history_files();
    assert(history.size() == 2 && history[0] == "session-same-id-1.jsonl");
    assert(fs.files.count("/cardreaver/reports/report-same-id.json") == 1);

    MemoryStore failing;
    SessionWorkflow broken(failing);
    failing.fail_write = "/cardreaver/history/session-fail.jsonl";
    session.id = "fail";
    StorageResult partial = broken.save(c, session);
    assert(!partial.ok && partial.message.find("reports saved") != std::string::npos);
    assert(failing.files.count("/cardreaver/reports/report-fail.json") == 1);
    failing.fail_write.clear();
    assert(broken.save(c, session).ok);  // retry avoids overwriting partial reports

    failing.fail_read = true;
    assert(!broken.read_history("session-fail-1.jsonl", unchanged).ok);

    // Retention removes lexicographically older entries but never the item
    // just saved, even when its token sorts before all existing entries.
    MemoryStore retained;
    retained.files["/cardreaver/history/session-old-a.jsonl"] = "old-a\n";
    retained.files["/cardreaver/history/session-old-b.jsonl"] = "old-b\n";
    SessionWorkflow retention_workflow(retained);
    session.id = "aaa-new";
    assert(retention_workflow.save(c, session, 2).ok);
    const std::vector<std::string> kept = retention_workflow.history_files();
    assert(kept.size() == 2);
    assert(kept[0] == "session-aaa-new.jsonl");
    assert(kept[1] == "session-old-b.jsonl");
    assert(retained.files.count("/cardreaver/history/session-old-a.jsonl") == 0);

    // Pruning must only remove direct, generated history session files. A
    // backend may report names or full paths; sidecars and traversal-shaped
    // entries must never be turned into remove_file paths.
    MemoryStore guarded;
    guarded.files["/cardreaver/history/session-old-a.jsonl"] = "old-a\n";
    guarded.files["/cardreaver/history/notes.txt"] = "keep sidecar\n";
    guarded.files["/cardreaver/catalog.tsv"] = "keep catalog\n";
    guarded.files["/outside/session-victim.jsonl"] = "keep outside\n";
    guarded.extra_list_entries.push_back("../catalog.tsv");
    guarded.extra_list_entries.push_back("session-sidecar.jsonl.bak");
    guarded.extra_list_entries.push_back("/outside/session-victim.jsonl");
    CatalogStore guarded_store(guarded);
    assert(guarded_store.append_history("new\n", "new", 1).ok);
    assert(guarded.files.count("/cardreaver/history/notes.txt") == 1);
    assert(guarded.files.count("/cardreaver/catalog.tsv") == 1);
    assert(guarded.files.count("/outside/session-victim.jsonl") == 1);
}
