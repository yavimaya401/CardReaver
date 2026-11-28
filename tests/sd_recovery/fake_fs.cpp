#include "SD.h"
#include <algorithm>
#include <cstring>

FakeSd SD;

static std::string backing_path(const std::string& path) {
    return std::string("/sdcard") + path;
}
static std::string basename(const std::string& path) {
    std::string::size_type slash = path.find_last_of('/');
    return slash == std::string::npos ? path : path.substr(slash + 1);
}

File::File() : cursor_(0), directory_(false), valid_(false) {}
File::File(std::string path, bool directory, bool valid)
    : path_(path), cursor_(0), directory_(directory), valid_(valid) {}
File::operator bool() const { return valid_; }
size_t File::size() const {
    std::map<std::string,std::string>::const_iterator i=SD.files.find(path_);
    return i==SD.files.end()?0:i->second.size();
}
size_t File::read(uint8_t* out,size_t count) {
    std::map<std::string,std::string>::iterator i=SD.files.find(path_);
    if(i==SD.files.end()||cursor_>=i->second.size())return 0;
    size_t n=std::min(count,i->second.size()-cursor_);
    std::memcpy(out,i->second.data()+cursor_,n);cursor_+=n;return n;
}
size_t File::write(const uint8_t* data,size_t count) {
    std::map<std::string,std::string>::iterator i=SD.files.find(path_);
    if(i==SD.files.end())return 0;
    i->second.append(reinterpret_cast<const char*>(data),count);cursor_+=count;return count;
}
void File::flush() {}
void File::close() { valid_=false; }
bool File::isDirectory() const { return directory_; }
File File::openNextFile() { return File(); }
const char* File::name() const {
    static std::string result;
    result = basename(path_);
    return result.c_str();
}

File FakeSd::open(const char* raw,const char* mode,bool create) {
    const std::string path=backing_path(raw), m(mode);
    if(dirs.count(path))return File(path,true,true);
    std::map<std::string,std::string>::iterator i=files.find(path);
    if(m=="r")return i==files.end()?File():File(path,false,true);
    if(m=="w") { files[path].clear();return File(path,false,true); }
    if(m=="a") {
        if(i==files.end()&&!create)return File();
        if(i==files.end())i=files.insert(std::make_pair(path,std::string())).first;
        return File(path,false,true);
    }
    return File();
}
bool FakeSd::exists(const char* raw) const {
    const std::string p=backing_path(raw);return files.count(p)||dirs.count(p);
}
bool FakeSd::remove(const char* raw) { return files.erase(backing_path(raw))!=0; }
bool FakeSd::rename(const char* from,const char* to) {
    if(fail_rename_once&&fail_from==from&&fail_to==to){fail_rename_once=false;return false;}
    const std::string src=backing_path(from), dst=backing_path(to);
    std::map<std::string,std::string>::iterator i=files.find(src);
    if(i==files.end()||files.count(dst)||dirs.count(dst))return false;
    files[dst]=i->second;files.erase(i);return true;
}
bool FakeSd::mkdir(const char* p) { return dirs.insert(backing_path(p)).second; }
