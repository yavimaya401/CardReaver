#pragma once
#include <cstddef>
#include <cstdint>
#include <string>

class File {
public:
    File();
    explicit operator bool() const;
    size_t size() const;
    size_t read(uint8_t* out, size_t count);
    size_t write(const uint8_t* data, size_t count);
    void flush();
    void close();
    bool isDirectory() const;
    File openNextFile();
    const char* name() const;
private:
    friend class FakeSd;
    File(std::string path, bool directory, bool valid);
    std::string path_;
    size_t cursor_;
    bool directory_;
    bool valid_;
};

#define FILE_READ "r"
#define FILE_WRITE "w"
#define FILE_APPEND "a"
