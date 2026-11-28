#pragma once

#define FSPI 0

class SPIClass {
public:
    explicit SPIClass(int host) : host_(host) {}
    void begin(int sck, int miso, int mosi, int ss) {
        sck_ = sck; miso_ = miso; mosi_ = mosi; ss_ = ss; started_ = true;
    }
    void end() { started_ = false; }
    int host() const { return host_; }
    int sck() const { return sck_; }
    int miso() const { return miso_; }
    int mosi() const { return mosi_; }
    int ss() const { return ss_; }
    bool started() const { return started_; }
private:
    int host_;
    int sck_ = -1, miso_ = -1, mosi_ = -1, ss_ = -1;
    bool started_ = false;
};
