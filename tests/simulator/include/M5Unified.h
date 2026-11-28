#pragma once
#include <cstdint>
#include <string>
#include <vector>
uint32_t millis(); void delay(unsigned long);
namespace sim { extern std::vector<std::string> drawn; }
namespace textdatum_t { enum datum { top_left, top_right, bottom_left, bottom_right }; }
class M5GFX {
public:
 int width() const { return 240; } int height() const { return 135; }
 void fillRect(int,int,int,int,uint32_t) {} void fillScreen(uint32_t) {}
 void setTextColor(uint32_t,uint32_t) {} void setTextSize(int) {} void setTextDatum(textdatum_t::datum) {}
 void drawString(const char* s,int,int) { sim::drawn.push_back(s ? s : ""); } void setRotation(int) {} void setTextScroll(bool) {}
 void setBrightness(uint8_t) {}
};
namespace m5 {
enum class board_t { board_M5CardputerADV, board_other };
struct M5Unified { struct config_t {}; };
}
namespace sim { extern bool board_is_adv; }
struct M5Type {
 M5GFX Display;
 void begin(m5::M5Unified::config_t) {}
 m5::board_t getBoard() const { return sim::board_is_adv ? m5::board_t::board_M5CardputerADV : m5::board_t::board_other; }
};
extern M5Type M5;
struct SerialType {
 void begin(unsigned long) {}
 void println(const char*);
 void print(const char*);
 int available() const;
 int read();
 template <typename... Args> void printf(const char*, Args...) {}
};
extern SerialType Serial;
