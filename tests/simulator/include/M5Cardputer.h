#pragma once
#include <string>
#include "M5Unified.h"
namespace sim { void queue_key(char); }
class Keyboard_Class {
public:
 struct KeysState { std::string word; bool del=false; bool enter=false; };
 bool isChange() const { return changed_; }
 KeysState keysState() { changed_=false; return state_; }
 void inject(char c) { state_=KeysState(); if(c=='\n')state_.enter=true; else state_.word.push_back(c); changed_=true; }
private: mutable bool changed_=false; KeysState state_;
 friend void sim::queue_key(char);
};
namespace sim { extern int cardputer_begin_calls; }
struct CardputerType { Keyboard_Class Keyboard; void begin(m5::M5Unified::config_t,bool) { ++sim::cardputer_begin_calls; } void update(); };
extern CardputerType M5Cardputer;
