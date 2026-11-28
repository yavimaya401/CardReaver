#pragma once
#include <cstdint>
#include <cstring>
#include <deque>
#include <vector>
typedef void* QueueHandle_t; typedef unsigned UBaseType_t; typedef int BaseType_t;
constexpr BaseType_t pdTRUE=1;
struct SimQueue { UBaseType_t depth; unsigned item_size; std::deque<std::vector<uint8_t> > items; };
inline UBaseType_t uxQueueMessagesWaiting(QueueHandle_t h){return h ? static_cast<SimQueue*>(h)->items.size() : 0;}
inline UBaseType_t uxTaskGetStackHighWaterMark(void*){return 1024;}
