#pragma once
#include "FreeRTOS.h"
inline QueueHandle_t xQueueCreate(UBaseType_t depth,unsigned size){SimQueue* q=new SimQueue; q->depth=depth; q->item_size=size; return q;}
inline BaseType_t xQueueSend(QueueHandle_t h,const void* item,unsigned){if(!h)return 0; SimQueue* q=static_cast<SimQueue*>(h); if(q->items.size()>=q->depth)return 0; std::vector<uint8_t> v(q->item_size); std::memcpy(v.data(),item,q->item_size); q->items.push_back(v); return pdTRUE;}
inline BaseType_t xQueueReceive(QueueHandle_t h,void* item,unsigned){if(!h)return 0; SimQueue* q=static_cast<SimQueue*>(h); if(q->items.empty())return 0; std::memcpy(item,q->items.front().data(),q->item_size); q->items.pop_front(); return pdTRUE;}
inline void xQueueReset(QueueHandle_t h){if(h)static_cast<SimQueue*>(h)->items.clear();}
