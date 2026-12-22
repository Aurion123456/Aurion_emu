#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace image {

bool img(uint8_t* base);
bool img_why(uint8_t* base, const char*& reason);

bool decode(const uint8_t* compressed, size_t len, std::vector<uint8_t>& out);
bool payload(std::vector<uint8_t>& out);
bool restore(uint8_t* base, const uint8_t* payload_data, size_t payload_len);
bool sec(uint8_t* base);
bool imp(uint8_t* base);

bool patch(uint8_t* at, const uint8_t* old_bytes, const uint8_t* new_bytes, size_t len);
bool png(uint8_t* base);
bool lua(uint8_t* base);
bool proxy(uint8_t* base);
bool token(uint64_t& out);
const char* proc_name_for_symbol(const char* symbol);
bool is_iat_clean_symbol(const char* symbol);
void* alloc_pad_code(const void* code, size_t len);
void* trampoline(void* target);

inline constexpr uint8_t LUA_NEW[10] = {0xC7, 0x02, 0x07, 0x00, 0x00, 0x00, 0x48, 0x8B, 0xC2, 0xC3};

} // namespace image
