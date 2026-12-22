#pragma once

#include "win.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace util {

bool wr(uint8_t* dst, const uint8_t* src, size_t len, DWORD prot);
bool wr_zero(uint8_t* dst, size_t len, DWORD prot);
bool poke(void* slot, const uint8_t* bytes, size_t len);

std::array<uint8_t, 12> jmp_abs(const void* target);
bool jmp_rel(uint8_t* site, const void* target, DWORD prot);
bool cfg(void* ptr);

std::vector<wchar_t> path(const wchar_t* dir, size_t dir_len, const wchar_t* name, size_t name_len);

inline uint32_t xors(uint32_t& state) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    return state;
}

} // namespace util

#define EMU_RETURN_ADDRESS() reinterpret_cast<uintptr_t>(_ReturnAddress())
