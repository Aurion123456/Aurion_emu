#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace hooks {

struct Sv {
    const uint8_t* ptr;
    size_t len;
};

bool hook_in(uint8_t* base);
void hook_out();

// Test helpers
uint32_t id_kind(const Sv* key);
std::vector<uint8_t> spoof_value(uint32_t kind, uint32_t seed, const uint8_t* src, size_t len);
bool cas128_test(uint8_t* at, const uint8_t expect[16], const uint8_t desire[16]);

} // namespace hooks
