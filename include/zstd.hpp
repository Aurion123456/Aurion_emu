#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace zstd {

// Decompress a Zstandard frame into `out`. If `expected_size > 0`, reserves
// `expected_size` upfront and verifies the final length matches.
bool decompress(const uint8_t* src, size_t src_len, std::vector<uint8_t>& out, size_t expected_size = 0);

} // namespace zstd
