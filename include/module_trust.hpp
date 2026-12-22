#pragma once

#include <cstddef>
#include <cstdint>

namespace module_trust {

constexpr uint32_t MAX_SLOTS = 8;

// Bounded, one-shot claim for the whole load batch. Fails when the cap is hit.
bool try_claim(uint32_t count);
uint32_t claimed();
void reset();

// Hashes the file and compares it with the configured pin list. With no pins
// configured the load is allowed and reported as unpinned.
bool allowed(const wchar_t* path);

// Starts a bounded watcher for one loaded module. Repeated calls are safe.
void watch(void* module, const wchar_t* path);

// Signals every watcher to exit. Called on DLL detach.
void stop();

// Test surface for the pin text parser.
bool parse_pins(const wchar_t* text, size_t len, uint8_t (*out)[32], size_t cap, size_t& count);

} // namespace module_trust
