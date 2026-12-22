#pragma once

#include <cstdint>

namespace violation {

struct Snapshot {
    bool ctx_found = false;
    uintptr_t script_context = 0;

    // Luau VM guard bits (same layout/selection rules as the standalone reader).
    bool lua_ok = false;
    uint32_t lua_flags[2]{}; // raw flags word: [0] default VM, [1] actor/roblox VM
    uint32_t default_vm_bits = 0;
    uint32_t roblox_vm_bits = 0;
    uint32_t ping_mask = 0; // combined guard bits, 0x7 = clean
    uint32_t state_mode = 0; // ScriptContext state word, kept below 3
    uint32_t fixes_applied = 0;
    uint32_t active_contexts = 0; // live ScriptContexts patched by the watchdog last tick

    // Session / heartbeat diagnostics.
    char ssid[37]{}; // 36-char GUID, empty when unavailable
    uint64_t place_id = 0;
    bool hb_found = false;
    uintptr_t hb_job = 0;
    int64_t hb_seq = 0;
    bool hb_seq_known = false;
    double hb_int_ms = 0.0;
    bool hb_int_known = false;
    double hb_last_s = 0.0;
    bool hb_last_known = false;
};

void spawn();
void stop();
void snapshot(Snapshot& out);

// Exposed for unit tests
uint64_t parse_place_id(const wchar_t* cmd);
bool refresh(uintptr_t base, Snapshot& out);
bool from_heartbeat_job(uintptr_t base, uintptr_t& ctx_out);
bool from_arbiter(uintptr_t base, uintptr_t& ctx_out);

} // namespace violation
