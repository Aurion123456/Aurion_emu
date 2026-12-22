#include "violation.hpp"
#include "config.hpp"
#include "profile.hpp"
#include "state.hpp"
#include "win.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <vector>

namespace violation {

namespace {

// Violation reader logic and c1f9 offsets adapted from the TrulyyGold awesome
// Violation Reader by @trulyy.gold (standalone reader in `vio/main.cpp`),
// targeting c1f9d027352b4852 (0.751.0.7511602). profile::RAW_TASKSCHEDULER,
// profile::JOB_START and the heartbeat-descriptor offsets are kept in sync by
// the profiles.
constexpr size_t JOB_END_DELTA = 8;
constexpr size_t JOB_SCRIPT_CONTEXT = 0x1C0;
constexpr size_t JOB_NAME = 0x18;
constexpr size_t JOB_STRIDE = 0x18;
constexpr size_t JOB_SCAN = 64;
constexpr size_t MAX_JOBS = 4096;

constexpr size_t ARBITER_TO_DATAMODEL = 0x1F0;
constexpr size_t CHILDREN = 0x70;
constexpr size_t SCRIPT_CONTEXT_FROM_CHILD = 0x440;
constexpr size_t STATE_MODE = 0x1738;
constexpr size_t LUA_STATE_SLOTS[2] = {0x438, 0x758};
constexpr size_t LUA_STATE_GLOBAL = 0x20;
constexpr size_t GLOBAL_DET_FLAGS = 0x630;
constexpr uint32_t GUARD_BITS = 0x7;
constexpr uint32_t GUARD_SHIFT = 28;
constexpr uint32_t GUARD_MASK = GUARD_BITS << GUARD_SHIFT;
constexpr DWORD WATCH_ACTIVE_MS = 20; // 50 Hz while a ScriptContext is live
constexpr DWORD WATCH_IDLE_MS = 250;  // slow poll while waiting for the first context

constexpr size_t HB_LAST = 0x50;
constexpr size_t HB_INTERVAL = 0xC8;
constexpr size_t HB_CTX_SEQ = 0x1D0;
constexpr uintptr_t SSID_STRING = 0x936CB78;
constexpr uintptr_t SSID_STRING_ALT = 0x93B0178;

std::atomic<uint32_t> g_fixes_applied{0};
std::atomic<uint64_t> g_place_cache{UINT64_MAX};
std::atomic<uint64_t> g_last_active_ms{0};
SRWLOCK g_snapshot_lock = SRWLOCK_INIT;
Snapshot g_snapshot{};

bool is_ptr(uint64_t p) {
    return p >= 0x10000 && p < 0x00007FFFFFFE0000ULL;
}

bool committed(uintptr_t addr, size_t size) {
    if (addr == 0 || size == 0) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi)) != sizeof(mbi)) {
        return false;
    }
    if (mbi.State != MEM_COMMIT || mbi.RegionSize == 0) return false;
    uintptr_t start = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    uintptr_t end = start + mbi.RegionSize;
    return addr >= start && (addr + size) >= addr && (addr + size) <= end && mbi.Protect != PAGE_NOACCESS;
}

bool read_bytes(uintptr_t addr, void* out, size_t size) {
    if (!out || size == 0 || !committed(addr, size)) return false;
    std::memcpy(out, reinterpret_cast<const void*>(addr), size);
    return true;
}

bool read_u64(uintptr_t addr, uint64_t& out) {
    return read_bytes(addr, &out, sizeof(out));
}

bool read_u32(uintptr_t addr, uint32_t& out) {
    return read_bytes(addr, &out, sizeof(out));
}

bool read_f64(uintptr_t addr, double& out) {
    return read_bytes(addr, &out, sizeof(out));
}

bool write_u32(uintptr_t addr, uint32_t value) {
    if (!committed(addr, 4)) return false;
    DWORD old = 0;
    if (!VirtualProtect(reinterpret_cast<LPVOID>(addr), 4, PAGE_READWRITE, &old)) return false;
    std::memcpy(reinterpret_cast<void*>(addr), &value, 4);
    DWORD tmp = 0;
    VirtualProtect(reinterpret_cast<LPVOID>(addr), 4, old, &tmp);
    return true;
}

bool decrypt_state(uintptr_t slot_addr, uintptr_t& lua_state) {
    uint32_t lo = 0, hi = 0;
    if (!read_u32(slot_addr, lo) || !read_u32(slot_addr + 4, hi)) return false;
    if (lo == 0 && hi == 0) return false;
    const uint32_t key = static_cast<uint32_t>(slot_addr);
    lua_state = (static_cast<uintptr_t>(hi ^ key) << 32) | static_cast<uint32_t>(lo ^ key);
    return is_ptr(lua_state);
}

struct StateSlot {
    bool ok = false;
    uintptr_t lua_state = 0;
    uintptr_t global = 0;
    uint32_t flags = 0;
    uint32_t bits = 0;
};

StateSlot read_state_slot(uintptr_t slot_addr) {
    StateSlot s;
    if (!decrypt_state(slot_addr, s.lua_state)) return s;
    uint64_t global = 0;
    if (!read_u64(s.lua_state + LUA_STATE_GLOBAL, global) || !is_ptr(global)) return s;
    uint32_t flags = 0;
    if (!read_u32(static_cast<uintptr_t>(global) + GLOBAL_DET_FLAGS, flags)) return s;
    s.ok = true;
    s.global = static_cast<uintptr_t>(global);
    s.flags = flags;
    s.bits = (flags >> GUARD_SHIFT) & GUARD_BITS;
    return s;
}

struct LuauProbe {
    bool ok = false;
    uintptr_t script_context = 0;
    StateSlot default_slot;
    StateSlot actor_slot;
    bool actor_ok = false;
    uint32_t combined = 0;
};

bool probe_context(uintptr_t sc, LuauProbe& out) {
    out = LuauProbe{};
    if (!is_ptr(sc)) return false;
    out.default_slot = read_state_slot(sc + LUA_STATE_SLOTS[0]);
    if (!out.default_slot.ok) return false;
    out.actor_slot = read_state_slot(sc + LUA_STATE_SLOTS[1]);
    out.actor_ok = out.actor_slot.ok;
    out.ok = true;
    out.script_context = sc;
    out.combined = out.actor_ok ? (out.default_slot.bits & out.actor_slot.bits) : out.default_slot.bits;
    return true;
}

uint32_t fix_state_mode(uintptr_t sc);

// Collect every distinct ScriptContext reachable from the job list so a place
// change or a freshly created actor VM is patched on the next watchdog tick,
// not only the lowest-guard context the reader would pick.
void collect_contexts(const std::vector<uintptr_t>& jobs, std::vector<LuauProbe>& out) {
    out.clear();
    std::vector<uintptr_t> candidates;
    candidates.reserve(jobs.size());
    for (uintptr_t job : jobs) {
        if (!is_ptr(job)) continue;
        uint64_t sc = 0;
        if (!read_u64(job + JOB_SCRIPT_CONTEXT, sc) || !is_ptr(sc)) continue;
        const uintptr_t ctx = static_cast<uintptr_t>(sc);
        if (std::find(candidates.begin(), candidates.end(), ctx) == candidates.end()) candidates.push_back(ctx);
    }
    out.reserve(candidates.size());
    for (uintptr_t ctx : candidates) {
        LuauProbe cand;
        if (probe_context(ctx, cand)) {
            out.push_back(cand);
        } else {
            // Even when the lua slot is momentarily unreadable, repair a bad
            // state word so the next probe can pick the context up.
            fix_state_mode(ctx);
        }
    }
}

bool read_jobs(uintptr_t base, std::vector<uintptr_t>& jobs) {
    jobs.clear();
    if constexpr (profile::RAW_TASKSCHEDULER == 0) return false;
    uint64_t ts = 0;
    if (!read_u64(base + profile::RAW_TASKSCHEDULER, ts) || !is_ptr(ts)) return false;
    uint64_t begin = 0, end = 0;
    if (!read_u64(static_cast<uintptr_t>(ts) + profile::JOB_START, begin)) return false;
    if (!read_u64(static_cast<uintptr_t>(ts) + profile::JOB_START + JOB_END_DELTA, end)) return false;
    if (!is_ptr(begin) || !is_ptr(end) || end <= begin) return false;
    const uint64_t count = (end - begin) / sizeof(uintptr_t);
    if (count == 0 || count > MAX_JOBS) return false;
    jobs.resize(static_cast<size_t>(count));
    if (!read_bytes(static_cast<uintptr_t>(begin), jobs.data(), jobs.size() * sizeof(uintptr_t))) {
        jobs.clear();
        return false;
    }
    return true;
}

LuauProbe probe_luau(const std::vector<uintptr_t>& jobs) {
    std::vector<LuauProbe> contexts;
    collect_contexts(jobs, contexts);
    LuauProbe best;
    for (const auto& cand : contexts) {
        if (!best.ok || cand.combined < best.combined) best = cand;
    }
    return best;
}

uint32_t fix_state_mode(uintptr_t sc) {
    uint32_t mode = 0;
    if (!read_u32(sc + STATE_MODE, mode)) return 0;
    if (mode >= 3 && mode <= 16 && write_u32(sc + STATE_MODE, 1)) {
        g_fixes_applied.fetch_add(1, std::memory_order_relaxed);
        return 1;
    }
    return mode;
}

void fix_slot(StateSlot& s) {
    if (!s.ok) return;
    // Only the three guard bits change: every other flag including bit 31 and
    // any low-word flags stays exactly as observed on the live global state.
    const uint32_t wanted = (s.flags & ~GUARD_MASK) | GUARD_MASK;
    if (wanted == s.flags) return;
    if (!write_u32(s.global + GLOBAL_DET_FLAGS, wanted)) return;
    s.flags = wanted;
    s.bits = (wanted >> GUARD_SHIFT) & GUARD_BITS;
    g_fixes_applied.fetch_add(1, std::memory_order_relaxed);
}

bool job_is_heartbeat(uintptr_t job) {
    uint64_t p = 0;
    if (read_u64(job + JOB_NAME, p) && is_ptr(p)) {
        char buf[16]{};
        if (read_bytes(static_cast<uintptr_t>(p), buf, 15) && std::strncmp(buf, "Heartbeat", 9) == 0) return true;
    }
    char buf[16]{};
    if (read_bytes(job + JOB_NAME, buf, 16) && std::strncmp(buf, "Heartbeat", 9) == 0) return true;
    return false;
}

void read_heartbeat(const std::vector<uintptr_t>& jobs, Snapshot& out) {
    for (uintptr_t job : jobs) {
        if (!is_ptr(job) || !job_is_heartbeat(job)) continue;
        out.hb_found = true;
        out.hb_job = job;
        uint64_t ctx = 0;
        if (read_u64(job + JOB_SCRIPT_CONTEXT, ctx) && is_ptr(ctx)) {
            uint64_t seq = 0;
            if (read_u64(static_cast<uintptr_t>(ctx) + HB_CTX_SEQ, seq) && static_cast<int64_t>(seq) > 0) {
                out.hb_seq = static_cast<int64_t>(seq);
                out.hb_seq_known = true;
            }
        }
        double interval_s = 0.0;
        if (read_f64(job + HB_INTERVAL, interval_s) && interval_s > 0.001 && interval_s < 1.0) {
            out.hb_int_ms = interval_s * 1000.0;
            out.hb_int_known = true;
        }
        double last_s = 0.0;
        if (read_f64(job + HB_LAST, last_s) && last_s > 0.0 && last_s < 1e9) {
            out.hb_last_s = last_s;
            out.hb_last_known = true;
        }
        return;
    }
}

bool read_guid_std_string(uintptr_t addr, char (&out)[37]) {
    uint64_t buf = 0, len = 0;
    if (!read_u64(addr, buf) || !is_ptr(buf)) return false;
    if (!read_u64(addr + 0x10, len) || len != 36) return false;
    char tmp[36]{};
    if (!read_bytes(static_cast<uintptr_t>(buf), tmp, sizeof(tmp))) return false;
    for (int i = 0; i < 36; ++i) {
        const char c = tmp[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (c != '-') return false;
        } else if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    std::memcpy(out, tmp, 36);
    out[36] = '\0';
    return true;
}

void read_ssid(uintptr_t base, char (&out)[37]) {
    if (read_guid_std_string(base + SSID_STRING, out)) return;
    read_guid_std_string(base + SSID_STRING_ALT, out);
}

uint64_t parse_place_id(const wchar_t* cmd) {
    if (!cmd) return 0;
    const wchar_t* needles[] = {L"placeId", L"placeid", L"PlaceId"};
    for (const wchar_t* needle : needles) {
        const wchar_t* hit = nullptr;
        for (const wchar_t* p = cmd; *p; ++p) {
            const wchar_t* a = p;
            const wchar_t* b = needle;
            while (*a && *b && *a == *b) {
                ++a;
                ++b;
            }
            if (*b == L'\0') {
                hit = p + std::wcslen(needle);
                break;
            }
        }
        if (!hit) continue;
        const wchar_t* end = hit;
        for (int i = 0; i < 24 && *end; ++i) ++end;
        const wchar_t* p = hit;
        while (p < end) {
            if (*p == L'%') {
                for (int i = 0; i < 3 && *p; ++i) ++p;
                continue;
            }
            if (*p >= L'0' && *p <= L'9') {
                uint64_t v = 0;
                int digits = 0;
                while (p < end && *p >= L'0' && *p <= L'9') {
                    v = v * 10 + static_cast<uint64_t>(*p - L'0');
                    ++p;
                    ++digits;
                }
                if (digits >= 5) return v;
                continue;
            }
            ++p;
        }
    }
    return 0;
}

bool plausible_script_context(uintptr_t ctx) {
    uint32_t mode = 0;
    if (!read_u32(ctx + STATE_MODE, mode)) return false;
    return mode <= 16;
}

bool scan_job_range(uint64_t begin, uint64_t end, uintptr_t& ctx_out) {
    if (begin == 0 || end <= begin || (end - begin) > JOB_STRIDE * JOB_SCAN) return false;
    for (uintptr_t at = static_cast<uintptr_t>(begin); at < static_cast<uintptr_t>(end); at += 8) {
        uint64_t job = 0;
        if (!read_u64(at, job)) continue;
        uint64_t ctx = 0;
        if (read_u64(static_cast<uintptr_t>(job) + JOB_SCRIPT_CONTEXT, ctx) &&
            plausible_script_context(static_cast<uintptr_t>(ctx))) {
            ctx_out = static_cast<uintptr_t>(ctx);
            return true;
        }
    }
    return false;
}

void publish(const Snapshot& s) {
    AcquireSRWLockExclusive(&g_snapshot_lock);
    g_snapshot = s;
    ReleaseSRWLockExclusive(&g_snapshot_lock);
}

bool tick() {
    Snapshot s;
    const bool active = refresh(reinterpret_cast<uintptr_t>(state::base()), s);
    if (active) g_last_active_ms.store(GetTickCount64(), std::memory_order_release);
    publish(s);
    return active;
}

DWORD WINAPI fixer_thread(LPVOID) {
    state::add_hidden_tid(GetCurrentThreadId());
    for (;;) {
        const bool active = tick();
        const uint64_t last = g_last_active_ms.load(std::memory_order_acquire);
        // Stay at the fast poll for a short grace window after a context
        // vanishes so a place change / VM swap is caught immediately.
        const bool grace = last != 0 && (GetTickCount64() - last) < 3000;
        Sleep((active || grace) ? WATCH_ACTIVE_MS : WATCH_IDLE_MS);
    }
}

uint64_t cached_place_id() {
    uint64_t v = g_place_cache.load(std::memory_order_acquire);
    if (v != UINT64_MAX) return v;
    v = parse_place_id(GetCommandLineW());
    g_place_cache.store(v, std::memory_order_release);
    return v;
}

} // namespace

bool refresh(uintptr_t base, Snapshot& out) {
    Snapshot next;
    if (base != 0) {
        std::vector<uintptr_t> jobs;
        const bool jobs_ok = read_jobs(base, jobs);
        if (jobs_ok) read_heartbeat(jobs, next);
        read_ssid(base, next.ssid);
        next.place_id = cached_place_id();

        std::vector<LuauProbe> contexts;
        if (jobs_ok) collect_contexts(jobs, contexts);
        next.active_contexts = static_cast<uint32_t>(contexts.size());
        if (!contexts.empty()) {
            size_t best = 0;
            for (size_t i = 1; i < contexts.size(); ++i) {
                if (contexts[i].combined < contexts[best].combined) best = i;
            }
            uint32_t best_mode = 0;
            for (size_t i = 0; i < contexts.size(); ++i) {
                LuauProbe& c = contexts[i];
                const uint32_t mode = fix_state_mode(c.script_context);
                fix_slot(c.default_slot);
                fix_slot(c.actor_slot);
                c.combined = c.actor_ok ? (c.default_slot.bits & c.actor_slot.bits) : c.default_slot.bits;
                if (i == best) best_mode = mode;
            }
            const LuauProbe& top = contexts[best];
            next.ctx_found = true;
            next.script_context = top.script_context;
            next.lua_ok = true;
            next.state_mode = best_mode;
            next.lua_flags[0] = top.default_slot.flags;
            next.lua_flags[1] = top.actor_ok ? top.actor_slot.flags : 0;
            next.default_vm_bits = top.default_slot.bits;
            next.roblox_vm_bits = top.actor_ok ? top.actor_slot.bits : top.default_slot.bits;
            next.ping_mask = top.actor_ok ? (top.default_slot.bits & top.actor_slot.bits) : top.default_slot.bits;
        } else {
            uintptr_t ctx = 0;
            if (from_heartbeat_job(base, ctx)) {
                next.ctx_found = true;
                next.script_context = ctx;
            }
        }
    }
    next.fixes_applied = g_fixes_applied.load(std::memory_order_relaxed);
    out = next;
    return next.ctx_found;
}

bool from_heartbeat_job(uintptr_t base, uintptr_t& ctx_out) {
    if (base == 0) return false;
    std::vector<uintptr_t> jobs;
    if (read_jobs(base, jobs)) {
        const LuauProbe probe = probe_luau(jobs);
        if (probe.ok) {
            ctx_out = probe.script_context;
            return true;
        }
    }
    if constexpr (profile::RAW_TASKSCHEDULER != 0) {
        uint64_t v0 = 0, v1 = 0;
        if (read_u64(base + profile::RAW_TASKSCHEDULER, v0) &&
            read_u64(base + profile::RAW_TASKSCHEDULER + JOB_END_DELTA, v1) &&
            scan_job_range(v0, v1, ctx_out)) {
            return true;
        }
        uint64_t scheduler = v0;
        if (scheduler != 0) {
            uint64_t begin = 0, end = 0;
            if (read_u64(static_cast<uintptr_t>(scheduler) + profile::JOB_START, begin) &&
                read_u64(static_cast<uintptr_t>(scheduler) + profile::JOB_START + JOB_END_DELTA, end) &&
                scan_job_range(begin, end, ctx_out)) {
                return true;
            }
        }
    }
    return false;
}

bool from_arbiter(uintptr_t base, uintptr_t& ctx_out) {
    uint64_t arbiter = 0;
    if (!read_u64(base + profile::RAW_TASKSCHEDULER, arbiter)) return false;
    uint64_t native = 0;
    if (!read_u64(static_cast<uintptr_t>(arbiter) + ARBITER_TO_DATAMODEL, native)) return false;
    uintptr_t instance = static_cast<uintptr_t>(native) + ARBITER_TO_DATAMODEL;
    uint64_t children_root = 0;
    if (!read_u64(instance + CHILDREN, children_root) &&
        !read_u64(static_cast<uintptr_t>(native) + CHILDREN, children_root)) {
        return false;
    }
    uint64_t first_child = 0;
    if (!read_u64(static_cast<uintptr_t>(children_root), first_child)) return false;
    uint64_t ctx = 0;
    if (!read_u64(static_cast<uintptr_t>(first_child) + SCRIPT_CONTEXT_FROM_CHILD, ctx)) return false;
    if (!plausible_script_context(static_cast<uintptr_t>(ctx))) return false;
    ctx_out = static_cast<uintptr_t>(ctx);
    return true;
}

void spawn() {
    if (!config::violation_enable()) return;
    HANDLE t = CreateThread(nullptr, 0, fixer_thread, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}

void snapshot(Snapshot& out) {
    AcquireSRWLockShared(&g_snapshot_lock);
    out = g_snapshot;
    ReleaseSRWLockShared(&g_snapshot_lock);
}

} // namespace violation
