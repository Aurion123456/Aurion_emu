#include "hooks.hpp"
#include "config.hpp"
#include "image.hpp"
#include "profile.hpp"
#include "state.hpp"
#include "util.hpp"
#include "win.hpp"

#include <atomic>
#include <cstring>
#include <mutex>

namespace hooks {

namespace {

constexpr uint8_t ID_SIG[16] = {0x48, 0x89, 0x5C, 0x24, 0x20, 0x55, 0x56, 0x57,
                                0x41, 0x56, 0x41, 0x57, 0x48, 0x8D, 0x6C, 0x24};
constexpr size_t ID_PROLOGUE = 17;

using IdFn = size_t(WINAPI*)(void*, const Sv*, const Sv*, uint8_t);

struct HookSlot {
    uint8_t* at = nullptr;
    uint8_t old_bytes[16]{};
    uint8_t new_bytes[16]{};
};

HookSlot g_slot;
std::atomic<void*> g_id_orig{nullptr};
std::atomic<void*> g_id_tramp{nullptr};
std::atomic<bool> g_id_tramp_in_pad{false};

// Fallback trampoline pool inside this image (MEM_IMAGE, never a private
// allocation): external scanners count private executable pages, and the
// client image pad this used to fall back from is only a few hundred bytes.
#pragma section("tramp", read, write)
__declspec(allocate("tramp")) alignas(4096) uint8_t g_tramp_pool[4096];
std::mutex g_tramp_mu;
size_t g_tramp_off = 0;
bool g_tramp_rx = false;

void* alloc_pool_code(const uint8_t* code, size_t len) {
    std::lock_guard<std::mutex> lock(g_tramp_mu);
    const size_t aligned = (len + 15u) & ~size_t(15u);
    if (g_tramp_off + aligned > sizeof(g_tramp_pool)) return nullptr;
    uint8_t* slot = g_tramp_pool + g_tramp_off;
    DWORD old = 0;
    if (g_tramp_rx) {
        if (!VirtualProtect(g_tramp_pool, sizeof(g_tramp_pool), PAGE_EXECUTE_READWRITE, &old)) return nullptr;
        g_tramp_rx = false;
    }
    std::memcpy(slot, code, len);
    if (!VirtualProtect(g_tramp_pool, sizeof(g_tramp_pool), PAGE_EXECUTE_READ, &old)) return nullptr;
    g_tramp_rx = true;
    if (!util::cfg(slot)) return nullptr;
    FlushInstructionCache(GetCurrentProcess(), slot, len);
    g_tramp_off += aligned;
    return slot;
}

void jmp_a(uint8_t (&out)[16], const void* target) {
    out[0] = 0xFF;
    out[1] = 0x25;
    std::memset(&out[2], 0, 4);
    uint64_t addr = reinterpret_cast<uintptr_t>(target);
    std::memcpy(&out[6], &addr, 8);
}

bool cas128(uint8_t* at, const uint8_t expect[16], const uint8_t desire[16]) {
    if (reinterpret_cast<uintptr_t>(at) & 15) return false;
    DWORD old_prot = 0;
    if (!VirtualProtect(at, 16, PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    int64_t comparand[2]{};
    std::memcpy(comparand, expect, 16);
    int64_t desire_lo = 0;
    int64_t desire_hi = 0;
    std::memcpy(&desire_lo, desire, 8);
    std::memcpy(&desire_hi, desire + 8, 8);
    unsigned char ok =
        _InterlockedCompareExchange128(reinterpret_cast<volatile long long*>(at), desire_hi, desire_lo, comparand);
    FlushInstructionCache(GetCurrentProcess(), at, 16);
    DWORD tmp = 0;
    VirtualProtect(at, 16, old_prot, &tmp);
    return ok != 0 && std::memcmp(at, desire, 16) == 0;
}

bool hook_apply(HookSlot& slot, uint8_t* at, const uint8_t sig[16], const void* detour) {
    if (std::memcmp(at, sig, 16) != 0) return false;
    slot.at = at;
    std::memcpy(slot.old_bytes, at, 16);
    std::memcpy(slot.new_bytes, slot.old_bytes, 16);
    jmp_a(slot.new_bytes, detour);
    if (cas128(slot.at, slot.old_bytes, slot.new_bytes)) {
        return true;
    }
    slot.at = nullptr;
    return false;
}

void hook_drop(HookSlot& slot) {
    if (!slot.at) return;
    cas128(slot.at, slot.new_bytes, slot.old_bytes);
    slot.at = nullptr;
}

bool tramp_make(uint8_t* at, size_t prologue, std::atomic<void*>& out) {
    if (prologue + 14 > 48) return false;
    uint8_t code[48]{};
    std::memcpy(code, at, prologue);
    code[prologue] = 0xFF;
    code[prologue + 1] = 0x25;
    std::memset(&code[prologue + 2], 0, 4);
    uint64_t resume = reinterpret_cast<uintptr_t>(at + prologue);
    std::memcpy(&code[prologue + 6], &resume, 8);

    if (void* pad_mem = image::alloc_pad_code(code, prologue + 14)) {
        g_id_tramp_in_pad.store(true, std::memory_order_release);
        out.store(pad_mem, std::memory_order_release);
        return true;
    }

    if (void* pool_mem = alloc_pool_code(code, prologue + 14)) {
        // Image-backed like the pad path: tramp_free must not release it.
        g_id_tramp_in_pad.store(true, std::memory_order_release);
        out.store(pool_mem, std::memory_order_release);
        return true;
    }
    return false;
}

void tramp_free(std::atomic<void*>& out) {
    void* mem = out.exchange(nullptr, std::memory_order_acq_rel);
    bool in_pad = g_id_tramp_in_pad.exchange(false, std::memory_order_acq_rel);
    if (mem && !in_pad) VirtualFree(mem, 0, MEM_RELEASE);
}

bool sv_eq(const Sv* s, const char* want, size_t want_len) {
    if (!s) return false;
    return reinterpret_cast<uintptr_t>(s->ptr) > 0xFFFF && s->len == want_len &&
           std::memcmp(s->ptr, want, want_len) == 0;
}

uint8_t ascii_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32) : c;
}

bool sv_ends_with_ci(const Sv* s, const char* suffix, size_t suffix_len) {
    if (!s || reinterpret_cast<uintptr_t>(s->ptr) <= 0xFFFF || s->len < suffix_len || suffix_len == 0) return false;
    const uint8_t* tail = s->ptr + (s->len - suffix_len);
    for (size_t i = 0; i < suffix_len; ++i) {
        if (ascii_lower(tail[i]) != ascii_lower(static_cast<uint8_t>(suffix[i]))) return false;
    }
    return true;
}

size_t WINAPI id_detour(void* object, const Sv* key, const Sv* value, uint8_t flags) {
    void* orig = g_id_orig.load(std::memory_order_acquire);
    uint32_t kind = config::rand_id() ? id_kind(key) : 0;
    auto call_orig = [&](const Sv* val) -> size_t {
        if (!orig) return 0;
        return reinterpret_cast<IdFn>(orig)(object, key, val, flags);
    };
    if (!orig || kind == 0 || !value || !value->ptr || value->len == 0 || value->len > 512) {
        return call_orig(value);
    }
    uint8_t buf[512]{};
    uint32_t s =
        state::seed() ^ (kind == 1 ? 0x6C8E9CF5u : 0xA37F41D9u) ^ (static_cast<uint32_t>(value->len) * 0x9E3779B9u);
    for (size_t i = 0; i < value->len; ++i) {
        uint8_t c = value->ptr[i];
        s ^= static_cast<uint32_t>(c) + static_cast<uint32_t>(i) * 0x045D9F3Bu;
        uint32_t r = util::xors(s);
        if (c >= '0' && c <= '9')
            buf[i] = static_cast<uint8_t>('0' + (r % 10));
        else if (c >= 'a' && c <= 'f')
            buf[i] = static_cast<uint8_t>('a' + (r % 6));
        else if (c >= 'A' && c <= 'F')
            buf[i] = static_cast<uint8_t>('A' + (r % 6));
        else if (c >= 'a' && c <= 'z')
            buf[i] = static_cast<uint8_t>('a' + (r % 26));
        else if (c >= 'A' && c <= 'Z')
            buf[i] = static_cast<uint8_t>('A' + (r % 26));
        else
            buf[i] = c;
    }
    if (value->ptr[0] >= '1' && value->ptr[0] <= '9' && buf[0] == '0') {
        buf[0] = static_cast<uint8_t>('1' + (util::xors(s) % 9));
    }
    Sv spoof{buf, value->len};
    return call_orig(&spoof);
}

} // namespace

uint32_t id_kind(const Sv* key) {
    if (!key || !key->ptr || key->len == 0 || key->len > 64) return 0;
    if (sv_eq(key, "PostLoginUserID", 15) || sv_eq(key, "PreLoginUserID", 14)) return 2;
    if (sv_eq(key, "cookieBTID", 10) || sv_eq(key, "CookieBTID", 10)) return 1;
    if (sv_eq(key, "AppStorageBTID", 14)) return 1;
    if (sv_eq(key, "browserTrackerId", 16)) return 1;
    if (sv_eq(key, "protocolStringBTID", 18)) return 1;

    // Cover the client's other tracker/user id spellings without listing every
    // key: any *BTID / *TrackerId is a tracker id, any *UserId is a user id.
    if (sv_ends_with_ci(key, "BTID", 4)) return 1;
    if (sv_ends_with_ci(key, "TrackerId", 9)) return 1;
    if (sv_ends_with_ci(key, "UserId", 6)) return 2;
    return 0;
}

bool hook_in(uint8_t* base) {
    if (!base || !config::rand_id()) return true;
    uint8_t* at = base + profile::IDENTITY_RVA;
    if (std::memcmp(at, ID_SIG, 16) != 0) return false;
    if (!tramp_make(at, ID_PROLOGUE, g_id_tramp)) {
        g_id_orig.store(nullptr, std::memory_order_release);
        return false;
    }
    void* tramp_ptr = g_id_tramp.load(std::memory_order_acquire);
    g_id_orig.store(tramp_ptr, std::memory_order_release);
    if (!hook_apply(g_slot, at, ID_SIG, reinterpret_cast<const void*>(&id_detour))) {
        tramp_free(g_id_tramp);
        g_id_orig.store(nullptr, std::memory_order_release);
        return false;
    }
    state::set_id_tramp(reinterpret_cast<uintptr_t>(tramp_ptr),
                        g_id_tramp_in_pad.load(std::memory_order_acquire) ? 0x30 : 0x1000);
    return true;
}

void hook_out() {
    hook_drop(g_slot);
    tramp_free(g_id_tramp);
    g_id_orig.store(nullptr, std::memory_order_release);
    state::set_id_tramp(0, 0);
}

std::vector<uint8_t> spoof_value(uint32_t kind, uint32_t seed_val, const uint8_t* src, size_t len) {
    std::vector<uint8_t> buf(len);
    uint32_t s = seed_val ^ (kind == 1 ? 0x6C8E9CF5u : 0xA37F41D9u) ^ (static_cast<uint32_t>(len) * 0x9E3779B9u);
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = src[i];
        s ^= static_cast<uint32_t>(c) + static_cast<uint32_t>(i) * 0x045D9F3Bu;
        uint32_t r = util::xors(s);
        if (c >= '0' && c <= '9')
            buf[i] = static_cast<uint8_t>('0' + (r % 10));
        else if (c >= 'a' && c <= 'f')
            buf[i] = static_cast<uint8_t>('a' + (r % 6));
        else if (c >= 'A' && c <= 'F')
            buf[i] = static_cast<uint8_t>('A' + (r % 6));
        else if (c >= 'a' && c <= 'z')
            buf[i] = static_cast<uint8_t>('a' + (r % 26));
        else if (c >= 'A' && c <= 'Z')
            buf[i] = static_cast<uint8_t>('A' + (r % 26));
        else
            buf[i] = c;
    }
    if (len > 0 && src[0] >= '1' && src[0] <= '9' && buf[0] == '0') {
        buf[0] = static_cast<uint8_t>('1' + (util::xors(s) % 9));
    }
    return buf;
}

bool cas128_test(uint8_t* at, const uint8_t expect[16], const uint8_t desire[16]) {
    return cas128(at, expect, desire);
}

} // namespace hooks
