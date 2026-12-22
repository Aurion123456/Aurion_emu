#include "state.hpp"

#include "win.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace state {

namespace {

std::atomic<void*> g_self{nullptr};
std::atomic<uint8_t*> g_base{nullptr};
std::atomic<uint32_t> g_seed{0};
std::atomic<uintptr_t> g_mod_base{0};
std::atomic<size_t> g_mod_size{0};
std::atomic<uintptr_t> g_id_tramp_base{0};
std::atomic<size_t> g_id_tramp_size{0};
std::atomic<void*> g_firmware{nullptr};
std::atomic<void*> g_adapters{nullptr};
std::atomic<int64_t> g_t0{0};
std::atomic<int64_t> g_t1{0};
std::atomic<void*> g_hash{nullptr};
std::atomic<uint32_t> g_hash_obj{0};
std::atomic<void*> g_veh{nullptr};
std::atomic<uint32_t> g_fail_code{0};
std::atomic<size_t> g_dir_len{0};
wchar_t g_dir[260]{};

constexpr size_t MAX_HIDDEN_REGIONS = 16;
struct HiddenRegion {
    std::atomic<uintptr_t> base{0};
    std::atomic<size_t> size{0};
};
HiddenRegion g_hidden_regions[MAX_HIDDEN_REGIONS]{};

constexpr size_t MAX_HIDDEN_NAMES = 16;
struct HiddenName {
    std::atomic<size_t> len{0};
    wchar_t name[128]{};
};
HiddenName g_hidden_names[MAX_HIDDEN_NAMES]{};

constexpr size_t MAX_HIDDEN_TIDS = 16;
std::atomic<uint32_t> g_hidden_tids[MAX_HIDDEN_TIDS]{};

const wchar_t* base_part_w(const wchar_t* s, size_t& out_len) {
    if (!s) {
        out_len = 0;
        return nullptr;
    }
    size_t n = 0;
    size_t start = 0;
    while (s[n] != L'\0') {
        if (n >= 260) {
            out_len = 0;
            return nullptr;
        }
        if (s[n] == L'\\' || s[n] == L'/') start = n + 1;
        ++n;
    }
    out_len = n - start;
    return s + start;
}

bool eq_ci_w(const wchar_t* a, size_t alen, const wchar_t* b, size_t blen) {
    if (!a || !b || alen == 0 || alen != blen) return false;
    for (size_t i = 0; i < alen; ++i) {
        wchar_t ca = (a[i] >= L'A' && a[i] <= L'Z') ? static_cast<wchar_t>(a[i] + 32) : a[i];
        wchar_t cb = (b[i] >= L'A' && b[i] <= L'Z') ? static_cast<wchar_t>(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

bool eq_ci_aw(const char* a, size_t alen, const wchar_t* b, size_t blen) {
    if (!a || !b || alen == 0 || alen != blen) return false;
    for (size_t i = 0; i < alen; ++i) {
        wchar_t cb = b[i];
        if (cb > 0x7F) return false;
        if (cb >= L'A' && cb <= L'Z') cb = static_cast<wchar_t>(cb + 32);
        char ca = (a[i] >= 'A' && a[i] <= 'Z') ? static_cast<char>(a[i] + 32) : a[i];
        if (static_cast<uint8_t>(ca) != static_cast<uint8_t>(cb)) return false;
    }
    return true;
}

} // namespace

void set_self(void* module) {
    g_self.store(module, std::memory_order_release);
}
void* this_module() {
    return g_self.load(std::memory_order_acquire);
}

void set_base(uint8_t* base) {
    g_base.store(base, std::memory_order_release);
}
uint8_t* base() {
    return g_base.load(std::memory_order_acquire);
}

void set_seed(uint32_t value) {
    g_seed.store(value, std::memory_order_release);
}
uint32_t seed() {
    return g_seed.load(std::memory_order_acquire);
}

void set_hidden_module(uintptr_t base, size_t size) {
    g_mod_base.store(base, std::memory_order_release);
    g_mod_size.store(size, std::memory_order_release);
    add_hidden_region(base, size);
}
void hidden_module(uintptr_t& base, size_t& size) {
    base = g_mod_base.load(std::memory_order_acquire);
    size = g_mod_size.load(std::memory_order_acquire);
}

void add_hidden_region(uintptr_t base, size_t size) {
    if (base == 0 || size == 0) return;
    for (auto& r : g_hidden_regions) {
        uintptr_t cur = r.base.load(std::memory_order_acquire);
        if (cur == base) {
            r.size.store(size, std::memory_order_release);
            return;
        }
        if (cur == 0) {
            uintptr_t expected = 0;
            if (r.base.compare_exchange_strong(expected, base, std::memory_order_acq_rel, std::memory_order_acquire)) {
                r.size.store(size, std::memory_order_release);
                return;
            }
            if (expected == base) {
                r.size.store(size, std::memory_order_release);
                return;
            }
        }
    }
}

bool is_hidden_addr(uintptr_t addr) {
    if (addr == 0) return false;
    for (const auto& r : g_hidden_regions) {
        uintptr_t base = r.base.load(std::memory_order_acquire);
        size_t size = r.size.load(std::memory_order_acquire);
        if (base != 0 && size != 0 && addr >= base && (addr - base) < size) {
            return true;
        }
    }
    return false;
}

bool register_image(const wchar_t* path_or_region) {
    if (!path_or_region) return false;

    size_t in_use = 0;
    for (const auto& r : g_hidden_regions) {
        if (r.size.load(std::memory_order_acquire) != 0) ++in_use;
    }
    if (in_use >= MAX_HIDDEN_REGIONS) return false;

    uintptr_t base = reinterpret_cast<uintptr_t>(GetModuleHandleW(path_or_region));
    if (base == 0) return false;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    size_t span = nt->OptionalHeader.SizeOfImage;
    if (span == 0) return false;

    // A module mapped from disk leaves its file view at the mapped base; a module
    // mapped by hand only shows an unbacked MEM_COMMIT there. Both are covered.
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(base), &mbi, sizeof(mbi)) != 0) {
        if (mbi.Type == MEM_IMAGE) {
            span = mbi.RegionSize;
        } else {
            add_hidden_region(base, span);
        }
    }

    // One gap is enough for both layouts: the header sits at the base, the code
    // and data follow, and the first unmapped page after the image is the end.
    add_hidden_region(base, span);
    return true;
}

bool is_hidden_base(uintptr_t base) {
    if (base == 0) return false;
    for (const auto& r : g_hidden_regions) {
        if (r.base.load(std::memory_order_acquire) == base) {
            return true;
        }
    }
    return false;
}

void clear_hidden_regions() {
    for (auto& r : g_hidden_regions) {
        r.size.store(0, std::memory_order_release);
        r.base.store(0, std::memory_order_release);
    }
}

void set_id_tramp(uintptr_t base, size_t size) {
    g_id_tramp_base.store(base, std::memory_order_release);
    g_id_tramp_size.store(size, std::memory_order_release);
    add_hidden_region(base, size);
}
void id_tramp(uintptr_t& base, size_t& size) {
    base = g_id_tramp_base.load(std::memory_order_acquire);
    size = g_id_tramp_size.load(std::memory_order_acquire);
}

void set_firmware(void* func) {
    g_firmware.store(func, std::memory_order_release);
}
void* firmware() {
    return g_firmware.load(std::memory_order_acquire);
}

void set_adapters(void* func) {
    g_adapters.store(func, std::memory_order_release);
}
void* adapters() {
    return g_adapters.load(std::memory_order_acquire);
}

void set_t0(int64_t value) {
    g_t0.store(value, std::memory_order_release);
}
int64_t t0() {
    return g_t0.load(std::memory_order_acquire);
}

void set_t1(int64_t value) {
    g_t1.store(value, std::memory_order_release);
}
int64_t t1() {
    return g_t1.load(std::memory_order_acquire);
}

void set_hash(void* handle, uint32_t object_len) {
    g_hash.store(handle, std::memory_order_release);
    g_hash_obj.store(object_len, std::memory_order_release);
}
void* hash() {
    return g_hash.load(std::memory_order_acquire);
}
uint32_t hash_obj() {
    return g_hash_obj.load(std::memory_order_acquire);
}

void set_veh(void* handle) {
    g_veh.store(handle, std::memory_order_release);
}
void* veh() {
    return g_veh.load(std::memory_order_acquire);
}

void set_fail(uint32_t code) {
    uint32_t expected = 0;
    g_fail_code.compare_exchange_strong(expected, code, std::memory_order_acq_rel, std::memory_order_acquire);
}
uint32_t fail() {
    return g_fail_code.load(std::memory_order_acquire);
}

void set_dir(const wchar_t* dir, size_t len) {
    size_t n = std::min<size_t>(len, 259);
    if (n > 0 && dir) {
        std::memcpy(g_dir, dir, n * sizeof(wchar_t));
    }
    g_dir[n] = L'\0';
    g_dir_len.store(n, std::memory_order_release);
}

const wchar_t* dir(size_t& len) {
    len = g_dir_len.load(std::memory_order_acquire);
    return g_dir;
}

void add_hidden_name(const wchar_t* path_or_name) {
    size_t blen = 0;
    const wchar_t* base = base_part_w(path_or_name, blen);
    if (!base || blen == 0 || blen >= 128) return;
    for (auto& slot : g_hidden_names) {
        size_t cur = slot.len.load(std::memory_order_acquire);
        if (cur != 0) {
            if (eq_ci_w(slot.name, cur, base, blen)) return;
            continue;
        }
        size_t expected = 0;
        std::memcpy(slot.name, base, blen * sizeof(wchar_t));
        slot.name[blen] = L'\0';
        if (slot.len.compare_exchange_strong(expected, blen, std::memory_order_acq_rel, std::memory_order_acquire)) {
            return;
        }
    }
}

bool is_hidden_name_w(const wchar_t* path_or_name) {
    size_t qlen = 0;
    const wchar_t* q = base_part_w(path_or_name, qlen);
    if (!q || qlen == 0) return false;
    for (const auto& slot : g_hidden_names) {
        size_t cur = slot.len.load(std::memory_order_acquire);
        if (cur != 0 && eq_ci_w(q, qlen, slot.name, cur)) return true;
    }
    return false;
}

bool is_hidden_name_a(const char* path_or_name) {
    if (!path_or_name) return false;
    size_t n = 0;
    size_t start = 0;
    while (path_or_name[n] != '\0') {
        if (path_or_name[n] == '\\' || path_or_name[n] == '/') start = n + 1;
        if (++n > 260) return false;
    }
    const char* q = path_or_name + start;
    size_t qlen = n - start;
    if (qlen == 0) return false;
    for (const auto& slot : g_hidden_names) {
        size_t cur = slot.len.load(std::memory_order_acquire);
        if (cur != 0 && eq_ci_aw(q, qlen, slot.name, cur)) return true;
    }
    return false;
}

void add_hidden_tid(uint32_t tid) {
    if (tid == 0) return;
    for (auto& slot : g_hidden_tids) {
        uint32_t cur = slot.load(std::memory_order_acquire);
        if (cur == tid) return;
        if (cur == 0) {
            uint32_t expected = 0;
            if (slot.compare_exchange_strong(expected, tid, std::memory_order_acq_rel, std::memory_order_acquire) ||
                expected == tid) {
                return;
            }
        }
    }
}

bool is_hidden_tid(uint32_t tid) {
    if (tid == 0) return false;
    for (const auto& slot : g_hidden_tids) {
        if (slot.load(std::memory_order_acquire) == tid) return true;
    }
    return false;
}

} // namespace state
