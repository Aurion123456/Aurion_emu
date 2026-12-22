#include "util.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace util {

namespace {

constexpr size_t CHUNK = 0x100000;

size_t bounded(uint8_t* at, size_t remaining) {
    MEMORY_BASIC_INFORMATION mbi{};
    SIZE_T got = VirtualQuery(at, &mbi, sizeof(mbi));
    if (got != sizeof(mbi) || mbi.State != MEM_COMMIT || mbi.RegionSize == 0) {
        return std::min(CHUNK, remaining);
    }
    uintptr_t start = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
    uintptr_t end = start + mbi.RegionSize;
    uintptr_t here = reinterpret_cast<uintptr_t>(at);
    if (here < start || here >= end) {
        return std::min(CHUNK, remaining);
    }
    return std::min({end - here, CHUNK, remaining});
}

} // namespace

bool wr(uint8_t* dst, const uint8_t* src, size_t len, DWORD prot) {
    if (!dst || !src || len == 0) return false;
    size_t done = 0;
    while (done < len) {
        uint8_t* at = dst + done;
        size_t part = bounded(at, len - done);
        DWORD old = 0;
        if (!VirtualProtect(at, part, PAGE_EXECUTE_READWRITE, &old)) {
            return false;
        }
        std::memcpy(at, src + done, part);
        if (!FlushInstructionCache(GetCurrentProcess(), at, part)) {
            DWORD tmp = 0;
            VirtualProtect(at, part, old, &tmp);
            return false;
        }
        DWORD tmp = 0;
        if (!VirtualProtect(at, part, prot, &tmp)) {
            DWORD restore = 0;
            VirtualProtect(at, part, old, &restore);
            return false;
        }
        done += part;
    }
    return true;
}

bool wr_zero(uint8_t* dst, size_t len, DWORD prot) {
    if (len == 0) return true;
    if (!dst) return false;
    size_t done = 0;
    while (done < len) {
        uint8_t* at = dst + done;
        size_t part = bounded(at, len - done);
        DWORD old = 0;
        if (!VirtualProtect(at, part, PAGE_EXECUTE_READWRITE, &old)) {
            return false;
        }
        std::memset(at, 0, part);
        if (!FlushInstructionCache(GetCurrentProcess(), at, part)) {
            DWORD tmp = 0;
            VirtualProtect(at, part, old, &tmp);
            return false;
        }
        DWORD tmp = 0;
        if (!VirtualProtect(at, part, prot, &tmp)) {
            DWORD restore = 0;
            VirtualProtect(at, part, old, &restore);
            return false;
        }
        done += part;
    }
    return true;
}

bool poke(void* slot, const uint8_t* bytes, size_t len) {
    if (!slot || !bytes || len == 0) return false;
    DWORD old = 0;
    if (!VirtualProtect(slot, len, PAGE_READWRITE, &old)) {
        return false;
    }
    std::memcpy(slot, bytes, len);
    DWORD tmp = 0;
    return VirtualProtect(slot, len, old, &tmp) != 0;
}

std::array<uint8_t, 12> jmp_abs(const void* target) {
    std::array<uint8_t, 12> out{};
    out[0] = 0x48;
    out[1] = 0xB8;
    uint64_t addr = reinterpret_cast<uintptr_t>(target);
    std::memcpy(&out[2], &addr, 8);
    out[10] = 0xFF;
    out[11] = 0xE0;
    return out;
}

bool jmp_rel(uint8_t* site, const void* target, DWORD prot) {
    int64_t rel = static_cast<int64_t>(reinterpret_cast<uintptr_t>(target)) -
                  (static_cast<int64_t>(reinterpret_cast<uintptr_t>(site)) + 5);
    if (rel < INT32_MIN || rel > INT32_MAX) {
        return false;
    }
    uint8_t bytes[12];
    std::memset(bytes, 0x90, sizeof(bytes));
    bytes[0] = 0xE9;
    int32_t disp = static_cast<int32_t>(rel);
    std::memcpy(&bytes[1], &disp, 4);
    return wr(site, bytes, sizeof(bytes), prot);
}

bool cfg(void* ptr) {
    using SetTargetsFn = BOOL(WINAPI*)(HANDLE, PVOID, SIZE_T, ULONG, PCFG_CALL_TARGET_INFO);
    static std::atomic<void*> s_set_targets{nullptr};

    if (!ptr) return false;

    void* fn = s_set_targets.load(std::memory_order_acquire);
    if (!fn) {
        HMODULE kb = GetModuleHandleA("kernelbase.dll");
        if (kb) {
            fn = reinterpret_cast<void*>(GetProcAddress(kb, "SetProcessValidCallTargets"));
            if (fn) {
                s_set_targets.store(fn, std::memory_order_release);
            }
        }
    }

    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    uintptr_t mask = static_cast<uintptr_t>(info.dwPageSize) - 1;
    uintptr_t u = reinterpret_cast<uintptr_t>(ptr);
    uintptr_t page = u & ~mask;
    uintptr_t slot = u & ~static_cast<uintptr_t>(0x0F);

    CFG_CALL_TARGET_INFO target{};
    target.Offset = slot - page;
    target.Flags = CFG_CALL_TARGET_VALID;

    BOOL ok = FALSE;
    if (fn) {
        ok = reinterpret_cast<SetTargetsFn>(fn)(GetCurrentProcess(), reinterpret_cast<PVOID>(page), mask + 1, 1,
                                                &target);
    }

    PROCESS_MITIGATION_CONTROL_FLOW_GUARD_POLICY policy{};
    BOOL query =
        GetProcessMitigationPolicy(GetCurrentProcess(), ProcessControlFlowGuardPolicy, &policy, sizeof(policy));
    return !fn || !query || (policy.EnableControlFlowGuard == 0) || (ok != FALSE);
}

std::vector<wchar_t> path(const wchar_t* dir, size_t dir_len, const wchar_t* name, size_t name_len) {
    std::vector<wchar_t> out;
    if (!name || name_len == 0) return out;
    size_t n_end = 0;
    while (n_end < name_len && name[n_end] != L'\0')
        ++n_end;
    if (n_end == 0) return out;

    size_t d_end = 0;
    if (dir && dir_len > 0) {
        while (d_end < dir_len && dir[d_end] != L'\0')
            ++d_end;
    }

    out.reserve(d_end + 1 + n_end + 1);
    if (d_end > 0) {
        out.insert(out.end(), dir, dir + d_end);
        if (dir[d_end - 1] != L'\\') {
            out.push_back(L'\\');
        }
    }
    out.insert(out.end(), name, name + n_end);
    out.push_back(L'\0');
    return out;
}

} // namespace util
