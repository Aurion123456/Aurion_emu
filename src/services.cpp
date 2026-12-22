#include "services.hpp"
#include "detlog.hpp"
#include "profile.hpp"
#include "state.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>

namespace services {

namespace {

std::atomic<uint32_t> g_cov_mask{0};
std::atomic<uint32_t> g_cov_hits{0};
std::atomic<uint64_t> g_first_us[profile::RULE_COUNT]{};
std::atomic<uint32_t> g_reported{0};

std::atomic<uint32_t> g_probe_mask{0};
std::atomic<uint64_t> g_probe_lo{0};
std::atomic<uint64_t> g_probe_hi{0};
std::atomic<uint32_t> g_probe_ok{0};

constexpr uint8_t FAULT_PROLOG[7] = {0xEB, 0x05, 0xB8, 0x01, 0x00, 0x00, 0x00};

constexpr char BANNER[] = "Copyright (c) Roblox Corporation. Hyperion anti-tamper technology and "
                          "the Roblox client are protected under 17 U.S.C. Section 1201. "
                          "Development, distribution, or use of circumvention tools constitutes "
                          "willful infringement, including violation of terms of use (User Terms, "
                          "Section 6.a; see also 17 U.S.C. Section 106).";
static_assert(sizeof(BANNER) - 1 == BANNER_LEN);

struct ProbeFrame {
    uint64_t rcx;
    uint64_t rdx;
    uint64_t r8;
    uint64_t r9;
    uint64_t rsp;
    uint64_t target;
};

extern "C" {
void emu_probe_dispatch(const ProbeFrame* frame);
void emu_probe_trampoline();
}

uint64_t read_u64(uint64_t at) {
    uint64_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>(at), 8);
    return v;
}

uint32_t read_u32(uint64_t at) {
    uint32_t v = 0;
    std::memcpy(&v, reinterpret_cast<const void*>(at), 4);
    return v;
}

void write_u64(uint64_t at, uint64_t v) {
    std::memcpy(reinterpret_cast<void*>(at), &v, 8);
}

void write_u32(uint64_t at, uint32_t v) {
    std::memcpy(reinterpret_cast<void*>(at), &v, 4);
}

__declspec(noinline) size_t WINAPI cb_a() {
    return 0;
}
__declspec(noinline) size_t WINAPI cb_b() {
    return 0;
}

bool handle_challenge(CONTEXT* cx) {
    if (!cx || cx->R9 == 0) return false;
    uint32_t cap = read_u32(cx->Rsp + 0x28);
    uint64_t len_slot = read_u64(cx->Rsp + 0x30);
    if (len_slot == 0 || cap < CHALLENGE_CAP) return false;

    uint64_t rnd = 0;
    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&rnd), 8, BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        return false;
    }
    uint64_t nonce = (rnd != 0) ? rnd : 1;
    uint64_t tag = 0x00000C3823000000ULL | (GetTickCount64() & 0x00FFFFFFULL);
    uint32_t key = static_cast<uint32_t>(nonce);
    uint8_t kb[4]{};
    std::memcpy(kb, &key, 4);

    uint8_t buf[CHALLENGE_CAP]{};
    write_u64(reinterpret_cast<uintptr_t>(buf) + 0x20, nonce);
    write_u64(reinterpret_cast<uintptr_t>(buf) + 0x28, nonce ^ tag);
    write_u32(reinterpret_cast<uintptr_t>(buf) + 0x30, key ^ 1);
    write_u32(reinterpret_cast<uintptr_t>(buf) + 0x34, key);
    for (size_t block = 0; block < 4; ++block) {
        for (size_t i = 0; i < 0x20; ++i) {
            buf[0x40 + block * 0x20 + i] = profile::CHALLENGE[block * 0x20 + i] ^ kb[block];
        }
    }
    uint8_t digest[32]{};
    if (!hash(buf + 0x20, 0xA0, digest)) return false;
    std::memcpy(buf, digest, 32);
    std::memcpy(reinterpret_cast<void*>(cx->R9), buf, sizeof(buf));
    write_u32(len_slot, CHALLENGE_CAP);
    return true;
}

void handle_timing(CONTEXT* cx) {
    if (!cx || cx->Rcx == 0) return;
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    LARGE_INTEGER now{};
    QueryPerformanceCounter(&now);

    uint64_t last = static_cast<uint64_t>(now.QuadPart);
    uint64_t first = static_cast<uint64_t>(state::t0());
    uint64_t mid = static_cast<uint64_t>(state::t1());
    if (first == 0 || first > last) first = last;
    if (mid == 0 || mid < first || mid > last) mid = first + (last - first) * 3 / 4;

    uint64_t ds[8]{};
    ds[0] = (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | ft.dwLowDateTime;
    ds[1] = first;
    ds[2] = first;
    ds[3] = mid;
    ds[4] = mid;
    ds[5] = last;
    uint64_t span = last - first;
    ds[6] = std::max<uint64_t>((mid - first) / 10, 1);
    ds[7] = std::max<uint64_t>(span * 45 / 100, 1);
    std::memcpy(reinterpret_cast<void*>(cx->Rcx), ds, sizeof(ds));
}

bool handle_callbacks(CONTEXT* cx) {
    if (!cx || cx->Rcx == 0 || cx->Rdx < 0x18) return false;
    write_u32(cx->Rcx, 2);
    write_u64(cx->Rcx + 0x08, reinterpret_cast<uintptr_t>(&cb_a));
    write_u64(cx->Rcx + 0x10, reinterpret_cast<uintptr_t>(&cb_b));
    return true;
}

bool handle_banner(CONTEXT* cx) {
    if (!cx || cx->Rcx == 0) return false;
    std::memcpy(reinterpret_cast<void*>(cx->Rcx + 0x20), BANNER, BANNER_LEN);
    return true;
}

bool handle_records(CONTEXT* cx) {
    if (!cx || cx->Rdx == 0 || cx->R8 != 0x120) return false;
    uint64_t len_slot = read_u64(cx->Rsp + 0x30);
    if (len_slot == 0) return false;
    write_u32(len_slot, 0);
    return true;
}

bool dispatch_svc(CONTEXT* cx, profile::Service s) {
    switch (s) {
    case profile::Service::Timing1:
        handle_timing(cx);
        return true;
    case profile::Service::Notice1:
        return handle_banner(cx);
    case profile::Service::Challenge1:
        return handle_challenge(cx);
    case profile::Service::Callbacks1:
    case profile::Service::Callbacks2:
    case profile::Service::Callbacks3:
    case profile::Service::Callbacks4:
    case profile::Service::Callbacks5:
    case profile::Service::Callbacks6:
        return handle_callbacks(cx);
    case profile::Service::Records1:
    case profile::Service::Records2:
        return handle_records(cx);
    default:
        return true;
    }
}

bool needs_report(profile::Service s, detlog::DetKind& out) {
    if (s == profile::Service::Challenge1) {
        out = detlog::DetKind::ChallengeFail;
        return true;
    }
    switch (s) {
    case profile::Service::Callbacks1:
    case profile::Service::Callbacks2:
    case profile::Service::Callbacks3:
    case profile::Service::Callbacks4:
    case profile::Service::Callbacks5:
    case profile::Service::Callbacks6:
        out = detlog::DetKind::CallbackMiss;
        return true;
    default:
        return false;
    }
}

LONG CALLBACK veh_filter(EXCEPTION_POINTERS* pointers) {
    if (!pointers || !pointers->ExceptionRecord || !pointers->ContextRecord) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    const EXCEPTION_RECORD* rec = pointers->ExceptionRecord;
    CONTEXT* cx = pointers->ContextRecord;
    if ((rec->ExceptionCode == EXCEPTION_ILLEGAL_INSTRUCTION || rec->ExceptionCode == EXCEPTION_PRIV_INSTRUCTION) &&
        cx->Rip != 0) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(cx->Rip), &mbi, sizeof(mbi)) == sizeof(mbi) &&
            mbi.State == MEM_COMMIT && mbi.Protect != PAGE_NOACCESS) {
            const auto* ip = reinterpret_cast<const uint8_t*>(cx->Rip);
            if (ip[0] == 0x0F && ip[1] == 0x01 && (ip[2] == 0xC1 || ip[2] == 0xD9)) {
                cx->Rax = 0;
                cx->Rip += 3;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (rec->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) {
        if (detlog::enabled() && rec->ExceptionCode != 0x406D1388u && rec->ExceptionCode != 0x40010006u) {
            uint64_t base = reinterpret_cast<uintptr_t>(state::base());
            uint64_t rva = (cx->Rip >= base) ? (cx->Rip - base) : cx->Rip;
            detlog::trace_fmt("veh exc=0x%08lx rip=0x%llx rva=0x%llx",
                              rec->ExceptionCode,
                              static_cast<unsigned long long>(cx->Rip),
                              static_cast<unsigned long long>(rva));
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    uint64_t fault = reinterpret_cast<uintptr_t>(rec->ExceptionAddress);
    if (detlog::enabled()) {
        uint64_t base = reinterpret_cast<uintptr_t>(state::base());
        uint64_t rva = (cx->Rip >= base) ? (cx->Rip - base) : cx->Rip;
        uint64_t info1 = (rec->NumberParameters >= 2) ? rec->ExceptionInformation[1] : 0;
        detlog::trace_fmt("veh av rip=0x%llx rva=0x%llx target=0x%llx",
                          static_cast<unsigned long long>(cx->Rip),
                          static_cast<unsigned long long>(rva),
                          static_cast<unsigned long long>(info1));
    }
    if (static_cast<int64_t>(fault) < -0x1000) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    uint64_t ret = read_u64(cx->Rsp);
    uint64_t base = reinterpret_cast<uintptr_t>(state::base());
    uint64_t lo = base + profile::TEXT_RVA;
    uint64_t hi = base + profile::TEXT_MAP;
    if (ret < lo || ret + sizeof(FAULT_PROLOG) > hi) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (std::memcmp(reinterpret_cast<const void*>(ret), FAULT_PROLOG, sizeof(FAULT_PROLOG)) != 0) {
        return EXCEPTION_CONTINUE_SEARCH;
    }

    uint64_t ret_rva = ret - base;
    uint64_t plo = g_probe_lo.load(std::memory_order_acquire);
    uint64_t phi = g_probe_hi.load(std::memory_order_acquire);
    bool probing = (plo != 0 && cx->Rsp >= plo && cx->Rsp < phi);

    for (size_t i = 0; i < profile::RULE_COUNT; ++i) {
        const auto& rule = profile::RULES[i];
        uint64_t fkey = static_cast<uint64_t>(static_cast<int64_t>(rule.fault));
        if (fault != fkey || ret_rva != rule.ret_rva) continue;
        if (rule.rcx_required && cx->Rcx != rule.rcx_match) continue;

        if (probing) {
            g_probe_mask.fetch_or(1u << i, std::memory_order_acq_rel);
        } else {
            g_cov_mask.fetch_or(1u << i, std::memory_order_acq_rel);
            g_cov_hits.fetch_add(1, std::memory_order_acq_rel);
            uint64_t zero = 0;
            uint64_t us = std::max<uint64_t>(detlog::boot_us(), 1);
            g_first_us[i].compare_exchange_strong(zero, us, std::memory_order_acq_rel, std::memory_order_relaxed);
        }

        bool ok = dispatch_svc(cx, rule.service);
        if (probing) {
            g_probe_ok.store(ok ? 1u : 0u, std::memory_order_release);
        }
        detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::ServiceStub, detlog::DetVerdict::Observed,
                    static_cast<uintptr_t>(base + ret_rva), fkey, rule.ret_rva, cx->Rcx, ok ? 1 : 0);
        if (!ok) {
            detlog::DetKind k{};
            if (needs_report(rule.service, k)) {
                detlog::det(detlog::DetSource::Emulator, k, detlog::DetVerdict::Suspicious,
                            static_cast<uintptr_t>(base + ret_rva), fkey, rule.ret_rva, 0, 0);
            }
        }
        cx->Rax = ok ? rule.ok_rax : 1;
        cx->Rip = read_u64(cx->Rsp);
        cx->Rsp += 8;
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    int64_t sfault = static_cast<int64_t>(fault);
    if (sfault >= -64 && sfault <= -1) {
        detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::ServiceUnknown, detlog::DetVerdict::Suspicious,
                    static_cast<uintptr_t>(base + ret_rva), fault, ret_rva, 0, 0);
        cx->Rax = 0;
        cx->Rip = read_u64(cx->Rsp);
        cx->Rsp += 8;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

enum class Expect {
    Ack,
    Callbacks,
    Banner,
    Challenge,
    Timing,
    Records
};

bool probe_verified(Expect exp, const uint8_t* args, const uint32_t* len_slot) {
    switch (exp) {
    case Expect::Ack:
        return true;
    case Expect::Callbacks:
        return read_u32(reinterpret_cast<uintptr_t>(args)) == 2 && read_u64(reinterpret_cast<uintptr_t>(args) + 8) != 0;
    case Expect::Banner:
        return std::memcmp(args + 0x20, "Copyright", 9) == 0;
    case Expect::Challenge:
        if (*len_slot != CHALLENGE_CAP) return false;
        for (size_t i = 0; i < 32; ++i) {
            if (args[i] != 0) return true;
        }
        return false;
    case Expect::Timing: {
        const auto* ds = reinterpret_cast<const uint64_t*>(args);
        return ds[0] != 0 && ds[1] == ds[2] && ds[3] == ds[4] && ds[1] <= ds[3] && ds[3] <= ds[5];
    }
    case Expect::Records:
        return *len_slot == 0;
    }
    return false;
}

} // namespace

bool hash(const uint8_t* input, size_t len, uint8_t out[32]) {
    void* alg = state::hash();
    uint32_t obj_len = state::hash_obj();
    if (!alg || obj_len == 0 || obj_len > 1024) return false;

    uint8_t object[1024]{};
    BCRYPT_HASH_HANDLE handle = nullptr;
    NTSTATUS st = BCryptCreateHash(alg, &handle, object, obj_len, nullptr, 0, 0);
    if (st >= 0) st = BCryptHashData(handle, const_cast<PUCHAR>(input), static_cast<ULONG>(len), 0);
    if (st >= 0) st = BCryptFinishHash(handle, out, 32, 0);
    if (handle) BCryptDestroyHash(handle);
    return st >= 0;
}

bool install() {
    if constexpr (profile::RULE_COUNT > 32) return false;
    if (state::veh()) return true;
    void* handle = AddVectoredExceptionHandler(1, veh_filter);
    if (!handle) return false;
    state::set_veh(handle);
    return true;
}

void remove() {
    void* handle = state::veh();
    if (handle) {
        RemoveVectoredExceptionHandler(handle);
        state::set_veh(nullptr);
    }
}

void coverage(uint32_t& mask, uint32_t& hits) {
    mask = g_cov_mask.load(std::memory_order_acquire);
    hits = g_cov_hits.load(std::memory_order_acquire);
}

void coverage_log(const char* tag) {
    if (!detlog::enabled()) return;
    uint32_t mask = 0, hits = 0;
    coverage(mask, hits);
    uint32_t probe = g_probe_mask.load(std::memory_order_acquire);
    int seen = __popcnt(mask);
    int probed = __popcnt(probe);
    detlog::trace_fmt("%s: svc client=%d/%zu hits=%u mask=0x%08x", tag, seen, profile::RULE_COUNT, hits, mask);
    detlog::trace_fmt("%s: svc self=%d/%zu mask=0x%08x", tag, probed, profile::RULE_COUNT, probe);
    uint32_t prev = g_reported.exchange(mask, std::memory_order_acq_rel);
    uint32_t fresh = mask & ~prev;
    for (size_t i = 0; i < profile::RULE_COUNT; ++i) {
        if (fresh & (1u << i)) {
            detlog::trace_fmt("%s: svc new %zu %s at=%llums", tag, i, profile::service_name(profile::RULES[i].service),
                              static_cast<unsigned long long>(g_first_us[i].load(std::memory_order_acquire) / 1000));
        }
    }
    if (std::strcmp(tag, "boot") == 0) {
        for (size_t i = 0; i < profile::RULE_COUNT; ++i) {
            if ((mask & (1u << i)) == 0) {
                detlog::trace_fmt("%s: svc idle %zu %s fault=%d ret=0x%08X", tag, i,
                                  profile::service_name(profile::RULES[i].service), profile::RULES[i].fault,
                                  profile::RULES[i].ret_rva);
            }
        }
    }
}

void self_test(uint32_t& probe_mask, uint32_t& fails) {
    constexpr size_t PROBE_FRAME = 0x200;
    constexpr size_t PROBE_ARGS = 0x1000;
    constexpr size_t PROBE_LEN = 0x1800;
    constexpr size_t PROBE_SIZE = 0x2000;

    uint64_t base = reinterpret_cast<uintptr_t>(state::base());
    if (base == 0) {
        probe_mask = 0;
        fails = 0;
        return;
    }
    auto* region = static_cast<uint8_t*>(VirtualAlloc(nullptr, PROBE_SIZE, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!region) {
        probe_mask = 0;
        fails = 0;
        return;
    }

    uint8_t* frame = region;
    uint8_t* args = region + PROBE_ARGS;
    auto* len_slot = reinterpret_cast<uint32_t*>(region + PROBE_LEN);
    fails = 0;

    for (size_t i = 0; i < profile::RULE_COUNT; ++i) {
        const auto& rule = profile::RULES[i];
        uint64_t ret = base + rule.ret_rva;
        const auto* tail = reinterpret_cast<const uint8_t*>(ret + 7);
        if (tail[0] != 0x48 || tail[1] != 0x83 || tail[2] != 0xC4 || tail[4] != 0xC3) {
            ++fails;
            continue;
        }
        size_t epilogue = tail[3];
        std::memset(frame, 0, PROBE_FRAME);
        std::memset(args, 0, 0x400);
        *len_slot = 0xFFFFFFFFu;
        write_u64(reinterpret_cast<uintptr_t>(frame), ret);
        write_u64(reinterpret_cast<uintptr_t>(frame + 8 + epilogue),
                  reinterpret_cast<uintptr_t>(&emu_probe_trampoline));

        ProbeFrame cx{};
        cx.rcx = rule.rcx_match;
        cx.rsp = reinterpret_cast<uintptr_t>(frame);
        cx.target = static_cast<uint64_t>(static_cast<int64_t>(rule.fault));
        Expect exp = Expect::Ack;

        switch (rule.service) {
        case profile::Service::Callbacks1:
        case profile::Service::Callbacks2:
        case profile::Service::Callbacks3:
        case profile::Service::Callbacks4:
        case profile::Service::Callbacks5:
        case profile::Service::Callbacks6:
            cx.rcx = reinterpret_cast<uintptr_t>(args);
            cx.rdx = 0x18;
            exp = Expect::Callbacks;
            break;
        case profile::Service::Notice1:
            cx.rcx = reinterpret_cast<uintptr_t>(args);
            exp = Expect::Banner;
            break;
        case profile::Service::Challenge1:
            cx.r9 = reinterpret_cast<uintptr_t>(args);
            write_u32(reinterpret_cast<uintptr_t>(frame + 0x28), CHALLENGE_CAP);
            write_u64(reinterpret_cast<uintptr_t>(frame + 0x30), reinterpret_cast<uintptr_t>(len_slot));
            exp = Expect::Challenge;
            break;
        case profile::Service::Timing1:
            cx.rcx = reinterpret_cast<uintptr_t>(args);
            exp = Expect::Timing;
            break;
        case profile::Service::Records1:
        case profile::Service::Records2:
            cx.rdx = 0x40;
            cx.r8 = 0x120;
            write_u64(reinterpret_cast<uintptr_t>(frame + 0x30), reinterpret_cast<uintptr_t>(len_slot));
            exp = Expect::Records;
            break;
        default:
            break;
        }

        g_probe_lo.store(reinterpret_cast<uintptr_t>(frame), std::memory_order_release);
        g_probe_hi.store(reinterpret_cast<uintptr_t>(frame) + PROBE_FRAME, std::memory_order_release);
        g_probe_ok.store(UINT32_MAX, std::memory_order_release);
        emu_probe_dispatch(&cx);
        g_probe_lo.store(0, std::memory_order_release);
        g_probe_hi.store(0, std::memory_order_release);

        bool handled = (g_probe_ok.load(std::memory_order_acquire) == 1);
        if (!handled || !probe_verified(exp, args, len_slot)) {
            ++fails;
        }
    }

    VirtualFree(region, 0, MEM_RELEASE);
    probe_mask = g_probe_mask.load(std::memory_order_acquire);
}

LONG run_veh_test(uint64_t fault, uint64_t ret_rva, uint8_t* ret_site, uint64_t* stack, CONTEXT* cx) {
    std::memcpy(ret_site, FAULT_PROLOG, sizeof(FAULT_PROLOG));
    *stack = reinterpret_cast<uintptr_t>(ret_site);
    cx->Rsp = reinterpret_cast<uintptr_t>(stack);
    EXCEPTION_RECORD rec{};
    rec.ExceptionCode = EXCEPTION_ACCESS_VIOLATION;
    rec.ExceptionAddress = reinterpret_cast<PVOID>(fault);
    EXCEPTION_POINTERS ep{&rec, cx};
    state::set_base(ret_site - ret_rva);
    return veh_filter(&ep);
}

} // namespace services
