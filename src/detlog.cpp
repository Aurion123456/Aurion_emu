#include "detlog.hpp"
#include "config.hpp"
#include "hwid.hpp"
#include "profile.hpp"
#include "services.hpp"
#include "state.hpp"
#include "violation.hpp"
#include "win.hpp"

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>

namespace detlog {

namespace {

constexpr uint64_t K_DECAY_MS = 30000;
constexpr uint64_t K_REPEAT_MS = 1000;
constexpr size_t K_SEEN_SLOTS = 128;
constexpr uint64_t K_RATE_MS = 100;
constexpr size_t K_RATE_SLOTS = 64;
constexpr uint32_t K_RATE_MASK = 1u << static_cast<uint32_t>(DetKind::TimingProbe);
constexpr uint64_t K_LOG_LIMIT = 64ULL * 1024 * 1024;
constexpr size_t K_LOG_FILES = 4;
constexpr uint64_t K_BOOT_LIMIT = 4ULL * 1024 * 1024;

std::atomic<bool> g_active{false};
std::atomic<int64_t> g_freq{0};

struct SeenSlot {
    uint64_t caller = 0;
    uint64_t key = 0;
    uint64_t ms = 0;
    uint16_t kind = 0;
    uint8_t source = 0;
};

struct RateSlot {
    uint64_t key = UINT64_MAX;
    uint64_t last = 0;
};

struct Globals {
    DetHeader* hdr = nullptr;
    DetEvent* ring = nullptr;
    HANDLE map = nullptr;
    HANDLE log = INVALID_HANDLE_VALUE;
    CRITICAL_SECTION cs{};
    bool cs_ok = false;
    uint32_t heat = 0;
    uint64_t last_ms = 0;
    uint64_t base = 0;
    SeenSlot seen[K_SEEN_SLOTS]{};
    RateSlot rate[K_RATE_SLOTS]{};
    uint32_t rate_drop = 0;
    wchar_t dir[MAX_PATH]{};
    size_t dir_len = 0;
    uint64_t log_bytes = 0;
    uint32_t write_fail = 0;
    uint32_t last_error = 0;
};

Globals g_sink;

bool env_observe() {
    return config::observe_requested();
}

bool observe_armed() {
    // The observer event is only probed outside stealth: a stealthy launch
    // never touches the named object namespace.
    if (config::stealth()) return false;
    HANDLE h = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\RobloxObserve");
    if (!h) return false;
    CloseHandle(h);
    return true;
}

bool observe() {
    return env_observe() || observe_armed();
}

int64_t qpc_now() {
    LARGE_INTEGER li{};
    QueryPerformanceCounter(&li);
    return li.QuadPart;
}

int64_t qpc_freq() {
    int64_t f = g_freq.load(std::memory_order_acquire);
    if (f == 0) {
        LARGE_INTEGER li{};
        QueryPerformanceFrequency(&li);
        f = li.QuadPart > 0 ? li.QuadPart : 10000000LL;
        g_freq.store(f, std::memory_order_release);
    }
    return f;
}

bool rate_gate(Globals& g, DetKind kind, uint32_t tid, uint64_t ms) {
    if ((K_RATE_MASK & (1u << static_cast<uint32_t>(kind))) == 0) return true;
    uint64_t key = (static_cast<uint64_t>(tid) << 16) | static_cast<uint64_t>(kind);
    size_t index = static_cast<size_t>((key * 0x9E3779B97F4A7C15ULL) >> 58);
    RateSlot& slot = g.rate[index];
    if (slot.key != key) {
        slot.key = key;
        slot.last = ms;
        return true;
    }
    if (ms >= slot.last && (ms - slot.last) < K_RATE_MS) {
        ++g.rate_drop;
        return false;
    }
    slot.last = ms;
    return true;
}

uint32_t weight(DetKind kind, DetVerdict verdict) {
    uint32_t base = 1;
    if (verdict == DetVerdict::Suspicious)
        base = 4;
    else if (verdict == DetVerdict::Confirmed)
        base = 20;

    switch (kind) {
    case DetKind::HandleQuery:
    case DetKind::ModuleEnum:
    case DetKind::ProcOpen:
    case DetKind::ThreadEnum:
        return base * 3;
    case DetKind::DebugCheck:
        return base * 4;
    case DetKind::ServiceUnknown:
    case DetKind::CallbackMiss:
    case DetKind::TimingImplausible:
        return base * 6;
    case DetKind::PatchFailed:
    case DetKind::PatchReverted:
    case DetKind::SelfSeen:
    case DetKind::ChallengeFail:
        return base * 10;
    default:
        return base;
    }
}

uint64_t seen_key(DetKind kind, uint64_t caller, uint64_t a0) {
    if (kind == DetKind::Resolve) {
        return caller ^ (a0 * 0x9E3779B97F4A7C15ULL);
    }
    return caller;
}

size_t seen_index(DetSource source, DetKind kind, uint64_t key) {
    uint64_t h = key ^ (static_cast<uint64_t>(kind) << 48) ^ (static_cast<uint64_t>(source) << 56);
    h ^= h >> 33;
    h *= 0xFF51AFD7ED558CCDULL;
    h ^= h >> 33;
    return static_cast<size_t>(h % K_SEEN_SLOTS);
}

bool is_repeat(Globals& g, DetSource source, DetKind kind, DetVerdict verdict, uint64_t caller, uint64_t a0,
               uint64_t ms) {
    if (verdict != DetVerdict::Observed) return false;
    uint64_t key = seen_key(kind, caller, a0);
    size_t idx = seen_index(source, kind, key);
    SeenSlot& slot = g.seen[idx];
    if (slot.key == key && slot.kind == static_cast<uint16_t>(kind) && slot.source == static_cast<uint8_t>(source) &&
        (ms - slot.ms) < K_REPEAT_MS) {
        return true;
    }
    slot.caller = caller;
    slot.key = key;
    slot.ms = ms;
    slot.kind = static_cast<uint16_t>(kind);
    slot.source = static_cast<uint8_t>(source);
    return false;
}

HANDLE create_append(const wchar_t* path) {
    return CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, nullptr);
}

HANDLE create_truncate(const wchar_t* path) {
    return CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS,
                       FILE_ATTRIBUTE_NORMAL, nullptr);
}

void write_all(HANDLE h, const char* data, size_t len) {
    if (!h || h == INVALID_HANDLE_VALUE || !data || len == 0) return;
    DWORD written = 0;
    WriteFile(h, data, static_cast<DWORD>(len), &written, nullptr);
}

bool log_path(const Globals& g, size_t index, wchar_t (&out)[MAX_PATH]) {
    if (g.dir_len == 0 || g.dir_len >= MAX_PATH - 20) return false;
    if (index == 0) {
        swprintf_s(out, L"%.*s\\detlog.jsonl", static_cast<int>(g.dir_len), g.dir);
    } else {
        swprintf_s(out, L"%.*s\\detlog.%zu.jsonl", static_cast<int>(g.dir_len), g.dir, index);
    }
    return true;
}

void rotate_files(const Globals& g) {
    wchar_t from[MAX_PATH]{};
    wchar_t to[MAX_PATH]{};
    if (log_path(g, K_LOG_FILES - 1, from)) {
        DeleteFileW(from);
    }
    for (size_t i = K_LOG_FILES - 1; i >= 1; --i) {
        if (log_path(g, i - 1, from) && log_path(g, i, to)) {
            MoveFileExW(from, to, MOVEFILE_REPLACE_EXISTING);
        }
    }
}

void rotate_log(Globals& g) {
    if (g.log && g.log != INVALID_HANDLE_VALUE) {
        CloseHandle(g.log);
    }
    g.log = INVALID_HANDLE_VALUE;
    rotate_files(g);
    wchar_t base[MAX_PATH]{};
    if (log_path(g, 0, base)) {
        g.log = create_truncate(base);
    }
    g.log_bytes = 0;
}

void emit_json(Globals& g, const DetEvent& ev, uint64_t ms) {
    if (!g.log || g.log == INVALID_HANDLE_VALUE) return;
    uint64_t rva = (g.base != 0 && ev.caller >= g.base) ? (ev.caller - g.base) : 0;
    char line[352]{};
    int n = snprintf(line, sizeof(line),
                     "{\"seq\":%u,\"ms\":%llu,\"tid\":%u,\"src\":\"%s\",\"kind\":\"%s\","
                     "\"verdict\":\"%s\",\"rva\":\"0x%llx\",\"a0\":\"0x%llx\",\"a1\":\"0x%llx\","
                     "\"a2\":\"0x%llx\",\"a3\":\"0x%llx\",\"heat\":%u}\r\n",
                     ev.seq, static_cast<unsigned long long>(ms), ev.tid,
                     source_name(static_cast<DetSource>(ev.source)), kind_name(static_cast<DetKind>(ev.kind)),
                     verdict_name(static_cast<DetVerdict>(ev.verdict)), static_cast<unsigned long long>(rva),
                     static_cast<unsigned long long>(ev.a0), static_cast<unsigned long long>(ev.a1),
                     static_cast<unsigned long long>(ev.a2), static_cast<unsigned long long>(ev.a3), g.heat);
    if (n <= 0 || static_cast<size_t>(n) >= sizeof(line)) return;
    DWORD written = 0;
    if (!WriteFile(g.log, line, static_cast<DWORD>(n), &written, nullptr) || written != static_cast<DWORD>(n)) {
        ++g.write_fail;
        g.last_error = GetLastError();
        return;
    }
    g.log_bytes += written;
    if (g.log_bytes >= K_LOG_LIMIT) {
        rotate_log(g);
    }
}

void write_trace_impl(const wchar_t* dir, size_t dir_len, const char* text) {
    if (!dir || dir_len == 0 || !text) return;
    wchar_t path[MAX_PATH]{};
    swprintf_s(path, L"%.*s\\boot.log", static_cast<int>(dir_len), dir);
    HANDLE h = create_append(path);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    LARGE_INTEGER sz{};
    if (GetFileSizeEx(h, &sz) && static_cast<uint64_t>(sz.QuadPart) > K_BOOT_LIMIT) {
        CloseHandle(h);
        wchar_t bak[MAX_PATH]{};
        swprintf_s(bak, L"%.*s\\boot.1.log", static_cast<int>(dir_len), dir);
        MoveFileExW(path, bak, MOVEFILE_REPLACE_EXISTING);
        h = create_append(path);
        if (!h || h == INVALID_HANDLE_VALUE) return;
    }
    write_all(h, text, std::strlen(text));
    write_all(h, "\r\n", 2);
    CloseHandle(h);
}

void write_temp_trace(const char* text) {
    if (!text) return;
    wchar_t buf[MAX_PATH]{};
    DWORD len = GetTempPathW(MAX_PATH, buf);
    if (len == 0 || len >= MAX_PATH) return;
    while (len > 0 && buf[len - 1] == L'\\')
        --len;
    wchar_t path[MAX_PATH]{};
    swprintf_s(path, L"%.*s\\emu_boot.log", static_cast<int>(len), buf);
    HANDLE h = create_append(path);
    if (!h || h == INVALID_HANDLE_VALUE) return;
    write_all(h, text, std::strlen(text));
    write_all(h, "\r\n", 2);
    CloseHandle(h);
}

char g_mod_status[32] = "not_started";
std::atomic<uint32_t> g_mod_err{0};

void format_module_utf8(char* out, size_t cap) {
    const wchar_t* mod = config::module_dll();
    int n = WideCharToMultiByte(CP_UTF8, 0, mod, -1, out, static_cast<int>(cap), nullptr, nullptr);
    if (n <= 0 && cap > 0) {
        std::snprintf(out, cap, "module.dll");
    }
}

} // namespace

bool enabled() {
    return config::debug_log();
}

void det_init() {
    // In stealth mode diagnostics are memory-only: no boot.log, no detlog JSONL
    // and no named section. The in-memory ring still feeds the debug console.
    const bool want_log = enabled() && !config::stealth();
    const bool want = enabled() || observe() || config::debug_console();
    g_active.store(want, std::memory_order_release);
    if (!want) return;

    Globals& g = g_sink;
    if (!g.cs_ok) {
        InitializeCriticalSection(&g.cs);
        g.cs_ok = true;
    }

    size_t dlen = 0;
    const wchar_t* d = state::dir(dlen);
    dlen = std::min<size_t>(dlen, MAX_PATH - 1);
    while (dlen > 0 && d[dlen - 1] == L'\\')
        --dlen;
    if (dlen > 0) std::memcpy(g.dir, d, dlen * sizeof(wchar_t));
    g.dir[dlen] = L'\0';
    g.dir_len = dlen;
    g.base = reinterpret_cast<uintptr_t>(state::base());

    // Anonymous section: nothing shows up in the object namespace or handle
    // enumeration, and the diagnostics stay in this process.
    g.map = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE, 0,
                               static_cast<DWORD>(K_SECTION_SIZE), nullptr);

    if (g.map) {
        void* view = MapViewOfFile(g.map, FILE_MAP_ALL_ACCESS, 0, 0, K_SECTION_SIZE);
        g.hdr = static_cast<DetHeader*>(view);
        if (g.hdr) {
            std::memset(g.hdr, 0, sizeof(DetHeader));
            g.hdr->magic = K_MAGIC;
            g.hdr->version = K_VERSION;
            g.hdr->capacity = K_CAPACITY;
            g.hdr->base = g.base;
            g.hdr->start = static_cast<uint64_t>(state::t0());
            g.hdr->pid = GetCurrentProcessId();
            g.ring = reinterpret_cast<DetEvent*>(g.hdr + 1);
        }
    }

    if (want_log) {
        wchar_t lp[MAX_PATH]{};
        if (log_path(g, 0, lp)) {
            g.log = create_append(lp);
            if (g.log != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER sz{};
                if (GetFileSizeEx(g.log, &sz) && sz.QuadPart > 0) {
                    g.log_bytes = static_cast<uint64_t>(sz.QuadPart);
                }
                if (g.log_bytes >= K_LOG_LIMIT) {
                    rotate_log(g);
                }
            }
        }
    }
}

void det_close() {
    stop_debug_console();
    Globals& g = g_sink;
    if (g.cs_ok) EnterCriticalSection(&g.cs);
    if (g.log && g.log != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g.log);
        CloseHandle(g.log);
        g.log = INVALID_HANDLE_VALUE;
    }
    if (g.hdr) {
        UnmapViewOfFile(g.hdr);
        g.hdr = nullptr;
        g.ring = nullptr;
    }
    if (g.map) {
        CloseHandle(g.map);
        g.map = nullptr;
    }
    if (g.cs_ok) {
        LeaveCriticalSection(&g.cs);
        DeleteCriticalSection(&g.cs);
        g.cs_ok = false;
    }
    g_active.store(false, std::memory_order_release);
}

void det_snapshot() {
    if (!g_active.load(std::memory_order_acquire)) return;
    det(DetSource::Emulator, DetKind::PatchApplied, DetVerdict::Observed, 0, 0, 0, 0, 0);
}

void record_stat(DetSource source, DetKind kind, DetVerdict verdict, uintptr_t caller);

std::atomic<uint32_t> g_det_owner_tid{0};

struct DetLockGuard {
    bool locked = false;
    bool active = false;
    ~DetLockGuard() {
        if (active) g_det_owner_tid.store(0, std::memory_order_release);
        if (locked) LeaveCriticalSection(&g_sink.cs);
    }
};

void det(DetSource source, DetKind kind, DetVerdict verdict, uintptr_t caller, uint64_t a0, uint64_t a1, uint64_t a2,
         uint64_t a3) {
    record_stat(source, kind, verdict, caller);
    if (!g_active.load(std::memory_order_acquire)) return;
    const uint32_t tid = GetCurrentThreadId();
    if (g_det_owner_tid.load(std::memory_order_acquire) == tid) return;

    Globals& g = g_sink;
    DetLockGuard guard;
    if (g.cs_ok) {
        // Never block here: hooks run inside suspended or loader-locked threads.
        if (!TryEnterCriticalSection(&g.cs)) {
            if (g.hdr) ++g.hdr->drop;
            return;
        }
        guard.locked = true;
    }
    guard.active = true;
    g_det_owner_tid.store(tid, std::memory_order_release);

    int64_t now = qpc_now();
    int64_t t0 = state::t0();
    int64_t freq = qpc_freq();
    uint64_t ms = (now > t0 && freq > 0) ? static_cast<uint64_t>((now - t0) * 1000LL / freq) : 0;

    if (!rate_gate(g, kind, tid, ms)) {
        if (g.hdr) g.hdr->rate = g.rate_drop;
        return;
    }
    if (is_repeat(g, source, kind, verdict, caller, a0, ms)) {
        if (g.hdr) ++g.hdr->drop;
        return;
    }

    if (ms > g.last_ms) {
        uint64_t elapsed = ms - g.last_ms;
        if (elapsed >= K_DECAY_MS)
            g.heat = 0;
        else
            g.heat = static_cast<uint32_t>(static_cast<uint64_t>(g.heat) * (K_DECAY_MS - elapsed) / K_DECAY_MS);
        g.last_ms = ms;
    }
    g.heat += weight(kind, verdict);

    DetEvent ev{};
    ev.tick = static_cast<uint64_t>(now);
    ev.caller = caller;
    ev.a0 = a0;
    ev.a1 = a1;
    ev.a2 = a2;
    ev.a3 = a3;
    ev.tid = tid;
    ev.kind = static_cast<uint16_t>(kind);
    ev.source = static_cast<uint8_t>(source);
    ev.verdict = static_cast<uint8_t>(verdict);

    if (g.hdr && g.ring) {
        uint32_t seq = g.hdr->head;
        ev.seq = seq;
        g.ring[seq % K_CAPACITY] = ev;
        MemoryBarrier();
        g.hdr->head = seq + 1;
        g.hdr->last = static_cast<uint64_t>(now);
        g.hdr->heat = g.heat;
    }
    emit_json(g, ev, ms);
}

void trace(const char* text) {
    if (!enabled() || config::stealth() || !text) return;
    size_t len = 0;
    const wchar_t* d = state::dir(len);
    write_trace_impl(d, len, text);
}

void trace_fmt(const char* fmt, ...) {
    if (!enabled() || !fmt) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    trace(buf);
}

void fatal(const char* text) {
    if (!text) return;
    // Stealth mode leaves no boot.log or %TEMP%\\emu_boot.log behind; the
    // failure code and stage remain available through the in-memory status API.
    if (config::stealth()) return;
    if (g_sink.log && g_sink.log != INVALID_HANDLE_VALUE) {
        FlushFileBuffers(g_sink.log);
    }
    size_t len = 0;
    const wchar_t* d = state::dir(len);
    if (len == 0) {
        write_temp_trace(text);
    } else {
        write_trace_impl(d, len, text);
    }
}

void fatal_fmt(const char* fmt, ...) {
    if (!fmt) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    fatal(buf);
}

void set_module_status(const char* status, uint32_t err) {
    if (!status) return;
    std::snprintf(g_mod_status, sizeof(g_mod_status), "%s", status);
    g_mod_err.store(err, std::memory_order_release);
}

const char* eval_status(const Stats& st_det, const violation::Snapshot& vs) {
    if (st_det.confirmed > 0 || vs.state_mode >= 3 ||
        (vs.ctx_found && vs.lua_ok && vs.ping_mask != 0x7u)) {
        return "FLAGGED";
    }
    return "CLEAN";
}

namespace {
void format_violation_session(const violation::Snapshot& vs, char (&ctx_txt)[64], char (&ssid_txt)[40],
                              char (&place_txt)[32], char (&hb_job_txt)[32], char (&hb_seq_txt)[32],
                              char (&hb_int_txt)[32], char (&hb_last_txt)[32]) {
    if (vs.ctx_found) {
        std::snprintf(ctx_txt, sizeof(ctx_txt), "active@0x%016llX", static_cast<unsigned long long>(vs.script_context));
    } else {
        std::snprintf(ctx_txt, sizeof(ctx_txt), "waiting");
    }
    std::snprintf(ssid_txt, sizeof(ssid_txt), "%s", vs.ssid[0] ? vs.ssid : "n/a");
    if (vs.place_id != 0) {
        std::snprintf(place_txt, sizeof(place_txt), "%llu", static_cast<unsigned long long>(vs.place_id));
    } else {
        std::snprintf(place_txt, sizeof(place_txt), "n/a");
    }
    if (!vs.hb_found) {
        std::snprintf(hb_job_txt, sizeof(hb_job_txt), "n/a");
        std::snprintf(hb_seq_txt, sizeof(hb_seq_txt), "n/a");
        std::snprintf(hb_int_txt, sizeof(hb_int_txt), "n/a");
        std::snprintf(hb_last_txt, sizeof(hb_last_txt), "n/a");
        return;
    }
    std::snprintf(hb_job_txt, sizeof(hb_job_txt), "0x%016llX", static_cast<unsigned long long>(vs.hb_job));
    if (vs.hb_seq_known) {
        std::snprintf(hb_seq_txt, sizeof(hb_seq_txt), "%lld", static_cast<long long>(vs.hb_seq));
    } else {
        std::snprintf(hb_seq_txt, sizeof(hb_seq_txt), "n/a");
    }
    if (vs.hb_int_known) {
        std::snprintf(hb_int_txt, sizeof(hb_int_txt), "%.1f ms", vs.hb_int_ms);
    } else {
        std::snprintf(hb_int_txt, sizeof(hb_int_txt), "n/a");
    }
    if (vs.hb_last_known) {
        std::snprintf(hb_last_txt, sizeof(hb_last_txt), "%.1fs", vs.hb_last_s);
    } else {
        std::snprintf(hb_last_txt, sizeof(hb_last_txt), "n/a");
    }
}

int format_status(char* out, size_t cap, const char* stage, uint32_t code, const char* detail) {
    SYSTEMTIME st{};
    GetLocalTime(&st);

    char mod_utf8[MAX_PATH]{};
    format_module_utf8(mod_utf8, sizeof(mod_utf8));

    violation::Snapshot vs{};
    violation::snapshot(vs);
    Stats st_det{};
    det_stats(st_det);
    uint32_t svc_mask = 0, svc_hits = 0;
    services::coverage(svc_mask, svc_hits);
    const char* v_stat = eval_status(st_det, vs);

    char ctx_txt[64]{}, ssid_txt[40]{}, place_txt[32]{};
    char hb_job_txt[32]{}, hb_seq_txt[32]{}, hb_int_txt[32]{}, hb_last_txt[32]{};
    format_violation_session(vs, ctx_txt, ssid_txt, place_txt, hb_job_txt, hb_seq_txt, hb_int_txt, hb_last_txt);

    return std::snprintf(
        out, cap,
        "RobloxPlayerBeta Emulator Status\r\n"
        "================================\r\n"
        "Time     : %04u-%02u-%02u %02u:%02u:%02u\r\n"
        "Status   : %s (code=0x%08X)%s%s\r\n"
        "Build    : %s\r\n"
        "PID      : %lu\r\n"
        "BootTime : %llu ms\r\n"
        "Config   : emu.ini=%s debug_log=%s status_file=%s rotate_hwid=%s tls=%s violation=%s stealth=%s\r\n"
        "HWIDSeed : 0x%08X (%s)\r\n"
        "Module   : %s (%s, err=%lu)\r\n"
        "Checker  : stat=%s heat=%u susp=%u conf=%u svc_hits=%u (mask=0x%X)\r\n"
        "Luau     : ctx=%s lua=%s mode=0x%X bits=0x%X defaultVm=0x%X robloxVm=0x%X flags=[0x%08X, 0x%08X] fixes=%u ctxs=%u\r\n"
        "Session  : ssid=%s place=%s\r\n"
        "Heartbeat: job=%s seq=%s int=%s last=%s\r\n"
        "Probes   : total=%u self=%u dbg=%u mem=%u mod=%u thr=%u time=%u hwid=%u\r\n",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, stage ? stage : "UNKNOWN", code,
        (detail && detail[0] != '\0') ? " - " : "", (detail && detail[0] != '\0') ? detail : "", profile::CLIENT_BUILD,
        GetCurrentProcessId(), static_cast<unsigned long long>(boot_ms()), config::ini_loaded() ? "loaded" : "default",
        config::debug_log() ? "on" : "off", config::status_file() ? "on" : "off", config::rotate_hwid() ? "on" : "off",
        config::tls_enable() ? "on" : "off", config::violation_enable() ? "on" : "off",
        config::stealth() ? "on" : "off", state::seed(), hwid::seed_mode(), mod_utf8, g_mod_status,
        static_cast<unsigned long>(g_mod_err.load(std::memory_order_acquire)), v_stat, det_heat(), st_det.suspicious,
        st_det.confirmed, svc_hits, svc_mask, ctx_txt, vs.lua_ok ? "ok" : "waiting", vs.state_mode, vs.ping_mask,
        vs.default_vm_bits, vs.roblox_vm_bits, vs.lua_flags[0], vs.lua_flags[1], vs.fixes_applied, vs.active_contexts,
        ssid_txt, place_txt, hb_job_txt, hb_seq_txt, hb_int_txt, hb_last_txt, st_det.total, st_det.self_seen,
        st_det.debug_checks, st_det.mem_scans, st_det.mod_enums, st_det.thread_stack, st_det.timing_probes,
        st_det.hwid_reads);
}
} // namespace

void write_status(const char* stage, uint32_t code, const char* detail) {
    if (!config::status_file()) return;

    wchar_t path[MAX_PATH]{};
    size_t dlen = 0;
    const wchar_t* d = state::dir(dlen);
    if (d && dlen > 0) {
        swprintf_s(path, L"%.*s\\emu_status.txt", static_cast<int>(dlen), d);
    } else {
        wchar_t tmp[MAX_PATH]{};
        DWORD tlen = GetTempPathW(MAX_PATH, tmp);
        if (tlen == 0 || tlen >= MAX_PATH) return;
        while (tlen > 0 && tmp[tlen - 1] == L'\\')
            --tlen;
        swprintf_s(path, L"%.*s\\emu_status.txt", static_cast<int>(tlen), tmp);
    }

    HANDLE h = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) return;

    char buf[2048]{};
    int n = format_status(buf, sizeof(buf), stage, code, detail);
    if (n > 0) {
        size_t len = std::min<size_t>(static_cast<size_t>(n), sizeof(buf) - 1);
        write_all(h, buf, len);
    }
    CloseHandle(h);
}

int status_text(char* out, size_t cap) {
    if (!out || cap < 2) return -1;
    int n = format_status(out, cap, "OK", 0, "runtime snapshot");
    if (n <= 0 || static_cast<size_t>(n) >= cap) {
        out[0] = '\0';
        return -1;
    }
    return n;
}

const char* module_status() {
    return g_mod_status;
}

struct AtomicStats {
    std::atomic<uint32_t> total{0};
    std::atomic<uint32_t> suspicious{0};
    std::atomic<uint32_t> confirmed{0};
    std::atomic<uint32_t> self_seen{0};
    std::atomic<uint32_t> debug_checks{0};
    std::atomic<uint32_t> mem_scans{0};
    std::atomic<uint32_t> mod_enums{0};
    std::atomic<uint32_t> thread_stack{0};
    std::atomic<uint32_t> timing_probes{0};
    std::atomic<uint32_t> hwid_reads{0};
    std::atomic<uint32_t> svc_events{0};
    std::atomic<uint64_t> last_rva{0};
    std::atomic<uint8_t> last_source{0};
    std::atomic<uint16_t> last_kind{0};
    std::atomic<uint8_t> last_verdict{0};
};
AtomicStats g_stats;

void record_stat(DetSource source, DetKind kind, DetVerdict verdict, uintptr_t caller) {
    if (kind == DetKind::TimingProbe) {
        g_stats.timing_probes.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    g_stats.total.fetch_add(1, std::memory_order_relaxed);
    if (verdict == DetVerdict::Suspicious)
        g_stats.suspicious.fetch_add(1, std::memory_order_relaxed);
    else if (verdict == DetVerdict::Confirmed)
        g_stats.confirmed.fetch_add(1, std::memory_order_relaxed);

    switch (kind) {
    case DetKind::SelfSeen:
        g_stats.self_seen.fetch_add(1, std::memory_order_relaxed);
        break;
    case DetKind::DebugCheck:
    case DetKind::DebugInfo:
        g_stats.debug_checks.fetch_add(1, std::memory_order_relaxed);
        break;
    case DetKind::MemQuery:
    case DetKind::ProtChange:
        g_stats.mem_scans.fetch_add(1, std::memory_order_relaxed);
        break;
    case DetKind::ModuleEnum:
        g_stats.mod_enums.fetch_add(1, std::memory_order_relaxed);
        break;
    case DetKind::ThreadEnum:
    case DetKind::StackWalk:
    case DetKind::PdataCheck:
        g_stats.thread_stack.fetch_add(1, std::memory_order_relaxed);
        break;
    case DetKind::TimingProbe:
    case DetKind::TimingImplausible:
        g_stats.timing_probes.fetch_add(1, std::memory_order_relaxed);
        break;
    case DetKind::HwidRead:
        g_stats.hwid_reads.fetch_add(1, std::memory_order_relaxed);
        break;
    case DetKind::ServiceStub:
    case DetKind::ServiceUnknown:
    case DetKind::ChallengeFail:
    case DetKind::CallbackMiss:
        g_stats.svc_events.fetch_add(1, std::memory_order_relaxed);
        break;
    default:
        break;
    }

    uintptr_t base = reinterpret_cast<uintptr_t>(state::base());
    uint64_t rva = (base && caller >= base) ? static_cast<uint64_t>(caller - base) : static_cast<uint64_t>(caller);
    g_stats.last_rva.store(rva, std::memory_order_release);
    g_stats.last_source.store(static_cast<uint8_t>(source), std::memory_order_release);
    g_stats.last_kind.store(static_cast<uint16_t>(kind), std::memory_order_release);
    g_stats.last_verdict.store(static_cast<uint8_t>(verdict), std::memory_order_release);
}

bool extract_json_field(const char* json, size_t len, const char* key, char* out, size_t out_cap) {
    if (!json || len == 0 || !key || !out || out_cap == 0) return false;
    out[0] = '\0';
    size_t klen = std::strlen(key);
    if (klen == 0 || klen + 2 >= 128) return false;

    char pat[132]{};
    pat[0] = '"';
    std::memcpy(pat + 1, key, klen);
    pat[1 + klen] = '"';
    size_t plen = klen + 2;

    for (size_t i = 0; i + plen < len; ++i) {
        if (std::memcmp(json + i, pat, plen) != 0) continue;
        size_t p = i + plen;
        while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n'))
            ++p;
        if (p >= len || json[p] != ':') continue;
        ++p;
        while (p < len && (json[p] == ' ' || json[p] == '\t' || json[p] == '\r' || json[p] == '\n'))
            ++p;
        if (p >= len) return false;

        if (json[p] == '"') {
            ++p;
            size_t o = 0;
            while (p < len && json[p] != '"') {
                if (json[p] == '\\' && p + 1 < len) ++p;
                if (o + 1 < out_cap) out[o++] = json[p];
                ++p;
            }
            out[o] = '\0';
            return o > 0;
        }
        size_t o = 0;
        while (p < len && json[p] != ',' && json[p] != '}' && json[p] != ' ' && json[p] != '\r' && json[p] != '\n') {
            if (o + 1 < out_cap) out[o++] = json[p];
            ++p;
        }
        out[o] = '\0';
        return o > 0 && std::strcmp(out, "null") != 0;
    }
    return false;
}

void read_roblox_user(char* user, size_t user_cap, char* disp, size_t disp_cap, char* uid, size_t uid_cap) {
    std::snprintf(user, user_cap, "(unknown)");
    std::snprintf(disp, disp_cap, "-");
    std::snprintf(uid, uid_cap, "-");

    wchar_t local[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return;

    wchar_t path[MAX_PATH]{};
    swprintf_s(path, L"%s\\Roblox\\LocalStorage\\appStorage.json", local);
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) return;

    LARGE_INTEGER sz{};
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 1048576) {
        std::vector<char> buf(static_cast<size_t>(sz.QuadPart));
        DWORD got = 0;
        if (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) && got > 0) {
            extract_json_field(buf.data(), got, "Username", user, user_cap);
            extract_json_field(buf.data(), got, "DisplayName", disp, disp_cap);
            extract_json_field(buf.data(), got, "UserId", uid, uid_cap);
        }
    }
    CloseHandle(h);
}

namespace {

bool g_console_color = true;

#define C_RST    (g_console_color ? L"\x1b[0m" : L"")
#define C_BOLD   (g_console_color ? L"\x1b[1m" : L"")
#define C_BORDER (g_console_color ? L"\x1b[38;5;240m" : L"")
#define C_GREEN  (g_console_color ? L"\x1b[38;5;114m" : L"")
#define C_RED    (g_console_color ? L"\x1b[38;5;203m" : L"")
#define C_AMBER  (g_console_color ? L"\x1b[38;5;214m" : L"")
#define C_CYAN   (g_console_color ? L"\x1b[38;5;80m"  : L"")
#define C_BLUE   (g_console_color ? L"\x1b[38;5;111m" : L"")
#define C_WHITE  (g_console_color ? L"\x1b[38;5;253m" : L"")
#define C_GRAY   (g_console_color ? L"\x1b[38;5;245m" : L"")

constexpr size_t W_INNER = 72;
constexpr size_t W_TEXT = 70;

size_t vis_len(const std::wstring& s) {
    size_t n = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\x1b') {
            while (i < s.size() && s[i] != L'm') ++i;
        } else {
            ++n;
        }
    }
    return n;
}

std::wstring w_clip(const std::wstring& s, size_t maxW) {
    if (vis_len(s) <= maxW) return s;
    std::wstring out;
    size_t n = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == L'\x1b') {
            size_t j = i;
            while (j < s.size() && s[j] != L'm') ++j;
            if (j < s.size()) {
                out.append(s, i, j - i + 1);
                i = j;
            }
            continue;
        }
        if (n >= maxW) break;
        out += s[i];
        ++n;
    }
    out += C_RST;
    return out;
}

constexpr size_t W_WIDTH = 100;

std::wstring w_hex_ptr(uintptr_t v) {
    wchar_t b[32];
    swprintf_s(b, L"0x%016llX", static_cast<unsigned long long>(v));
    return b;
}

std::wstring w_hex32(uint32_t v) {
    wchar_t b[16];
    swprintf_s(b, L"0x%X", v);
    return b;
}

std::wstring w_hex8(uint32_t v) {
    wchar_t b[16];
    swprintf_s(b, L"0x%08X", v);
    return b;
}

std::wstring w_from_utf8(const char* s) {
    if (!s || !s[0]) return L"";
    const int need = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (need <= 1) return L"";
    std::wstring out(static_cast<size_t>(need - 1), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s, -1, out.data(), need);
    return out;
}

std::wstring w_onoff(bool on) {
    return on ? (std::wstring(C_GREEN) + C_BOLD + L"on" + C_RST)
              : (std::wstring(C_GRAY) + L"off" + C_RST);
}

std::wstring w_num(uint64_t v) {
    return std::to_wstring(v);
}

std::wstring w_tag(const wchar_t* color, const std::wstring& text) {
    return std::wstring(color) + C_BOLD + L"[ " + text + L" ]" + C_RST;
}

std::wstring w_rail(const std::wstring& title, const std::wstring& right = L"") {
    const std::wstring left = std::wstring(C_CYAN) + C_BOLD + L"\u258C " + title + C_RST;
    const size_t used = 2 + title.size();
    const size_t rn = vis_len(right);
    size_t fill = 1;
    if (rn == 0) {
        if (used < W_WIDTH) fill = W_WIDTH - used - 1;
    } else if (used + rn + 3 <= W_WIDTH) {
        fill = W_WIDTH - used - rn - 3;
    }
    return left + L" " + C_BORDER + std::wstring(fill, L'\u2500') + C_RST + (rn ? L" " + right : L"");
}

int console_rows(HANDLE out) {
    if (!out || out == INVALID_HANDLE_VALUE) return 0;
    CONSOLE_SCREEN_BUFFER_INFO csbi{};
    if (!GetConsoleScreenBufferInfo(out, &csbi)) return 0;
    return static_cast<int>(csbi.srWindow.Bottom - csbi.srWindow.Top + 1);
}

void write_console_wide(HANDLE con_out, std::wstring& text) {
    if (!con_out || con_out == INVALID_HANDLE_VALUE || text.empty()) return;
    while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n')) text.pop_back();
    DWORD written = 0;
    WriteConsoleW(con_out, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
}

void configure_console_font(HANDLE con_out) {
    SetConsoleOutputCP(CP_UTF8);
    CONSOLE_FONT_INFOEX fi{};
    fi.cbSize = sizeof(fi);
    if (GetCurrentConsoleFontEx(con_out, FALSE, &fi)) {
        const wchar_t* faces[] = { L"Cascadia Mono", L"Consolas" };
        for (const wchar_t* face : faces) {
            wcscpy_s(fi.FaceName, face);
            fi.dwFontSize.X = 0;
            fi.dwFontSize.Y = 16;
            fi.FontFamily = FF_MODERN | TMPF_TRUETYPE;
            fi.FontWeight = FW_NORMAL;
            if (SetCurrentConsoleFontEx(con_out, FALSE, &fi)) break;
        }
    }
    const COORD largest = GetLargestConsoleWindowSize(con_out);
    if (largest.X >= W_WIDTH && largest.Y >= 26) {
        const SHORT cols = static_cast<SHORT>(largest.X >= 104 ? 104 : largest.X);
        const SHORT rows = static_cast<SHORT>(largest.Y >= 30 ? 28 : largest.Y);
        SMALL_RECT tiny{0, 0, 0, 0};
        if (SetConsoleWindowInfo(con_out, TRUE, &tiny)) {
            SetConsoleScreenBufferSize(con_out, COORD{cols, rows});
            SMALL_RECT win{0, 0, static_cast<SHORT>(cols - 1), static_cast<SHORT>(rows - 1)};
            SetConsoleWindowInfo(con_out, TRUE, &win);
        }
    }
}

} // namespace

void render_console(HANDLE con_out, const char* notice) {
    if (!con_out || con_out == INVALID_HANDLE_VALUE) return;

    char user[64]{}, disp[64]{}, uid[32]{};
    read_roblox_user(user, sizeof(user), disp, sizeof(disp), uid, sizeof(uid));

    char mod_utf8[MAX_PATH]{};
    format_module_utf8(mod_utf8, sizeof(mod_utf8));

    violation::Snapshot vs{};
    violation::snapshot(vs);
    Stats st_det{};
    det_stats(st_det);
    uint32_t svc_mask = 0, svc_hits = 0;
    services::coverage(svc_mask, svc_hits);

    const char* v_stat = eval_status(st_det, vs);
    const bool clean = std::strcmp(v_stat, "CLEAN") == 0;
    const bool lua_clean = vs.ctx_found && vs.lua_ok && vs.ping_mask == 0x7u && vs.state_mode < 3;
    const uint64_t up_s = boot_ms() / 1000;
    const uint32_t rate_drop = det_rate_drop();

    auto it = [](const wchar_t* k, const std::wstring& v) -> std::wstring {
        return std::wstring(C_GRAY) + k + L" " + C_RST + C_WHITE + v + C_RST;
    };
    auto itb = [](const wchar_t* k, const std::wstring& v) -> std::wstring {
        return std::wstring(C_GRAY) + k + L" " + C_RST + C_WHITE + C_BOLD + v + C_RST;
    };
    auto sep = []() -> std::wstring {
        return std::wstring(C_GRAY) + L"  \u00B7  " + C_RST;
    };
    auto valb = [](const wchar_t* color, const std::wstring& v) -> std::wstring {
        return std::wstring(color) + C_BOLD + v + C_RST;
    };

    std::wstring f;
    f.reserve(4096);
    f += L"\x1b[2J\x1b[H";
    auto line = [&](const std::wstring& s) {
        f += s;
        f += C_RST;
        f += L"\x1b[K\r\n";
    };
    auto row = [&](const std::wstring& s) {
        line(L"  " + w_clip(s, W_WIDTH - 2));
    };

    // -- header band --
    {
        const std::wstring bg_head = g_console_color ? L"\x1b[48;5;236m" : L"";
        const std::wstring bg_brand = g_console_color ? L"\x1b[48;5;30m" : L"";
        const std::wstring left = bg_head + L" " + bg_brand + C_WHITE + C_BOLD + L" RUNTIME " + C_RST + bg_head +
            C_WHITE + C_BOLD + L"  //  MONITOR" + C_RST + bg_head;
        const std::wstring right = g_console_color
            ? (std::wstring(C_GREEN) + C_BOLD + L"\u25CF LIVE " + C_RST + bg_head)
            : (std::wstring(C_GREEN) + C_BOLD + L"\u25CF LIVE " + C_RST);
        const size_t used = vis_len(left) + vis_len(right);
        const size_t gap = used < W_WIDTH ? W_WIDTH - used : 1;
        line(left + std::wstring(gap, L' ') + right);
    }
    {
        row(itb(L"build", w_from_utf8(profile::CLIENT_BUILD)) + sep() +
            it(L"pid", std::to_wstring(GetCurrentProcessId())) + sep() +
            it(L"uptime", w_num(up_s) + L"s") + sep() + it(L"id", w_from_utf8(uid)));
        row(itb(L"user", w_from_utf8(disp) + L" (" + w_from_utf8(user) + L")"));
    }
    line(L"");

    // -- Luau guards --
    {
        const std::wstring right = vs.lua_ok
            ? w_tag(lua_clean ? C_GREEN : C_RED, lua_clean ? L"CLEAN" : L"DETECTED")
            : w_tag(C_AMBER, L"WAITING");
        line(w_rail(L"LUAU GUARDS", right));
        if (vs.lua_ok) {
            static const wchar_t* names[3] = { L"vm-operand", L"gc-object", L"bytecode-sig" };
            std::wstring r1 = itb(L"combined", valb(vs.ping_mask == 0x7u ? C_GREEN : C_RED, w_hex32(vs.ping_mask))) +
                sep() + itb(L"default", valb(vs.default_vm_bits == 0x7u ? C_GREEN : C_RED, w_hex32(vs.default_vm_bits))) +
                sep() + itb(L"actor", valb(vs.roblox_vm_bits == 0x7u ? C_GREEN : C_RED, w_hex32(vs.roblox_vm_bits))) +
                sep() + itb(L"mode", valb(vs.state_mode < 3 ? C_WHITE : C_RED, w_hex32(vs.state_mode)));
            row(r1);
            std::wstring r2 = std::wstring(C_GRAY) + L"guards " + C_RST;
            for (int i = 0; i < 3; ++i) {
                const bool set = (vs.ping_mask & (1u << i)) != 0;
                r2 += set ? C_GREEN : C_RED;
                r2 += C_BOLD;
                r2 += set ? L"\u25CF " : L"\u25CB ";
                r2 += std::to_wstring(28 + i);
                r2 += L" ";
                r2 += names[i];
                r2 += C_RST;
                if (i < 2) r2 += L"   ";
            }
            r2 += sep() + it(L"context", w_hex_ptr(vs.script_context));
            row(r2);
            const std::wstring r3 = it(L"raw default", w_hex8(vs.lua_flags[0])) + sep() +
                it(L"raw actor", w_hex8(vs.lua_flags[1])) + sep() +
                itb(L"contexts", w_num(vs.active_contexts)) + sep() +
                itb(L"fixes", valb(vs.fixes_applied ? C_AMBER : C_WHITE, w_num(vs.fixes_applied)));
            row(r3);
        } else {
            row(std::wstring(C_AMBER) + L"\u25CB " + C_RST + C_WHITE +
                L"script context not ready \u2014 waiting for a live game state" + C_RST);
            row(it(L"default", L"n/a") + sep() + it(L"actor", L"n/a") + sep() +
                it(L"context", L"n/a") + sep() + it(L"mode", L"n/a"));
        }
    }
    line(L"");

    // -- state + module --
    {
        line(w_rail(L"STATE / MODULE", clean ? w_tag(C_GREEN, L"CLEAN") : w_tag(C_RED, L"FLAGGED")));
        row(itb(L"module", w_from_utf8(mod_utf8) + L" [" + w_from_utf8(g_mod_status) + L"]") + sep() +
            it(L"err", w_hex8(g_mod_err.load(std::memory_order_acquire))));
        row(itb(L"heat", w_num(det_heat())) + sep() +
            itb(L"suspicious", valb(st_det.suspicious ? C_AMBER : C_WHITE, w_num(st_det.suspicious))) + sep() +
            itb(L"confirmed", valb(st_det.confirmed ? C_RED : C_WHITE, w_num(st_det.confirmed))) + sep() +
            itb(L"rate_drop", valb(rate_drop ? C_AMBER : C_WHITE, w_num(rate_drop))));
    }
    line(L"");

    // -- session + heartbeat --
    {
        line(w_rail(L"SESSION / HEARTBEAT",
                    vs.hb_found ? w_tag(C_GREEN, L"JOB FOUND") : w_tag(C_AMBER, L"N/A")));
        const std::wstring ssidTxt = vs.ssid[0] ? w_from_utf8(vs.ssid) : L"n/a";
        const std::wstring placeTxt = vs.place_id ? w_num(vs.place_id) : L"n/a";
        row(itb(L"ssid", ssidTxt) + sep() + itb(L"place", placeTxt));
        if (vs.hb_found) {
            wchar_t ib[32]{}, lb[32]{};
            if (vs.hb_int_known) swprintf_s(ib, L"%.1f ms", vs.hb_int_ms); else wcscpy_s(ib, L"n/a");
            if (vs.hb_last_known) swprintf_s(lb, L"%.1fs", vs.hb_last_s); else wcscpy_s(lb, L"n/a");
            row(it(L"job", w_hex_ptr(vs.hb_job)) + sep() +
                itb(L"seq", vs.hb_seq_known ? w_num(static_cast<uint64_t>(vs.hb_seq)) : L"n/a") + sep() +
                itb(L"interval", ib) + sep() + it(L"last", lb));
        } else {
            row(it(L"job", L"n/a") + sep() + it(L"seq", L"n/a") + sep() +
                it(L"interval", L"n/a") + sep() + it(L"last", L"n/a"));
        }
    }
    line(L"");

    // -- hardware + stealth --
    {
        line(w_rail(L"HARDWARE / STEALTH", w_tag(C_BLUE, L"EMULATED")));
        row(itb(L"hwid", w_hex8(state::seed()) + L" (" + w_from_utf8(hwid::seed_mode()) + L")") + sep() +
            it(L"rand_hwid", w_onoff(config::rand_hwid())) + sep() +
            it(L"rand_id", w_onoff(config::rand_id())) + sep() +
            it(L"rotate", w_onoff(config::rotate_hwid())));
        row(it(L"stealth", w_onoff(config::stealth())) + sep() + it(L"tls", w_onoff(config::tls_enable())) + sep() +
            it(L"violation", w_onoff(config::violation_enable())) + sep() +
            it(L"mux_write", w_onoff(config::mux_write())));
    }
    line(L"");

    // -- probes + services --
    {
        line(w_rail(L"PROBES / SERVICES", w_tag(C_BLUE, L"ACTIVE")));
        row(itb(L"total", w_num(st_det.total)) + sep() + it(L"debug", w_num(st_det.debug_checks)) + sep() +
            it(L"mem", w_num(st_det.mem_scans)) + sep() + it(L"modules", w_num(st_det.mod_enums)) + sep() +
            it(L"thread/stack", w_num(st_det.thread_stack)));
        row(it(L"timing", w_num(st_det.timing_probes)) + sep() + it(L"hwid", w_num(st_det.hwid_reads)) + sep() +
            itb(L"svc_rules", w_num(svc_hits) + L"/" + w_num(profile::RULE_COUNT) + L" (" + w_hex32(svc_mask) + L")") +
            sep() + it(L"svc_evt", w_num(st_det.svc_events)) + sep() + it(L"blocked", w_num(st_det.self_seen)));
        row(itb(L"last", w_from_utf8(source_name(st_det.last_source)) + L"/" + w_from_utf8(kind_name(st_det.last_kind)) +
            L"/" + w_from_utf8(verdict_name(st_det.last_verdict))) + sep() +
            it(L"rva", w_hex_ptr(st_det.last_rva)));
    }
    line(L"");

    // -- footer --
    {
        std::wstring statusLine = std::wstring(L"  ") + C_GRAY + C_BOLD + L"[R]" + C_RST + C_WHITE + L" refresh" + C_RST +
            L"   " + C_GRAY + C_BOLD + L"[S]" + C_RST + C_WHITE + L" save status" + C_RST +
            L"   " + C_GRAY + C_BOLD + L"[Q]" + C_RST + C_WHITE + L" hide" + C_RST +
            L"   " + C_GRAY + L"\u00B7   refresh 2 Hz \u00B7 " + C_RST + w_from_utf8(profile::CLIENT_BUILD);
        if (notice && notice[0]) {
            statusLine += std::wstring(C_GRAY) + L"   \u00B7   " + C_RST + C_AMBER + L"\u2022 " + C_RST +
                          C_WHITE + w_from_utf8(notice) + C_RST;
        }
        line(w_clip(statusLine, W_WIDTH + 2));
    }

    write_console_wide(con_out, f);
}

namespace {
// The console is allocated on first request and then kept for the life of the
// process: hiding shows/hides the existing window instead of tearing the console
// down, so open/close from a script cannot race a dying render thread.
std::atomic<bool> g_console_stop{false};
std::atomic<bool> g_console_visible{false};
std::atomic<bool> g_console_thread_up{false};
HANDLE g_console_thread = nullptr;
SRWLOCK g_console_lock = SRWLOCK_INIT;
} // namespace

DWORD WINAPI console_thread(LPVOID) {
    state::add_hidden_tid(GetCurrentThreadId());
    HANDLE con_out = CreateFileW(L"CONOUT$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                 OPEN_EXISTING, 0, nullptr);
    HANDLE con_in = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, 0, nullptr);
    if (con_out != INVALID_HANDLE_VALUE) {
        DWORD mode = 0;
        bool vt = false;
        if (GetConsoleMode(con_out, &mode)) {
            vt = SetConsoleMode(con_out, mode | 0x0004 /*ENABLE_VIRTUAL_TERMINAL_PROCESSING*/) != 0;
        }
        g_console_color = vt;
        wchar_t no_color[16]{};
        if (GetEnvironmentVariableW(L"NO_COLOR", no_color, 16) > 0 && no_color[0] != 0) g_console_color = false;
        configure_console_font(con_out);
    }
    if (con_in != INVALID_HANDLE_VALUE) {
        SetConsoleMode(con_in, 0x0080 /*ENABLE_EXTENDED_FLAGS*/);
    }

    const char* notice = "";
    while (!g_console_stop.load(std::memory_order_acquire)) {
        if (!g_console_visible.load(std::memory_order_acquire)) {
            Sleep(200);
            continue;
        }

        render_console(con_out, notice);
        notice = "";

        for (int i = 0; i < 5 && !g_console_stop.load(std::memory_order_acquire); ++i) {
            if (!g_console_visible.load(std::memory_order_acquire)) {
                i = 15;
                break;
            }
            if (con_in != INVALID_HANDLE_VALUE) {
                DWORD avail = 0;
                while (GetNumberOfConsoleInputEvents(con_in, &avail) && avail > 0) {
                    INPUT_RECORD rec{};
                    DWORD read = 0;
                    if (!ReadConsoleInputW(con_in, &rec, 1, &read) || read == 0) break;
                    if (rec.EventType == KEY_EVENT && rec.Event.KeyEvent.bKeyDown) {
                        wchar_t ch = rec.Event.KeyEvent.uChar.UnicodeChar;
                        WORD vk = rec.Event.KeyEvent.wVirtualKeyCode;
                        if (ch == L'q' || ch == L'Q' || vk == 'Q') {
                            g_console_visible.store(false, std::memory_order_release);
                            HWND win = GetConsoleWindow();
                            if (win) ShowWindow(win, SW_HIDE);
                            i = 15;
                            break;
                        }
                        if (ch == L'r' || ch == L'R' || vk == 'R') {
                            notice = "Refreshed.";
                            i = 15;
                            break;
                        }
                        if (ch == L's' || ch == L'S' || vk == 'S') {
                            if (config::status_file()) {
                                write_status("OK", 0, "manual snapshot");
                                notice = "Saved emu_status.txt.";
                            } else {
                                notice = config::stealth() ? "Status file disabled in stealth." : "Status file disabled.";
                            }
                            i = 15;
                            break;
                        }
                    }
                }
            }
            Sleep(100);
        }
    }

    if (con_out != INVALID_HANDLE_VALUE) CloseHandle(con_out);
    if (con_in != INVALID_HANDLE_VALUE) CloseHandle(con_in);
    g_console_thread_up.store(false, std::memory_order_release);
    return 0;
}

int console_request(int open) {
    if (open < 0) {
        return g_console_visible.load(std::memory_order_acquire) ? 1 : 0;
    }

    AcquireSRWLockExclusive(&g_console_lock);
    HWND win = GetConsoleWindow();
    if (open && !win) {
        if (!AllocConsole()) {
            ReleaseSRWLockExclusive(&g_console_lock);
            return -2;
        }
        SetConsoleTitleW(L"Runtime Monitor");
        win = GetConsoleWindow();
    }

    if (!open) {
        if (win) ShowWindow(win, SW_HIDE);
        g_console_visible.store(false, std::memory_order_release);
        ReleaseSRWLockExclusive(&g_console_lock);
        return 0;
    }

    if (!win) {
        ReleaseSRWLockExclusive(&g_console_lock);
        return -2;
    }
    if (!g_console_thread_up.exchange(true, std::memory_order_acq_rel)) {
        g_console_stop.store(false, std::memory_order_release);
        HANDLE t = CreateThread(nullptr, 0, console_thread, nullptr, 0, nullptr);
        if (!t) {
            g_console_thread_up.store(false, std::memory_order_release);
            ReleaseSRWLockExclusive(&g_console_lock);
            return -2;
        }
        if (g_console_thread) CloseHandle(g_console_thread);
        g_console_thread = t;
    }
    ShowWindow(win, SW_SHOW);
    g_console_visible.store(true, std::memory_order_release);
    ReleaseSRWLockExclusive(&g_console_lock);
    return 1;
}

void start_debug_console() {
    if (!config::debug_console()) return;
    console_request(1);
}

void stop_debug_console() {
    AcquireSRWLockExclusive(&g_console_lock);
    g_console_stop.store(true, std::memory_order_release);
    g_console_visible.store(false, std::memory_order_release);
    HWND win = GetConsoleWindow();
    if (win) ShowWindow(win, SW_HIDE);
    HANDLE t = g_console_thread;
    g_console_thread = nullptr;
    ReleaseSRWLockExclusive(&g_console_lock);

    if (t) {
        WaitForSingleObject(t, 2000);
        CloseHandle(t);
    }
    if (GetConsoleWindow()) FreeConsole();
}

uint64_t boot_us() {
    int64_t now = qpc_now();
    int64_t t0 = state::t0();
    int64_t freq = qpc_freq();
    if (now <= t0 || freq <= 0) return 0;
    return static_cast<uint64_t>((now - t0) * 1000000LL / freq);
}

uint64_t boot_ms() {
    return boot_us() / 1000;
}

uint32_t det_heat() {
    return g_sink.heat;
}
uint32_t det_events() {
    return g_sink.hdr ? g_sink.hdr->head : 0;
}
uint32_t det_rate_drop() {
    return g_sink.rate_drop;
}
void det_stats(Stats& out) {
    out.total = g_stats.total.load(std::memory_order_acquire);
    out.suspicious = g_stats.suspicious.load(std::memory_order_acquire);
    out.confirmed = g_stats.confirmed.load(std::memory_order_acquire);
    out.self_seen = g_stats.self_seen.load(std::memory_order_acquire);
    out.debug_checks = g_stats.debug_checks.load(std::memory_order_acquire);
    out.mem_scans = g_stats.mem_scans.load(std::memory_order_acquire);
    out.mod_enums = g_stats.mod_enums.load(std::memory_order_acquire);
    out.thread_stack = g_stats.thread_stack.load(std::memory_order_acquire);
    out.timing_probes = g_stats.timing_probes.load(std::memory_order_acquire);
    out.hwid_reads = g_stats.hwid_reads.load(std::memory_order_acquire);
    out.svc_events = g_stats.svc_events.load(std::memory_order_acquire);
    out.last_rva = g_stats.last_rva.load(std::memory_order_acquire);
    out.last_source = static_cast<DetSource>(g_stats.last_source.load(std::memory_order_acquire));
    out.last_kind = static_cast<DetKind>(g_stats.last_kind.load(std::memory_order_acquire));
    out.last_verdict = static_cast<DetVerdict>(g_stats.last_verdict.load(std::memory_order_acquire));
}
void det_log_state(uintptr_t& handle, uint64_t& bytes, uint32_t& fail, uint32_t& err) {
    handle = reinterpret_cast<uintptr_t>(g_sink.log);
    bytes = g_sink.log_bytes;
    fail = g_sink.write_fail;
    err = g_sink.last_error;
}

const char* kind_name(DetKind kind) {
    switch (kind) {
    case DetKind::Resolve:
        return "Resolve";
    case DetKind::MemQuery:
        return "MemQuery";
    case DetKind::ProtChange:
        return "ProtChange";
    case DetKind::HandleQuery:
        return "HandleQuery";
    case DetKind::ModuleEnum:
        return "ModuleEnum";
    case DetKind::ProcOpen:
        return "ProcOpen";
    case DetKind::ThreadEnum:
        return "ThreadEnum";
    case DetKind::DebugCheck:
        return "DebugCheck";
    case DetKind::TimingProbe:
        return "TimingProbe";
    case DetKind::HwidRead:
        return "HwidRead";
    case DetKind::PdataCheck:
        return "PdataCheck";
    case DetKind::ServiceStub:
        return "ServiceStub";
    case DetKind::ServiceUnknown:
        return "ServiceUnknown";
    case DetKind::PatchApplied:
        return "PatchApplied";
    case DetKind::PatchFailed:
        return "PatchFailed";
    case DetKind::PatchReverted:
        return "PatchReverted";
    case DetKind::SelfSeen:
        return "SelfSeen";
    case DetKind::ChallengeFail:
        return "ChallengeFail";
    case DetKind::CallbackMiss:
        return "CallbackMiss";
    case DetKind::TimingImplausible:
        return "TimingImplausible";
    case DetKind::DebugInfo:
        return "DebugInfo";
    case DetKind::StackWalk:
        return "StackWalk";
    case DetKind::EnvAccess:
        return "EnvAccess";
    case DetKind::MetaAccess:
        return "MetaAccess";
    case DetKind::IdentityCheck:
        return "IdentityCheck";
    case DetKind::ErrorLeak:
        return "ErrorLeak";
    default:
        return "None";
    }
}

const char* source_name(DetSource source) {
    switch (source) {
    case DetSource::Hyperion:
        return "Hyperion";
    case DetSource::Luau:
        return "Luau";
    case DetSource::Emulator:
        return "Emulator";
    default:
        return "Unknown";
    }
}

const char* verdict_name(DetVerdict verdict) {
    switch (verdict) {
    case DetVerdict::Suspicious:
        return "Suspicious";
    case DetVerdict::Confirmed:
        return "Confirmed";
    default:
        return "Observed";
    }
}

} // namespace detlog
