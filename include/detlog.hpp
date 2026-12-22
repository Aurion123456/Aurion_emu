#pragma once

#include <cstddef>
#include <cstdint>

namespace detlog {

inline constexpr uint32_t K_MAGIC = 0x31544544u; // 'DET1'
inline constexpr uint32_t K_VERSION = 3;
inline constexpr uint32_t K_CAPACITY = 65536;

enum class DetSource : uint8_t {
    Unknown = 0,
    Hyperion = 1,
    Luau = 2,
    Emulator = 3,
};

enum class DetKind : uint16_t {
    None = 0,
    Resolve = 1,
    MemQuery = 2,
    ProtChange = 3,
    HandleQuery = 4,
    ModuleEnum = 5,
    ProcOpen = 6,
    ThreadEnum = 7,
    DebugCheck = 8,
    TimingProbe = 9,
    HwidRead = 10,
    PdataCheck = 11,
    ServiceStub = 12,
    ServiceUnknown = 13,
    PatchApplied = 14,
    PatchFailed = 15,
    PatchReverted = 16,
    SelfSeen = 17,
    ChallengeFail = 18,
    CallbackMiss = 19,
    TimingImplausible = 20,
    DebugInfo = 21,
    StackWalk = 22,
    EnvAccess = 23,
    MetaAccess = 24,
    IdentityCheck = 25,
    ErrorLeak = 26,
};

enum class DetVerdict : uint8_t {
    Observed = 0,
    Suspicious = 1,
    Confirmed = 2,
};

struct DetEvent {
    uint64_t tick;
    uint64_t caller;
    uint64_t a0;
    uint64_t a1;
    uint64_t a2;
    uint64_t a3;
    uint32_t tid;
    uint16_t kind;
    uint8_t source;
    uint8_t verdict;
    uint32_t seq;
    uint32_t pad;
};
static_assert(sizeof(DetEvent) == 64);

struct DetHeader {
    uint32_t magic;
    uint32_t version;
    uint32_t capacity;
    uint32_t head;
    uint64_t base;
    uint64_t start;
    uint64_t last;
    uint32_t heat;
    uint32_t drop;
    uint32_t pid;
    uint32_t rate;
};
static_assert(sizeof(DetHeader) == 56);

inline constexpr size_t K_SECTION_SIZE = sizeof(DetHeader) + static_cast<size_t>(K_CAPACITY) * sizeof(DetEvent);

bool enabled();
void det_init();
void det_close();
void det_snapshot();

void det(DetSource source, DetKind kind, DetVerdict verdict, uintptr_t caller, uint64_t a0, uint64_t a1, uint64_t a2,
         uint64_t a3);

void trace(const char* text);
void trace_fmt(const char* fmt, ...);
void fatal(const char* text);
void fatal_fmt(const char* fmt, ...);

void set_module_status(const char* status, uint32_t err);
void write_status(const char* stage, uint32_t code, const char* detail);
// Same body write_status() puts on disk, without touching the disk. Returns the
// number of bytes written, or -1 when the caller's buffer is too small.
int status_text(char* out, size_t cap);
const char* module_status();

// Opens the status console at boot when debug_console is on. The window is
// always hidden until console_request(1) asks for it, so a shipped launch never
// shows it.
void start_debug_console();
// open: 1 show, 0 hide, -1 query. Returns 1 open, 0 closed, -2 unavailable.
// Every call is serialised; nothing here blocks the calling script thread for
// longer than AllocConsole.
int console_request(int open);
// Hides the window, stops the render thread and waits for it. Called on detach.
void stop_debug_console();
bool extract_json_field(const char* json, size_t len, const char* key, char* out, size_t out_cap);

struct Stats {
    uint32_t total = 0;
    uint32_t suspicious = 0;
    uint32_t confirmed = 0;
    uint32_t self_seen = 0;
    uint32_t debug_checks = 0;
    uint32_t mem_scans = 0;
    uint32_t mod_enums = 0;
    uint32_t thread_stack = 0;
    uint32_t timing_probes = 0;
    uint32_t hwid_reads = 0;
    uint32_t svc_events = 0;
    uint64_t last_rva = 0;
    DetSource last_source = DetSource::Unknown;
    DetKind last_kind = DetKind::None;
    DetVerdict last_verdict = DetVerdict::Observed;
};

uint64_t boot_us();
uint64_t boot_ms();
uint32_t det_heat();
uint32_t det_events();
uint32_t det_rate_drop();
void det_stats(Stats& out);
void det_log_state(uintptr_t& handle, uint64_t& bytes, uint32_t& fail, uint32_t& err);

const char* kind_name(DetKind kind);
const char* source_name(DetSource source);
const char* verdict_name(DetVerdict verdict);

} // namespace detlog
