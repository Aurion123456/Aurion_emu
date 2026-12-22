#include "config.hpp"
#include "hwid.hpp"
#include "module_trust.hpp"
#include "state.hpp"
#include "util.hpp"
#include "win.hpp"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <mutex>
#include <string>
#include <vector>

namespace config {

namespace {

constexpr uint32_t BIT_DEBUG = 1u << 0;
constexpr uint32_t BIT_ROTATE = 1u << 1;
constexpr uint32_t BIT_TLS = 1u << 2;
constexpr uint32_t BIT_MUX = 1u << 3;
constexpr uint32_t BIT_VIOLATION = 1u << 4;
constexpr uint32_t BIT_RAND_HWID = 1u << 5;
constexpr uint32_t BIT_RAND_ID = 1u << 6;
constexpr uint32_t BIT_LOAD_MODULE = 1u << 7;
constexpr uint32_t BIT_STEALTH = 1u << 8;
constexpr uint32_t BIT_STATUS_FILE = 1u << 9;
constexpr uint32_t BIT_DEBUG_CONSOLE = 1u << 10;
constexpr uint32_t BIT_MULTI_INSTANCE = 1u << 11;
constexpr uint32_t BIT_IAT_CLEAN = 1u << 12;
constexpr uint32_t BIT_WIN_CRASH_DIALOG = 1u << 13;

constexpr uint32_t DEFAULT_BITS =
    (DEBUG_LOG ? BIT_DEBUG : 0u) | (DEBUG_CONSOLE ? BIT_DEBUG_CONSOLE : 0u) | (ROTATE_HWID ? BIT_ROTATE : 0u) |
    (TLS_ENABLE ? BIT_TLS : 0u) | (MUX_WRITE ? BIT_MUX : 0u) | (VIOLATION_ENABLE ? BIT_VIOLATION : 0u) |
    (RAND_HWID ? BIT_RAND_HWID : 0u) | (RAND_ID ? BIT_RAND_ID : 0u) | (LOAD_MODULE ? BIT_LOAD_MODULE : 0u) |
    (STEALTH ? BIT_STEALTH : 0u) | (STATUS_FILE ? BIT_STATUS_FILE : 0u) |
    (MULTI_INSTANCE ? BIT_MULTI_INSTANCE : 0u) | (IAT_CLEAN ? BIT_IAT_CLEAN : 0u) |
    (WIN_CRASH_DIALOG ? BIT_WIN_CRASH_DIALOG : 0u);

std::atomic<uint32_t> g_bits{DEFAULT_BITS};
std::atomic<bool> g_has_seed{false};
std::atomic<uint32_t> g_hwid_seed{0};
std::mutex g_seed_mu;
std::atomic<bool> g_ini_loaded{false};
std::atomic<bool> g_observe{false};
wchar_t g_module_dll[1024] = L"module.dll";
wchar_t g_module_pins[1024] = L"";
wchar_t g_self_dll_name[260] = L"";
INIT_ONCE g_once = INIT_ONCE_STATIC_INIT;

constexpr wchar_t REG_PATH[] = L"Software\\Emu4080";

// One table for emu.ini parsing, the registry keys, the environment and the ABI
// the module sees. Effect says whether a change reaches the live client or waits
// for the next attach; anything applied during init (hwid, tls, stealth, module
// load) cannot be undone from a running script.
constexpr orion::emu_api::FlagInfo FLAGS[] = {
    {"debug_log", BIT_DEBUG, orion::emu_api::Effect::Live, "boot.log traces and detlog JSONL (memory-only in stealth)"},
    {"debug_console", BIT_DEBUG_CONSOLE, orion::emu_api::Effect::Live, "status console window"},
    {"status_file", BIT_STATUS_FILE, orion::emu_api::Effect::Live, "emu_status.txt snapshots (off in stealth)"},
    {"rotate_hwid", BIT_ROTATE, orion::emu_api::Effect::NextAttach, "rotate stored profile seed once per launch"},
    {"rand_hwid", BIT_RAND_HWID, orion::emu_api::Effect::NextAttach, "spoof hardware identifiers"},
    {"rand_id", BIT_RAND_ID, orion::emu_api::Effect::NextAttach, "spoof session identifiers"},
    {"tls_enable", BIT_TLS, orion::emu_api::Effect::NextAttach, "TLS callback"},
    {"mux_write", BIT_MUX, orion::emu_api::Effect::NextAttach, "multiplex write path"},
    {"violation_enable", BIT_VIOLATION, orion::emu_api::Effect::NextAttach, "violation monitor"},
    {"stealth", BIT_STEALTH, orion::emu_api::Effect::NextAttach, "hide from PEB and wipe headers"},
    {"multi_instance", BIT_MULTI_INSTANCE, orion::emu_api::Effect::NextAttach, "isolate ROBLOX_singleton"},
    {"iat_clean", BIT_IAT_CLEAN, orion::emu_api::Effect::NextAttach, "keep sensitive IAT slots original"},
    {"load_module", BIT_LOAD_MODULE, orion::emu_api::Effect::NextAttach, "load Module.dll at boot"},
    {"win_crash_dialog", BIT_WIN_CRASH_DIALOG, orion::emu_api::Effect::NextAttach, "let Windows show its crash dialog"},
};

bool w_ieq(const wchar_t* a, size_t len, const wchar_t* b) {
    size_t blen = wcslen(b);
    if (len != blen) return false;
    for (size_t i = 0; i < len; ++i) {
        if (towlower(a[i]) != towlower(b[i])) return false;
    }
    return true;
}

bool a_ieq(const char* a, size_t len, const char* b) {
    size_t blen = std::strlen(b);
    if (len != blen) return false;
    for (size_t i = 0; i < len; ++i) {
        char ca = (a[i] >= 'A' && a[i] <= 'Z') ? static_cast<char>(a[i] + 32) : a[i];
        char cb = (b[i] >= 'A' && b[i] <= 'Z') ? static_cast<char>(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

void trim_ascii(const char*& p, size_t& len) {
    while (len > 0 && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        ++p;
        --len;
    }
    while (len > 0 && (p[len - 1] == ' ' || p[len - 1] == '\t' || p[len - 1] == '\r' || p[len - 1] == '\n')) {
        --len;
    }
}

void trim_wide(const wchar_t*& p, size_t& len) {
    while (len > 0 && (*p == L' ' || *p == L'\t' || *p == L'\r' || *p == L'\n')) {
        ++p;
        --len;
    }
    while (len > 0 && (p[len - 1] == L' ' || p[len - 1] == L'\t' || p[len - 1] == L'\r' || p[len - 1] == L'\n')) {
        --len;
    }
}

void set_bit(uint32_t& bits, uint32_t mask, bool val) {
    bits = val ? (bits | mask) : (bits & ~mask);
}

bool env_str(const wchar_t* name, wchar_t* out, size_t cap, size_t& out_len) {
    DWORD len = GetEnvironmentVariableW(name, out, static_cast<DWORD>(cap));
    if (len == 0 || len >= cap) return false;
    out_len = len;
    return true;
}

bool env_bool(const wchar_t* name, bool& out) {
    wchar_t buf[16]{};
    size_t len = 0;
    if (!env_str(name, buf, 16, len)) return false;
    return parse_bool_str(buf, len, out);
}

bool reg_bool(const wchar_t* value, bool& out) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_PATH, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD data = 0;
    DWORD kind = 0;
    DWORD len = sizeof(data);
    LSTATUS ok = RegQueryValueExW(key, value, nullptr, &kind, reinterpret_cast<BYTE*>(&data), &len);
    RegCloseKey(key);
    if (ok == ERROR_SUCCESS && len >= sizeof(DWORD)) {
        out = (data != 0);
        return true;
    }
    return false;
}

bool reg_str(const wchar_t* value, wchar_t* out, size_t cap, size_t& out_len) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, REG_PATH, 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD bytes = static_cast<DWORD>(cap * sizeof(wchar_t));
    LSTATUS ok = RegQueryValueExW(key, value, nullptr, nullptr, reinterpret_cast<BYTE*>(out), &bytes);
    RegCloseKey(key);
    if (ok != ERROR_SUCCESS || bytes < sizeof(wchar_t) || bytes > cap * sizeof(wchar_t)) return false;
    out_len = bytes / sizeof(wchar_t);
    if (out[out_len - 1] == L'\0') {
        --out_len;
    } else if (out_len >= cap) {
        return false;
    }
    out[out_len] = L'\0';
    return out_len > 0;
}

bool valid_profile_w(const wchar_t* buf, size_t len) {
    if (len == 0 || len > 32) return false;
    for (size_t i = 0; i < len; ++i) {
        wchar_t c = buf[i];
        bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                  (c >= L'0' && c <= L'9') || c == L'.' || c == L'_' || c == L'+' || c == L'-';
        if (!ok) return false;
    }
    return true;
}

void set_module_dll_w(ConfigValues& out, const wchar_t* val, size_t len) {
    trim_wide(val, len);
    if (len == 0 || len >= 1024) return;
    for (size_t i = 0; i < len; ++i) {
        if (val[i] < L' ') return;
    }
    std::memcpy(out.module_dll, val, len * sizeof(wchar_t));
    out.module_dll[len] = L'\0';
}

void set_module_pins_w(ConfigValues& out, const wchar_t* val, size_t len) {
    trim_wide(val, len);
    if (len == 0 || len >= 1024) return;
    uint8_t parsed[module_trust::MAX_SLOTS][32]{};
    size_t count = 0;
    if (!module_trust::parse_pins(val, len, parsed, module_trust::MAX_SLOTS, count) || count == 0) return;
    std::memcpy(out.module_sha256, val, len * sizeof(wchar_t));
    out.module_sha256[len] = L'\0';
}

bool apply_seed_w(ConfigValues& out, const wchar_t* val, size_t len) {
    trim_wide(val, len);
    if (len == 0 || w_ieq(val, len, L"auto") || w_ieq(val, len, L"random")) {
        out.has_hwid_seed = false;
        out.hwid_seed = 0;
        return true;
    }
    uint32_t parsed = 0;
    if (!parse_seed_str(val, len, parsed)) return false;
    out.has_hwid_seed = true;
    out.hwid_seed = parsed;
    return true;
}

void apply_ini_kv(ConfigValues& out, const char* key, size_t klen, const char* val, size_t vlen) {
    if (vlen >= 2 && ((val[0] == '"' && val[vlen - 1] == '"') || (val[0] == '\'' && val[vlen - 1] == '\''))) {
        ++val;
        vlen -= 2;
    }

    wchar_t wval[1024]{};
    int wlen = 0;
    if (vlen > 0) {
        wlen = MultiByteToWideChar(CP_UTF8, 0, val, static_cast<int>(vlen), wval, 1023);
        if (wlen <= 0) return;
        wval[wlen] = L'\0';
    }

    struct BoolKey {
        const char* name;
        uint32_t mask;
    };
    for (const auto& flag : FLAGS) {
        if (a_ieq(key, klen, flag.name)) {
            bool b = false;
            if (parse_bool_str(wval, static_cast<size_t>(wlen), b)) {
                set_bit(out.bits, flag.mask, b);
            }
            return;
        }
    }

    if (a_ieq(key, klen, "module_dll")) {
        set_module_dll_w(out, wval, static_cast<size_t>(wlen));
    } else if (a_ieq(key, klen, "module_sha256")) {
        set_module_pins_w(out, wval, static_cast<size_t>(wlen));
    } else if (a_ieq(key, klen, "hwid_seed")) {
        apply_seed_w(out, wval, static_cast<size_t>(wlen));
    }
}

bool load_ini_from_dir(ConfigValues& out) {
    size_t dlen = 0;
    const wchar_t* d = state::dir(dlen);
    wchar_t dir_buf[MAX_PATH]{};
    if (dlen == 0 && state::this_module()) {
        DWORD n = GetModuleFileNameW(static_cast<HMODULE>(state::this_module()), dir_buf, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            for (size_t i = n; i > 0; --i) {
                if (dir_buf[i - 1] == L'\\') {
                    d = dir_buf;
                    dlen = i - 1;
                    break;
                }
            }
        }
    }
    if (dlen == 0) return false;

    auto path = util::path(d, dlen, INI_FILE, wcslen(INI_FILE));
    if (path.empty()) return false;

    HANDLE h = CreateFileW(path.data(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER sz{};
    bool ok = GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 65536;
    if (ok) {
        std::vector<char> buf(static_cast<size_t>(sz.QuadPart));
        DWORD read = 0;
        if (ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &read, nullptr) && read > 0) {
            parse_ini_text(buf.data(), read, out);
            out.ini_loaded = true;
        } else {
            ok = false;
        }
    }
    CloseHandle(h);
    return ok;
}

BOOL CALLBACK init_once_cb(PINIT_ONCE, PVOID, PVOID*) {
    ConfigValues v{};
    init_defaults(v);

    struct RegEnvKey {
        const wchar_t* reg;
        const wchar_t* env;
        uint32_t mask;
    };
    static constexpr RegEnvKey REG_ENV_KEYS[] = {
        {L"DebugLog", L"EMU_DEBUG_LOG", BIT_DEBUG},
        {L"DebugConsole", L"EMU_DEBUG_CONSOLE", BIT_DEBUG_CONSOLE},
        {L"RotateHwid", L"EMU_ROTATE_HWID", BIT_ROTATE},
        {L"TlsEnable", L"EMU_TLS_ENABLE", BIT_TLS},
        {L"MuxWrite", L"EMU_MUX_WRITE", BIT_MUX},
        {L"ViolationEnable", L"EMU_VIOLATION_ENABLE", BIT_VIOLATION},
        {L"RandHwid", L"EMU_RAND_HWID", BIT_RAND_HWID},
        {L"RandId", L"EMU_RAND_ID", BIT_RAND_ID},
        {L"LoadModule", L"EMU_LOAD_MODULE", BIT_LOAD_MODULE},
        {L"Stealth", L"EMU_STEALTH", BIT_STEALTH},
        {L"StatusFile", L"EMU_STATUS_FILE", BIT_STATUS_FILE},
        {L"MultiInstance", L"EMU_MULTI_INSTANCE", BIT_MULTI_INSTANCE},
        {L"IatClean", L"EMU_IAT_CLEAN", BIT_IAT_CLEAN},
        {L"WinCrashDialog", L"EMU_WIN_CRASH_DIALOG", BIT_WIN_CRASH_DIALOG},
    };

    // 1. Registry overrides
    for (const auto& k : REG_ENV_KEYS) {
        bool val = false;
        if (reg_bool(k.reg, val)) set_bit(v.bits, k.mask, val);
    }

    // 2. emu.ini overrides
    load_ini_from_dir(v);

    // 3. Environment variable overrides (highest priority)
    for (const auto& k : REG_ENV_KEYS) {
        bool val = false;
        if (env_bool(k.env, val)) set_bit(v.bits, k.mask, val);
    }

    wchar_t rbuf[1024]{};
    size_t rlen = 0;
    if (reg_str(L"ModuleSha256", rbuf, 1024, rlen)) {
        set_module_pins_w(v, rbuf, rlen);
    }

    wchar_t ebuf[1024]{};
    size_t elen = 0;
    if (env_str(L"EMU_MODULE_DLL", ebuf, 1024, elen)) {
        set_module_dll_w(v, ebuf, elen);
    }
    if (env_str(L"EMU_MODULE_SHA256", ebuf, 1024, elen)) {
        set_module_pins_w(v, ebuf, elen);
    }
    if (env_str(L"EMU_HWID_SEED", ebuf, 260, elen)) {
        apply_seed_w(v, ebuf, elen);
    }
    bool obs = false;
    if (env_bool(L"EMU_OBSERVE", obs)) g_observe.store(obs, std::memory_order_release);

    // The config path is read from the environment once. Wipe every EMU_* var
    // afterwards so a later GetEnvironmentStringsW walk sees no config residue.
    scrub_env();

    if (state::this_module()) {
        wchar_t self_buf[MAX_PATH]{};
        DWORD sn = GetModuleFileNameW(static_cast<HMODULE>(state::this_module()), self_buf, MAX_PATH);
        if (sn > 0 && sn < MAX_PATH) {
            size_t start = 0;
            for (DWORD i = 0; i < sn; ++i) {
                if (self_buf[i] == L'\\' || self_buf[i] == L'/') start = i + 1;
            }
            size_t blen = sn - start;
            if (blen > 0 && blen < 260) {
                std::memcpy(g_self_dll_name, self_buf + start, blen * sizeof(wchar_t));
                g_self_dll_name[blen] = L'\0';
            }
        }
    }

    std::memcpy(g_module_dll, v.module_dll, sizeof(g_module_dll));
    std::memcpy(g_module_pins, v.module_sha256, sizeof(g_module_pins));
    g_hwid_seed.store(v.hwid_seed, std::memory_order_release);
    g_has_seed.store(v.has_hwid_seed, std::memory_order_release);
    g_ini_loaded.store(v.ini_loaded, std::memory_order_release);
    g_bits.store(v.bits, std::memory_order_release);
    return TRUE;
}

bool is_on(uint32_t mask) {
    return (g_bits.load(std::memory_order_acquire) & mask) != 0;
}

} // namespace

void init_defaults(ConfigValues& out) {
    out.bits = DEFAULT_BITS;
    out.has_hwid_seed = false;
    out.hwid_seed = 0;
    out.ini_loaded = false;
    std::memset(out.module_dll, 0, sizeof(out.module_dll));
    std::memcpy(out.module_dll, MODULE_DLL, sizeof(MODULE_DLL));
    std::memset(out.module_sha256, 0, sizeof(out.module_sha256));
}

bool parse_bool_str(const wchar_t* buf, size_t len, bool& out) {
    if (!buf || len == 0) return false;
    if (w_ieq(buf, len, L"1") || w_ieq(buf, len, L"true") || w_ieq(buf, len, L"on") || w_ieq(buf, len, L"yes")) {
        out = true;
        return true;
    }
    if (w_ieq(buf, len, L"0") || w_ieq(buf, len, L"false") || w_ieq(buf, len, L"off") || w_ieq(buf, len, L"no")) {
        out = false;
        return true;
    }
    return false;
}

bool parse_seed_str(const wchar_t* buf, size_t len, uint32_t& out) {
    if (!buf) return false;
    trim_wide(buf, len);
    if (len == 0) return false;

    if (len >= 3 && buf[0] == L'0' && (buf[1] == L'x' || buf[1] == L'X') && len <= 10) {
        uint32_t val = 0;
        bool all_hex = true;
        for (size_t i = 2; i < len; ++i) {
            wchar_t c = buf[i];
            uint32_t d = 0;
            if (c >= L'0' && c <= L'9')
                d = static_cast<uint32_t>(c - L'0');
            else if (c >= L'a' && c <= L'f')
                d = static_cast<uint32_t>(c - L'a' + 10);
            else if (c >= L'A' && c <= L'F')
                d = static_cast<uint32_t>(c - L'A' + 10);
            else {
                all_hex = false;
                break;
            }
            val = (val << 4) | d;
        }
        if (all_hex) {
            out = (val == 0) ? 0x9E3779B9u : val;
            return true;
        }
    }

    if (!valid_profile_w(buf, len)) return false;

    uint64_t hash = 0xcbf29ce484222325ULL;
    constexpr const char TAG[] = "emu-4080-profile-v1";
    for (size_t i = 0; i < sizeof(TAG) - 1; ++i) {
        hash ^= static_cast<uint8_t>(TAG[i]);
        hash *= 0x00000100000001B3ULL;
    }
    for (size_t i = 0; i < len; ++i) {
        uint16_t ch = static_cast<uint16_t>(buf[i]);
        hash ^= static_cast<uint8_t>(ch & 0xFF);
        hash *= 0x00000100000001B3ULL;
        if (ch > 0xFF) {
            hash ^= static_cast<uint8_t>(ch >> 8);
            hash *= 0x00000100000001B3ULL;
        }
    }
    uint64_t mixed = (hash ^ (hash >> 33)) * 0xff51afd7ed558ccdULL;
    uint32_t folded = static_cast<uint32_t>(mixed ^ (mixed >> 33)) ^ static_cast<uint32_t>(hash);
    out = (folded == 0) ? 0x9E3779B9u : folded;
    return true;
}

void parse_ini_text(const char* data, size_t len, ConfigValues& out) {
    if (!data || len == 0) return;
    size_t pos = 0;
    if (len >= 3 && static_cast<uint8_t>(data[0]) == 0xEF && static_cast<uint8_t>(data[1]) == 0xBB &&
        static_cast<uint8_t>(data[2]) == 0xBF) {
        pos = 3;
    }

    while (pos < len) {
        size_t eol = pos;
        while (eol < len && data[eol] != '\n')
            ++eol;
        const char* line = data + pos;
        size_t llen = eol - pos;
        pos = (eol < len) ? (eol + 1) : len;

        trim_ascii(line, llen);
        if (llen == 0 || line[0] == '#' || line[0] == ';' || line[0] == '[') continue;

        const char* eq = static_cast<const char*>(std::memchr(line, '=', llen));
        if (!eq) continue;

        const char* key = line;
        size_t klen = static_cast<size_t>(eq - line);
        const char* val = eq + 1;
        size_t vlen = llen - klen - 1;

        trim_ascii(key, klen);
        trim_ascii(val, vlen);
        if (klen == 0) continue;

        apply_ini_kv(out, key, klen, val, vlen);
    }
}

void init() {
    InitOnceExecuteOnce(&g_once, init_once_cb, nullptr, nullptr);
}

bool debug_log() {
    return is_on(BIT_DEBUG);
}
bool debug_console() {
    return is_on(BIT_DEBUG_CONSOLE);
}
bool rotate_hwid() {
    return is_on(BIT_ROTATE);
}
bool tls_enable() {
    return is_on(BIT_TLS);
}
bool mux_write() {
    return is_on(BIT_MUX);
}
bool violation_enable() {
    return is_on(BIT_VIOLATION);
}
bool rand_hwid() {
    return is_on(BIT_RAND_HWID);
}
bool rand_id() {
    return is_on(BIT_RAND_ID);
}
bool load_module() {
    return is_on(BIT_LOAD_MODULE);
}
bool stealth() {
    return is_on(BIT_STEALTH);
}
bool status_file() {
    return is_on(BIT_STATUS_FILE) && !is_on(BIT_STEALTH);
}
bool multi_instance() {
    return is_on(BIT_MULTI_INSTANCE);
}
bool iat_clean() {
    return is_on(BIT_IAT_CLEAN);
}
bool win_crash_dialog() {
    return is_on(BIT_WIN_CRASH_DIALOG);
}
const wchar_t* module_dll() {
    return g_module_dll;
}
const wchar_t* module_pins() {
    return g_module_pins;
}
const wchar_t* self_dll_name() {
    return g_self_dll_name;
}
bool has_hwid_seed() {
    return g_has_seed.load(std::memory_order_acquire);
}
uint32_t hwid_seed() {
    return g_hwid_seed.load(std::memory_order_acquire);
}
bool ini_loaded() {
    return g_ini_loaded.load(std::memory_order_acquire);
}
bool observe_requested() {
    return g_observe.load(std::memory_order_acquire);
}

void scrub_env() {
    std::vector<std::wstring> names;
    LPWCH block = GetEnvironmentStringsW();
    if (block) {
        for (const wchar_t* p = block; p && *p; p += std::wcslen(p) + 1) {
            if (p[0] == L'=') continue;
            if ((p[0] == L'E' || p[0] == L'e') && (p[1] == L'M' || p[1] == L'm') &&
                (p[2] == L'U' || p[2] == L'u') && p[3] == L'_') {
                const wchar_t* eq = std::wcschr(p, L'=');
                if (eq && eq > p) names.emplace_back(p, static_cast<size_t>(eq - p));
            }
        }
        FreeEnvironmentStringsW(block);
    }
    for (const auto& name : names) SetEnvironmentVariableW(name.c_str(), nullptr);
}

size_t flag_count() {
    return sizeof(FLAGS) / sizeof(FLAGS[0]);
}

const orion::emu_api::FlagInfo* flag_table() {
    return FLAGS;
}

bool flag_get(uint32_t mask) {
    return is_on(mask);
}

void flag_assign(uint32_t mask, bool value) {
    uint32_t cur = g_bits.load(std::memory_order_acquire);
    for (;;) {
        uint32_t next = value ? (cur | mask) : (cur & ~mask);
        if (g_bits.compare_exchange_weak(cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) return;
    }
}

bool parse_seed_profile(const char* profile, ConfigValues& out) {
    out.has_hwid_seed = false;
    out.hwid_seed = 0;
    if (!profile || profile[0] == '\0') return false;
    const size_t n = std::strlen(profile);
    if (n > 255) return false;

    wchar_t wbuf[256]{};
    const int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, profile, static_cast<int>(n), wbuf, 255);
    if (wlen <= 0) return false;
    const wchar_t* text = wbuf;
    size_t text_len = static_cast<size_t>(wlen);
    trim_wide(text, text_len);
    if (text_len == 0) return false;
    return apply_seed_w(out, text, text_len);
}

int seed_set(const char* profile) {
    ConfigValues v{};
    if (!parse_seed_profile(profile, v)) return -1;

    std::lock_guard<std::mutex> lock(g_seed_mu);
    if (v.has_hwid_seed) {
        state::set_seed(v.hwid_seed);
        hwid::store_profile_seed(v.hwid_seed);
        g_hwid_seed.store(v.hwid_seed, std::memory_order_release);
        g_has_seed.store(true, std::memory_order_release);
    } else {
        g_has_seed.store(false, std::memory_order_release);
        g_hwid_seed.store(0, std::memory_order_release);
    }
    return 1;
}

std::vector<std::wstring> parse_module_list(const wchar_t* spec) {
    std::vector<std::wstring> out;
    if (!spec || spec[0] == L'\0') return out;
    size_t len = wcslen(spec);
    size_t pos = 0;
    while (pos < len) {
        size_t sep = pos;
        while (sep < len && spec[sep] != L',' && spec[sep] != L';') {
            ++sep;
        }
        const wchar_t* item = spec + pos;
        size_t ilen = sep - pos;
        trim_wide(item, ilen);
        if (ilen >= 2 && ((item[0] == L'"' && item[ilen - 1] == L'"') ||
                          (item[0] == L'\'' && item[ilen - 1] == L'\''))) {
            ++item;
            ilen -= 2;
            trim_wide(item, ilen);
        }
        if (ilen > 0) {
            out.emplace_back(item, ilen);
        }
        pos = (sep < len) ? (sep + 1) : len;
    }
    return out;
}

} // namespace config
