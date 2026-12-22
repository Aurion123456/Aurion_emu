#include "hwid.hpp"
#include "config.hpp"
#include "detlog.hpp"
#include "profile.hpp"
#include "state.hpp"
#include "util.hpp"
#include "win.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstring>
#include <mutex>
#include <unordered_set>
#include <vector>

namespace hwid {

namespace {

using RegQExAFn = LSTATUS(WINAPI*)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegQExWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
using RegGetWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPCWSTR, DWORD, LPDWORD, PVOID, LPDWORD);
using RegGetAFn = LSTATUS(WINAPI*)(HKEY, LPCSTR, LPCSTR, DWORD, LPDWORD, PVOID, LPDWORD);
using FirmwareFn = UINT(WINAPI*)(DWORD, DWORD, PVOID, DWORD);
using AdaptersFn = ULONG(WINAPI*)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
using AdaptersInfoFn = ULONG(WINAPI*)(PIP_ADAPTER_INFO, PULONG);
using VolInfoFn = BOOL(WINAPI*)(LPCWSTR, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
using VolInfoAFn = BOOL(WINAPI*)(LPCSTR, LPSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPSTR, DWORD);
using VolInfoHandleFn = BOOL(WINAPI*)(HANDLE, LPWSTR, DWORD, LPDWORD, LPDWORD, LPDWORD, LPWSTR, DWORD);
using DeviceIoFn = BOOL(WINAPI*)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
using CompNameFn = BOOL(WINAPI*)(LPWSTR, LPDWORD);
using CompNameAFn = BOOL(WINAPI*)(LPSTR, LPDWORD);
using CompNameExWFn = BOOL(WINAPI*)(COMPUTER_NAME_FORMAT, LPWSTR, LPDWORD);
using CompNameExAFn = BOOL(WINAPI*)(COMPUTER_NAME_FORMAT, LPSTR, LPDWORD);
using HwProfileWFn = BOOL(WINAPI*)(LPHW_PROFILE_INFOW);
using HwProfileAFn = BOOL(WINAPI*)(LPHW_PROFILE_INFOA);
using SetupIdFn = BOOL(WINAPI*)(PVOID, PVOID, PWSTR, DWORD, PDWORD);
using SetupIdAFn = BOOL(WINAPI*)(PVOID, PVOID, PSTR, DWORD, PDWORD);
using CmDevIdAFn = ULONG(WINAPI*)(DWORD, PSTR, ULONG, ULONG);
using CmDevIdWFn = ULONG(WINAPI*)(DWORD, PWSTR, ULONG, ULONG);
using RegOpenExAFn = LSTATUS(WINAPI*)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
using RegOpenExWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
using RegCreateExAFn = LSTATUS(WINAPI*)(HKEY, LPCSTR, LPDWORD, LPSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY,
                                       LPDWORD);
using RegCreateExWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPDWORD, LPWSTR, DWORD, REGSAM, LPSECURITY_ATTRIBUTES, PHKEY,
                                       LPDWORD);
using RegEnumKeyExAFn = LSTATUS(WINAPI*)(HKEY, DWORD, LPSTR, LPDWORD, LPDWORD, LPSTR, LPDWORD, PFILETIME);
using RegEnumKeyExWFn = LSTATUS(WINAPI*)(HKEY, DWORD, LPWSTR, LPDWORD, LPDWORD, LPWSTR, LPDWORD, PFILETIME);
using RegQueryInfoKeyAFn = LSTATUS(WINAPI*)(HKEY, LPSTR, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD,
                                           LPDWORD, LPDWORD, LPDWORD, PFILETIME);
using RegQueryInfoKeyWFn = LSTATUS(WINAPI*)(HKEY, LPWSTR, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD, LPDWORD,
                                           LPDWORD, LPDWORD, LPDWORD, PFILETIME);
using RegCloseKeyFn = LSTATUS(WINAPI*)(HKEY);
using EnumDispDevWFn = BOOL(WINAPI*)(LPCWSTR, DWORD, PDISPLAY_DEVICEW, DWORD);
using EnumDispDevAFn = BOOL(WINAPI*)(LPCSTR, DWORD, PDISPLAY_DEVICEA, DWORD);
using EnumAdaptersFn = HRESULT(STDMETHODCALLTYPE*)(void*, UINT, void**);
using AdapterDescFn = HRESULT(STDMETHODCALLTYPE*)(void*, void*);
using EnumAdapterByLuidFn = HRESULT(STDMETHODCALLTYPE*)(void*, LUID, const void*, void**);
using EnumAdapterByPrefFn = HRESULT(STDMETHODCALLTYPE*)(void*, UINT, UINT, const void*, void**);
using CreateDxgiFn = HRESULT(WINAPI*)(const void*, void**);
using CreateDxgi1Fn = HRESULT(WINAPI*)(const void*, void**);
using CreateDxgi2Fn = HRESULT(WINAPI*)(UINT, const void*, void**);
using DispConfigGetDevInfoFn = LONG(WINAPI*)(void*);
using GetIfEntryFn = DWORD(WINAPI*)(PMIB_IFROW);
using GetIfTableFn = DWORD(WINAPI*)(PMIB_IFTABLE, PULONG, BOOL);
using GetIfEntry2Fn = ULONG(WINAPI*)(PMIB_IF_ROW2);
using GetIfTable2Fn = ULONG(WINAPI*)(PMIB_IF_TABLE2*);

std::atomic<void*> g_dc_get_dev_info{nullptr};
std::atomic<void*> g_if_entry{nullptr};
std::atomic<void*> g_if_table{nullptr};
std::atomic<void*> g_if_entry2{nullptr};
std::atomic<void*> g_if_table2{nullptr};
std::atomic<void*> g_reg_qexa{nullptr};
std::atomic<void*> g_reg_qexw{nullptr};
std::atomic<void*> g_reg_getw{nullptr};
std::atomic<void*> g_reg_geta{nullptr};
std::atomic<void*> g_vol_info{nullptr};
std::atomic<void*> g_vol_info_a{nullptr};
std::atomic<void*> g_vol_info_handle{nullptr};
std::atomic<void*> g_device_io{nullptr};
std::atomic<void*> g_comp_name{nullptr};
std::atomic<void*> g_comp_name_a{nullptr};
std::atomic<void*> g_comp_name_ex_w{nullptr};
std::atomic<void*> g_comp_name_ex_a{nullptr};
std::atomic<void*> g_hw_profile_w{nullptr};
std::atomic<void*> g_hw_profile_a{nullptr};
std::atomic<void*> g_adapters_info{nullptr};
std::atomic<void*> g_setup_id{nullptr};
std::atomic<void*> g_setup_id_a{nullptr};
std::atomic<void*> g_cm_dev_id_a{nullptr};
std::atomic<void*> g_cm_dev_id_w{nullptr};
std::atomic<void*> g_reg_open_a{nullptr};
std::atomic<void*> g_reg_open_w{nullptr};
std::atomic<void*> g_reg_create_a{nullptr};
std::atomic<void*> g_reg_create_w{nullptr};
std::atomic<void*> g_reg_enumkey_a{nullptr};
std::atomic<void*> g_reg_enumkey_w{nullptr};
std::atomic<void*> g_reg_qinfo_a{nullptr};
std::atomic<void*> g_reg_qinfo_w{nullptr};
std::atomic<void*> g_reg_close{nullptr};
std::atomic<void*> g_enum_disp_dev_w{nullptr};
std::atomic<void*> g_enum_disp_dev_a{nullptr};
std::atomic<void*> g_create_dxgi{nullptr};
std::atomic<void*> g_create_dxgi1{nullptr};
std::atomic<void*> g_create_dxgi2{nullptr};

bool readable_bytes(const void* ptr, size_t bytes) {
    if (!ptr || bytes == 0) return false;
    uintptr_t at = reinterpret_cast<uintptr_t>(ptr);
    const uintptr_t end = at + bytes;
    if (end < at) return false;
    while (at < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(at), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return false;
        switch (mbi.Protect & 0xFF) {
        case PAGE_READONLY:
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            break;
        default:
            return false;
        }
        const uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t region_end = region_base + mbi.RegionSize;
        if (region_end < region_base || at < region_base || at >= region_end) return false;
        at = std::min(end, region_end);
    }
    return true;
}

size_t readable_extent(const void* ptr, size_t cap) {
    if (!ptr || cap == 0) return 0;
    uintptr_t at = reinterpret_cast<uintptr_t>(ptr);
    const uintptr_t end = at + cap;
    if (end < at) return 0;
    size_t total = 0;
    while (at < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<LPCVOID>(at), &mbi, sizeof(mbi)) != sizeof(mbi)) break;
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) break;
        const DWORD prot = mbi.Protect & 0xFF;
        if (prot != PAGE_READONLY && prot != PAGE_READWRITE && prot != PAGE_WRITECOPY && prot != PAGE_EXECUTE_READ &&
            prot != PAGE_EXECUTE_READWRITE && prot != PAGE_EXECUTE_WRITECOPY) {
            break;
        }
        const uintptr_t region_base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const uintptr_t region_end = region_base + mbi.RegionSize;
        if (region_end < region_base || at < region_base || at >= region_end) break;
        const uintptr_t step = std::min(end, region_end);
        total += static_cast<size_t>(step - at);
        at = step;
    }
    return total;
}

struct AdapterRecord {
    void* obj;
    void** orig;
    size_t slots;
    uint32_t idx;
};

struct FactoryRecord {
    void* obj;
    void** orig;
    size_t slots;
};

std::mutex g_dxgi_mu;
std::vector<AdapterRecord> g_adapter_records;
std::vector<FactoryRecord> g_factory_records;

struct GpuProfile {
    const char* name;
    uint16_t vendor;
    uint16_t device;
    uint32_t subsys;
    uint8_t rev;
    uint32_t vram_mb;
};

constexpr GpuProfile kGpus[] = {
    {"NVIDIA GeForce RTX 4070", 0x10DE, 0x2786, 0x14631028u, 0xA1, 12288},
    {"NVIDIA GeForce RTX 3060", 0x10DE, 0x2504, 0x86871028u, 0xA1, 12288},
    {"AMD Radeon RX 7800 XT", 0x1002, 0x747E, 0xE41A1002u, 0xC8, 16384},
    {"Intel(R) UHD Graphics 770", 0x8086, 0x4680, 0x000C1028u, 0x0C, 512},
};
constexpr size_t kGpuCount = sizeof(kGpus) / sizeof(kGpus[0]);

constexpr uint32_t SALT_GPU = 0x47505531u;
constexpr uint32_t SALT_MON = 0x4D4F4E31u;

constexpr uint32_t SALT_GUID = 0x4D475549u;
constexpr uint32_t SALT_PROFILE = 0x50524F46u;
constexpr uint32_t SALT_VOLUME = 0x564F4C31u;
constexpr uint32_t SALT_NAME = 0x434F4D50u;
constexpr uint32_t SALT_DISK = 0x4449534Bu;
constexpr uint32_t SALT_SETUP = 0x53455455u;
constexpr uint32_t SALT_MAC = 0x4D414333u;
constexpr uint32_t SALT_SMBIOS = 0x534D4249u;
constexpr DWORD IOCTL_STORAGE_QUERY_PROPERTY_VAL = 0x002D1400u;

constexpr wchar_t PROFILE_REG_PATH[] = L"Software\\Emu4080";
constexpr wchar_t PROFILE_SEED_VALUE[] = L"ProfileSeed";

std::atomic<uint8_t> g_seed_mode{0};
constexpr uint8_t SEED_OFF = 0;
constexpr uint8_t SEED_EXPLICIT = 1;
constexpr uint8_t SEED_ROTATE = 2;
constexpr uint8_t SEED_PERSISTED = 3;
constexpr uint8_t SEED_STABLE = 4;
constexpr uint8_t SEED_FALLBACK = 5;

bool read_profile_seed(uint32_t& out) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, PROFILE_REG_PATH, 0, KEY_READ, &key) != ERROR_SUCCESS) return false;
    DWORD data = 0;
    DWORD kind = 0;
    DWORD bytes = sizeof(data);
    LSTATUS st = RegQueryValueExW(key, PROFILE_SEED_VALUE, nullptr, &kind, reinterpret_cast<BYTE*>(&data), &bytes);
    RegCloseKey(key);
    if (st != ERROR_SUCCESS || kind != REG_DWORD || bytes != sizeof(data) || data == 0) return false;
    out = data;
    return true;
}

bool write_profile_seed(uint32_t value) {
    if (value == 0) return false;
    HKEY key = nullptr;
    if (RegCreateKeyExW(HKEY_CURRENT_USER, PROFILE_REG_PATH, 0, nullptr, 0, KEY_SET_VALUE, nullptr, &key, nullptr) !=
        ERROR_SUCCESS) {
        return false;
    }
    LSTATUS st = RegSetValueExW(key, PROFILE_SEED_VALUE, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value),
                                sizeof(value));
    RegCloseKey(key);
    return st == ERROR_SUCCESS;
}

constexpr uint64_t SRC_FIRMWARE = 1;
constexpr uint64_t SRC_ADAPTERS = 2;
constexpr uint64_t SRC_VOLUME = 4;
constexpr uint64_t SRC_DEVICE = 5;
constexpr uint64_t SRC_NAME = 6;
constexpr uint64_t SRC_SETUP = 7;

constexpr char ALNUM[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
constexpr char HEX_LOWER[] = "0123456789abcdef";
constexpr char HEX_UPPER[] = "0123456789ABCDEF";

uint8_t ascii_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32) : c;
}

bool eq_ignore_case(const char* a, size_t alen, const char* b, size_t blen) {
    if (alen != blen) return false;
    for (size_t i = 0; i < alen; ++i) {
        if (ascii_lower(static_cast<uint8_t>(a[i])) != ascii_lower(static_cast<uint8_t>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool wstr_eq_ignore_case(const wchar_t* w, const char* want) {
    size_t n = wcslen(w);
    size_t wn = std::strlen(want);
    if (n != wn) return false;
    for (size_t i = 0; i < n; ++i) {
        if (w[i] > 0x7F || ascii_lower(static_cast<uint8_t>(w[i])) != ascii_lower(static_cast<uint8_t>(want[i]))) {
            return false;
        }
    }
    return true;
}

bool is_guid_key_a(const char* name) {
    if (reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    size_t n = 0;
    while (name[n] != '\0') {
        if (++n > 32) return false;
    }
    return eq_ignore_case(name, n, "MachineGuid", 11) || eq_ignore_case(name, n, "HwProfileGuid", 13);
}

bool is_guid_key_w(const wchar_t* name) {
    if (reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    return wstr_eq_ignore_case(name, "MachineGuid") || wstr_eq_ignore_case(name, "HwProfileGuid");
}

void spoof_guid_str_a(uint8_t* buf, uint32_t cap, uint32_t salt) {
    if (!buf || cap < 37) return;
    bool braced = (buf[0] == '{');
    uint32_t need = braced ? 39 : 37;
    if (cap < need) return;

    uint32_t s = state::seed() ^ salt;
    uint8_t b[16]{};
    for (size_t i = 0; i < 16; ++i) {
        if ((i & 3) == 0) util::xors(s);
        b[i] = static_cast<uint8_t>(s >> ((i & 3) * 8));
    }
    b[6] = static_cast<uint8_t>((b[6] & 0x0F) | 0x40);
    b[8] = static_cast<uint8_t>((b[8] & 0x3F) | 0x80);

    uint8_t tmp[40]{};
    size_t n = 0;
    if (braced) tmp[n++] = '{';
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) tmp[n++] = '-';
        tmp[n++] = static_cast<uint8_t>(HEX_LOWER[b[i] >> 4]);
        tmp[n++] = static_cast<uint8_t>(HEX_LOWER[b[i] & 0x0F]);
    }
    if (braced) tmp[n++] = '}';
    tmp[n] = '\0';

    size_t copy = std::min<size_t>(n, cap - 1);
    std::memcpy(buf, tmp, copy);
    buf[copy] = '\0';
}

void spoof_guid_str_w(wchar_t* buf, uint32_t bytes, uint32_t salt) {
    if (!buf || bytes < 37 * 2) return;
    uint8_t tmp[48]{};
    if (buf[0] == L'{') tmp[0] = '{';
    spoof_guid_str_a(tmp, sizeof(tmp), salt);
    size_t n = 0;
    while (n < sizeof(tmp) && tmp[n] != '\0')
        ++n;
    if ((n + 1) * 2 > bytes) return;
    for (size_t i = 0; i <= n; ++i) {
        buf[i] = static_cast<wchar_t>(tmp[i]);
    }
}

void fill_alnum(uint8_t* out, size_t len, uint32_t seed_val, uint32_t salt);

// Locate a 1-based SMBIOS string inside an entry's string table.
bool smbios_string(uint8_t* entry, size_t elen, uint8_t* end, uint8_t index, uint8_t*& out, size_t& out_len) {
    if (index == 0) return false;
    uint8_t* p = entry + elen;
    for (uint8_t i = 1; i <= index; ++i) {
        if (p >= end) return false;
        uint8_t* q = p;
        while (q < end && *q != 0)
            ++q;
        if (q >= end) return false;
        if (i == index) {
            out = p;
            out_len = static_cast<size_t>(q - p);
            return out_len != 0;
        }
        if (q + 1 >= end || q[1] == 0) return false;
        p = q + 1;
    }
    return false;
}

void smbios_impl(uint8_t* buf, size_t len, uint32_t seed_val) {
    if (!buf || len < 8) return;
    uint32_t table_len = 0;
    std::memcpy(&table_len, buf + 4, 4);
    uint8_t* p = buf + 8;
    uint8_t* end = p + std::min<size_t>(table_len, len - 8);

    while (p + 4 <= end) {
        const uint8_t type = p[0];
        const size_t elen = p[1];
        if (elen < 4 || p + elen > end) break;
        if (type == 1 && elen >= 24) {
            uint32_t s = seed_val ^ 0xA511E9B3u;
            for (size_t i = 0; i < 16; ++i) {
                if ((i & 3) == 0) util::xors(s);
                p[8 + i] = static_cast<uint8_t>(s >> ((i & 3) * 8));
            }
            p[14] = static_cast<uint8_t>((p[14] & 0x0F) | 0x40);
            p[16] = static_cast<uint8_t>((p[16] & 0x3F) | 0x80);
        }
        // System / baseboard / chassis serial number strings keep their
        // length and position, only the characters follow the profile seed.
        if ((type == 1 || type == 2 || type == 3) && elen >= 8) {
            uint8_t* text = nullptr;
            size_t text_len = 0;
            if (smbios_string(p, elen, end, p[7], text, text_len)) {
                fill_alnum(text, text_len, seed_val, SALT_SMBIOS ^ (static_cast<uint32_t>(type) << 8));
            }
        }
        uint8_t* scan = p + elen;
        while (scan + 1 < end && (scan[0] != 0 || scan[1] != 0)) {
            ++scan;
        }
        if (scan + 1 >= end) break;
        p = scan + 2;
    }
}

bool read_machine_guid(uint8_t* out, size_t& out_len) {
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ, &key) != ERROR_SUCCESS) {
        return false;
    }
    DWORD size = 0;
    DWORD kind = 0;
    if (RegQueryValueExW(key, L"MachineGuid", nullptr, &kind, nullptr, &size) != ERROR_SUCCESS || size == 0 ||
        size > 512) {
        RegCloseKey(key);
        return false;
    }
    DWORD got = size;
    LSTATUS st = RegQueryValueExW(key, L"MachineGuid", nullptr, &kind, out, &got);
    RegCloseKey(key);
    if (st != ERROR_SUCCESS || got == 0) return false;
    while (got >= 2 && out[got - 1] == 0 && out[got - 2] == 0) {
        got -= 2;
    }
    if (got == 0) return false;
    out_len = got;
    return true;
}

bool stable_seed(uint32_t& out) {
    uint8_t guid[514]{};
    size_t guid_len = 0;
    if (!read_machine_guid(guid, guid_len)) return false;
    static constexpr uint8_t tag[] = "emu-4080-hwid-v1";
    out = derive_seed(tag, sizeof(tag) - 1, guid, guid_len);
    return true;
}

bool rotating_seed(uint32_t& out) {
    uint32_t random = 0;
    NTSTATUS st = BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(&random), 4, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    uint64_t tick = GetTickCount64();
    uint64_t pid = GetCurrentProcessId();
    uint64_t mix = tick ^ (pid << 32);

    static constexpr uint8_t tag1[] = "emu-4080-hwid-rotate-v1";
    static constexpr uint8_t tag2[] = "emu-4080-hwid-clock-v1";
    uint32_t clock = derive_seed(tag1, sizeof(tag1) - 1, reinterpret_cast<const uint8_t*>(&random), 4) ^
                     derive_seed(tag2, sizeof(tag2) - 1, reinterpret_cast<const uint8_t*>(&mix), 8);
    if (st < 0 || clock == 0) return false;
    out = clock;
    return true;
}

void fill_alnum(uint8_t* out, size_t len, uint32_t seed_val, uint32_t salt) {
    uint32_t s = seed_val ^ salt;
    for (size_t i = 0; i < len; ++i) {
        if ((i & 3) == 0) util::xors(s);
        uint8_t byte = static_cast<uint8_t>(s >> ((i & 3) * 8));
        out[i] = static_cast<uint8_t>(ALNUM[byte % 36]);
    }
}

uint32_t hash_wide(const wchar_t* text) {
    uint32_t h = 0x811C9DC5u;
    if (!text) return h;
    for (size_t i = 0; i < 260 && text[i] != L'\0'; ++i) {
        h ^= static_cast<uint32_t>(text[i]);
        h *= 0x01000193u;
    }
    return h;
}

void machine_name_chars(uint32_t seed_val, uint8_t out[16]) {
    fill_alnum(out, 15, seed_val, SALT_NAME);
    static constexpr char kPrefix[] = "DESKTOP-";
    std::memcpy(out, kPrefix, 8);
    out[15] = 0;
}

wchar_t upper_ascii(wchar_t c) {
    return (c >= L'a' && c <= L'z') ? static_cast<wchar_t>(c - 32) : c;
}

// Normalise a volume root to "X:\" (or a \\server\share\ UNC root) in upper
// case so a path resolved from a handle and the client's literal root agree.
size_t normalize_root(const wchar_t* root, wchar_t* out, size_t cap) {
    if (!root || !out || cap < 2) return 0;
    const wchar_t* p = root;
    if (p[0] == L'\\' && p[1] == L'\\' && (p[2] == L'?' || p[2] == L'.') && p[3] == L'\\') p += 4;
    else if (p[0] == L'\\' && p[1] == L'?' && p[2] == L'?' && p[3] == L'\\') p += 4;
    const wchar_t* unc = nullptr;
    if (p[0] == L'U' && p[1] == L'N' && p[2] == L'C' && p[3] == L'\\') unc = p + 4;
    else if (p[0] == L'\\' && p[1] == L'\\') unc = p + 2;
    if (unc) {
        wchar_t tmp[MAX_PATH]{};
        tmp[0] = L'\\';
        tmp[1] = L'\\';
        size_t n = 2;
        for (const wchar_t* q = unc; *q && n + 1 < MAX_PATH; ++q) tmp[n++] = upper_ascii(*q);
        size_t cut = n;
        size_t slashes = 2;
        for (size_t i = 2; i < n; ++i) {
            if (tmp[i] == L'\\' && ++slashes == 4) {
                cut = i + 1;
                break;
            }
        }
        if (cut > cap - 1) cut = cap - 1;
        std::memcpy(out, tmp, cut * sizeof(wchar_t));
        if (cut < cap - 1 && (cut == 0 || out[cut - 1] != L'\\')) {
            out[cut++] = L'\\';
        }
        out[cut] = 0;
        return cut;
    }
    if (p[0] != 0 && p[1] == L':' && cap >= 4) {
        out[0] = upper_ascii(p[0]);
        out[1] = L':';
        out[2] = L'\\';
        out[3] = 0;
        return 3;
    }
    size_t n = 0;
    while (p[n] && n + 1 < cap) {
        out[n] = upper_ascii(p[n]);
        ++n;
    }
    while (n > 1 && out[n - 1] == L'\\')
        --n;
    out[n] = 0;
    return n;
}

uint32_t volume_serial_key(uint32_t seed_val, const wchar_t* root) {
    wchar_t norm[MAX_PATH]{};
    normalize_root(root, norm, MAX_PATH);
    uint32_t s = seed_val ^ hash_wide(norm) ^ SALT_VOLUME;
    util::xors(s);
    return s;
}

void fill_mac(uint32_t seed_val, uint32_t if_index, uint8_t* mac, size_t len) {
    if (!mac || len == 0) return;
    uint32_t s = seed_val ^ if_index ^ SALT_MAC;
    for (size_t j = 0; j < len; ++j) {
        if ((j & 3) == 0) util::xors(s);
        mac[j] = static_cast<uint8_t>(s >> ((j & 3) * 8));
    }
    mac[0] = static_cast<uint8_t>((mac[0] | 2u) & 0xFEu);
}

uint32_t reg_guid_salt_a(const char* name) {
    if (!name) return SALT_GUID;
    size_t n = 0;
    while (name[n] != '\0') {
        if (++n > 32) return SALT_GUID;
    }
    return eq_ignore_case(name, n, "HwProfileGuid", 13) ? SALT_PROFILE : SALT_GUID;
}

uint32_t reg_guid_salt_w(const wchar_t* name) {
    if (!name) return SALT_GUID;
    return wstr_eq_ignore_case(name, "HwProfileGuid") ? SALT_PROFILE : SALT_GUID;
}

UINT WINAPI hook_firmware(DWORD provider, DWORD id, PVOID buf, DWORD len) {
    void* real = state::firmware();
    if (!real) return 0;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_FIRMWARE, provider, id, 0);
    UINT got = reinterpret_cast<FirmwareFn>(real)(provider, id, buf, len);
    if (config::rand_hwid() && provider == 0x52534D42u && buf && got != 0 && got <= len) {
        smbios_impl(static_cast<uint8_t*>(buf), got, state::seed());
    }
    return got;
}

ULONG WINAPI hook_adapters(ULONG family, ULONG flags, PVOID reserved, PIP_ADAPTER_ADDRESSES buf, PULONG size) {
    ULONG cap = size ? *size : 0;
    void* real = state::adapters();
    ULONG st = real ? reinterpret_cast<AdaptersFn>(real)(family, flags, reserved, buf, size)
                    : static_cast<ULONG>(ERROR_INVALID_FUNCTION);
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_ADAPTERS, family, flags, 0);
    if (!config::rand_hwid() || st != 0 || !buf || !size || cap == 0) return st;

    uintptr_t lo = reinterpret_cast<uintptr_t>(buf);
    uintptr_t hi = lo + cap;
    if (hi < lo) return st;

    PIP_ADAPTER_ADDRESSES cur = buf;
    for (size_t i = 0; i < 256 && cur; ++i) {
        uintptr_t at = reinterpret_cast<uintptr_t>(cur);
        if (at < lo || at > hi || hi - at < sizeof(IP_ADAPTER_ADDRESSES)) break;
        uint32_t n = std::min<uint32_t>(cur->PhysicalAddressLength, MAX_ADAPTER_ADDRESS_LENGTH);
        fill_mac(state::seed(), cur->IfIndex, cur->PhysicalAddress, n);
        cur = cur->Next;
    }
    return st;
}

ULONG WINAPI hook_adapters_info(PIP_ADAPTER_INFO buf, PULONG size) {
    ULONG cap = size ? *size : 0;
    auto fn = reinterpret_cast<AdaptersInfoFn>(g_adapters_info.load(std::memory_order_acquire));
    ULONG st = fn ? fn(buf, size) : static_cast<ULONG>(ERROR_INVALID_FUNCTION);
    if (!config::rand_hwid() || st != ERROR_SUCCESS || !buf || !size || cap == 0) return st;
    uintptr_t lo = reinterpret_cast<uintptr_t>(buf);
    uintptr_t hi = lo + cap;
    if (hi < lo) return st;
    PIP_ADAPTER_INFO cur = buf;
    for (size_t i = 0; i < 256 && cur; ++i) {
        uintptr_t at = reinterpret_cast<uintptr_t>(cur);
        if (at < lo || at > hi || hi - at < sizeof(IP_ADAPTER_INFO)) break;
        uint32_t n = std::min<uint32_t>(cur->AddressLength, MAX_ADAPTER_ADDRESS_LENGTH);
        fill_mac(state::seed(), cur->Index, cur->Address, n);
        cur = cur->Next;
    }
    return st;
}

void spoof_mib_if_row(MIB_IFROW* row) {
    if (!row || !config::rand_hwid()) return;
    uint32_t n = std::min<uint32_t>(row->dwPhysAddrLen, MAXLEN_PHYSADDR);
    if (n == 0 || n > sizeof(row->bPhysAddr)) return;
    fill_mac(state::seed(), row->dwIndex, row->bPhysAddr, n);
}

void spoof_mib_if_row2(MIB_IF_ROW2* row) {
    if (!row || !config::rand_hwid()) return;
    uint32_t n = std::min<uint32_t>(row->PhysicalAddressLength, IF_MAX_PHYS_ADDRESS_LENGTH);
    if (n == 0) return;
    fill_mac(state::seed(), row->InterfaceIndex, row->PhysicalAddress, n);
    std::memcpy(row->PermanentPhysicalAddress, row->PhysicalAddress, n);
}

DWORD WINAPI hook_if_entry(PMIB_IFROW row) {
    auto fn = reinterpret_cast<GetIfEntryFn>(g_if_entry.load(std::memory_order_acquire));
    DWORD st = fn ? fn(row) : ERROR_INVALID_FUNCTION;
    if (st == NO_ERROR) spoof_mib_if_row(row);
    return st;
}

DWORD WINAPI hook_if_table(PMIB_IFTABLE table, PULONG size, BOOL order) {
    auto fn = reinterpret_cast<GetIfTableFn>(g_if_table.load(std::memory_order_acquire));
    DWORD st = fn ? fn(table, size, order) : ERROR_INVALID_FUNCTION;
    if (st == NO_ERROR && config::rand_hwid() && table && size) {
        const DWORD header = static_cast<DWORD>(offsetof(MIB_IFTABLE, table));
        if (*size >= header) {
            uint32_t count = table->dwNumEntries;
            if (count > 4096) count = 4096;
            const DWORD max_count = (*size - header) / sizeof(MIB_IFROW);
            if (count > max_count) count = max_count;
            for (uint32_t i = 0; i < count; ++i) spoof_mib_if_row(&table->table[i]);
        }
    }
    return st;
}

ULONG WINAPI hook_if_entry2(PMIB_IF_ROW2 row) {
    auto fn = reinterpret_cast<GetIfEntry2Fn>(g_if_entry2.load(std::memory_order_acquire));
    ULONG st = fn ? fn(row) : static_cast<ULONG>(ERROR_INVALID_FUNCTION);
    if (st == NO_ERROR) spoof_mib_if_row2(row);
    return st;
}

ULONG WINAPI hook_if_table2(PMIB_IF_TABLE2* out) {
    auto fn = reinterpret_cast<GetIfTable2Fn>(g_if_table2.load(std::memory_order_acquire));
    ULONG st = fn ? fn(out) : static_cast<ULONG>(ERROR_INVALID_FUNCTION);
    if (st == NO_ERROR && config::rand_hwid() && out && *out) {
        PMIB_IF_TABLE2 tbl = *out;
        const size_t header = offsetof(MIB_IF_TABLE2, Table);
        const size_t avail = readable_extent(tbl, header + 4096u * sizeof(MIB_IF_ROW2));
        uint32_t count = std::min<uint32_t>(tbl->NumEntries, 4096);
        if (avail < header) {
            count = 0;
        } else {
            const size_t max_count = (avail - header) / sizeof(MIB_IF_ROW2);
            if (count > max_count) count = static_cast<uint32_t>(max_count);
        }
        for (uint32_t i = 0; i < count; ++i) spoof_mib_if_row2(&tbl->Table[i]);
    }
    return st;
}

BOOL WINAPI hook_vol_info(LPCWSTR root, LPWSTR vol_name, DWORD vol_len, LPDWORD serial, LPDWORD max_len, LPDWORD flags,
                          LPWSTR fs_name, DWORD fs_len) {
    void* real = g_vol_info.load(std::memory_order_acquire);
    if (!real) return FALSE;
    BOOL ok = reinterpret_cast<VolInfoFn>(real)(root, vol_name, vol_len, serial, max_len, flags, fs_name, fs_len);
    if (config::rand_hwid() && ok && serial) {
        *serial = volume_serial_key(state::seed(), root);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_VOLUME, static_cast<uint64_t>(ok), serial ? *serial : 0, 0);
    return ok;
}

BOOL WINAPI hook_vol_info_a(LPCSTR root, LPSTR vol_name, DWORD vol_len, LPDWORD serial, LPDWORD max_len, LPDWORD flags,
                            LPSTR fs_name, DWORD fs_len) {
    void* real = g_vol_info_a.load(std::memory_order_acquire);
    if (!real) return FALSE;
    BOOL ok = reinterpret_cast<VolInfoAFn>(real)(root, vol_name, vol_len, serial, max_len, flags, fs_name, fs_len);
    if (config::rand_hwid() && ok && serial) {
        wchar_t wide[MAX_PATH]{};
        if (root) {
            int n = MultiByteToWideChar(CP_ACP, 0, root, -1, wide, MAX_PATH);
            if (n <= 0) wide[0] = L'\0';
        }
        *serial = volume_serial_key(state::seed(), wide);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_VOLUME, static_cast<uint64_t>(ok), serial ? *serial : 0, 0);
    return ok;
}

BOOL WINAPI hook_vol_info_handle(HANDLE file, LPWSTR vol_name, DWORD vol_len, LPDWORD serial, LPDWORD max_len,
                                 LPDWORD flags, LPWSTR fs_name, DWORD fs_len) {
    auto fn = reinterpret_cast<VolInfoHandleFn>(g_vol_info_handle.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    BOOL ok = fn(file, vol_name, vol_len, serial, max_len, flags, fs_name, fs_len);
    if (config::rand_hwid() && ok && serial) {
        wchar_t path[MAX_PATH]{};
        DWORD n = GetFinalPathNameByHandleW(file, path, MAX_PATH, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (n > 0 && n < MAX_PATH) {
            *serial = volume_serial_key(state::seed(), path);
        }
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_VOLUME, static_cast<uint64_t>(ok), serial ? *serial : 0, 0);
    return ok;
}

BOOL WINAPI hook_device_io(HANDLE device, DWORD code, LPVOID input, DWORD input_len, LPVOID output, DWORD output_len,
                           LPDWORD returned, LPOVERLAPPED overlapped) {
    void* real = g_device_io.load(std::memory_order_acquire);
    if (!real) return FALSE;
    BOOL ok =
        reinterpret_cast<DeviceIoFn>(real)(device, code, input, input_len, output, output_len, returned, overlapped);
    if (code != IOCTL_STORAGE_QUERY_PROPERTY_VAL) return ok;
    DWORD bytes = returned ? std::min(*returned, output_len) : output_len;
    if (config::rand_hwid() && ok && output && bytes >= 28) {
        auto* base = static_cast<uint8_t*>(output);
        uint32_t offset = 0;
        std::memcpy(&offset, base + 24, 4);
        if (offset != 0 && offset < bytes) {
            size_t limit = std::min<size_t>(bytes - offset, 64);
            size_t len = 0;
            while (len < limit && base[offset + len] != 0)
                ++len;
            if (len != 0 && len < limit) {
                fill_alnum(base + offset, len, state::seed(), SALT_DISK ^ offset);
            }
        }
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_DEVICE, code, static_cast<uint64_t>(ok), bytes);
    return ok;
}

BOOL WINAPI hook_comp_name(LPWSTR buf, LPDWORD size) {
    auto fn = reinterpret_cast<CompNameFn>(g_comp_name.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    DWORD cap_in = size ? *size : 0;
    BOOL ok = fn(buf, size);
    DWORD err = ok ? 0 : GetLastError();
    if (!config::rand_hwid() || !buf || !size) {
        if (!ok) SetLastError(err);
        return ok;
    }
    if (!ok && err != ERROR_BUFFER_OVERFLOW) {
        SetLastError(err);
        return FALSE;
    }
    uint8_t name[16]{};
    machine_name_chars(state::seed(), name);
    if (cap_in < 16) {
        *size = 16;
        SetLastError(ERROR_BUFFER_OVERFLOW);
        return FALSE;
    }
    for (size_t i = 0; i < 15; ++i)
        buf[i] = static_cast<wchar_t>(name[i]);
    buf[15] = L'\0';
    *size = 15;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_NAME, static_cast<uint64_t>(ok), *size, 0);
    return TRUE;
}

BOOL WINAPI hook_comp_name_a(LPSTR buf, LPDWORD size) {
    auto fn = reinterpret_cast<CompNameAFn>(g_comp_name_a.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    DWORD cap_in = size ? *size : 0;
    BOOL ok = fn(buf, size);
    DWORD err = ok ? 0 : GetLastError();
    if (!config::rand_hwid() || !buf || !size) {
        if (!ok) SetLastError(err);
        return ok;
    }
    if (!ok && err != ERROR_BUFFER_OVERFLOW) {
        SetLastError(err);
        return FALSE;
    }
    uint8_t name[16]{};
    machine_name_chars(state::seed(), name);
    if (cap_in < 16) {
        *size = 16;
        SetLastError(ERROR_BUFFER_OVERFLOW);
        return FALSE;
    }
    std::memcpy(buf, name, 16);
    *size = 15;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_NAME, static_cast<uint64_t>(ok), *size, 0);
    return TRUE;
}

// 0 = hostname (same as GetComputerName), 1 = empty DNS domain, -1 = untouched.
int machine_ex_kind(COMPUTER_NAME_FORMAT type) {
    switch (type) {
    case ComputerNameNetBIOS:
    case ComputerNameDnsHostname:
    case ComputerNamePhysicalNetBIOS:
    case ComputerNamePhysicalDnsHostname:
    case ComputerNameDnsFullyQualified:
    case ComputerNamePhysicalDnsFullyQualified:
        return 0;
    case ComputerNameDnsDomain:
    case ComputerNamePhysicalDnsDomain:
        return 1;
    default:
        return -1;
    }
}

BOOL WINAPI hook_comp_name_ex_w(COMPUTER_NAME_FORMAT type, LPWSTR buf, LPDWORD size) {
    auto fn = reinterpret_cast<CompNameExWFn>(g_comp_name_ex_w.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    DWORD cap_in = size ? *size : 0;
    BOOL ok = fn(type, buf, size);
    DWORD err = ok ? 0 : GetLastError();
    if (!config::rand_hwid() || !buf || !size) return ok;
    const int kind = machine_ex_kind(type);
    if (kind < 0 || (!ok && err != ERROR_BUFFER_OVERFLOW)) return ok;
    if (kind == 1) {
        if (cap_in < 1) {
            *size = 1;
            SetLastError(ERROR_BUFFER_OVERFLOW);
            return FALSE;
        }
        buf[0] = L'\0';
        *size = 0;
        return TRUE;
    }
    uint8_t name[16]{};
    machine_name_chars(state::seed(), name);
    if (cap_in < 16) {
        *size = 16;
        SetLastError(ERROR_BUFFER_OVERFLOW);
        return FALSE;
    }
    for (size_t i = 0; i < 15; ++i)
        buf[i] = static_cast<wchar_t>(name[i]);
    buf[15] = L'\0';
    *size = 15;
    return TRUE;
}

BOOL WINAPI hook_comp_name_ex_a(COMPUTER_NAME_FORMAT type, LPSTR buf, LPDWORD size) {
    auto fn = reinterpret_cast<CompNameExAFn>(g_comp_name_ex_a.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    DWORD cap_in = size ? *size : 0;
    BOOL ok = fn(type, buf, size);
    DWORD err = ok ? 0 : GetLastError();
    if (!config::rand_hwid() || !buf || !size) return ok;
    const int kind = machine_ex_kind(type);
    if (kind < 0 || (!ok && err != ERROR_BUFFER_OVERFLOW)) return ok;
    if (kind == 1) {
        if (cap_in < 1) {
            *size = 1;
            SetLastError(ERROR_BUFFER_OVERFLOW);
            return FALSE;
        }
        buf[0] = '\0';
        *size = 0;
        return TRUE;
    }
    uint8_t name[16]{};
    machine_name_chars(state::seed(), name);
    if (cap_in < 16) {
        *size = 16;
        SetLastError(ERROR_BUFFER_OVERFLOW);
        return FALSE;
    }
    std::memcpy(buf, name, 16);
    *size = 15;
    return TRUE;
}

BOOL WINAPI hook_hw_profile_w(LPHW_PROFILE_INFOW info) {
    auto fn = reinterpret_cast<HwProfileWFn>(g_hw_profile_w.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    BOOL ok = fn(info);
    if (config::rand_hwid() && ok && info) {
        spoof_guid_str_w(info->szHwProfileGuid, sizeof(info->szHwProfileGuid), SALT_PROFILE);
    }
    return ok;
}

BOOL WINAPI hook_hw_profile_a(LPHW_PROFILE_INFOA info) {
    auto fn = reinterpret_cast<HwProfileAFn>(g_hw_profile_a.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    BOOL ok = fn(info);
    if (config::rand_hwid() && ok && info) {
        spoof_guid_str_a(reinterpret_cast<uint8_t*>(info->szHwProfileGuid), sizeof(info->szHwProfileGuid), SALT_PROFILE);
    }
    return ok;
}

void spoof_instance_suffix_w(PWSTR id, size_t cap) {
    if (!id || cap == 0) return;
    size_t len = 0;
    while (len < cap && id[len] != L'\0')
        ++len;
    size_t split = len;
    while (split > 0 && id[split - 1] != L'\\')
        --split;
    if (split > 0 && split < len) {
        uint32_t s = state::seed() ^ SALT_SETUP ^ static_cast<uint32_t>(split);
        for (size_t i = split; i < len; ++i) {
            uint32_t old = static_cast<uint32_t>(id[i]);
            uint32_t rot = (old * 0x9E3779B9u);
            rot = (rot << 5) | (rot >> 27);
            s ^= rot;
            s = (s * 0x85EBCA6Bu) ^ (s >> 13);
            id[i] = static_cast<wchar_t>(HEX_UPPER[s & 15]);
        }
    }
}

void spoof_instance_suffix_a(PSTR id, size_t cap) {
    if (!id || cap == 0) return;
    size_t len = 0;
    while (len < cap && id[len] != '\0')
        ++len;
    size_t split = len;
    while (split > 0 && id[split - 1] != '\\')
        --split;
    if (split > 0 && split < len) {
        uint32_t s = state::seed() ^ SALT_SETUP ^ static_cast<uint32_t>(split);
        for (size_t i = split; i < len; ++i) {
            uint32_t old = static_cast<uint8_t>(id[i]);
            uint32_t rot = (old * 0x9E3779B9u);
            rot = (rot << 5) | (rot >> 27);
            s ^= rot;
            s = (s * 0x85EBCA6Bu) ^ (s >> 13);
            id[i] = static_cast<char>(HEX_UPPER[s & 15]);
        }
    }
}

BOOL WINAPI hook_setup_instance_id(PVOID dev_info, PVOID dev_data, PWSTR id, DWORD buf_len, PDWORD required) {
    void* real = g_setup_id.load(std::memory_order_acquire);
    if (!real) return FALSE;
    BOOL ok = reinterpret_cast<SetupIdFn>(real)(dev_info, dev_data, id, buf_len, required);
    if (config::rand_hwid() && ok && id && buf_len != 0) {
        spoof_instance_suffix_w(id, std::min<size_t>(buf_len, 1024));
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_SETUP, static_cast<uint64_t>(ok), buf_len, 0);
    return ok;
}

BOOL WINAPI hook_setup_instance_id_a(PVOID dev_info, PVOID dev_data, PSTR id, DWORD buf_len, PDWORD required) {
    auto fn = reinterpret_cast<SetupIdAFn>(g_setup_id_a.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    BOOL ok = fn(dev_info, dev_data, id, buf_len, required);
    if (config::rand_hwid() && ok && id && buf_len != 0) {
        spoof_instance_suffix_a(id, std::min<size_t>(buf_len, 1024));
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_SETUP, static_cast<uint64_t>(ok), buf_len, 0);
    return ok;
}

ULONG WINAPI hook_cm_dev_id_a(DWORD dev, PSTR buf, ULONG len, ULONG flags) {
    auto fn = reinterpret_cast<CmDevIdAFn>(g_cm_dev_id_a.load(std::memory_order_acquire));
    if (!fn) return static_cast<ULONG>(0xD);
    ULONG st = fn(dev, buf, len, flags);
    if (config::rand_hwid() && st == 0 && buf && len != 0) {
        spoof_instance_suffix_a(buf, std::min<size_t>(len, 1024));
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_SETUP, static_cast<uint64_t>(st), len, 0);
    return st;
}

ULONG WINAPI hook_cm_dev_id_w(DWORD dev, PWSTR buf, ULONG len, ULONG flags) {
    auto fn = reinterpret_cast<CmDevIdWFn>(g_cm_dev_id_w.load(std::memory_order_acquire));
    if (!fn) return static_cast<ULONG>(0xD);
    ULONG st = fn(dev, buf, len, flags);
    if (config::rand_hwid() && st == 0 && buf && len != 0) {
        spoof_instance_suffix_w(buf, std::min<size_t>(len, 1024));
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_SETUP, static_cast<uint64_t>(st), len, 0);
    return st;
}

// --- GPU / monitor enumeration ---------------------------------------------

constexpr uint64_t SRC_GPU = 8;

size_t w_cat(wchar_t* dst, size_t pos, size_t cap, const wchar_t* src) {
    if (!dst || !src) return pos;
    while (*src && pos + 1 < cap)
        dst[pos++] = *src++;
    dst[pos] = L'\0';
    return pos;
}

size_t w_cat_ascii(wchar_t* dst, size_t pos, size_t cap, const char* src) {
    if (!dst || !src) return pos;
    while (*src && pos + 1 < cap)
        dst[pos++] = static_cast<wchar_t>(static_cast<unsigned char>(*src++));
    dst[pos] = L'\0';
    return pos;
}

size_t w_cat_hex(wchar_t* dst, size_t pos, size_t cap, uint64_t v, int digits) {
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    if (!dst) return pos;
    for (int i = digits - 1; i >= 0 && pos + 1 < cap; --i) {
        dst[pos++] = kHex[(v >> (i * 4)) & 15u];
    }
    dst[pos] = L'\0';
    return pos;
}

void zero_w(wchar_t* p, size_t count) {
    if (p) std::memset(p, 0, count * sizeof(wchar_t));
}

void zero_a(char* p, size_t count) {
    if (p) std::memset(p, 0, count);
}

uint32_t gpu_choice(uint32_t idx) {
    // Deterministic per-profile mapping: consecutive adapter indices always
    // land on different profiles for a given seed, repeated calls stay stable
    // without shared state, and no fixed-size ring can evict live entries.
    const uint32_t count = static_cast<uint32_t>(kGpuCount);
    return (idx + (state::seed() % count)) % count;
}

void build_adapter_strings_w(uint32_t idx, wchar_t* dev_str, size_t str_cap, wchar_t* dev_id, size_t id_cap,
                             wchar_t* dev_key, size_t key_cap) {
    const GpuProfile& g = kGpus[gpu_choice(idx)];
    if (dev_str && str_cap) {
        zero_w(dev_str, str_cap);
        w_cat_ascii(dev_str, 0, str_cap, g.name);
    }
    if (dev_id && id_cap) {
        zero_w(dev_id, id_cap);
        size_t p = w_cat_ascii(dev_id, 0, id_cap, "PCI\\VEN_");
        p = w_cat_hex(dev_id, p, id_cap, g.vendor, 4);
        p = w_cat_ascii(dev_id, p, id_cap, "&DEV_");
        p = w_cat_hex(dev_id, p, id_cap, g.device, 4);
        p = w_cat_ascii(dev_id, p, id_cap, "&SUBSYS_");
        p = w_cat_hex(dev_id, p, id_cap, g.subsys, 8);
        p = w_cat_ascii(dev_id, p, id_cap, "&REV_");
        w_cat_hex(dev_id, p, id_cap, g.rev, 2);
    }
    if (dev_key && key_cap) {
        zero_w(dev_key, key_cap);
        uint32_t s = state::seed() ^ SALT_GPU ^ (idx * 0x9E3779B9u);
        uint32_t a = s;
        util::xors(a);
        uint32_t b = s ^ a;
        util::xors(b);
        uint32_t c = b + 0x51ED27u;
        uint32_t d = c ^ (s << 3);
        size_t p = w_cat_ascii(dev_key, 0, key_cap,
                               "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Video\\{");
        p = w_cat_hex(dev_key, p, key_cap, a, 8);
        p = w_cat_ascii(dev_key, p, key_cap, "-");
        p = w_cat_hex(dev_key, p, key_cap, b >> 16, 4);
        p = w_cat_ascii(dev_key, p, key_cap, "-");
        p = w_cat_hex(dev_key, p, key_cap, c & 0xFFFFu, 4);
        p = w_cat_ascii(dev_key, p, key_cap, "-");
        p = w_cat_hex(dev_key, p, key_cap, d >> 16, 4);
        p = w_cat_ascii(dev_key, p, key_cap, "-");
        p = w_cat_hex(dev_key, p, key_cap, static_cast<uint64_t>(d) << 16 | (b & 0xFFFFu), 12);
        p = w_cat_ascii(dev_key, p, key_cap, "}\\");
        w_cat_ascii(dev_key, p, key_cap, "0000");
    }
}

struct MonitorProfile {
    char mfg[4]{};
    char model[16]{};
    char serial[11]{};
    uint16_t code = 0;
    uint16_t mfg_id = 0;
    uint32_t serial_num = 0;
};

MonitorProfile monitor_profile_for(uint32_t seed_val, uint32_t idx) {
    static constexpr const char* kMfg[] = {"DEL", "GSM", "BNQ", "AOC", "AUS", "SAM"};
    uint32_t s = seed_val ^ SALT_MON ^ (idx * 0x9E3779B9u);
    util::xors(s);
    const char* mfg = kMfg[s % 6];
    MonitorProfile p{};
    for (size_t i = 0; i < 3; ++i) p.mfg[i] = mfg[i];
    p.code = static_cast<uint16_t>((s >> 8) & 0xFFFFu);
    fill_alnum(reinterpret_cast<uint8_t*>(p.serial), 10, seed_val, SALT_MON ^ idx ^ 0x51u);
    p.serial[10] = 0;
    size_t mp = 0;
    for (const char* q = mfg; *q; ++q) p.model[mp++] = *q;
    static constexpr char kHexA[] = "0123456789ABCDEF";
    p.model[mp++] = kHexA[(p.code >> 12) & 15u];
    p.model[mp++] = kHexA[(p.code >> 8) & 15u];
    p.model[mp++] = kHexA[(p.code >> 4) & 15u];
    p.model[mp++] = kHexA[p.code & 15u];
    p.model[mp] = 0;
    p.mfg_id = static_cast<uint16_t>(((p.mfg[0] - 'A' + 1) << 10) | ((p.mfg[1] - 'A' + 1) << 5) |
                                     (p.mfg[2] - 'A' + 1));
    uint32_t sn = seed_val ^ SALT_MON ^ (idx * 0x85EBCA6Bu) ^ 0xA5A55A5Au;
    util::xors(sn);
    p.serial_num = sn ? sn : 1u;
    return p;
}

bool looks_like_edid(const uint8_t* p, size_t n) {
    static constexpr uint8_t kHead[8] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};
    return p && n >= 128 && std::memcmp(p, kHead, sizeof(kHead)) == 0;
}

void write_edid_text(uint8_t* d, uint8_t tag, const char* text) {
    if (!d) return;
    std::memset(d, 0, 18);
    d[3] = tag;
    size_t n = 0;
    if (text) {
        while (text[n] != '\0' && n < 13) {
            d[5 + n] = static_cast<uint8_t>(text[n]);
            ++n;
        }
    }
    if (n < 13) d[5 + n] = 0x0A;
    for (size_t i = n + 1; i < 13; ++i) d[5 + i] = 0x20;
}

void build_edid_impl(uint8_t* data, size_t len, uint32_t seed_val, uint32_t idx) {
    if (!data || len < 128) return;
    MonitorProfile p = monitor_profile_for(seed_val, idx);
    std::memset(data, 0, len);
    static constexpr uint8_t kHead[8] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};
    std::memcpy(data, kHead, sizeof(kHead));
    data[8] = static_cast<uint8_t>(p.mfg_id >> 8);
    data[9] = static_cast<uint8_t>(p.mfg_id & 0xFF);
    data[10] = static_cast<uint8_t>(p.code & 0xFF);
    data[11] = static_cast<uint8_t>(p.code >> 8);
    for (size_t i = 0; i < 4; ++i) data[12 + i] = static_cast<uint8_t>(p.serial_num >> (i * 8));
    data[16] = static_cast<uint8_t>(1 + ((seed_val >> 4) % 52));
    data[17] = static_cast<uint8_t>(30 + ((seed_val >> 9) % 10));
    data[18] = 1;
    data[19] = 3;
    data[20] = 0x80;
    data[21] = 52;
    data[22] = 32;
    data[23] = 0x78;
    data[24] = 0x0A;
    data[25] = 0xEE;
    for (size_t i = 38; i < 54; i += 2) {
        data[i] = 0x01;
        data[i + 1] = 0x01;
    }
    write_edid_text(data + 54, 0xFC, p.model);
    write_edid_text(data + 72, 0xFF, p.serial);
    uint8_t* range = data + 90;
    range[3] = 0xFD;
    range[5] = 50;
    range[6] = 75;
    range[7] = 30;
    range[8] = 83;
    range[9] = 0x11;
    range[10] = 0x00;
    data[108 + 3] = 0x10;
    data[126] = 0;
    uint8_t sum = 0;
    for (size_t i = 0; i < 127; ++i) sum = static_cast<uint8_t>(sum + data[i]);
    data[127] = static_cast<uint8_t>(0u - sum);
}

bool is_edid_value_w(const wchar_t* name) {
    if (!name || reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    return (name[0] == L'E' || name[0] == L'e') && (name[1] == L'D' || name[1] == L'd') &&
           (name[2] == L'I' || name[2] == L'i') && (name[3] == L'D' || name[3] == L'd') && name[4] == L'\0';
}

bool is_edid_value_a(const char* name) {
    if (!name || reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    return (name[0] == 'E' || name[0] == 'e') && (name[1] == 'D' || name[1] == 'd') &&
           (name[2] == 'I' || name[2] == 'i') && (name[3] == 'D' || name[3] == 'd') && name[4] == '\0';
}

void build_monitor_strings_w(uint32_t idx, wchar_t* dev_str, size_t str_cap, wchar_t* dev_id, size_t id_cap,
                             wchar_t* dev_key, size_t key_cap) {
    MonitorProfile p = monitor_profile_for(state::seed(), idx);
    if (dev_str && str_cap) {
        zero_w(dev_str, str_cap);
        w_cat_ascii(dev_str, 0, str_cap, "Generic PnP Monitor");
    }
    if (dev_id && id_cap) {
        zero_w(dev_id, id_cap);
        size_t pos = w_cat_ascii(dev_id, 0, id_cap, "MONITOR\\");
        pos = w_cat_ascii(dev_id, pos, id_cap, p.model);
        pos = w_cat_ascii(dev_id, pos, id_cap, "\\");
        w_cat_ascii(dev_id, pos, id_cap, p.serial);
    }
    if (dev_key && key_cap) {
        zero_w(dev_key, key_cap);
        size_t pos = w_cat_ascii(dev_key, 0, key_cap, "\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\DISPLAY\\");
        pos = w_cat_ascii(dev_key, pos, key_cap, p.model);
        pos = w_cat_ascii(dev_key, pos, key_cap, "\\");
        w_cat_ascii(dev_key, pos, key_cap, p.serial);
    }
}

void wide_to_ansi_field(const wchar_t* src, size_t src_count, char* dst, size_t dst_cap) {
    if (!dst || dst_cap == 0) return;
    zero_a(dst, dst_cap);
    if (!src || src_count == 0) return;
    WideCharToMultiByte(CP_ACP, 0, src, -1, dst, static_cast<int>(std::min<size_t>(src_count, dst_cap)), nullptr,
                        nullptr);
    dst[dst_cap - 1] = 0;
}

BOOL WINAPI hook_enum_disp_dev_w(LPCWSTR device, DWORD num, PDISPLAY_DEVICEW info, DWORD flags) {
    auto fn = reinterpret_cast<EnumDispDevWFn>(g_enum_disp_dev_w.load(std::memory_order_acquire));
    BOOL ok = fn ? fn(device, num, info, flags) : FALSE;
    if (config::rand_hwid() && ok && info) {
        bool monitor = device && device[0] != L'\0';
        if (monitor) {
            build_monitor_strings_w(num, info->DeviceString, 128, info->DeviceID, 128, info->DeviceKey, 128);
        } else {
            build_adapter_strings_w(num, info->DeviceString, 128, info->DeviceID, 128, info->DeviceKey, 128);
        }
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_GPU, num, device ? hash_wide(device) : 0, 0);
    return ok;
}

BOOL WINAPI hook_enum_disp_dev_a(LPCSTR device, DWORD num, PDISPLAY_DEVICEA info, DWORD flags) {
    auto fn = reinterpret_cast<EnumDispDevAFn>(g_enum_disp_dev_a.load(std::memory_order_acquire));
    BOOL ok = fn ? fn(device, num, info, flags) : FALSE;
    if (config::rand_hwid() && ok && info) {
        bool monitor = device && device[0] != '\0';
        wchar_t ds[128]{};
        wchar_t di[128]{};
        wchar_t dk[128]{};
        if (monitor) {
            build_monitor_strings_w(num, ds, 128, di, 128, dk, 128);
        } else {
            build_adapter_strings_w(num, ds, 128, di, 128, dk, 128);
        }
        wide_to_ansi_field(ds, 128, info->DeviceString, 128);
        wide_to_ansi_field(di, 128, info->DeviceID, 128);
        wide_to_ansi_field(dk, 128, info->DeviceKey, 128);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HwidRead, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), SRC_GPU, num, 0, 0);
    return ok;
}

struct DcHeader {
    ULONG32 type;
    ULONG32 size;
    LUID adapterId;
    ULONG32 id;
};
struct DcTargetName {
    DcHeader header;
    ULONG32 flags;
    ULONG32 outputTechnology;
    UINT16 edidManufactureId;
    UINT16 edidProductCodeId;
    ULONG32 connectorInstance;
    WCHAR monitorFriendlyDeviceName[64];
    WCHAR monitorDevicePath[128];
};
struct DcAdapterName {
    DcHeader header;
    WCHAR adapterDevicePath[128];
};
static_assert(sizeof(DcHeader) == 20);
static_assert(sizeof(DcTargetName) == 420);
static_assert(sizeof(DcAdapterName) == 276);

uint32_t dc_profile_index(const LUID& luid, uint32_t id) {
    uint64_t key = (static_cast<uint64_t>(static_cast<uint32_t>(luid.LowPart)) << 32) | id;
    key ^= static_cast<uint64_t>(static_cast<uint32_t>(luid.HighPart)) * 0x9E3779B97F4A7C15ull;
    key ^= key >> 30;
    key *= 0xBF58476D1CE4E5B9ull;
    key ^= key >> 27;
    key *= 0x94D049BB133111EBull;
    key ^= key >> 31;
    return static_cast<uint32_t>(key);
}

LONG WINAPI hook_dc_get_dev_info(void* info) {
    auto fn = reinterpret_cast<DispConfigGetDevInfoFn>(g_dc_get_dev_info.load(std::memory_order_acquire));
    LONG rc = fn ? fn(info) : ERROR_INVALID_PARAMETER;
    if (config::rand_hwid() && rc == 0 && info) {
        auto* h = static_cast<DcHeader*>(info);
        if (h->type == 2 && h->size >= sizeof(DcTargetName)) {
            uint32_t idx = dc_profile_index(h->adapterId, h->id);
            MonitorProfile p = monitor_profile_for(state::seed(), idx);
            auto* t = static_cast<DcTargetName*>(info);
            t->edidManufactureId = p.mfg_id;
            t->edidProductCodeId = p.code;
            zero_w(t->monitorFriendlyDeviceName, 64);
            w_cat_ascii(t->monitorFriendlyDeviceName, 0, 64, p.model);
            zero_w(t->monitorDevicePath, 128);
            size_t pos = w_cat(t->monitorDevicePath, 0, 128, L"\\\\?\\DISPLAY#");
            pos = w_cat_ascii(t->monitorDevicePath, pos, 128, p.model);
            pos = w_cat(t->monitorDevicePath, pos, 128, L"#");
            pos = w_cat_ascii(t->monitorDevicePath, pos, 128, p.serial);
            w_cat(t->monitorDevicePath, pos, 128, L"#{e6f07b5f-ee97-4a90-b076-33f57bf4eaa7}");
        } else if (h->type == 4 && h->size >= sizeof(DcAdapterName)) {
            uint32_t idx = dc_profile_index(h->adapterId, 0);
            const GpuProfile& g = kGpus[gpu_choice(idx)];
            auto* a = static_cast<DcAdapterName*>(info);
            zero_w(a->adapterDevicePath, 128);
            size_t pos = w_cat(a->adapterDevicePath, 0, 128, L"\\\\?\\PCI#VEN_");
            pos = w_cat_hex(a->adapterDevicePath, pos, 128, g.vendor, 4);
            pos = w_cat_ascii(a->adapterDevicePath, pos, 128, "&DEV_");
            pos = w_cat_hex(a->adapterDevicePath, pos, 128, g.device, 4);
            pos = w_cat_ascii(a->adapterDevicePath, pos, 128, "&SUBSYS_");
            pos = w_cat_hex(a->adapterDevicePath, pos, 128, g.subsys, 8);
            pos = w_cat_ascii(a->adapterDevicePath, pos, 128, "&REV_");
            pos = w_cat_hex(a->adapterDevicePath, pos, 128, g.rev, 2);
            w_cat(a->adapterDevicePath, pos, 128, L"#0#{5b45201d-f2f2-4f3b-85bb-30ff1f953599}");
        }
    }
    return rc;
}

struct DxgiAdapterDescLite {
    wchar_t Description[128];
    UINT VendorId;
    UINT DeviceId;
    UINT SubSysId;
    UINT Revision;
    SIZE_T DedicatedVideoMemory;
    SIZE_T DedicatedSystemMemory;
    SIZE_T SharedSystemMemory;
    LUID AdapterLuid;
};

struct DxgiAdapterDesc1Lite {
    DxgiAdapterDescLite desc;
    UINT Flags;
};

void fill_dxgi_desc(DxgiAdapterDescLite* d, uint32_t idx) {
    if (!d) return;
    const GpuProfile& g = kGpus[gpu_choice(idx)];
    zero_w(d->Description, 128);
    w_cat_ascii(d->Description, 0, 128, g.name);
    d->VendorId = g.vendor;
    d->DeviceId = g.device;
    d->SubSysId = g.subsys;
    d->Revision = g.rev;
    d->DedicatedVideoMemory = static_cast<SIZE_T>(g.vram_mb) * 1024u * 1024u;
    d->DedicatedSystemMemory = 0;
    d->SharedSystemMemory = static_cast<SIZE_T>(8192u) * 1024u * 1024u;
    uint32_t luid = state::seed() ^ SALT_GPU ^ (idx * 0x9E3779B9u);
    util::xors(luid);
    d->AdapterLuid.LowPart = luid;
    d->AdapterLuid.HighPart = 0;
}

using QueryInterfaceFn = HRESULT(STDMETHODCALLTYPE*)(void*, const GUID&, void**);
using ReleaseFn = ULONG(STDMETHODCALLTYPE*)(void*);

const GUID kIID_IDXGIAdapter = {0x2411e7e1, 0x12ac, 0x4ccf, {0xbd, 0x14, 0x97, 0x98, 0xe8, 0x53, 0x4d, 0xc0}};
const GUID kIID_IDXGIAdapter1 = {0x29038f61, 0x3839, 0x4626, {0x91, 0xfd, 0x08, 0x68, 0x79, 0x01, 0x1a, 0x05}};
const GUID kIID_IDXGIAdapter2 = {0x0aa1ae0a, 0xfa0e, 0x4b84, {0x86, 0x44, 0xe0, 0x5f, 0xf8, 0xe5, 0xac, 0xb5}};
const GUID kIID_IDXGIAdapter3 = {0x645967a4, 0x1392, 0x4310, {0xa7, 0x98, 0x80, 0x53, 0xce, 0x3e, 0x93, 0xfd}};
const GUID kIID_IDXGIAdapter4 = {0x3c8d99d1, 0x4fbf, 0x4181, {0xa8, 0x2c, 0xaf, 0x66, 0xbf, 0x7b, 0xd2, 0x4e}};

const GUID kIID_IDXGIFactory = {0x7b7166ec, 0x21c7, 0x44ae, {0xb2, 0x1a, 0xc9, 0xae, 0x32, 0x1a, 0xe3, 0x69}};
const GUID kIID_IDXGIFactory1 = {0x770aae78, 0xf26f, 0x4dba, {0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87}};
const GUID kIID_IDXGIFactory2 = {0x50c83a1c, 0xe072, 0x4c48, {0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0}};
const GUID kIID_IDXGIFactory3 = {0x25483823, 0xcd46, 0x4c7d, {0x86, 0xca, 0x47, 0xaa, 0x95, 0xb8, 0x37, 0xbd}};
const GUID kIID_IDXGIFactory4 = {0x1bc6ea02, 0xef36, 0x464f, {0xbf, 0x0c, 0x21, 0xca, 0x39, 0xe5, 0x16, 0x8a}};
const GUID kIID_IDXGIFactory5 = {0x7632e1f5, 0xee65, 0x4dca, {0x87, 0xfd, 0x84, 0xcd, 0x75, 0xf8, 0x83, 0x8d}};
const GUID kIID_IDXGIFactory6 = {0xc1b6694f, 0xff09, 0x44a9, {0xb0, 0x3c, 0x77, 0x90, 0x0a, 0x0a, 0x1d, 0x17}};
const GUID kIID_IDXGIFactory7 = {0xa4966eed, 0x76db, 0x44da, {0x84, 0xc1, 0xee, 0x9a, 0x7a, 0xfb, 0x20, 0xa8}};

struct InterfaceSlots {
    const GUID* iid;
    size_t slots;
};

const InterfaceSlots kAdapterInterfaces[] = {
    {&kIID_IDXGIAdapter4, 19}, {&kIID_IDXGIAdapter3, 18}, {&kIID_IDXGIAdapter2, 12},
    {&kIID_IDXGIAdapter1, 11}, {&kIID_IDXGIAdapter, 10},
};

const InterfaceSlots kFactoryInterfaces[] = {
    {&kIID_IDXGIFactory7, 32}, {&kIID_IDXGIFactory6, 30}, {&kIID_IDXGIFactory5, 29}, {&kIID_IDXGIFactory4, 28},
    {&kIID_IDXGIFactory3, 26}, {&kIID_IDXGIFactory2, 25}, {&kIID_IDXGIFactory1, 14}, {&kIID_IDXGIFactory, 12},
};

size_t probe_interface_slots(void* obj, const InterfaceSlots* table, size_t count, size_t minimum) {
    if (!obj || !readable_bytes(obj, sizeof(void*))) return minimum;
    void** vt = *reinterpret_cast<void***>(obj);
    if (!vt || !readable_bytes(vt, sizeof(void*)) || !vt[0]) return minimum;
    auto qi = reinterpret_cast<QueryInterfaceFn>(vt[0]);
    for (size_t i = 0; i < count; ++i) {
        void* out = nullptr;
        HRESULT hr = E_FAIL;
        __try {
            hr = qi(obj, *table[i].iid, &out);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            hr = E_FAIL;
            out = nullptr;
        }
        if (SUCCEEDED(hr) && out) {
            __try {
                if (readable_bytes(out, sizeof(void*))) {
                    void** ovt = *reinterpret_cast<void***>(out);
                    if (ovt && readable_bytes(ovt, 3 * sizeof(void*)) && ovt[2]) {
                        auto release = reinterpret_cast<ReleaseFn>(ovt[2]);
                        release(out);
                    }
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
            }
            return table[i].slots;
        }
    }
    return minimum;
}

void** copy_vtable(void** src, size_t slots) {
    if (!src || slots == 0 || slots > 64) return nullptr;
    if (!readable_bytes(src, slots * sizeof(void*))) return nullptr;
    auto* copy = static_cast<void**>(
        VirtualAlloc(nullptr, slots * sizeof(void*), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!copy) return nullptr;
    std::memcpy(copy, src, slots * sizeof(void*));
    return copy;
}

void** factory_orig_slot(void* self, size_t slot) {
    std::lock_guard<std::mutex> lock(g_dxgi_mu);
    for (const auto& r : g_factory_records) {
        if (r.obj == self) return slot < r.slots ? r.orig : nullptr;
    }
    return nullptr;
}

HRESULT STDMETHODCALLTYPE dxgi_adapter_desc_slot(void* self, void* out, size_t orig_slot, bool write_flags) {
    void** orig = nullptr;
    uint32_t idx = 0;
    {
        std::lock_guard<std::mutex> lock(g_dxgi_mu);
        for (const auto& r : g_adapter_records) {
            if (r.obj == self) {
                if (orig_slot >= r.slots) return static_cast<HRESULT>(0x80004003L);
                orig = r.orig;
                idx = r.idx;
                break;
            }
        }
    }
    if (!orig || !out) return static_cast<HRESULT>(0x80004003L);
    auto fn = reinterpret_cast<AdapterDescFn>(orig[orig_slot]);
    HRESULT hr = fn ? fn(self, out) : static_cast<HRESULT>(0x80004003L);
    if (SUCCEEDED(hr)) {
        auto* base = reinterpret_cast<DxgiAdapterDescLite*>(out);
        fill_dxgi_desc(base, idx);
        if (write_flags) reinterpret_cast<DxgiAdapterDesc1Lite*>(out)->Flags = 0;
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE dxgi_adapter_desc(void* self, void* out) {
    return dxgi_adapter_desc_slot(self, out, 8, false);
}

HRESULT STDMETHODCALLTYPE dxgi_adapter_desc1(void* self, void* out) {
    return dxgi_adapter_desc_slot(self, out, 10, true);
}

HRESULT STDMETHODCALLTYPE dxgi_adapter_desc2(void* self, void* out) {
    return dxgi_adapter_desc_slot(self, out, 11, true);
}

HRESULT STDMETHODCALLTYPE dxgi_adapter_desc3(void* self, void* out) {
    return dxgi_adapter_desc_slot(self, out, 18, true);
}

void patch_adapter_vtable(void* obj, uint32_t idx) {
    if (!obj || !config::rand_hwid()) return;
    {
        std::lock_guard<std::mutex> lock(g_dxgi_mu);
        for (const auto& r : g_adapter_records) {
            if (r.obj == obj) return;
        }
    }
    if (!readable_bytes(obj, sizeof(void*))) return;
    void** vt = *reinterpret_cast<void***>(obj);
    if (!vt || !readable_bytes(vt, sizeof(void*))) return;
    const size_t slots = probe_interface_slots(
        obj, kAdapterInterfaces, sizeof(kAdapterInterfaces) / sizeof(kAdapterInterfaces[0]), 10);
    if (slots < 10) return;
    void** orig = copy_vtable(vt, slots);
    if (!orig) return;
    void** nv = copy_vtable(orig, slots);
    if (!nv) {
        VirtualFree(orig, 0, MEM_RELEASE);
        return;
    }
    nv[8] = reinterpret_cast<void*>(&dxgi_adapter_desc);
    if (slots > 10) nv[10] = reinterpret_cast<void*>(&dxgi_adapter_desc1);
    if (slots > 11) nv[11] = reinterpret_cast<void*>(&dxgi_adapter_desc2);
    if (slots > 18) nv[18] = reinterpret_cast<void*>(&dxgi_adapter_desc3);
    try {
        std::lock_guard<std::mutex> lock(g_dxgi_mu);
        for (const auto& r : g_adapter_records) {
            if (r.obj == obj) {
                VirtualFree(orig, 0, MEM_RELEASE);
                VirtualFree(nv, 0, MEM_RELEASE);
                return;
            }
        }
        g_adapter_records.push_back({obj, orig, slots, idx});
    } catch (...) {
        VirtualFree(orig, 0, MEM_RELEASE);
        VirtualFree(nv, 0, MEM_RELEASE);
        return;
    }
    *reinterpret_cast<void***>(obj) = nv;
}

HRESULT STDMETHODCALLTYPE dxgi_enum_adapters(void* self, UINT idx, void** pp_adapter) {
    void** orig = factory_orig_slot(self, 7);
    if (!orig) return static_cast<HRESULT>(0x80004003L);
    auto fn = reinterpret_cast<EnumAdaptersFn>(orig[7]);
    HRESULT hr = fn ? fn(self, idx, pp_adapter) : static_cast<HRESULT>(0x80004003L);
    if (SUCCEEDED(hr) && pp_adapter && *pp_adapter) patch_adapter_vtable(*pp_adapter, idx);
    return hr;
}

HRESULT STDMETHODCALLTYPE dxgi_enum_adapters1(void* self, UINT idx, void** pp_adapter) {
    void** orig = factory_orig_slot(self, 12);
    if (!orig) return static_cast<HRESULT>(0x80004003L);
    auto fn = reinterpret_cast<EnumAdaptersFn>(orig[12]);
    HRESULT hr = fn ? fn(self, idx, pp_adapter) : static_cast<HRESULT>(0x80004003L);
    if (SUCCEEDED(hr) && pp_adapter && *pp_adapter) patch_adapter_vtable(*pp_adapter, idx);
    return hr;
}

HRESULT STDMETHODCALLTYPE dxgi_enum_adapter_by_luid(void* self, LUID luid, const void* riid, void** pp_adapter) {
    void** orig = factory_orig_slot(self, 26);
    if (!orig) return static_cast<HRESULT>(0x80004003L);
    auto fn = reinterpret_cast<EnumAdapterByLuidFn>(orig[26]);
    HRESULT hr = fn ? fn(self, luid, riid, pp_adapter) : static_cast<HRESULT>(0x80004003L);
    if (SUCCEEDED(hr) && pp_adapter && *pp_adapter) {
        patch_adapter_vtable(*pp_adapter, dc_profile_index(luid, 0));
    }
    return hr;
}

HRESULT STDMETHODCALLTYPE dxgi_enum_adapter_by_pref(void* self, UINT idx, UINT pref, const void* riid,
                                                     void** pp_adapter) {
    void** orig = factory_orig_slot(self, 29);
    if (!orig) return static_cast<HRESULT>(0x80004003L);
    auto fn = reinterpret_cast<EnumAdapterByPrefFn>(orig[29]);
    HRESULT hr = fn ? fn(self, idx, pref, riid, pp_adapter) : static_cast<HRESULT>(0x80004003L);
    if (SUCCEEDED(hr) && pp_adapter && *pp_adapter) patch_adapter_vtable(*pp_adapter, idx);
    return hr;
}

void patch_factory_vtable(void* obj, size_t minimum_slots) {
    if (!obj || !config::rand_hwid()) return;
    {
        std::lock_guard<std::mutex> lock(g_dxgi_mu);
        for (const auto& r : g_factory_records) {
            if (r.obj == obj) return;
        }
    }
    if (!readable_bytes(obj, sizeof(void*))) return;
    void** vt = *reinterpret_cast<void***>(obj);
    if (!vt || !readable_bytes(vt, sizeof(void*))) return;
    const size_t slots = probe_interface_slots(
        obj, kFactoryInterfaces, sizeof(kFactoryInterfaces) / sizeof(kFactoryInterfaces[0]), minimum_slots);
    if (slots < 12) return;
    void** orig = copy_vtable(vt, slots);
    if (!orig) return;
    void** nv = copy_vtable(orig, slots);
    if (!nv) {
        VirtualFree(orig, 0, MEM_RELEASE);
        return;
    }
    nv[7] = reinterpret_cast<void*>(&dxgi_enum_adapters);
    if (slots > 12) nv[12] = reinterpret_cast<void*>(&dxgi_enum_adapters1);
    if (slots > 26) nv[26] = reinterpret_cast<void*>(&dxgi_enum_adapter_by_luid);
    if (slots > 29) nv[29] = reinterpret_cast<void*>(&dxgi_enum_adapter_by_pref);
    try {
        std::lock_guard<std::mutex> lock(g_dxgi_mu);
        for (const auto& r : g_factory_records) {
            if (r.obj == obj) {
                VirtualFree(orig, 0, MEM_RELEASE);
                VirtualFree(nv, 0, MEM_RELEASE);
                return;
            }
        }
        g_factory_records.push_back({obj, orig, slots});
    } catch (...) {
        VirtualFree(orig, 0, MEM_RELEASE);
        VirtualFree(nv, 0, MEM_RELEASE);
        return;
    }
    *reinterpret_cast<void***>(obj) = nv;
}

HRESULT WINAPI hook_create_dxgi(const void* riid, void** factory) {
    auto fn = reinterpret_cast<CreateDxgiFn>(g_create_dxgi.load(std::memory_order_acquire));
    if (!fn) return static_cast<HRESULT>(0x80004003L);
    HRESULT hr = fn(riid, factory);
    if (SUCCEEDED(hr) && factory && *factory && config::rand_hwid()) patch_factory_vtable(*factory, 12);
    return hr;
}

HRESULT WINAPI hook_create_dxgi1(const void* riid, void** factory) {
    auto fn = reinterpret_cast<CreateDxgi1Fn>(g_create_dxgi1.load(std::memory_order_acquire));
    if (!fn) return static_cast<HRESULT>(0x80004003L);
    HRESULT hr = fn(riid, factory);
    if (SUCCEEDED(hr) && factory && *factory && config::rand_hwid()) patch_factory_vtable(*factory, 12);
    return hr;
}

HRESULT WINAPI hook_create_dxgi2(UINT flags, const void* riid, void** factory) {
    auto fn = reinterpret_cast<CreateDxgi2Fn>(g_create_dxgi2.load(std::memory_order_acquire));
    if (!fn) return static_cast<HRESULT>(0x80004003L);
    HRESULT hr = fn(flags, riid, factory);
    if (SUCCEEDED(hr) && factory && *factory && config::rand_hwid()) patch_factory_vtable(*factory, 12);
    return hr;
}

// --- Hidden profile registry key -------------------------------------------
// The persisted seed lives under HKCU\Software\Emu4080. Nothing outside this
// module should be able to open it or see it while enumerating Software.

std::mutex g_software_handles_mu;
std::unordered_set<uintptr_t> g_software_handles;

bool path_eq_a(const char* c, size_t len, const char* want) {
    size_t wlen = std::strlen(want);
    return len == wlen && std::memcmp(c, want, wlen) == 0;
}

bool path_under_a(const char* c, size_t len, const char* prefix) {
    size_t plen = std::strlen(prefix);
    if (len < plen || std::memcmp(c, prefix, plen) != 0) return false;
    return len == plen || c[plen] == '\\';
}

bool path_eq_w(const wchar_t* c, size_t len, const char* want) {
    size_t wlen = std::strlen(want);
    if (len != wlen) return false;
    for (size_t i = 0; i < len; ++i) {
        if (c[i] != static_cast<wchar_t>(want[i])) return false;
    }
    return true;
}

bool path_under_w(const wchar_t* c, size_t len, const char* prefix) {
    size_t plen = std::strlen(prefix);
    if (len < plen) return false;
    for (size_t i = 0; i < plen; ++i) {
        if (c[i] != static_cast<wchar_t>(prefix[i])) return false;
    }
    return len == plen || c[plen] == L'\\';
}

void canon_path_a(const char* s, char* out, size_t cap, size_t& out_len) {
    out_len = 0;
    if (!out || cap == 0) return;
    out[0] = 0;
    if (!s) return;
    while (*s == '\\' || *s == '/') ++s;
    bool sep = false;
    for (; *s && out_len + 1 < cap; ++s) {
        char c = *s;
        if (c == '\\' || c == '/') {
            if (sep) continue;
            c = '\\';
            sep = true;
        } else {
            sep = false;
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
        }
        out[out_len++] = c;
    }
    while (out_len > 0 && out[out_len - 1] == '\\') --out_len;
    out[out_len] = 0;
}

void canon_path_w(const wchar_t* s, wchar_t* out, size_t cap, size_t& out_len) {
    out_len = 0;
    if (!out || cap == 0) return;
    out[0] = 0;
    if (!s) return;
    while (*s == L'\\' || *s == L'/') ++s;
    bool sep = false;
    for (; *s && out_len + 1 < cap; ++s) {
        wchar_t c = *s;
        if (c == L'\\' || c == L'/') {
            if (sep) continue;
            c = L'\\';
            sep = true;
        } else {
            sep = false;
            if (c >= L'A' && c <= L'Z') c = static_cast<wchar_t>(c + 32);
        }
        out[out_len++] = c;
    }
    while (out_len > 0 && out[out_len - 1] == L'\\') --out_len;
    out[out_len] = 0;
}

void track_software_key(HKEY key) {
    if (!key) return;
    try {
        std::lock_guard<std::mutex> lock(g_software_handles_mu);
        g_software_handles.insert(reinterpret_cast<uintptr_t>(key));
    } catch (...) {
    }
}

void untrack_software_key(HKEY key) {
    if (!key) return;
    std::lock_guard<std::mutex> lock(g_software_handles_mu);
    g_software_handles.erase(reinterpret_cast<uintptr_t>(key));
}

bool is_tracked_software_key(HKEY key) {
    if (!key) return false;
    std::lock_guard<std::mutex> lock(g_software_handles_mu);
    return g_software_handles.count(reinterpret_cast<uintptr_t>(key)) != 0;
}

bool reg_target_hidden_a(HKEY key, const char* sub) {
    if (!config::stealth() || reinterpret_cast<uintptr_t>(sub) <= 0xFFFF) return false;
    char c[260]{};
    size_t n = 0;
    canon_path_a(sub, c, sizeof(c), n);
    if (n == 0) return false;
    if (key == HKEY_CURRENT_USER && path_under_a(c, n, "software\\emu4080")) return true;
    if (is_tracked_software_key(key) && path_under_a(c, n, "emu4080")) return true;
    return false;
}

bool reg_target_hidden_w(HKEY key, const wchar_t* sub) {
    if (!config::stealth() || reinterpret_cast<uintptr_t>(sub) <= 0xFFFF) return false;
    wchar_t c[260]{};
    size_t n = 0;
    canon_path_w(sub, c, sizeof(c) / sizeof(c[0]), n);
    if (n == 0) return false;
    if (key == HKEY_CURRENT_USER && path_under_w(c, n, "software\\emu4080")) return true;
    if (is_tracked_software_key(key) && path_under_w(c, n, "emu4080")) return true;
    return false;
}

bool reg_is_software_a(HKEY key, const char* sub) {
    if (key != HKEY_CURRENT_USER || reinterpret_cast<uintptr_t>(sub) <= 0xFFFF) return false;
    char c[260]{};
    size_t n = 0;
    canon_path_a(sub, c, sizeof(c), n);
    return path_eq_a(c, n, "software");
}

bool reg_is_software_w(HKEY key, const wchar_t* sub) {
    if (key != HKEY_CURRENT_USER || reinterpret_cast<uintptr_t>(sub) <= 0xFFFF) return false;
    wchar_t c[260]{};
    size_t n = 0;
    canon_path_w(sub, c, sizeof(c) / sizeof(c[0]), n);
    return path_eq_w(c, n, "software");
}

bool emu_child_exists(HKEY key) {
    for (DWORD i = 0; i < 512; ++i) {
        wchar_t name[256]{};
        DWORD len = static_cast<DWORD>(sizeof(name) / sizeof(name[0]));
        if (RegEnumKeyExW(key, i, name, &len, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) return false;
        wchar_t c[256]{};
        size_t n = 0;
        canon_path_w(name, c, sizeof(c) / sizeof(c[0]), n);
        if (path_eq_w(c, n, "emu4080")) return true;
    }
    return false;
}

LSTATUS WINAPI hook_reg_open_a(HKEY key, LPCSTR sub, DWORD opts, REGSAM sam, PHKEY out) {
    if (reg_target_hidden_a(key, sub)) {
        if (out) *out = nullptr;
        SetLastError(ERROR_FILE_NOT_FOUND);
        return ERROR_FILE_NOT_FOUND;
    }
    auto fn = reinterpret_cast<RegOpenExAFn>(g_reg_open_a.load(std::memory_order_acquire));
    LSTATUS st = fn ? fn(key, sub, opts, sam, out) : ERROR_INVALID_FUNCTION;
    if (st == ERROR_SUCCESS && out && config::stealth() && reg_is_software_a(key, sub)) {
        track_software_key(*out);
    }
    return st;
}

LSTATUS WINAPI hook_reg_open_w(HKEY key, LPCWSTR sub, DWORD opts, REGSAM sam, PHKEY out) {
    if (reg_target_hidden_w(key, sub)) {
        if (out) *out = nullptr;
        SetLastError(ERROR_FILE_NOT_FOUND);
        return ERROR_FILE_NOT_FOUND;
    }
    auto fn = reinterpret_cast<RegOpenExWFn>(g_reg_open_w.load(std::memory_order_acquire));
    LSTATUS st = fn ? fn(key, sub, opts, sam, out) : ERROR_INVALID_FUNCTION;
    if (st == ERROR_SUCCESS && out && config::stealth() && reg_is_software_w(key, sub)) {
        track_software_key(*out);
    }
    return st;
}

LSTATUS WINAPI hook_reg_create_a(HKEY key, LPCSTR sub, LPDWORD reserved, LPSTR cls, DWORD opts, REGSAM sam,
                                 LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp) {
    if (reg_target_hidden_a(key, sub)) {
        if (out) *out = nullptr;
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    auto fn = reinterpret_cast<RegCreateExAFn>(g_reg_create_a.load(std::memory_order_acquire));
    LSTATUS st = fn ? fn(key, sub, reserved, cls, opts, sam, sa, out, disp) : ERROR_INVALID_FUNCTION;
    if (st == ERROR_SUCCESS && out && config::stealth() && reg_is_software_a(key, sub)) {
        track_software_key(*out);
    }
    return st;
}

LSTATUS WINAPI hook_reg_create_w(HKEY key, LPCWSTR sub, LPDWORD reserved, LPWSTR cls, DWORD opts, REGSAM sam,
                                 LPSECURITY_ATTRIBUTES sa, PHKEY out, LPDWORD disp) {
    if (reg_target_hidden_w(key, sub)) {
        if (out) *out = nullptr;
        SetLastError(ERROR_ACCESS_DENIED);
        return ERROR_ACCESS_DENIED;
    }
    auto fn = reinterpret_cast<RegCreateExWFn>(g_reg_create_w.load(std::memory_order_acquire));
    LSTATUS st = fn ? fn(key, sub, reserved, cls, opts, sam, sa, out, disp) : ERROR_INVALID_FUNCTION;
    if (st == ERROR_SUCCESS && out && config::stealth() && reg_is_software_w(key, sub)) {
        track_software_key(*out);
    }
    return st;
}

LSTATUS WINAPI hook_reg_enum_a(HKEY key, DWORD idx, LPSTR name, LPDWORD name_len, LPDWORD reserved, LPSTR cls,
                               LPDWORD cls_len, PFILETIME ft) {
    auto fn = reinterpret_cast<RegEnumKeyExAFn>(g_reg_enumkey_a.load(std::memory_order_acquire));
    if (!fn) return ERROR_INVALID_FUNCTION;
    if (!config::stealth() || !is_tracked_software_key(key)) return fn(key, idx, name, name_len, reserved, cls, cls_len, ft);
    DWORD physical = 0;
    DWORD logical = 0;
    for (int guard = 0; guard < 4096; ++guard, ++physical) {
        char tmp[256]{};
        DWORD tlen = static_cast<DWORD>(sizeof(tmp));
        LSTATUS st = fn(key, physical, tmp, &tlen, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_MORE_DATA) continue;
        if (st != ERROR_SUCCESS) return st;
        char c[256]{};
        size_t n = 0;
        canon_path_a(tmp, c, sizeof(c), n);
        if (path_eq_a(c, n, "emu4080")) continue;
        if (logical == idx) return fn(key, physical, name, name_len, reserved, cls, cls_len, ft);
        ++logical;
    }
    return ERROR_NO_MORE_ITEMS;
}

LSTATUS WINAPI hook_reg_enum_w(HKEY key, DWORD idx, LPWSTR name, LPDWORD name_len, LPDWORD reserved, LPWSTR cls,
                               LPDWORD cls_len, PFILETIME ft) {
    auto fn = reinterpret_cast<RegEnumKeyExWFn>(g_reg_enumkey_w.load(std::memory_order_acquire));
    if (!fn) return ERROR_INVALID_FUNCTION;
    if (!config::stealth() || !is_tracked_software_key(key)) return fn(key, idx, name, name_len, reserved, cls, cls_len, ft);
    DWORD physical = 0;
    DWORD logical = 0;
    for (int guard = 0; guard < 4096; ++guard, ++physical) {
        wchar_t tmp[256]{};
        DWORD tlen = static_cast<DWORD>(sizeof(tmp) / sizeof(tmp[0]));
        LSTATUS st = fn(key, physical, tmp, &tlen, nullptr, nullptr, nullptr, nullptr);
        if (st == ERROR_MORE_DATA) continue;
        if (st != ERROR_SUCCESS) return st;
        wchar_t c[256]{};
        size_t n = 0;
        canon_path_w(tmp, c, sizeof(c) / sizeof(c[0]), n);
        if (path_eq_w(c, n, "emu4080")) continue;
        if (logical == idx) return fn(key, physical, name, name_len, reserved, cls, cls_len, ft);
        ++logical;
    }
    return ERROR_NO_MORE_ITEMS;
}

LSTATUS WINAPI hook_reg_qinfo_a(HKEY key, LPSTR cls, LPDWORD cls_len, LPDWORD reserved, LPDWORD subkeys,
                                LPDWORD max_sub, LPDWORD max_cls, LPDWORD values, LPDWORD max_value_name,
                                LPDWORD max_value_data, LPDWORD sec_desc, PFILETIME ft) {
    auto fn = reinterpret_cast<RegQueryInfoKeyAFn>(g_reg_qinfo_a.load(std::memory_order_acquire));
    LSTATUS st = fn ? fn(key, cls, cls_len, reserved, subkeys, max_sub, max_cls, values, max_value_name,
                         max_value_data, sec_desc, ft)
                    : ERROR_INVALID_FUNCTION;
    if (st == ERROR_SUCCESS && config::stealth() && subkeys && *subkeys > 0 && is_tracked_software_key(key) &&
        emu_child_exists(key)) {
        --*subkeys;
    }
    return st;
}

LSTATUS WINAPI hook_reg_qinfo_w(HKEY key, LPWSTR cls, LPDWORD cls_len, LPDWORD reserved, LPDWORD subkeys,
                                LPDWORD max_sub, LPDWORD max_cls, LPDWORD values, LPDWORD max_value_name,
                                LPDWORD max_value_data, LPDWORD sec_desc, PFILETIME ft) {
    auto fn = reinterpret_cast<RegQueryInfoKeyWFn>(g_reg_qinfo_w.load(std::memory_order_acquire));
    LSTATUS st = fn ? fn(key, cls, cls_len, reserved, subkeys, max_sub, max_cls, values, max_value_name,
                         max_value_data, sec_desc, ft)
                    : ERROR_INVALID_FUNCTION;
    if (st == ERROR_SUCCESS && config::stealth() && subkeys && *subkeys > 0 && is_tracked_software_key(key) &&
        emu_child_exists(key)) {
        --*subkeys;
    }
    return st;
}

LSTATUS WINAPI hook_reg_close(HKEY key) {
    untrack_software_key(key);
    auto fn = reinterpret_cast<RegCloseKeyFn>(g_reg_close.load(std::memory_order_acquire));
    return fn ? fn(key) : ERROR_INVALID_FUNCTION;
}

LSTATUS WINAPI hook_reg_qexa(HKEY key, LPCSTR value, LPDWORD reserved, LPDWORD kind, LPBYTE data, LPDWORD size) {
    void* real = g_reg_qexa.load(std::memory_order_acquire);
    LSTATUS st =
        real ? reinterpret_cast<RegQExAFn>(real)(key, value, reserved, kind, data, size) : ERROR_INVALID_FUNCTION;
    if (config::rand_hwid() && st == 0 && data && size && *size != 0) {
        if (is_guid_key_a(value)) {
            spoof_guid_str_a(data, *size, reg_guid_salt_a(value));
        } else if (is_edid_value_a(value) && *size >= 128 && *size <= 4096 && looks_like_edid(data, *size)) {
            build_edid_impl(data, *size, state::seed(), 0);
        }
    }
    return st;
}

LSTATUS WINAPI hook_reg_qexw(HKEY key, LPCWSTR value, LPDWORD reserved, LPDWORD kind, LPBYTE data, LPDWORD size) {
    void* real = g_reg_qexw.load(std::memory_order_acquire);
    LSTATUS st =
        real ? reinterpret_cast<RegQExWFn>(real)(key, value, reserved, kind, data, size) : ERROR_INVALID_FUNCTION;
    if (config::rand_hwid() && st == 0 && data && size && *size != 0) {
        if (is_guid_key_w(value)) {
            spoof_guid_str_w(reinterpret_cast<wchar_t*>(data), *size, reg_guid_salt_w(value));
        } else if (is_edid_value_w(value) && *size >= 128 && *size <= 4096 && looks_like_edid(data, *size)) {
            build_edid_impl(data, *size, state::seed(), 0);
        }
    }
    return st;
}

LSTATUS WINAPI hook_reg_getw(HKEY key, LPCWSTR sub_key, LPCWSTR value, DWORD flags, LPDWORD kind, PVOID data,
                             LPDWORD size) {
    if (reg_target_hidden_w(key, sub_key)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return ERROR_FILE_NOT_FOUND;
    }
    void* real = g_reg_getw.load(std::memory_order_acquire);
    LSTATUS st =
        real ? reinterpret_cast<RegGetWFn>(real)(key, sub_key, value, flags, kind, data, size) : ERROR_INVALID_FUNCTION;
    if (config::rand_hwid() && st == 0 && data && size && *size != 0) {
        auto* bytes = static_cast<uint8_t*>(data);
        if (is_guid_key_w(value)) {
            spoof_guid_str_w(reinterpret_cast<wchar_t*>(data), *size, reg_guid_salt_w(value));
        } else if (is_edid_value_w(value) && *size >= 128 && *size <= 4096 && looks_like_edid(bytes, *size)) {
            build_edid_impl(bytes, *size, state::seed(), 0);
        }
    }
    return st;
}

LSTATUS WINAPI hook_reg_geta(HKEY key, LPCSTR sub_key, LPCSTR value, DWORD flags, LPDWORD kind, PVOID data,
                             LPDWORD size) {
    if (reg_target_hidden_a(key, sub_key)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return ERROR_FILE_NOT_FOUND;
    }
    void* real = g_reg_geta.load(std::memory_order_acquire);
    LSTATUS st =
        real ? reinterpret_cast<RegGetAFn>(real)(key, sub_key, value, flags, kind, data, size) : ERROR_INVALID_FUNCTION;
    if (config::rand_hwid() && st == 0 && data && size && *size != 0) {
        auto* bytes = static_cast<uint8_t*>(data);
        if (is_guid_key_a(value)) {
            spoof_guid_str_a(bytes, *size, reg_guid_salt_a(value));
        } else if (is_edid_value_a(value) && *size >= 128 && *size <= 4096 && looks_like_edid(bytes, *size)) {
            build_edid_impl(bytes, *size, state::seed(), 0);
        }
    }
    return st;
}

void set_once(std::atomic<void*>& slot, uintptr_t real) {
    if (real == 0) return;
    void* expected = nullptr;
    slot.compare_exchange_strong(expected, reinterpret_cast<void*>(real), std::memory_order_acq_rel,
                                 std::memory_order_acquire);
}

} // namespace

void machine_name(uint32_t seed_val, wchar_t* out, size_t cap) {
    if (!out || cap == 0) return;
    uint8_t chars[16]{};
    machine_name_chars(seed_val, chars);
    size_t n = std::min<size_t>(15, cap - 1);
    for (size_t i = 0; i < n; ++i)
        out[i] = static_cast<wchar_t>(chars[i]);
    out[n] = L'\0';
}

uint32_t volume_serial_for(uint32_t seed_val, const wchar_t* root) {
    return volume_serial_key(seed_val, root);
}

void adapter_mac(uint32_t seed_val, uint32_t if_index, uint8_t* out, size_t len) {
    fill_mac(seed_val, if_index, out, len);
}

void spoof_edid(uint8_t* buf, size_t len, uint32_t seed_val, uint32_t idx) {
    build_edid_impl(buf, len, seed_val, idx);
}

uint32_t guid_salt_w(const wchar_t* name) {
    return reg_guid_salt_w(name);
}

void spoof_smbios(uint8_t* buf, size_t len, uint32_t seed_val) {
    smbios_impl(buf, len, seed_val);
}

bool is_guid_key_a(const char* name) {
    size_t n = 0;
    if (!name) return false;
    while (name[n] != '\0') {
        if (++n > 32) return false;
    }
    return eq_ignore_case(name, n, "MachineGuid", 11) || eq_ignore_case(name, n, "HwProfileGuid", 13);
}

bool is_guid_key_w(const wchar_t* name) {
    return wstr_eq_ignore_case(name, "MachineGuid") || wstr_eq_ignore_case(name, "HwProfileGuid");
}

uint32_t derive_seed(const uint8_t* tag, size_t tag_len, const uint8_t* material, size_t mat_len) {
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < tag_len; ++i) {
        hash ^= tag[i];
        hash *= 0x00000100000001B3ULL;
    }
    for (size_t i = 0; i < mat_len; ++i) {
        hash ^= material[i];
        hash *= 0x00000100000001B3ULL;
    }
    uint64_t mixed = (hash ^ (hash >> 33)) * 0xff51afd7ed558ccdULL;
    uint32_t folded = static_cast<uint32_t>(mixed ^ (mixed >> 33)) ^ static_cast<uint32_t>(hash);
    return folded == 0 ? 0x9E3779B9u : folded;
}

bool store_profile_seed(uint32_t value) {
    return write_profile_seed(value);
}

const char* seed_mode() {
    switch (g_seed_mode.load(std::memory_order_acquire)) {
    case SEED_EXPLICIT:
        return "explicit";
    case SEED_ROTATE:
        return "rotate";
    case SEED_PERSISTED:
        return "persisted";
    case SEED_STABLE:
        return "stable";
    case SEED_FALLBACK:
        return "fallback";
    default:
        return "off";
    }
}

bool seed() {
    g_seed_mode.store(SEED_OFF, std::memory_order_release);
    if (!config::rand_hwid() && !config::rand_id()) return true;
    uint32_t val = 0;
    if (config::has_hwid_seed()) {
        val = config::hwid_seed();
        g_seed_mode.store(SEED_EXPLICIT, std::memory_order_release);
        state::set_seed(val);
        store_profile_seed(val);
        detlog::trace_fmt("seed explicit=0x%08X", val);
        return true;
    }
    if (config::rotate_hwid() && rotating_seed(val)) {
        g_seed_mode.store(SEED_ROTATE, std::memory_order_release);
        state::set_seed(val);
        store_profile_seed(val);
        detlog::trace_fmt("seed rotate=0x%08X", val);
        return true;
    }
    if (read_profile_seed(val)) {
        g_seed_mode.store(SEED_PERSISTED, std::memory_order_release);
        state::set_seed(val);
        detlog::trace_fmt("seed persisted=0x%08X", val);
        return true;
    }
    if (stable_seed(val)) {
        g_seed_mode.store(SEED_STABLE, std::memory_order_release);
        state::set_seed(val);
        store_profile_seed(val);
        detlog::trace_fmt("seed stable=0x%08X", val);
        return true;
    }
    if (rotating_seed(val)) {
        g_seed_mode.store(SEED_FALLBACK, std::memory_order_release);
        state::set_seed(val);
        store_profile_seed(val);
        detlog::trace_fmt("seed fallback=0x%08X", val);
        return true;
    }
    return false;
}

bool selftest_impl(uint8_t* base) {
    if (!config::rand_hwid()) return true;
    if (!base || profile::DEVICE_IO_RVA == 0) return false;
    if (!readable_bytes(base, sizeof(IMAGE_DOS_HEADER))) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0) return false;
    const uint64_t nt_off = static_cast<uint64_t>(dos->e_lfanew);
    if (nt_off > 0x1000 || !readable_bytes(base + nt_off, sizeof(IMAGE_NT_HEADERS64))) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const uint64_t image_size = nt->OptionalHeader.SizeOfImage;
    const uint64_t rva = profile::DEVICE_IO_RVA;
    if (image_size == 0 || rva > image_size || image_size - rva < sizeof(uintptr_t)) return false;
    const uintptr_t slot_addr = reinterpret_cast<uintptr_t>(base) + rva;
    if (slot_addr < reinterpret_cast<uintptr_t>(base) || !readable_bytes(reinterpret_cast<const void*>(slot_addr), sizeof(uintptr_t))) {
        return false;
    }
    uintptr_t val = 0;
    std::memcpy(&val, reinterpret_cast<const void*>(slot_addr), sizeof(val));
    const uintptr_t want = reinterpret_cast<uintptr_t>(&hook_device_io);
    if (val == want) return true;
    if (val <= 0x10000 || !readable_bytes(reinterpret_cast<const void*>(val), 12)) return false;
    uint8_t stub[12]{};
    std::memcpy(stub, reinterpret_cast<const void*>(val), sizeof(stub));
    if (stub[0] == 0x48 && stub[1] == 0xB8 && stub[10] == 0xFF && stub[11] == 0xE0) {
        uintptr_t target = 0;
        std::memcpy(&target, stub + 2, sizeof(target));
        return target == want;
    }
    return false;
}

bool selftest(uint8_t* base) {
    if (!config::rand_hwid()) return true;
    __try {
        return selftest_impl(base);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

uintptr_t wrap_import(const char* symbol, uintptr_t real) {
    if (!symbol) return 0;
    if (std::strcmp(symbol, "RegOpenKeyExA") == 0) {
        set_once(g_reg_open_a, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_open_a);
    }
    if (std::strcmp(symbol, "RegOpenKeyExW") == 0) {
        set_once(g_reg_open_w, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_open_w);
    }
    if (std::strcmp(symbol, "RegCreateKeyExA") == 0) {
        set_once(g_reg_create_a, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_create_a);
    }
    if (std::strcmp(symbol, "RegCreateKeyExW") == 0) {
        set_once(g_reg_create_w, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_create_w);
    }
    if (std::strcmp(symbol, "RegEnumKeyExA") == 0) {
        set_once(g_reg_enumkey_a, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_enum_a);
    }
    if (std::strcmp(symbol, "RegEnumKeyExW") == 0) {
        set_once(g_reg_enumkey_w, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_enum_w);
    }
    if (std::strcmp(symbol, "RegQueryInfoKeyA") == 0) {
        set_once(g_reg_qinfo_a, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_qinfo_a);
    }
    if (std::strcmp(symbol, "RegQueryInfoKeyW") == 0) {
        set_once(g_reg_qinfo_w, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_qinfo_w);
    }
    if (std::strcmp(symbol, "RegCloseKey") == 0) {
        set_once(g_reg_close, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_close);
    }
    if (std::strcmp(symbol, "EnumDisplayDevicesW") == 0) {
        set_once(g_enum_disp_dev_w, real);
        return reinterpret_cast<uintptr_t>(&hook_enum_disp_dev_w);
    }
    if (std::strcmp(symbol, "EnumDisplayDevicesA") == 0) {
        set_once(g_enum_disp_dev_a, real);
        return reinterpret_cast<uintptr_t>(&hook_enum_disp_dev_a);
    }
    if (std::strcmp(symbol, "CreateDXGIFactory") == 0) {
        set_once(g_create_dxgi, real);
        return reinterpret_cast<uintptr_t>(&hook_create_dxgi);
    }
    if (std::strcmp(symbol, "CreateDXGIFactory1") == 0) {
        set_once(g_create_dxgi1, real);
        return reinterpret_cast<uintptr_t>(&hook_create_dxgi1);
    }
    if (std::strcmp(symbol, "CreateDXGIFactory2") == 0) {
        set_once(g_create_dxgi2, real);
        return reinterpret_cast<uintptr_t>(&hook_create_dxgi2);
    }
    if (std::strcmp(symbol, "DisplayConfigGetDeviceInfo") == 0) {
        set_once(g_dc_get_dev_info, real);
        return reinterpret_cast<uintptr_t>(&hook_dc_get_dev_info);
    }
    if (std::strcmp(symbol, "GetIfEntry") == 0) {
        set_once(g_if_entry, real);
        return reinterpret_cast<uintptr_t>(&hook_if_entry);
    }
    if (std::strcmp(symbol, "GetIfTable") == 0) {
        set_once(g_if_table, real);
        return reinterpret_cast<uintptr_t>(&hook_if_table);
    }
    if (std::strcmp(symbol, "GetIfEntry2") == 0) {
        set_once(g_if_entry2, real);
        return reinterpret_cast<uintptr_t>(&hook_if_entry2);
    }
    if (std::strcmp(symbol, "GetIfTable2") == 0) {
        set_once(g_if_table2, real);
        return reinterpret_cast<uintptr_t>(&hook_if_table2);
    }
    if (!config::rand_hwid()) return 0;
    if (std::strcmp(symbol, "GetSystemFirmwareTable") == 0) {
        state::set_firmware(reinterpret_cast<void*>(real));
        return reinterpret_cast<uintptr_t>(&hook_firmware);
    }
    if (std::strcmp(symbol, "GetAdaptersAddresses") == 0) {
        state::set_adapters(reinterpret_cast<void*>(real));
        return reinterpret_cast<uintptr_t>(&hook_adapters);
    }
    if (std::strcmp(symbol, "GetAdaptersInfo") == 0) {
        set_once(g_adapters_info, real);
        return reinterpret_cast<uintptr_t>(&hook_adapters_info);
    }
    if (std::strcmp(symbol, "RegQueryValueExA") == 0) {
        set_once(g_reg_qexa, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_qexa);
    }
    if (std::strcmp(symbol, "RegQueryValueExW") == 0) {
        set_once(g_reg_qexw, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_qexw);
    }
    if (std::strcmp(symbol, "RegGetValueW") == 0) {
        set_once(g_reg_getw, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_getw);
    }
    if (std::strcmp(symbol, "RegGetValueA") == 0) {
        set_once(g_reg_geta, real);
        return reinterpret_cast<uintptr_t>(&hook_reg_geta);
    }
    if (std::strcmp(symbol, "GetVolumeInformationW") == 0) {
        set_once(g_vol_info, real);
        return reinterpret_cast<uintptr_t>(&hook_vol_info);
    }
    if (std::strcmp(symbol, "GetVolumeInformationA") == 0) {
        set_once(g_vol_info_a, real);
        return reinterpret_cast<uintptr_t>(&hook_vol_info_a);
    }
    if (std::strcmp(symbol, "GetVolumeInformationByHandleW") == 0) {
        set_once(g_vol_info_handle, real);
        return reinterpret_cast<uintptr_t>(&hook_vol_info_handle);
    }
    if (std::strcmp(symbol, "DeviceIoControl") == 0) {
        set_once(g_device_io, real);
        return reinterpret_cast<uintptr_t>(&hook_device_io);
    }
    if (std::strcmp(symbol, "GetComputerNameW") == 0) {
        set_once(g_comp_name, real);
        return reinterpret_cast<uintptr_t>(&hook_comp_name);
    }
    if (std::strcmp(symbol, "GetComputerNameA") == 0) {
        set_once(g_comp_name_a, real);
        return reinterpret_cast<uintptr_t>(&hook_comp_name_a);
    }
    if (std::strcmp(symbol, "GetComputerNameExW") == 0) {
        set_once(g_comp_name_ex_w, real);
        return reinterpret_cast<uintptr_t>(&hook_comp_name_ex_w);
    }
    if (std::strcmp(symbol, "GetComputerNameExA") == 0) {
        set_once(g_comp_name_ex_a, real);
        return reinterpret_cast<uintptr_t>(&hook_comp_name_ex_a);
    }
    if (std::strcmp(symbol, "GetCurrentHwProfileW") == 0) {
        set_once(g_hw_profile_w, real);
        return reinterpret_cast<uintptr_t>(&hook_hw_profile_w);
    }
    if (std::strcmp(symbol, "GetCurrentHwProfileA") == 0) {
        set_once(g_hw_profile_a, real);
        return reinterpret_cast<uintptr_t>(&hook_hw_profile_a);
    }
    if (std::strcmp(symbol, "SetupDiGetDeviceInstanceIdW") == 0) {
        set_once(g_setup_id, real);
        return reinterpret_cast<uintptr_t>(&hook_setup_instance_id);
    }
    if (std::strcmp(symbol, "SetupDiGetDeviceInstanceIdA") == 0) {
        set_once(g_setup_id_a, real);
        return reinterpret_cast<uintptr_t>(&hook_setup_instance_id_a);
    }
    if (std::strcmp(symbol, "CM_Get_Device_IDA") == 0) {
        set_once(g_cm_dev_id_a, real);
        return reinterpret_cast<uintptr_t>(&hook_cm_dev_id_a);
    }
    if (std::strcmp(symbol, "CM_Get_Device_IDW") == 0) {
        set_once(g_cm_dev_id_w, real);
        return reinterpret_cast<uintptr_t>(&hook_cm_dev_id_w);
    }
    return 0;
}

} // namespace hwid
