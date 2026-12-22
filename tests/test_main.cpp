#include "config.hpp"
#include "crypto.hpp"
#include "detlog.hpp"
#include "hooks.hpp"
#include "hwid.hpp"
#include "image.hpp"
#include "init.hpp"
#include "module_trust.hpp"
#include "probes.hpp"
#include "profile.hpp"
#include "services.hpp"
#include "state.hpp"
#include "util.hpp"
#include "violation.hpp"
#include "win.hpp"
#include "zstd.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <vector>

namespace {

int g_pass = 0;
int g_fail = 0;

#define CHECK(cond)                                                                                                    \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            std::printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);                                              \
            ++g_fail;                                                                                                  \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

void test_config() {
    bool v = false;
    CHECK(config::parse_bool_str(L"1", 1, v) && v);
    CHECK(config::parse_bool_str(L"0", 1, v) && !v);
    CHECK(config::parse_bool_str(L"TRUE", 4, v) && v);
    CHECK(config::parse_bool_str(L"off", 3, v) && !v);
    CHECK(!config::parse_bool_str(L"1", 0, v));

    uint32_t s1 = 0, s2 = 0, s3 = 0;
    CHECK(config::parse_seed_str(L"0x1234ABCD", 10, s1) && s1 == 0x1234ABCDu);
    CHECK(config::parse_seed_str(L"main-account", 12, s2) && s2 != 0);
    CHECK(config::parse_seed_str(L"main-account", 12, s3) && s2 == s3);
    CHECK(!config::parse_seed_str(L"   ", 3, s3));
    CHECK(!config::parse_seed_str(L"bad name!", 9, s3));

    config::ConfigValues seed_cfg{};
    CHECK(config::parse_seed_profile("0x1234ABCD", seed_cfg) && seed_cfg.has_hwid_seed &&
          seed_cfg.hwid_seed == 0x1234ABCDu);
    CHECK(config::parse_seed_profile("main-account", seed_cfg) && seed_cfg.has_hwid_seed && seed_cfg.hwid_seed != 0);
    CHECK(config::parse_seed_profile("auto", seed_cfg) && !seed_cfg.has_hwid_seed);
    CHECK(!config::parse_seed_profile("", seed_cfg));
    CHECK(!config::parse_seed_profile("   ", seed_cfg));
    CHECK(!config::parse_seed_profile("bad name!", seed_cfg));
    const char invalid_utf8[] = {'\xFF', '\0'};
    CHECK(!config::parse_seed_profile(invalid_utf8, seed_cfg));
    char long_profile[41]{};
    std::memset(long_profile, 'a', 40);
    CHECK(!config::parse_seed_profile(long_profile, seed_cfg));
    CHECK(config::seed_set(nullptr) == -1);
    CHECK(config::seed_set("") == -1);
    CHECK(config::seed_set("bad name!") == -1);
    CHECK(config::seed_set(invalid_utf8) == -1);
    CHECK(config::seed_set("   ") == -1);
    CHECK(config::seed_set(long_profile) == -1);
    CHECK(config::seed_set("auto") == 1);
    CHECK(!config::has_hwid_seed());

    config::ConfigValues cfg{};
    config::init_defaults(cfg);
    const char ini[] = "# comment\n"
                       "[general]\n"
                       "debug_log = true\n"
                       "debug_console = true\n"
                       "rotate_hwid = off\n"
                       "stealth = 0\n"
                       "status_file = yes\n"
                       "module_dll = \"C:\\Mods\\custom.dll\"\n"
                       "hwid_seed = 0xCAFEBABE\n";
    config::parse_ini_text(ini, sizeof(ini) - 1, cfg);
    CHECK((cfg.bits & (1u << 10)) != 0);
    CHECK(wcscmp(cfg.module_dll, L"C:\\Mods\\custom.dll") == 0);
    CHECK(cfg.has_hwid_seed && cfg.hwid_seed == 0xCAFEBABEu);

    const char json[] = "{\"UserId\":\"987654321\",\"Username\":\"TestPlayer\",\"DisplayName\":\"Test Display\"}";
    char jbuf[64]{};
    CHECK(detlog::extract_json_field(json, sizeof(json) - 1, "Username", jbuf, sizeof(jbuf)));
    CHECK(std::strcmp(jbuf, "TestPlayer") == 0);
    CHECK(detlog::extract_json_field(json, sizeof(json) - 1, "UserId", jbuf, sizeof(jbuf)));
    CHECK(std::strcmp(jbuf, "987654321") == 0);

    const char reset_ini[] = "hwid_seed = auto\n";
    config::parse_ini_text(reset_ini, sizeof(reset_ini) - 1, cfg);
    CHECK(!cfg.has_hwid_seed);

    auto mods = config::parse_module_list(L"module.dll, \"C:\\Mods\\extra.dll\"; third.dll");
    CHECK(mods.size() == 3);
    CHECK(mods[0] == L"module.dll");
    CHECK(mods[1] == L"C:\\Mods\\extra.dll");
    CHECK(mods[2] == L"third.dll");

    state::add_hidden_name(L"C:\\Mods\\extra.dll");
    CHECK(probes::is_self_module_name_w(L"extra.dll"));
    CHECK(probes::is_self_module_name_a("C:\\Any\\EXTRA.DLL"));

    SetEnvironmentVariableW(L"EMU_UNIT_TEST", L"1");
    SetEnvironmentVariableW(L"KEEP_UNIT_TEST", L"1");
    config::scrub_env();
    wchar_t ebuf[8]{};
    CHECK(GetEnvironmentVariableW(L"EMU_UNIT_TEST", ebuf, 8) == 0);
    CHECK(GetEnvironmentVariableW(L"KEEP_UNIT_TEST", ebuf, 8) == 1);
    SetEnvironmentVariableW(L"KEEP_UNIT_TEST", nullptr);
    ++g_pass;
}

void test_util() {
    uint32_t s = 0x12345678u;
    CHECK(util::xors(s) == 0x87985AA5u);
    CHECK(util::xors(s) == 0x155B24A3u);
    CHECK(util::xors(s) == 0x4820F4C4u);

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x20000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(mem != nullptr);
    uint8_t src[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    CHECK(util::wr(mem + 123, src, sizeof(src), PAGE_READONLY));
    CHECK(std::memcmp(mem + 123, src, sizeof(src)) == 0);
    CHECK(util::wr_zero(mem + 123, 8, PAGE_READONLY));
    for (int i = 0; i < 8; ++i)
        CHECK(mem[123 + i] == 0);
    CHECK(util::wr_zero(mem, 0, PAGE_READONLY));
    CHECK(util::jmp_rel(mem + 0x1000, mem + 0x10000, PAGE_EXECUTE_READ));
    CHECK(mem[0x1000] == 0xE9);
    CHECK(util::cfg(mem));
    VirtualFree(mem, 0, MEM_RELEASE);

    auto joined = util::path(L"C:\\Games\\Roblox", 15, L"module.dll", 10);
    CHECK(wcscmp(joined.data(), L"C:\\Games\\Roblox\\module.dll") == 0);
    ++g_pass;
}

void test_hwid() {
    const uint8_t tag[] = "emu-4080-hwid-v1";
    const uint8_t a[] = "guid-a";
    const uint8_t b[] = "guid-b";
    uint32_t s1 = hwid::derive_seed(tag, sizeof(tag) - 1, a, sizeof(a) - 1);
    uint32_t s2 = hwid::derive_seed(tag, sizeof(tag) - 1, a, sizeof(a) - 1);
    uint32_t s3 = hwid::derive_seed(tag, sizeof(tag) - 1, b, sizeof(b) - 1);
    CHECK(s1 != 0 && s1 == s2 && s1 != s3);
    ++g_pass;
}

void test_hwid_surfaces() {
    // Machine name: same value for W/A/Ex, 15 chars DESKTOP-XXXXXXX.
    wchar_t n1[32]{}, n2[32]{}, n3[32]{};
    hwid::machine_name(0x12345678u, n1, 32);
    hwid::machine_name(0x12345678u, n2, 32);
    hwid::machine_name(0x12345679u, n3, 32);
    CHECK(std::wcslen(n1) == 15);
    CHECK(std::wcsncmp(n1, L"DESKTOP-", 8) == 0);
    CHECK(std::wcscmp(n1, n2) == 0);
    CHECK(std::wcscmp(n1, n3) != 0);
    for (size_t i = 8; i < 15; ++i) {
        CHECK((n1[i] >= L'0' && n1[i] <= L'9') || (n1[i] >= L'A' && n1[i] <= L'Z'));
    }
    wchar_t small[8]{};
    hwid::machine_name(0x12345678u, small, 8);
    CHECK(std::wcslen(small) == 7);
    wchar_t one[1]{};
    hwid::machine_name(1, one, 1);
    CHECK(one[0] == L'\0');

    // Volume serial normalisation across path spellings.
    const uint32_t v1 = hwid::volume_serial_for(0x12345678u, L"C:\\");
    CHECK(v1 == hwid::volume_serial_for(0x12345678u, L"c:\\"));
    CHECK(v1 == hwid::volume_serial_for(0x12345678u, L"c:"));
    CHECK(v1 == hwid::volume_serial_for(0x12345678u, L"\\\\?\\C:\\Users\\x"));
    CHECK(v1 != hwid::volume_serial_for(0x12345679u, L"C:\\"));
    CHECK(v1 != hwid::volume_serial_for(0x12345678u, L"D:\\"));
    CHECK(hwid::volume_serial_for(0x12345678u, L"\\\\server\\share") ==
          hwid::volume_serial_for(0x12345678u, L"\\\\?\\UNC\\SERVER\\SHARE\\deep"));

    // MAC: deterministic per IfIndex, locally administered, unicast.
    uint8_t m1[6]{}, m2[6]{}, m3[6]{};
    hwid::adapter_mac(0x12345678u, 7, m1, sizeof(m1));
    hwid::adapter_mac(0x12345678u, 7, m2, sizeof(m2));
    hwid::adapter_mac(0x12345678u, 8, m3, sizeof(m3));
    CHECK(std::memcmp(m1, m2, 6) == 0);
    CHECK(std::memcmp(m1, m3, 6) != 0);
    CHECK((m1[0] & 3u) == 2u);

    // MachineGuid and HwProfileGuid get distinct salts.
    CHECK(hwid::guid_salt_w(L"MachineGuid") != hwid::guid_salt_w(L"HWPROFILEGUID"));
    CHECK(hwid::guid_salt_w(L"OtherValue") == hwid::guid_salt_w(L"MachineGuid"));
    CHECK(hwid::guid_salt_w(L"MachineGuid") != 0);

    // SMBIOS: type 1 UUID + serial, type 2 serial.
    uint8_t buf[128]{};
    std::memcpy(buf, "RSMB", 4);
    uint32_t tlen = 63;
    std::memcpy(buf + 4, &tlen, 4);
    uint8_t* e1 = buf + 8;
    e1[0] = 1;
    e1[1] = 27;
    e1[7] = 1;
    for (size_t i = 8; i < 24; ++i) e1[i] = 0xAA;
    std::memcpy(e1 + 27, "SERIAL123", 10);
    uint8_t* e2 = e1 + 27 + 11; // double NUL terminates the type 1 string table
    e2[0] = 2;
    e2[1] = 15;
    e2[7] = 1;
    std::memcpy(e2 + 15, "BOARDSER", 9);
    uint8_t orig[128]{};
    std::memcpy(orig, buf, sizeof(buf));
    hwid::spoof_smbios(buf, 8 + tlen, 0x12345678u);
    bool uuid_changed = false;
    for (size_t i = 8; i < 24; ++i) uuid_changed |= (e1[i] != 0xAA);
    CHECK(uuid_changed);
    CHECK((e1[14] & 0xF0) == 0x40);
    CHECK((e1[16] & 0xC0) == 0x80);
    CHECK(std::memcmp(e1 + 27, "SERIAL123", 9) != 0);
    CHECK(e1[27 + 9] == 0);
    for (size_t i = 0; i < 9; ++i) {
        CHECK((e1[27 + i] >= '0' && e1[27 + i] <= '9') || (e1[27 + i] >= 'A' && e1[27 + i] <= 'Z'));
    }
    CHECK(std::memcmp(e2 + 15, "BOARDSER", 8) != 0);
    CHECK(e2[15 + 8] == 0);
    for (size_t i = 0; i < 8; ++i) {
        CHECK((e2[15 + i] >= '0' && e2[15 + i] <= '9') || (e2[15 + i] >= 'A' && e2[15 + i] <= 'Z'));
    }
    uint8_t again[128]{};
    std::memcpy(again, orig, sizeof(again));
    hwid::spoof_smbios(again, 8 + tlen, 0x12345678u);
    CHECK(std::memcmp(again, buf, 8 + tlen) == 0);
    CHECK(hwid::wrap_import("RegEnumKeyExW", 0) != 0);
    CHECK(hwid::wrap_import("RegEnumKeyExA", 0) != 0);
    CHECK(hwid::wrap_import("CM_Get_Device_IDA", 0) != 0);
    CHECK(hwid::wrap_import("CM_Get_Device_IDW", 0) != 0);
    CHECK(hwid::wrap_import("SetupDiGetDeviceInstanceIdA", 0) != 0);
    CHECK(hwid::wrap_import("EnumDisplayDevicesW", 0) != 0);
    CHECK(hwid::wrap_import("EnumDisplayDevicesA", 0) != 0);
    CHECK(hwid::wrap_import("CreateDXGIFactory", 0) != 0);
    CHECK(hwid::wrap_import("CreateDXGIFactory1", 0) != 0);
    CHECK(hwid::wrap_import("CreateDXGIFactory2", 0) != 0);
    CHECK(hwid::wrap_import("RegQueryInfoKeyW", 0) != 0);
    CHECK(hwid::wrap_import("RegQueryInfoKeyA", 0) != 0);
    CHECK(hwid::wrap_import("RegCloseKey", 0) != 0);
    CHECK(hwid::wrap_import("DisplayConfigGetDeviceInfo", 0) != 0);
    CHECK(hwid::wrap_import("GetIfEntry", 0) != 0);
    CHECK(hwid::wrap_import("GetIfTable", 0) != 0);
    CHECK(hwid::wrap_import("GetIfEntry2", 0) != 0);
    CHECK(hwid::wrap_import("GetIfTable2", 0) != 0);

    // EDID: valid header, seeded manufacturer/product/serial, checksum, clear
    // extension blocks, deterministic per seed.
    uint8_t edid[256]{};
    std::memset(edid, 0xAA, sizeof(edid));
    hwid::spoof_edid(edid, sizeof(edid), 0x12345678u, 0);
    CHECK(edid[0] == 0x00 && edid[1] == 0xFF && edid[7] == 0x00);
    CHECK(edid[8] != 0 || edid[9] != 0);
    CHECK(edid[126] == 0);
    uint8_t esum = 0;
    for (size_t i = 0; i < 128; ++i) esum = static_cast<uint8_t>(esum + edid[i]);
    CHECK(esum == 0);
    CHECK(edid[128] == 0 && edid[255] == 0);
    uint8_t edid_same[128]{};
    hwid::spoof_edid(edid_same, sizeof(edid_same), 0x12345678u, 0);
    CHECK(std::memcmp(edid, edid_same, 128) == 0);
    uint8_t edid_other[128]{};
    hwid::spoof_edid(edid_other, sizeof(edid_other), 0x12345679u, 0);
    CHECK(std::memcmp(edid, edid_other, 128) != 0);
    uint8_t other[128]{};
    std::memcpy(other, orig, sizeof(other));
    hwid::spoof_smbios(other, 8 + tlen, 0x12345679u);
    CHECK(std::memcmp(other, buf, 8 + tlen) != 0);
    ++g_pass;
}

void test_hooks() {
    const char* k1 = "PostLoginUserID";
    const char* k2 = "browserTrackerId";
    hooks::Sv sv1{reinterpret_cast<const uint8_t*>(k1), 15};
    hooks::Sv sv2{reinterpret_cast<const uint8_t*>(k2), 16};
    hooks::Sv sv_ord{reinterpret_cast<const uint8_t*>(uintptr_t(42)), 15};
    CHECK(hooks::id_kind(&sv1) == 2);
    CHECK(hooks::id_kind(&sv2) == 1);
    CHECK(hooks::id_kind(&sv_ord) == 0);
    const char* k3 = "SubAccountBTID";
    const char* k4 = "LinkedUserId";
    const char* k5 = "RandomKey";
    hooks::Sv sv3{reinterpret_cast<const uint8_t*>(k3), std::strlen(k3)};
    hooks::Sv sv4{reinterpret_cast<const uint8_t*>(k4), std::strlen(k4)};
    hooks::Sv sv5{reinterpret_cast<const uint8_t*>(k5), std::strlen(k5)};
    CHECK(hooks::id_kind(&sv3) == 1);
    CHECK(hooks::id_kind(&sv4) == 2);
    CHECK(hooks::id_kind(&sv5) == 0);

    const char* val = "123456-abcdef";
    auto out = hooks::spoof_value(1, 0x12345678u, reinterpret_cast<const uint8_t*>(val), std::strlen(val));
    CHECK(out.size() == std::strlen(val));
    CHECK(out[6] == '-');

    auto* mem = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(mem != nullptr);
    uint8_t expect[16]{};
    uint8_t desire[16]{};
    for (int i = 0; i < 16; ++i) {
        expect[i] = static_cast<uint8_t>(i + 1);
        desire[i] = static_cast<uint8_t>(0xA0 + i);
    }
    std::memcpy(mem, expect, 16);
    CHECK(hooks::cas128_test(mem, expect, desire));
    CHECK(std::memcmp(mem, desire, 16) == 0);
    VirtualFree(mem, 0, MEM_RELEASE);
    ++g_pass;
}

void test_probes() {
    CHECK(probes::wrapper_for("VirtualQuery") != 0);
    CHECK(probes::wrapper_for("NtQueryInformationProcess") != 0);
    CHECK(probes::wrapper_for("Module32FirstW") != 0);
    CHECK(probes::wrapper_for("Module32NextW") != 0);
    CHECK(probes::wrapper_for("GetModuleHandleExA") != 0);
    CHECK(probes::wrapper_for("K32EnumProcessModulesEx") != 0);
    CHECK(probes::wrapper_for("NtQueryInformationThread") != 0);
    CHECK(probes::wrapper_for("RtlCaptureStackBackTrace") != 0);
    CHECK(probes::wrapper_for("NtOpenSection") != 0);
    CHECK(probes::wrapper_for("RtlPcToFileHeader") != 0);
    CHECK(probes::wrapper_for("CreateEventA") != 0);
    CHECK(probes::wrapper_for("CreateMutexA") != 0);
    CHECK(probes::wrapper_for("CreateMutexW") != 0);
    CHECK(probes::wrapper_for("CreateMutexExW") != 0);
    CHECK(probes::wrapper_for("CreateEventExW") != 0);
    CHECK(probes::wrapper_for("CreateFileMappingW") != 0);
    CHECK(probes::wrapper_for("OpenEventA") != 0);
    CHECK(probes::wrapper_for("Process32FirstW") != 0);
    CHECK(probes::wrapper_for("Process32NextW") != 0);
    CHECK(probes::wrapper_for("FindWindowW") != 0);
    CHECK(probes::wrapper_for("FindWindowExW") != 0);
    CHECK(probes::wrapper_for("GetWindowTextW") != 0);
    CHECK(probes::wrapper_for("GetWindowTextA") != 0);
    CHECK(probes::wrapper_for("GetWindowTextLengthW") != 0);
    CHECK(probes::wrapper_for("InternalGetWindowText") != 0);
    CHECK(probes::wrapper_for("GetClassNameW") != 0);
    CHECK(probes::wrapper_for("RealGetWindowClassW") != 0);
    CHECK(probes::wrapper_for("EnumWindows") != 0);
    CHECK(probes::wrapper_for("EnumChildWindows") != 0);
    CHECK(probes::wrapper_for("EnumThreadWindows") != 0);
    CHECK(probes::wrapper_for("EnumDesktopWindows") != 0);
    CHECK(probes::wrapper_for("GetWindow") != 0);
    CHECK(probes::wrapper_for("GetTopWindow") != 0);
    CHECK(probes::wrapper_for("GetForegroundWindow") != 0);
    CHECK(probes::wrapper_for("GetShellWindow") != 0);
    CHECK(probes::wrapper_for("FindFirstFileW") != 0);
    CHECK(probes::wrapper_for("FindFirstFileExW") != 0);
    CHECK(probes::wrapper_for("FindNextFileW") != 0);
    CHECK(probes::wrapper_for("GetFileAttributesW") != 0);
    CHECK(probes::wrapper_for("GetFileAttributesExW") != 0);
    CHECK(probes::wrapper_for("CreateFileW") != 0);
    CHECK(probes::wrapper_for("CreateFile2") != 0);
    CHECK(probes::wrapper_for("NtQueryDirectoryFile") != 0);
    CHECK(probes::wrapper_for("ZwQueryDirectoryFile") != 0);
    CHECK(probes::wrapper_for("NtQueryDirectoryFileEx") != 0);
    CHECK(probes::wrapper_for("QueryUnbiasedInterruptTime") != 0);
    CHECK(probes::wrapper_for("GetSystemTimePreciseAsFileTime") != 0);
    CHECK(probes::wrapper_for("GetSystemTimeAsFileTime") != 0);
    CHECK(probes::wrapper_for("GetSystemTime") != 0);
    CHECK(probes::wrapper_for("GetLocalTime") != 0);
    CHECK(probes::wrapper_for("GetThreadTimes") != 0);
    CHECK(probes::wrapper_for("GetThreadContext") != 0);
    CHECK(probes::wrapper_for("VirtualQueryEx") != 0);
    CHECK(probes::wrapper_for("LdrGetDllHandle") != 0);
    CHECK(probes::wrapper_for("LdrGetProcedureAddress") != 0);
    CHECK(probes::wrapper_for("GetModuleFileNameW") != 0);
    CHECK(probes::wrapper_for("GetMappedFileNameW") != 0);
    CHECK(probes::wrapper_for("GetModuleInformation") != 0);
    CHECK(probes::wrapper_for("Thread32First") != 0);
    CHECK(probes::wrapper_for("NtGetNextThread") != 0);
    CHECK(probes::wrapper_for("SymGetModuleBase64") != 0);
    CHECK(probes::wrapper_for("SymGetModuleBase") != 0);
    CHECK(probes::wrapper_for("SymGetLineFromAddr") != 0);
    CHECK(probes::wrapper_for("SymGetSymFromAddr") != 0);
    CHECK(probes::wrapper_for("StackWalk64") != 0);
    CHECK(probes::wrapper_for("GetModuleFileNameExW") != 0);
    CHECK(probes::wrapper_for("GetModuleBaseNameW") != 0);
    CHECK(probes::wrapper_for("OpenThread") != 0);
    CHECK(probes::wrapper_for("GetThreadDescription") != 0);
    CHECK(probes::wrapper_for("LoadLibraryW") != 0);
    CHECK(probes::wrapper_for("LoadLibraryExA") != 0);
    CHECK(probes::wrapper_for("LdrLoadDll") != 0);
    CHECK(probes::wrapper_for("NtOpenThread") != 0);
    CHECK(probes::wrapper_for("ZwOpenThread") != 0);
    CHECK(probes::wrapper_for("NtOpenProcess") != 0);
    CHECK(probes::wrapper_for("NtSuspendThread") != 0);
    CHECK(probes::wrapper_for("NtResumeThread") != 0);
    CHECK(probes::wrapper_for("NtSetContextThread") != 0);
    CHECK(probes::wrapper_for("NtReadVirtualMemory") != 0);
    CHECK(probes::wrapper_for("NtWriteVirtualMemory") != 0);
    CHECK(probes::wrapper_for("NtFreeVirtualMemory") != 0);
    CHECK(probes::wrapper_for("NtDuplicateObject") != 0);
    CHECK(probes::wrapper_for("ZwQueryInformationProcess") != 0);
    CHECK(probes::wrapper_for("RegQueryValueExA") != 0);
    CHECK(probes::wrapper_for("RegQueryValueExW") != 0);
    CHECK(probes::wrapper_for("NonExistent") == 0);

    uint32_t stealth_mask = 0;
    for (size_t i = 0; i < config::flag_count(); ++i) {
        if (std::strcmp(config::flag_table()[i].name, "stealth") == 0) stealth_mask = config::flag_table()[i].mask;
    }
    CHECK(stealth_mask != 0);
    const bool stealth_before = config::flag_get(stealth_mask);
    config::flag_assign(stealth_mask, true);
    using RegQueryWFn = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPCWSTR, LPDWORD, LPBYTE, LPDWORD);
    using RegQueryAFn = LSTATUS(WINAPI*)(HKEY, LPCSTR, LPCSTR, LPDWORD, LPBYTE, LPDWORD);
    auto rqw = reinterpret_cast<RegQueryWFn>(probes::wrapper_for("RegQueryValueExW"));
    auto rqa = reinterpret_cast<RegQueryAFn>(probes::wrapper_for("RegQueryValueExA"));
    DWORD kind = 0;
    DWORD bytes = 0;
    CHECK(rqw(nullptr, nullptr, L"MachineGuid", &kind, nullptr, &bytes) == ERROR_SUCCESS);
    CHECK(kind == REG_SZ && bytes == 37 * sizeof(wchar_t));
    wchar_t wguid[40]{};
    DWORD wgot = sizeof(wguid);
    kind = 0;
    CHECK(rqw(nullptr, nullptr, L"MachineGuid", &kind, reinterpret_cast<LPBYTE>(wguid), &wgot) == ERROR_SUCCESS);
    CHECK(kind == REG_SZ && wgot == 37 * sizeof(wchar_t) && std::wcslen(wguid) == 36 && wguid[8] == L'-' &&
          wguid[13] == L'-' && wguid[18] == L'-' && wguid[23] == L'-');
    wchar_t wsmall[8]{};
    DWORD wcap = sizeof(wsmall);
    kind = 0;
    CHECK(rqw(nullptr, nullptr, L"MachineGuid", &kind, reinterpret_cast<LPBYTE>(wsmall), &wcap) ==
          ERROR_MORE_DATA);
    CHECK(kind == REG_SZ && wcap == 37 * sizeof(wchar_t));
    char aguid[40]{};
    bytes = 0;
    kind = 0;
    CHECK(rqa(nullptr, nullptr, "MachineGuid", &kind, nullptr, &bytes) == ERROR_SUCCESS);
    CHECK(kind == REG_SZ && bytes == 37);
    DWORD agot = sizeof(aguid);
    kind = 0;
    CHECK(rqa(nullptr, nullptr, "MachineGuid", &kind, reinterpret_cast<LPBYTE>(aguid), &agot) == ERROR_SUCCESS);
    CHECK(kind == REG_SZ && agot == 37 && std::strlen(aguid) == 36 && aguid[8] == '-');
    config::flag_assign(stealth_mask, stealth_before);

    CHECK(probes::smooth_timing_step(1000, 1016, 1000, 2000, 16) == 1016);
    CHECK(probes::smooth_timing_step(1016, 10000, 1016, 2000, 16) == 1032);
    CHECK(probes::smooth_timing_step(1000, 990, 1000, 2000, 16) == 1000);
    CHECK(reinterpret_cast<uintptr_t>(image::proc_name_for_symbol("#412")) == 412);
    CHECK(std::strcmp(image::proc_name_for_symbol("VirtualQuery"), "VirtualQuery") == 0);

    state::clear_hidden_regions();
    state::set_hidden_module(0x10000000ULL, 0x20000);
    state::set_hidden_module(0x20000000ULL, 0x30000);
    state::set_id_tramp(0x30000000ULL, 0x1000);
    CHECK(state::is_hidden_addr(0x10001234ULL));
    CHECK(state::is_hidden_addr(0x20020000ULL));
    CHECK(state::is_hidden_addr(0x30000100ULL));
    CHECK(!state::is_hidden_addr(0x40000000ULL));
    CHECK(state::is_hidden_base(0x10000000ULL));
    CHECK(state::is_hidden_base(0x20000000ULL));
    CHECK(!state::is_hidden_base(0x10001234ULL));

    CHECK(probes::is_self_module_name_a("C:\\Games\\MODULE.DLL"));
    CHECK(probes::is_self_module_name_w(L"module.dll"));
    CHECK(!probes::is_self_module_name_a("kernel32.dll"));
    ++g_pass;
}

void test_raw_syscall_guard() {
    uint8_t stub[11] = {0x4C, 0x8B, 0xD1, 0xB8, 0x19, 0, 0, 0, 0x0F, 0x05, 0xC3};
    CHECK(probes::raw_stub_ssn(stub, sizeof(stub)) == 0x19u);
    CHECK(probes::raw_stub_ssn(stub, 10) == 0xFFFFFFFFu);
    uint8_t bad[11]{};
    std::memcpy(bad, stub, sizeof(bad));
    bad[8] = 0x90;
    CHECK(probes::raw_stub_ssn(bad, sizeof(bad)) == 0xFFFFFFFFu);

    CHECK(probes::populate_nt_ssn_map() > 0);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != nullptr);
    auto* qip = reinterpret_cast<const uint8_t*>(GetProcAddress(nt, "NtQueryInformationProcess"));
    CHECK(qip != nullptr);
    uint32_t ssn = 0;
    std::memcpy(&ssn, qip + 4, sizeof(ssn));
    CHECK(probes::nt_wrapper_for_ssn(ssn) != 0);

    // Build a tiny PE image with one executable section holding a canonical
    // direct-syscall stub for a wrapped syscall.
    auto* img = static_cast<uint8_t*>(VirtualAlloc(nullptr, 0x10000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(img != nullptr);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img);
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt_hdr = reinterpret_cast<IMAGE_NT_HEADERS64*>(img + 0x80);
    nt_hdr->Signature = IMAGE_NT_SIGNATURE;
    nt_hdr->FileHeader.NumberOfSections = 1;
    nt_hdr->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt_hdr->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt_hdr->OptionalHeader.SizeOfImage = 0x10000;
    auto* sec = IMAGE_FIRST_SECTION(nt_hdr);
    std::memcpy(sec->Name, ".text", 5);
    sec->VirtualAddress = 0x1000;
    sec->Misc.VirtualSize = 0x1000;
    sec->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    uint8_t* raw_stub = img + 0x1100;
    std::memcpy(raw_stub, stub, sizeof(stub));
    std::memcpy(raw_stub + 4, &ssn, sizeof(ssn));

    size_t patched = probes::install_raw_syscall_guard(img);
    CHECK(patched == 1);
    CHECK(raw_stub[0] == 0xE9);
    CHECK(raw_stub[10] == 0xC3);
    CHECK(probes::install_raw_syscall_guard(img) == 0);
    VirtualFree(img, 0, MEM_RELEASE);
    ++g_pass;
}

void test_dir_layouts() {
    struct Case {
        uint32_t cls;
        uint32_t name_off;
    };
    const Case cases[] = {{63, 114}, {78, 80}, {79, 106}, {80, 96}, {81, 122}};
    const wchar_t* hidden_name = L"module.dll";
    CHECK(probes::is_self_module_name_w(hidden_name));

    for (const Case& c : cases) {
        uint32_t len_off = 0;
        uint32_t name_off = 0;
        CHECK(probes::dir_entry_layout_for(c.cls, len_off, name_off));
        CHECK(len_off == 60);
        CHECK(name_off == c.name_off);

        auto rec_size_for = [&](const wchar_t* name) -> uint32_t {
            uint32_t chars = static_cast<uint32_t>(std::wcslen(name));
            return (name_off + chars * 2 + 7u) & ~7u;
        };
        auto write_rec = [&](uint8_t* at, uint32_t next, const wchar_t* name, uint32_t rec_size) {
            std::memset(at, 0, rec_size);
            std::memcpy(at, &next, 4);
            uint32_t name_len = static_cast<uint32_t>(std::wcslen(name) * 2);
            std::memcpy(at + len_off, &name_len, 4);
            std::memcpy(at + name_off, name, name_len);
        };

        const wchar_t* vis1 = L"alpha.txt";
        const wchar_t* vis2 = L"omega.txt";
        const uint32_t s1 = rec_size_for(vis1);
        const uint32_t s2 = rec_size_for(hidden_name);
        const uint32_t s3 = rec_size_for(vis2);
        CHECK(s1 <= 512 && s2 <= 512 && s3 <= 512);

        uint8_t buf[1536]{};
        write_rec(buf, s1, vis1, s1);
        write_rec(buf + s1, s2, hidden_name, s2);
        write_rec(buf + s1 + s2, 0, vis2, s3);
        uint32_t bytes = s1 + s2 + s3;
        probes::filter_directory_raw(buf, bytes, c.cls);
        CHECK(bytes == s1 + s2 + s3);
        uint32_t next1 = 0;
        std::memcpy(&next1, buf, 4);
        CHECK(next1 == s1 + s2);
        uint32_t nlen3 = 0;
        std::memcpy(&nlen3, buf + s1 + s2 + len_off, 4);
        CHECK(nlen3 == std::wcslen(vis2) * 2);
        CHECK(std::memcmp(buf + s1 + s2 + name_off, vis2, nlen3) == 0);

        // Hidden entry as the only entry clears the buffer.
        uint8_t only[512]{};
        write_rec(only, 0, hidden_name, s2);
        uint32_t only_bytes = s2;
        probes::filter_directory_raw(only, only_bytes, c.cls);
        CHECK(only_bytes == 0);

        // Hidden trailing entry truncates at the previous record.
        uint8_t tail[1024]{};
        write_rec(tail, s1, vis1, s1);
        write_rec(tail + s1, 0, hidden_name, s2);
        uint32_t tail_bytes = s1 + s2;
        probes::filter_directory_raw(tail, tail_bytes, c.cls);
        CHECK(tail_bytes == s1);
        uint32_t tail_next = 1;
        std::memcpy(&tail_next, tail, 4);
        CHECK(tail_next == 0);
    }
    ++g_pass;
}

void test_services() {
    // Open BCrypt SHA-256 for challenge test
    BCRYPT_ALG_HANDLE alg = nullptr;
    CHECK(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0);
    uint32_t obj_len = 0;
    ULONG got = 0;
    CHECK(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &got, 0) >=
          0);
    state::set_hash(alg, obj_len);
    state::set_t0(100);
    state::set_t1(200);

    auto* img_mem = static_cast<uint8_t*>(
        VirtualAlloc(nullptr, profile::TEXT_MAP + 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
    CHECK(img_mem != nullptr);
    uint64_t stack_buf[32]{};

    // Test Callbacks1 (index 0)
    {
        const auto& r = profile::RULES[0];
        uint8_t args[0x40]{};
        CONTEXT cx{};
        cx.Rcx = reinterpret_cast<uintptr_t>(args);
        cx.Rdx = 0x18;
        LONG res = services::run_veh_test(static_cast<uint64_t>(static_cast<int64_t>(r.fault)), r.ret_rva,
                                          img_mem + r.ret_rva, stack_buf, &cx);
        CHECK(res == EXCEPTION_CONTINUE_EXECUTION);
        CHECK(cx.Rax == r.ok_rax);
        CHECK(*reinterpret_cast<uint32_t*>(args) == 2);
    }

    // Test Challenge1 (lookup dynamically by Service::Challenge1)
    {
        const profile::Rule* ch_rule = nullptr;
        for (const auto& cand : profile::RULES) {
            if (cand.service == profile::Service::Challenge1) {
                ch_rule = &cand;
                break;
            }
        }
        CHECK(ch_rule != nullptr);
        const auto& r = *ch_rule;
        uint8_t args[0x100]{};
        uint32_t len_out = 0;
        stack_buf[0x28 / 8] = services::CHALLENGE_CAP;
        stack_buf[0x30 / 8] = reinterpret_cast<uintptr_t>(&len_out);
        CONTEXT cx{};
        cx.Rcx = r.rcx_match;
        cx.R9 = reinterpret_cast<uintptr_t>(args);
        LONG res = services::run_veh_test(static_cast<uint64_t>(static_cast<int64_t>(r.fault)), r.ret_rva,
                                          img_mem + r.ret_rva, stack_buf, &cx);
        CHECK(res == EXCEPTION_CONTINUE_EXECUTION);
        CHECK(len_out == services::CHALLENGE_CAP);
        uint8_t digest[32]{};
        CHECK(services::hash(args + 0x20, 0xA0, digest));
        CHECK(std::memcmp(args, digest, 32) == 0);
    }

    VirtualFree(img_mem, 0, MEM_RELEASE);
    ++g_pass;
}

void test_violation() {
    const size_t sim_size = std::max<size_t>(profile::DECRYPTED_IMAGE_SIZE, profile::RAW_TASKSCHEDULER + 0x1000);
    auto* base = static_cast<uint8_t*>(VirtualAlloc(nullptr, sim_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    CHECK(base != nullptr);
    uintptr_t b = reinterpret_cast<uintptr_t>(base);
    uintptr_t sched = b + 0x10000;
    uintptr_t jobs_arr = b + 0x11000;
    uintptr_t job_regular = b + 0x12000;
    uintptr_t job_hb = b + 0x13000;
    uintptr_t job_extra = b + 0x14000;
    uintptr_t ctx = b + 0x20000;
    uintptr_t ctx_hb = b + 0x30000;
    uintptr_t lua_def = b + 0x40000;
    uintptr_t lua_act = b + 0x50000;
    uintptr_t glob_def = b + 0x60000;
    uintptr_t glob_act = b + 0x70000;
    uintptr_t ssid_buf = b + 0x80000;
    uintptr_t ctx2 = b + 0x90000;
    uintptr_t lua_def2 = b + 0xA0000;
    uintptr_t lua_act2 = b + 0xB0000;
    uintptr_t glob_def2 = b + 0xC0000;
    uintptr_t glob_act2 = b + 0xD0000;

    *reinterpret_cast<uint64_t*>(b + profile::RAW_TASKSCHEDULER) = sched;
    *reinterpret_cast<uint64_t*>(sched + profile::JOB_START) = jobs_arr;
    *reinterpret_cast<uint64_t*>(sched + profile::JOB_START + 8) = jobs_arr + 24;
    *reinterpret_cast<uint64_t*>(jobs_arr) = job_regular;
    *reinterpret_cast<uint64_t*>(jobs_arr + 8) = job_hb;
    *reinterpret_cast<uint64_t*>(jobs_arr + 16) = job_extra;
    *reinterpret_cast<uint64_t*>(job_regular + 0x1C0) = ctx;
    *reinterpret_cast<uint64_t*>(job_hb + 0x1C0) = ctx_hb;
    *reinterpret_cast<uint64_t*>(job_extra + 0x1C0) = ctx2;
    std::memcpy(reinterpret_cast<void*>(job_hb + 0x18), "Heartbeat", 9);
    *reinterpret_cast<uint64_t*>(ctx_hb + 0x1D0) = 108608;
    *reinterpret_cast<double*>(job_hb + 0xC8) = 0.0166;
    *reinterpret_cast<double*>(job_hb + 0x50) = 1816.3;

    auto encrypt_slot = [](uintptr_t slot, uintptr_t lua_state) {
        const uint32_t key = static_cast<uint32_t>(slot);
        const uint64_t raw = (static_cast<uint64_t>(static_cast<uint32_t>(lua_state >> 32) ^ key) << 32) |
                             static_cast<uint32_t>(lua_state) ^ key;
        *reinterpret_cast<uint64_t*>(slot) = raw;
    };
    encrypt_slot(ctx + 0x438, lua_def);
    encrypt_slot(ctx + 0x758, lua_act);
    *reinterpret_cast<uint64_t*>(lua_def + 0x20) = glob_def;
    *reinterpret_cast<uint64_t*>(lua_act + 0x20) = glob_act;
    *reinterpret_cast<uint32_t*>(glob_def + 0x630) = 0x00000005u;
    *reinterpret_cast<uint32_t*>(glob_act + 0x630) = 0x00000003u;
    *reinterpret_cast<uint32_t*>(ctx + 0x1738) = 5;

    encrypt_slot(ctx2 + 0x438, lua_def2);
    encrypt_slot(ctx2 + 0x758, lua_act2);
    *reinterpret_cast<uint64_t*>(lua_def2 + 0x20) = glob_def2;
    *reinterpret_cast<uint64_t*>(lua_act2 + 0x20) = glob_act2;
    *reinterpret_cast<uint32_t*>(glob_def2 + 0x630) = 0xB0000001u;
    *reinterpret_cast<uint32_t*>(glob_act2 + 0x630) = 0xD0000002u;
    *reinterpret_cast<uint32_t*>(ctx2 + 0x1738) = 9;

    static const char kGuid[] = "4C896D31-AE53-4D68-B837-C51073F3A2C4";
    std::memcpy(reinterpret_cast<void*>(ssid_buf), kGuid, 36);
    *reinterpret_cast<uint64_t*>(b + 0x936CB78) = ssid_buf;
    *reinterpret_cast<uint64_t*>(b + 0x936CB78 + 0x10) = 36;

    uintptr_t found = 0;
    CHECK(violation::from_heartbeat_job(b, found) && found == ctx);
    CHECK(violation::parse_place_id(nullptr) == 0);
    CHECK(violation::parse_place_id(L"RobloxPlayerBeta.exe -game -placeId=1818123") == 1818123u);
    CHECK(violation::parse_place_id(L"RobloxPlayerBeta.exe placeId%3D987654321") == 987654321u);
    CHECK(violation::parse_place_id(L"RobloxPlayerBeta.exe -placeId=999999999999999999999999") == 0);

    violation::Snapshot s{};
    CHECK(violation::refresh(b, s));
    CHECK(s.ctx_found && s.lua_ok && s.script_context == ctx);
    CHECK(s.default_vm_bits == 0x7u && s.roblox_vm_bits == 0x7u && s.ping_mask == 0x7u);
    CHECK(s.lua_flags[0] == 0x70000005u && s.lua_flags[1] == 0x70000003u);
    CHECK(s.state_mode == 1u);
    CHECK(*reinterpret_cast<uint32_t*>(ctx + 0x1738) == 1u);
    CHECK(s.fixes_applied == 6u);
    CHECK(s.active_contexts == 2u);
    // Second ScriptContext is patched by the same watchdog tick; non-guard
    // bits (bit 31 and the low word) are preserved.
    CHECK(*reinterpret_cast<uint32_t*>(glob_def2 + 0x630) == 0xF0000001u);
    CHECK(*reinterpret_cast<uint32_t*>(glob_act2 + 0x630) == 0xF0000002u);
    CHECK(*reinterpret_cast<uint32_t*>(ctx2 + 0x1738) == 1u);
    CHECK(s.hb_found && s.hb_job == job_hb);
    CHECK(s.hb_seq_known && s.hb_seq == 108608);
    CHECK(s.hb_int_known && s.hb_int_ms > 16.5 && s.hb_int_ms < 16.7);
    CHECK(s.hb_last_known && s.hb_last_s > 1816.2 && s.hb_last_s < 1816.4);
    CHECK(std::strcmp(s.ssid, kGuid) == 0);

    violation::Snapshot s2{};
    CHECK(violation::refresh(b, s2));
    CHECK(s2.fixes_applied == 6u);
    CHECK(s2.ping_mask == 0x7u);
    CHECK(s2.active_contexts == 2u);

    // Hyperion reverts a slot and the state word: the watchdog repairs both on
    // the next tick and counts the writes.
    *reinterpret_cast<uint32_t*>(glob_def + 0x630) = 0x00000005u;
    *reinterpret_cast<uint32_t*>(ctx + 0x1738) = 5;
    violation::Snapshot s3{};
    CHECK(violation::refresh(b, s3));
    CHECK(s3.fixes_applied == 8u);
    CHECK(*reinterpret_cast<uint32_t*>(glob_def + 0x630) == 0x70000005u);
    CHECK(*reinterpret_cast<uint32_t*>(ctx + 0x1738) == 1u);
    CHECK(s3.ping_mask == 0x7u);
    VirtualFree(base, 0, MEM_RELEASE);

    violation::Snapshot vs{};
    violation::snapshot(vs);
    CHECK(!vs.ctx_found);

    char status[2048]{};
    CHECK(detlog::status_text(status, sizeof(status)) > 0);
    CHECK(std::strstr(status, "Luau     : ctx=") != nullptr);
    CHECK(std::strstr(status, "Heartbeat:") != nullptr);

    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Suspicious, 0x1234, 0, 0,
                0, 0);
    detlog::Stats ds{};
    detlog::det_stats(ds);
    CHECK(ds.total >= 1 && ds.suspicious >= 1 && ds.debug_checks >= 1);
    CHECK(ds.last_kind == detlog::DetKind::DebugCheck && ds.last_verdict == detlog::DetVerdict::Suspicious);
    ++g_pass;
}

void test_init_scan() {
    uint64_t arr[8] = {1, 0xAABB, 3, 0xAABB, 5, 6, 7, 8};
    uint64_t cur = reinterpret_cast<uintptr_t>(arr);
    uint32_t hits = init::scan(cur, cur + sizeof(arr), 0xAABB, 0xCCDD);
    CHECK(hits == 2 && arr[1] == 0xCCDD && arr[3] == 0xCCDD);
    ++g_pass;
}

void test_zstd_payload() {
    HANDLE f = CreateFileW(L"assets\\payload.zst", GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(f != INVALID_HANDLE_VALUE);
    LARGE_INTEGER sz{};
    CHECK(GetFileSizeEx(f, &sz) && sz.QuadPart > 0);
    std::vector<uint8_t> comp(static_cast<size_t>(sz.QuadPart));
    DWORD got = 0;
    CHECK(ReadFile(f, comp.data(), static_cast<DWORD>(comp.size()), &got, nullptr) && got == comp.size());
    CloseHandle(f);

    std::vector<uint8_t> decomp;
    CHECK(zstd::decompress(comp.data(), comp.size(), decomp, profile::PAYLOAD_SIZE));
    CHECK(decomp.size() == profile::PAYLOAD_SIZE);

    uint8_t digest[32]{};
    CHECK(services::hash(decomp.data(), decomp.size(), digest));
    char hex[65]{};
    for (int i = 0; i < 32; ++i)
        snprintf(hex + i * 2, 3, "%02x", digest[i]);
    CHECK(std::strcmp(hex, profile::PAYLOAD_RESTORE_SHA256) == 0);
    ++g_pass;
}

void test_crypto() {
    const uint8_t abc[] = "abc";
    uint8_t digest[32]{};
    CHECK(crypto::sha256(abc, 3, digest));
    static const uint8_t kAbcSha256[32] = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    CHECK(std::memcmp(digest, kAbcSha256, 32) == 0);

    const uint8_t key[32]{1, 2, 3, 4};
    uint8_t hmac_a[32]{}, hmac_b[32]{};
    CHECK(crypto::hmac_sha256(key, sizeof(key), abc, 3, hmac_a));
    CHECK(crypto::hmac_sha256(key, sizeof(key), abc, 3, hmac_b));
    CHECK(std::memcmp(hmac_a, hmac_b, 32) == 0);

    uint8_t nonce[12]{};
    CHECK(crypto::random_bytes(nonce, sizeof(nonce)));
    const uint8_t aad[] = "header";
    const uint8_t plain[] = "payload-body";
    uint8_t cipher[sizeof(plain)]{};
    uint8_t recovered[sizeof(plain)]{};
    uint8_t tag[16]{};
    CHECK(crypto::aes_gcm_encrypt(key, sizeof(key), nonce, sizeof(nonce), aad, sizeof(aad) - 1, plain,
                                  sizeof(plain) - 1, cipher, tag));
    CHECK(crypto::aes_gcm_decrypt(key, sizeof(key), nonce, sizeof(nonce), aad, sizeof(aad) - 1, cipher,
                                  sizeof(plain) - 1, tag, recovered));
    CHECK(std::memcmp(recovered, plain, sizeof(plain) - 1) == 0);

    BCRYPT_KEY_HANDLE priv_a = nullptr, priv_b = nullptr;
    std::vector<uint8_t> pub_a, pub_b;
    CHECK(crypto::p256_key_pair(&priv_a, pub_a));
    CHECK(crypto::p256_key_pair(&priv_b, pub_b));
    uint8_t secret_a[32]{}, secret_b[32]{};
    CHECK(crypto::p256_shared_secret(priv_a, pub_b.data(), pub_b.size(), secret_a));
    CHECK(crypto::p256_shared_secret(priv_b, pub_a.data(), pub_a.size(), secret_b));
    CHECK(std::memcmp(secret_a, secret_b, 32) == 0);
    crypto::p256_free(priv_a);
    crypto::p256_free(priv_b);
    ++g_pass;
}

void test_module_trust() {
    module_trust::reset();
    CHECK(module_trust::claimed() == 0);
    CHECK(module_trust::try_claim(3));
    CHECK(module_trust::claimed() == 3);
    CHECK(!module_trust::try_claim(6));
    CHECK(module_trust::try_claim(5));
    CHECK(module_trust::claimed() == 8);
    CHECK(!module_trust::try_claim(1));
    module_trust::reset();

    wchar_t text[129]{};
    for (int i = 0; i < 64; ++i) text[i] = L'a';
    text[64] = L',';
    for (int i = 0; i < 64; ++i) text[65 + i] = L'b';
    uint8_t pins[module_trust::MAX_SLOTS][32]{};
    size_t count = 0;
    CHECK(module_trust::parse_pins(text, 129, pins, module_trust::MAX_SLOTS, count));
    CHECK(count == 2);
    CHECK(pins[0][0] == 0xAA && pins[1][0] == 0xBB);
    CHECK(!module_trust::parse_pins(L"abc", 3, pins, module_trust::MAX_SLOTS, count));
    ++g_pass;
}

} // namespace

int main() {
    test_config();
    test_util();
    test_hwid();
    test_hwid_surfaces();
    test_hooks();
    test_probes();
    test_raw_syscall_guard();
    test_dir_layouts();
    test_services();
    test_violation();
    test_init_scan();
    test_zstd_payload();
    test_crypto();
    test_module_trust();
    std::printf("C++ tests: %d passed, %d failed\n", g_pass, g_fail);
    return g_fail == 0 ? 0 : 1;
}
