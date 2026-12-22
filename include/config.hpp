#pragma once

#include "emu_api.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace config {

inline constexpr bool RAND_HWID = true;
inline constexpr bool RAND_ID = true;
inline constexpr bool LOAD_MODULE = true;
inline constexpr bool STEALTH = true;
inline constexpr bool MUX_WRITE = false;
inline constexpr uint32_t SSL_WRITE_EX = 0;

inline constexpr bool DEBUG_LOG = false;
inline constexpr bool DEBUG_CONSOLE = false;
inline constexpr bool ROTATE_HWID = false;
inline constexpr bool TLS_ENABLE = true;
inline constexpr bool VIOLATION_ENABLE = true;
inline constexpr bool STATUS_FILE = false;
inline constexpr bool MULTI_INSTANCE = true;
inline constexpr bool IAT_CLEAN = true;
// Environment switches name every bit the same way, so one list serves the
// compiled defaults, the registry, emu.ini and the environment.
inline constexpr bool WIN_CRASH_DIALOG = true;

inline constexpr wchar_t MODULE_DLL[] = L"module.dll";
inline constexpr wchar_t INI_FILE[] = L"emu.ini";

struct ConfigValues {
    uint32_t bits = 0;
    bool has_hwid_seed = false;
    uint32_t hwid_seed = 0;
    wchar_t module_dll[1024]{};
    wchar_t module_sha256[1024]{};
    bool ini_loaded = false;
};

void init();
bool debug_log();
bool debug_console();
bool rotate_hwid();
bool tls_enable();
bool mux_write();
bool violation_enable();
bool rand_hwid();
bool rand_id();
bool load_module();
bool stealth();
// Effective disk diagnostics switch: status_file is suppressed while stealth
// is on so a stealthy launch leaves no snapshots behind.
bool status_file();
bool multi_instance();
bool iat_clean();
bool win_crash_dialog();
const wchar_t* module_dll();
const wchar_t* module_pins();
const wchar_t* self_dll_name();
bool has_hwid_seed();
uint32_t hwid_seed();
bool ini_loaded();
// EMU_OBSERVE value captured before the environment is scrubbed.
bool observe_requested();
// Removes every EMU_* variable from the process environment block so a later
// GetEnvironmentStringsW walk sees nothing from the config path.
void scrub_env();

// Runtime control surface handed to the module through orion::emu_api. The flag
// table is the same one emu.ini parses, so a name accepted here is a name
// accepted there.
size_t flag_count();
const orion::emu_api::FlagInfo* flag_table();
bool flag_get(uint32_t mask);
void flag_assign(uint32_t mask, bool value);
// Accepts a hex seed or a profile name exactly like emu.ini hwid_seed.
// Returns 1 when stored, -1 when the string is empty, too long or not UTF-8.
int seed_set(const char* profile);

// Exposed for unit tests
bool parse_bool_str(const wchar_t* buf, size_t len, bool& out);
bool parse_seed_str(const wchar_t* buf, size_t len, uint32_t& out);
bool parse_seed_profile(const char* profile, ConfigValues& out);
void init_defaults(ConfigValues& out);
void parse_ini_text(const char* data, size_t len, ConfigValues& out);
std::vector<std::wstring> parse_module_list(const wchar_t* spec);

} // namespace config
