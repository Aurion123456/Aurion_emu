#pragma once

// Control ABI between the emulator (RobloxPlayerBeta.dll) and the module
// (Module.dll). The emulator owns one static instance and hands the pointer to
// the module right after LoadLibraryW, so the module never resolves the
// emulator through the loader: stealth wipes the PE headers and the LDR entry,
// which makes GetModuleHandleW / GetProcAddress useless for it.
//
// The emulator build reads this header from module/src/core/emulator; keep the
// struct layout and the export name stable, both sides are compiled apart.

#include <cstdint>

namespace orion::emu_api
{

inline constexpr uint32_t VERSION = 1;
inline constexpr const char* ATTACH_EXPORT = "orion_emu_attach";

// When a flag actually changes behaviour.
enum class Effect : int32_t
{
    Live = 0,      // takes effect the moment it is set
    NextAttach = 1, // stored now, applied when the client is launched again
};

// Return codes of Api::flag_set.
enum FlagResult : int32_t
{
    FLAG_LIVE = 1,
    FLAG_NEXT_ATTACH = 0,
    FLAG_UNKNOWN = -1,
    FLAG_REJECTED = -2,
};

struct FlagInfo
{
    const char* name;
    uint32_t mask;
    Effect effect;
    const char* note;
};

struct Api
{
    uint32_t version;
    uint32_t flag_count;
    const FlagInfo* flags;

    // 1 or 0, FLAG_UNKNOWN when the name is not in flags.
    int (*flag_get)(const char* name);
    // FlagResult. Never throws, never blocks on the console thread.
    int (*flag_set)(const char* name, int value);

    uint32_t (*seed)(void);
    // -1 when the profile string is empty, longer than 255 bytes, or not UTF-8.
    int (*seed_set)(const char* profile);

    // open: 1 show, 0 hide, -1 query. Returns 1 open, 0 closed, -2 when the
    // console driver is unavailable.
    int (*console)(int open);

    // Snapshot of emu_status.txt as text. Returns bytes written, -1 on overflow
    // or when no snapshot can be produced.
    int (*status)(char* out, uint32_t cap);

    const char* build;
    const char* (*module_status)(void);
};

using AttachFn = void (*)(const Api*);

} // namespace orion::emu_api
