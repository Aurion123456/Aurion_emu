#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <bcrypt.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <intrin.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace win {

inline constexpr ULONG_PTR IDR_PAYLOAD_ID = 101;
inline constexpr NTSTATUS STATUS_INVALID_ADDRESS_VAL = static_cast<NTSTATUS>(0xC0000141L);
inline constexpr NTSTATUS STATUS_INVALID_PARAMETER_VAL = static_cast<NTSTATUS>(0xC000000DL);
inline constexpr NTSTATUS STATUS_PROCEDURE_NOT_FOUND_VAL = static_cast<NTSTATUS>(0xC000007AL);
inline constexpr NTSTATUS STATUS_OBJECT_NAME_NOT_FOUND_VAL = static_cast<NTSTATUS>(0xC0000034L);

inline IMAGE_NT_HEADERS64* nt_headers(uint8_t* base) {
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    return reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
}

inline IMAGE_SECTION_HEADER* section_headers(uint8_t* base) {
    return IMAGE_FIRST_SECTION(nt_headers(base));
}

inline bool section_name_eq(const IMAGE_SECTION_HEADER* sec, const char* name) {
    size_t n = std::strlen(name);
    if (n > 8) return false;
    for (size_t i = 0; i < n; ++i) {
        if (static_cast<char>(sec->Name[i]) != name[i]) return false;
    }
    return n == 8 || sec->Name[n] == 0;
}

} // namespace win
