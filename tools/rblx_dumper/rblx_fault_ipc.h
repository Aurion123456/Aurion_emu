// rblx_fault_ipc.h
// Shared memory IPC layout between rblx_dumper.exe and rblx_fault_agent.dll.
#pragma once

#include <cstdint>
#include <string>

namespace rbx_fault {

constexpr std::uint32_t kShmMagic = 0x52425846; // "RBXF"
constexpr std::uint32_t kShmVersion = 1;
constexpr std::size_t kPageSize = 0x1000;

enum class PageState : std::uint8_t {
    Failed = 0,
    DirectRead = 1,
    Faulted = 2,
    Unprotected = 3,
    Uncommitted = 4
};

enum class DumpStatus : std::uint32_t {
    Pending = 0,
    Running = 1,
    Done = 2,
    Error = 3
};

#pragma pack(push, 1)
struct SharedHeader {
    std::uint32_t magic;
    std::uint32_t version;
    std::uint64_t target_base;
    std::uint64_t target_size;
    std::uint32_t page_size;
    std::uint32_t total_pages;

    std::uint32_t pages_direct;
    std::uint32_t pages_faulted;
    std::uint32_t pages_unprotected;
    std::uint32_t pages_failed;
    std::uint32_t pages_uncommitted;

    volatile std::uint32_t status;
    volatile std::uint32_t current_page;
    std::uint32_t error_code;
    // Followed by:
    //   uint8_t page_states[total_pages]
    //   uint8_t image_data[target_size]
};
#pragma pack(pop)

inline std::wstring make_shm_name(std::uint32_t pid) {
    return L"Local\\RblxFaultShm_" + std::to_wstring(pid);
}

inline std::wstring make_event_name(std::uint32_t pid) {
    return L"Local\\RblxFaultDone_" + std::to_wstring(pid);
}

inline std::size_t calc_shm_size(std::uint32_t total_pages, std::uint64_t target_size) {
    return sizeof(SharedHeader) + static_cast<std::size_t>(total_pages) + static_cast<std::size_t>(target_size);
}

inline std::uint8_t* get_page_states_ptr(SharedHeader* hdr) {
    return reinterpret_cast<std::uint8_t*>(hdr) + sizeof(SharedHeader);
}

inline std::uint8_t* get_image_data_ptr(SharedHeader* hdr) {
    return get_page_states_ptr(hdr) + hdr->total_pages;
}

#pragma pack(push, 8)
struct PicStubParams {
    std::uint64_t pVirtualQuery;
    std::uint64_t pVirtualProtect;
    std::uint64_t pOpenFileMappingW;
    std::uint64_t pMapViewOfFile;
    std::uint64_t pUnmapViewOfFile;
    std::uint64_t pOpenEventW;
    std::uint64_t pSetEvent;
    std::uint64_t pCloseHandle;
    std::uint64_t pAddVeh;
    std::uint64_t pRemoveVeh;
    std::uint64_t pNtContinue;
    std::uint64_t pGetThreadContext;
    std::uint64_t pSetThreadContext;

    wchar_t shm_name[64];
    wchar_t evt_name[64];

    volatile std::uint64_t probe_fault_flag;
    std::uint64_t stub_base;
    std::uint64_t stub_size;

    std::uint32_t use_nt_continue;
    std::uint32_t enable_exec_fault;
    // Followed by CONTEXT saved_ctx (must be 16-byte aligned; offset is checked by static_assert or field)
    std::uint64_t saved_ctx_offset;
};
#pragma pack(pop)

} // namespace rbx_fault
