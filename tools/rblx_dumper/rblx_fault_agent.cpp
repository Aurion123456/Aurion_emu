// rblx_fault_agent.cpp
// C++20 / Windows x64 / MSVC (cl /std:c++20 /O2 /W4 /EHsc /LD rblx_fault_agent.cpp)
// In-process page-faulting dump agent for RobloxPlayerBeta.exe.

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdint>
#include <cstring>

#include "rblx_fault_ipc.h"

namespace {

HMODULE g_self_module = nullptr;

// Isolated SEH helper: touches the page to trigger any target VEH/PAGE_GUARD handler,
// then copies the full page immediately while it is readable.
static bool seh_touch_and_copy(const void* src, void* dst, std::size_t bytes) {
    __try {
        volatile std::uint8_t touch = *reinterpret_cast<const volatile std::uint8_t*>(src);
        (void)touch;
        std::memcpy(dst, src, bytes);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// Isolated SEH helper: temporarily changes protection to PAGE_EXECUTE_READ or PAGE_READONLY,
// copies the page, and restores the original protection.
static bool seh_unprotect_and_copy(void* src, void* dst, std::size_t bytes) {
    DWORD old_prot = 0;
    if (!VirtualProtect(src, bytes, PAGE_EXECUTE_READ, &old_prot)) {
        if (!VirtualProtect(src, bytes, PAGE_READONLY, &old_prot)) {
            return false;
        }
    }

    bool ok = false;
    __try {
        std::memcpy(dst, src, bytes);
        ok = true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        ok = false;
    }

    DWORD dummy = 0;
    VirtualProtect(src, bytes, old_prot, &dummy);
    return ok;
}

DWORD WINAPI fault_dump_worker(LPVOID) {
    const DWORD pid = GetCurrentProcessId();
    const std::wstring shm_name = rbx_fault::make_shm_name(pid);
    const std::wstring evt_name = rbx_fault::make_event_name(pid);

    HANDLE hEvent = OpenEventW(EVENT_MODIFY_STATE, FALSE, evt_name.c_str());
    HANDLE hMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, shm_name.c_str());
    if (!hMap) {
        if (hEvent) {
            SetEvent(hEvent);
            CloseHandle(hEvent);
        }
        FreeLibraryAndExitThread(g_self_module, 1);
        return 1;
    }

    auto* hdr = reinterpret_cast<rbx_fault::SharedHeader*>(
        MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 0));
    if (!hdr || hdr->magic != rbx_fault::kShmMagic || hdr->version != rbx_fault::kShmVersion) {
        if (hdr) UnmapViewOfFile(hdr);
        CloseHandle(hMap);
        if (hEvent) {
            SetEvent(hEvent);
            CloseHandle(hEvent);
        }
        FreeLibraryAndExitThread(g_self_module, 2);
        return 2;
    }

    hdr->status = static_cast<std::uint32_t>(rbx_fault::DumpStatus::Running);
    hdr->pages_direct = 0;
    hdr->pages_faulted = 0;
    hdr->pages_unprotected = 0;
    hdr->pages_failed = 0;
    hdr->pages_uncommitted = 0;

    std::uint8_t* page_states = rbx_fault::get_page_states_ptr(hdr);
    std::uint8_t* image_out = rbx_fault::get_image_data_ptr(hdr);

    const std::uintptr_t base = static_cast<std::uintptr_t>(hdr->target_base);
    const std::size_t total_size = static_cast<std::size_t>(hdr->target_size);
    const std::size_t page_size = hdr->page_size ? hdr->page_size : rbx_fault::kPageSize;

    for (std::uint32_t idx = 0; idx < hdr->total_pages; ++idx) {
        hdr->current_page = idx;
        const std::size_t offset = static_cast<std::size_t>(idx) * page_size;
        if (offset >= total_size) break;
        const std::size_t copy_bytes = (total_size - offset < page_size) ? (total_size - offset) : page_size;
        std::uintptr_t page_va = base + offset;

        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery(reinterpret_cast<LPCVOID>(page_va), &mbi, sizeof(mbi))) {
            page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Failed);
            ++hdr->pages_failed;
            continue;
        }

        if (mbi.State != MEM_COMMIT) {
            page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Uncommitted);
            ++hdr->pages_uncommitted;
            continue;
        }

        const bool was_guarded_or_noaccess =
            ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0);

        // Pass 1: Read-touch under SEH.
        // If the page is guarded or encrypted behind a target VEH handler, touching it
        // faults into the target's VEH first, decrypts/remaps the page, and resumes here.
        if (seh_touch_and_copy(reinterpret_cast<const void*>(page_va), image_out + offset, copy_bytes)) {
            if (was_guarded_or_noaccess) {
                page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Faulted);
                ++hdr->pages_faulted;
            } else {
                page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::DirectRead);
                ++hdr->pages_direct;
            }
            continue;
        }

        // Pass 2: VirtualProtect fallback for PAGE_NOACCESS pages without a read-fault VEH.
        if (seh_unprotect_and_copy(reinterpret_cast<void*>(page_va), image_out + offset, copy_bytes)) {
            page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Unprotected);
            ++hdr->pages_unprotected;
            continue;
        }

        page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Failed);
        ++hdr->pages_failed;
    }

    hdr->status = static_cast<std::uint32_t>(rbx_fault::DumpStatus::Done);
    FlushViewOfFile(hdr, 0);
    UnmapViewOfFile(hdr);
    CloseHandle(hMap);

    if (hEvent) {
        SetEvent(hEvent);
        CloseHandle(hEvent);
    }

    FreeLibraryAndExitThread(g_self_module, 0);
    return 0;
}

} // namespace

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        g_self_module = hModule;
        DisableThreadLibraryCalls(hModule);
        HANDLE hThread = CreateThread(nullptr, 0, fault_dump_worker, nullptr, 0, nullptr);
        if (hThread) {
            CloseHandle(hThread);
        }
    }
    return TRUE;
}
