// rblx_pic_stub.cpp
// Position-independent x64 page-faulting stub (compiled with /O1 /GS- /GR- /EHs-c- /NODEFAULTLIB).
// No CRT, no external imports; all Win32/NT pointers are passed via PicStubParams*.

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <cstdint>

#include "rblx_fault_ipc.h"

namespace {

using FnVirtualQuery = SIZE_T(WINAPI*)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
using FnVirtualProtect = BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD);
using FnOpenFileMappingW = HANDLE(WINAPI*)(DWORD, BOOL, LPCWSTR);
using FnMapViewOfFile = LPVOID(WINAPI*)(HANDLE, DWORD, DWORD, DWORD, SIZE_T);
using FnUnmapViewOfFile = BOOL(WINAPI*)(LPCVOID);
using FnOpenEventW = HANDLE(WINAPI*)(DWORD, BOOL, LPCWSTR);
using FnSetEvent = BOOL(WINAPI*)(HANDLE);
using FnCloseHandle = BOOL(WINAPI*)(HANDLE);
using FnAddVeh = PVOID(WINAPI*)(ULONG, PVECTORED_EXCEPTION_HANDLER);
using FnRemoveVeh = ULONG(WINAPI*)(PVOID);
using FnNtContinue = LONG(NTAPI*)(PCONTEXT, BOOLEAN);
using FnGetThreadContext = BOOL(WINAPI*)(HANDLE, LPCONTEXT);
using FnSetThreadContext = BOOL(WINAPI*)(HANDLE, const CONTEXT*);

#pragma section(".stub", read, execute)
__declspec(allocate(".stub")) rbx_fault::PicStubParams* g_params = nullptr;
__declspec(allocate(".stub")) volatile std::uintptr_t g_exec_target = 0;

// Leaf probe: zero stack frame. If [rcx] faults, last_veh performs an architectural `ret`.
__declspec(noinline) static std::uint8_t leaf_probe_byte(const volatile std::uint8_t* ptr) {
    return *ptr;
}

// Tail-call leaf probe for Dr0 execute-fault: `jmp rcx` preserves [rsp] as return address.
__declspec(noinline) static void leaf_exec_probe(void (*fn)()) {
    fn();
}

// First-chance VEH: catches EXCEPTION_SINGLE_STEP from Dr0 execute-fault probe
// before the first instruction at page_va executes.
static LONG WINAPI first_veh(PEXCEPTION_POINTERS ep) {
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP && g_exec_target != 0) {
        std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(ep->ExceptionRecord->ExceptionAddress);
        if (addr == g_exec_target) {
            ep->ContextRecord->Dr0 = 0;
            ep->ContextRecord->Dr7 = 0;
            g_exec_target = 0;
            ep->ContextRecord->Rip = *reinterpret_cast<std::uint64_t*>(ep->ContextRecord->Rsp);
            ep->ContextRecord->Rsp += 8;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// Last-chance VEH: runs ONLY if target's VEH did not handle the fault.
static LONG WINAPI last_veh(PEXCEPTION_POINTERS ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_GUARD_PAGE || code == EXCEPTION_IN_PAGE_ERROR) {
        if (g_params) {
            std::uintptr_t ip = static_cast<std::uintptr_t>(ep->ContextRecord->Rip);
            if ((ip >= g_params->stub_base && ip < g_params->stub_base + g_params->stub_size) ||
                (g_exec_target != 0 && ip == g_exec_target)) {
                g_params->probe_fault_flag = 1;
                ep->ContextRecord->Dr0 = 0;
                ep->ContextRecord->Dr7 = 0;
                g_exec_target = 0;
                ep->ContextRecord->Rax = 0;
                ep->ContextRecord->Rip = *reinterpret_cast<std::uint64_t*>(ep->ContextRecord->Rsp);
                ep->ContextRecord->Rsp += 8;
                return EXCEPTION_CONTINUE_EXECUTION;
            }
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

} // namespace

extern "C" DWORD WINAPI StubEntry(rbx_fault::PicStubParams* p) {
    p->probe_fault_flag = 0x1337;
    g_params = p;

    auto pVirtualQuery = reinterpret_cast<FnVirtualQuery>(p->pVirtualQuery);
    auto pVirtualProtect = reinterpret_cast<FnVirtualProtect>(p->pVirtualProtect);
    auto pOpenFileMappingW = reinterpret_cast<FnOpenFileMappingW>(p->pOpenFileMappingW);
    auto pMapViewOfFile = reinterpret_cast<FnMapViewOfFile>(p->pMapViewOfFile);
    auto pUnmapViewOfFile = reinterpret_cast<FnUnmapViewOfFile>(p->pUnmapViewOfFile);
    auto pOpenEventW = reinterpret_cast<FnOpenEventW>(p->pOpenEventW);
    auto pSetEvent = reinterpret_cast<FnSetEvent>(p->pSetEvent);
    auto pCloseHandle = reinterpret_cast<FnCloseHandle>(p->pCloseHandle);
    auto pAddVeh = reinterpret_cast<FnAddVeh>(p->pAddVeh);
    auto pRemoveVeh = reinterpret_cast<FnRemoveVeh>(p->pRemoveVeh);
    auto pNtContinue = reinterpret_cast<FnNtContinue>(p->pNtContinue);
    auto pGetThreadContext = reinterpret_cast<FnGetThreadContext>(p->pGetThreadContext);
    auto pSetThreadContext = reinterpret_cast<FnSetThreadContext>(p->pSetThreadContext);

    PVOID hFirst = pAddVeh(1, first_veh);
    PVOID hLast = pAddVeh(0, last_veh);

    HANDLE hEvt = pOpenEventW(EVENT_MODIFY_STATE, FALSE, p->evt_name);
    HANDLE hMap = pOpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, p->shm_name);

    if (hMap) {
        auto* hdr = reinterpret_cast<rbx_fault::SharedHeader*>(
            pMapViewOfFile(hMap, FILE_MAP_ALL_ACCESS, 0, 0, 0));

        if (hdr && hdr->magic == rbx_fault::kShmMagic && hdr->version == rbx_fault::kShmVersion) {
            if (_InterlockedCompareExchange(
                    reinterpret_cast<volatile long*>(&hdr->status),
                    static_cast<long>(rbx_fault::DumpStatus::Running),
                    static_cast<long>(rbx_fault::DumpStatus::Pending)) !=
                static_cast<long>(rbx_fault::DumpStatus::Pending)) {
                pUnmapViewOfFile(hdr);
                pCloseHandle(hMap);
                if (hEvt) pCloseHandle(hEvt);
                if (hFirst) pRemoveVeh(hFirst);
                if (hLast) pRemoveVeh(hLast);
                return 0;
            }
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
                const std::size_t copy_bytes_n = (total_size - offset < page_size) ? (total_size - offset) : page_size;
                std::uintptr_t page_va = base + offset;

                MEMORY_BASIC_INFORMATION mbi;
                __stosb(reinterpret_cast<unsigned char*>(&mbi), 0, sizeof(mbi));
                if (!pVirtualQuery(reinterpret_cast<LPCVOID>(page_va), &mbi, sizeof(mbi))) {
                    page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Failed);
                    ++hdr->pages_failed;
                    continue;
                }

                if (mbi.State != MEM_COMMIT) {
                    page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Uncommitted);
                    ++hdr->pages_uncommitted;
                    continue;
                }

                const bool guarded = ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0);

                // Pass 1: Read-fault touch
                p->probe_fault_flag = 0;
                (void)leaf_probe_byte(reinterpret_cast<const volatile std::uint8_t*>(page_va));

                if (p->probe_fault_flag == 0) {
                    __movsb(image_out + offset, reinterpret_cast<const unsigned char*>(page_va), copy_bytes_n);
                    if (guarded) {
                        page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Faulted);
                        ++hdr->pages_faulted;
                    } else {
                        page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::DirectRead);
                        ++hdr->pages_direct;
                    }
                    continue;
                }

                // Pass 2: Dr0 execute-fault probe (for pages that only decrypt on execute)
                if (p->enable_exec_fault) {
                    alignas(16) CONTEXT ctx;
                    __stosb(reinterpret_cast<unsigned char*>(&ctx), 0, sizeof(ctx));
                    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (pGetThreadContext(reinterpret_cast<HANDLE>(-2), &ctx)) {
                        ctx.Dr0 = page_va;
                        ctx.Dr7 = 1ULL;
                        if (pSetThreadContext(reinterpret_cast<HANDLE>(-2), &ctx)) {
                            p->probe_fault_flag = 0;
                            g_exec_target = page_va;
                            leaf_exec_probe(reinterpret_cast<void(*)()>(page_va));
                            g_exec_target = 0;
                            ctx.Dr0 = 0;
                            ctx.Dr7 = 0;
                            pSetThreadContext(reinterpret_cast<HANDLE>(-2), &ctx);

                            p->probe_fault_flag = 0;
                            (void)leaf_probe_byte(reinterpret_cast<const volatile std::uint8_t*>(page_va));
                            if (p->probe_fault_flag == 0) {
                                __movsb(image_out + offset, reinterpret_cast<const unsigned char*>(page_va), copy_bytes_n);
                                page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Faulted);
                                ++hdr->pages_faulted;
                                continue;
                            }
                        }
                    }
                }

                // Pass 3: VirtualProtect fallback
                DWORD old_prot = 0;
                if (pVirtualProtect(reinterpret_cast<LPVOID>(page_va), copy_bytes_n, PAGE_EXECUTE_READ, &old_prot) ||
                    pVirtualProtect(reinterpret_cast<LPVOID>(page_va), copy_bytes_n, PAGE_READONLY, &old_prot)) {
                    p->probe_fault_flag = 0;
                    (void)leaf_probe_byte(reinterpret_cast<const volatile std::uint8_t*>(page_va));
                    if (p->probe_fault_flag == 0) {
                        __movsb(image_out + offset, reinterpret_cast<const unsigned char*>(page_va), copy_bytes_n);
                    }
                    DWORD dummy = 0;
                    pVirtualProtect(reinterpret_cast<LPVOID>(page_va), copy_bytes_n, old_prot, &dummy);

                    if (p->probe_fault_flag == 0) {
                        page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Unprotected);
                        ++hdr->pages_unprotected;
                        continue;
                    }
                }

                page_states[idx] = static_cast<std::uint8_t>(rbx_fault::PageState::Failed);
                ++hdr->pages_failed;
            }

            hdr->status = static_cast<std::uint32_t>(rbx_fault::DumpStatus::Done);
            pUnmapViewOfFile(hdr);
        }
        pCloseHandle(hMap);
    }

    if (hEvt) {
        pSetEvent(hEvt);
        pCloseHandle(hEvt);
    }

    if (hFirst) pRemoveVeh(hFirst);
    if (hLast) pRemoveVeh(hLast);

    if (p->use_nt_continue) {
        auto* saved_ctx = reinterpret_cast<PCONTEXT>(reinterpret_cast<std::uint8_t*>(p) + p->saved_ctx_offset);
        pNtContinue(saved_ctx, FALSE);
    }
    return 0;
}
