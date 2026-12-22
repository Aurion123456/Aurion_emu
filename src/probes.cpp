#include "probes.hpp"
#include "config.hpp"
#include "detlog.hpp"
#include "hwid.hpp"
#include "image.hpp"
#include "profile.hpp"
#include "state.hpp"
#include "util.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <mutex>

namespace probes {

namespace {

using VirtualQueryFn = SIZE_T(WINAPI*)(LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
using VirtualQueryExFn = SIZE_T(WINAPI*)(HANDLE, LPCVOID, PMEMORY_BASIC_INFORMATION, SIZE_T);
using VirtualProtectFn = BOOL(WINAPI*)(LPVOID, SIZE_T, DWORD, PDWORD);
using DebuggerFn = BOOL(WINAPI*)();
using RegQueryFnA = LSTATUS(WINAPI*)(HKEY, LPCSTR, LPCSTR, LPDWORD, LPBYTE, LPDWORD);
using RegQueryFnW = LSTATUS(WINAPI*)(HKEY, LPCWSTR, LPCWSTR, LPDWORD, LPBYTE, LPDWORD);
using ProcAddrFn = FARPROC(WINAPI*)(HMODULE, LPCSTR);
using ToolhelpFn = HANDLE(WINAPI*)(DWORD, DWORD);
using EnumModFn = BOOL(WINAPI*)(HANDLE, HMODULE*, DWORD, LPDWORD);
using ModHandleWFn = HMODULE(WINAPI*)(LPCWSTR);
using ModHandleAFn = HMODULE(WINAPI*)(LPCSTR);
using ModHandleExWFn = BOOL(WINAPI*)(DWORD, LPCWSTR, HMODULE*);
using ModHandleExAFn = BOOL(WINAPI*)(DWORD, LPCSTR, HMODULE*);
using EnumModExFn = BOOL(WINAPI*)(HANDLE, HMODULE*, DWORD, LPDWORD, DWORD);
using Mod32WFn = BOOL(WINAPI*)(HANDLE, LPMODULEENTRY32W);
using Mod32AFn = BOOL(WINAPI*)(HANDLE, LPMODULEENTRY32);
using Proc32WFn = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32W);
using Proc32AFn = BOOL(WINAPI*)(HANDLE, LPPROCESSENTRY32);
using OpenProcFn = HANDLE(WINAPI*)(DWORD, BOOL, DWORD);
using LookupFn = PVOID(WINAPI*)(DWORD64, PDWORD64, PVOID);
using PcToFileHdrFn = PVOID(WINAPI*)(PVOID, PVOID*);
using CreateEventAFn = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCSTR);
using CreateEventWFn = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR);
using CreateMutexAFn = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, BOOL, LPCSTR);
using CreateMutexWFn = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, BOOL, LPCWSTR);
using CreateSyncExAFn = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, LPCSTR, DWORD, DWORD);
using CreateSyncExWFn = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, LPCWSTR, DWORD, DWORD);
using CreateMapAFn = HANDLE(WINAPI*)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCSTR);
using CreateMapWFn = HANDLE(WINAPI*)(HANDLE, LPSECURITY_ATTRIBUTES, DWORD, DWORD, DWORD, LPCWSTR);
using OpenSyncAFn = HANDLE(WINAPI*)(DWORD, BOOL, LPCSTR);
using OpenSyncWFn = HANDLE(WINAPI*)(DWORD, BOOL, LPCWSTR);
using FindWinWFn = HWND(WINAPI*)(LPCWSTR, LPCWSTR);
using FindWinExWFn = HWND(WINAPI*)(HWND, HWND, LPCWSTR, LPCWSTR);
using FindWinAFn = HWND(WINAPI*)(LPCSTR, LPCSTR);
using FindWinExAFn = HWND(WINAPI*)(HWND, HWND, LPCSTR, LPCSTR);
using GetWinTextWFn = int(WINAPI*)(HWND, LPWSTR, int);
using GetWinTextAFn = int(WINAPI*)(HWND, LPSTR, int);
using GetWinTextLenWFn = int(WINAPI*)(HWND);
using GetWinTextLenAFn = int(WINAPI*)(HWND);
using InternalGetWinTextFn = int(WINAPI*)(HWND, LPWSTR, int);
using GetClsNameWFn = int(WINAPI*)(HWND, LPWSTR, int);
using GetClsNameAFn = int(WINAPI*)(HWND, LPSTR, int);
using RealGetClsWFn = UINT(WINAPI*)(HWND, LPWSTR, UINT);
using RealGetClsAFn = UINT(WINAPI*)(HWND, LPSTR, UINT);
using EnumWinProc = BOOL(CALLBACK*)(HWND, LPARAM);
using EnumWinsFn = BOOL(WINAPI*)(EnumWinProc, LPARAM);
using EnumChildFn = BOOL(WINAPI*)(HWND, EnumWinProc, LPARAM);
using EnumThreadWinsFn = BOOL(WINAPI*)(DWORD, EnumWinProc, LPARAM);
using EnumDeskWinsFn = BOOL(WINAPI*)(HDESK, EnumWinProc, LPARAM);
using GetWindowFn = HWND(WINAPI*)(HWND, UINT);
using GetTopWinFn = HWND(WINAPI*)(HWND);
using GetForegroundFn = HWND(WINAPI*)();
using GetShellWinFn = HWND(WINAPI*)();
using CapBtFn = USHORT(WINAPI*)(ULONG, ULONG, PVOID*, PULONG);
using Tick64Fn = ULONGLONG(WINAPI*)();
using QpcFn = BOOL(WINAPI*)(LARGE_INTEGER*);
using UnbiasedFn = BOOL(WINAPI*)(PULONGLONG);
using FileTimeFn = void(WINAPI*)(LPFILETIME);
using SysTimeFn = void(WINAPI*)(LPSYSTEMTIME);
using ThreadTimesFn = BOOL(WINAPI*)(HANDLE, LPFILETIME, LPFILETIME, LPFILETIME, LPFILETIME);
using GetThreadCtxFn = BOOL(WINAPI*)(HANDLE, LPCONTEXT);
using WsaSendToFn = int(WINAPI*)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const sockaddr*, int, LPWSAOVERLAPPED,
                                 LPWSAOVERLAPPED_COMPLETION_ROUTINE);
using SendToFn = int(WINAPI*)(SOCKET, const char*, int, int, const sockaddr*, int);
using NtQsiFn = NTSTATUS(WINAPI*)(ULONG, PVOID, ULONG, PULONG);
using NtQvmFn = NTSTATUS(WINAPI*)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
using NtPvmFn = NTSTATUS(WINAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG, PULONG);
using NtContFn = NTSTATUS(WINAPI*)(PCONTEXT, BOOLEAN);
using NtSifFn = NTSTATUS(WINAPI*)(HANDLE, PVOID, PVOID, ULONG, ULONG);
using GetMitigationFn = BOOL(WINAPI*)(HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);
using CrdpFn = BOOL(WINAPI*)(HANDLE, PBOOL);
using NtQipFn = NTSTATUS(WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtQitFn = NTSTATUS(WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtQoFn = NTSTATUS(WINAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using NtGctFn = NTSTATUS(WINAPI*)(HANDLE, PVOID);
using NtSitFn = NTSTATUS(WINAPI*)(HANDLE, ULONG, PVOID, ULONG);
using NtOpenSecFn = NTSTATUS(WINAPI*)(PHANDLE, ACCESS_MASK, PVOID);
using NtGetNextThrFn = NTSTATUS(WINAPI*)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, PHANDLE);
using LdrGpaFn = NTSTATUS(WINAPI*)(HMODULE, PVOID, ULONG, PVOID*);
using LdrGetDllFn = NTSTATUS(WINAPI*)(PWSTR, PULONG, PVOID, HMODULE*);
using ModFileWFn = DWORD(WINAPI*)(HMODULE, LPWSTR, DWORD);
using ModFileAFn = DWORD(WINAPI*)(HMODULE, LPSTR, DWORD);
using MappedFileWFn = DWORD(WINAPI*)(HANDLE, LPVOID, LPWSTR, DWORD);
using ModInfoFn = BOOL(WINAPI*)(HANDLE, HMODULE, PVOID, DWORD);
using ModBaseAFn = DWORD(WINAPI*)(HANDLE, HMODULE, LPSTR, DWORD);
using ModBaseWFn = DWORD(WINAPI*)(HANDLE, HMODULE, LPWSTR, DWORD);
using ModFileExWFn = DWORD(WINAPI*)(HANDLE, HMODULE, LPWSTR, DWORD);
using ModFileExAFn = DWORD(WINAPI*)(HANDLE, HMODULE, LPSTR, DWORD);
using OpenThreadFn = HANDLE(WINAPI*)(DWORD, BOOL, DWORD);
using Thr32Fn = BOOL(WINAPI*)(HANDLE, LPTHREADENTRY32);
using Tick32Fn = DWORD(WINAPI*)();
using SymModBaseFn = DWORD64(WINAPI*)(HANDLE, DWORD64);
using SymModBase32Fn = DWORD(WINAPI*)(HANDLE, DWORD);
using SymFromAddrFn = BOOL(WINAPI*)(HANDLE, DWORD64, PDWORD64, PVOID);
using SymFuncTblFn = PVOID(WINAPI*)(HANDLE, DWORD64);
using SymLineFn = BOOL(WINAPI*)(HANDLE, DWORD64, PDWORD, PVOID);
using SymSymFn = BOOL(WINAPI*)(HANDLE, DWORD64, PDWORD64, PVOID);
using StackWalk64Fn = BOOL(WINAPI*)(DWORD, HANDLE, HANDLE, PVOID, PVOID, PVOID, PVOID, PVOID, PVOID);
using GetThreadDescFn = HRESULT(WINAPI*)(HANDLE, PWSTR*);
using LoadLibAFn = HMODULE(WINAPI*)(LPCSTR);
using LoadLibWFn = HMODULE(WINAPI*)(LPCWSTR);
using LoadLibExAFn = HMODULE(WINAPI*)(LPCSTR, HANDLE, DWORD);
using LoadLibExWFn = HMODULE(WINAPI*)(LPCWSTR, HANDLE, DWORD);
using LdrLoadDllFn = NTSTATUS(NTAPI*)(PWSTR, PULONG, PVOID, PHANDLE);
struct ClientId {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
};
struct IoStatusBlock {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};
using NtOpenThreadFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, ClientId*);
using NtOpenProcessFn = NTSTATUS(NTAPI*)(PHANDLE, ACCESS_MASK, PVOID, ClientId*);
using NtThreadOpFn = NTSTATUS(NTAPI*)(HANDLE, PULONG);
using NtSetCtxThreadFn = NTSTATUS(NTAPI*)(HANDLE, PCONTEXT);
using NtReadVmFn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
using NtWriteVmFn = NTSTATUS(NTAPI*)(HANDLE, PVOID, PVOID, SIZE_T, PSIZE_T);
using NtFreeVmFn = NTSTATUS(NTAPI*)(HANDLE, PVOID*, PSIZE_T, ULONG);
using NtDupObjFn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
using FindFirstWFn = HANDLE(WINAPI*)(LPCWSTR, LPWIN32_FIND_DATAW);
using FindFirstAFn = HANDLE(WINAPI*)(LPCSTR, LPWIN32_FIND_DATAA);
using FindFirstExWFn = HANDLE(WINAPI*)(LPCWSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD);
using FindFirstExAFn = HANDLE(WINAPI*)(LPCSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD);
using FindNextWFn = BOOL(WINAPI*)(HANDLE, LPWIN32_FIND_DATAW);
using FindNextAFn = BOOL(WINAPI*)(HANDLE, LPWIN32_FIND_DATAA);
using FileAttrWFn = DWORD(WINAPI*)(LPCWSTR);
using FileAttrAFn = DWORD(WINAPI*)(LPCSTR);
using FileAttrExWFn = BOOL(WINAPI*)(LPCWSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
using FileAttrExAFn = BOOL(WINAPI*)(LPCSTR, GET_FILEEX_INFO_LEVELS, LPVOID);
using CreateFileWFn = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
using CreateFileAFn = HANDLE(WINAPI*)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
using CreateFile2Fn = HANDLE(WINAPI*)(LPCWSTR, DWORD, DWORD, DWORD, PVOID);
using NtQueryDirFn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, IoStatusBlock*, PVOID, ULONG, ULONG, BOOLEAN,
                                     PVOID, BOOLEAN);
using NtQueryDirExFn = NTSTATUS(NTAPI*)(HANDLE, HANDLE, PVOID, PVOID, IoStatusBlock*, PVOID, ULONG, ULONG, ULONG,
                                       PVOID);

struct NtAnsiString {
    USHORT Length;
    USHORT MaximumLength;
    PSTR Buffer;
};

struct NtUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};

struct NtObjectAttributes {
    ULONG Length;
    HANDLE RootDirectory;
    NtUnicodeString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

std::atomic<void*> g_vq{nullptr};
std::atomic<void*> g_vqex{nullptr};
std::atomic<void*> g_vp{nullptr};
std::atomic<void*> g_dbg{nullptr};
std::atomic<void*> g_gpa{nullptr};
std::atomic<void*> g_reg_query_a{nullptr};
std::atomic<void*> g_reg_query_w{nullptr};
std::atomic<void*> g_snap{nullptr};
std::atomic<void*> g_enum{nullptr};
std::atomic<void*> g_mhw{nullptr};
std::atomic<void*> g_mha{nullptr};
std::atomic<void*> g_mhx{nullptr};
std::atomic<void*> g_mhxa{nullptr};
std::atomic<void*> g_enum_ex{nullptr};
std::atomic<void*> g_mod32fw{nullptr};
std::atomic<void*> g_mod32nw{nullptr};
std::atomic<void*> g_mod32fa{nullptr};
std::atomic<void*> g_mod32na{nullptr};
std::atomic<void*> g_proc32fw{nullptr};
std::atomic<void*> g_proc32nw{nullptr};
std::atomic<void*> g_proc32fa{nullptr};
std::atomic<void*> g_proc32na{nullptr};
std::atomic<void*> g_open{nullptr};
std::atomic<void*> g_lookup{nullptr};
std::atomic<void*> g_pctofh{nullptr};
std::atomic<void*> g_create_ev_a{nullptr};
std::atomic<void*> g_create_ev_w{nullptr};
std::atomic<void*> g_create_mtx_a{nullptr};
std::atomic<void*> g_create_mtx_w{nullptr};
std::atomic<void*> g_create_ev_exa{nullptr};
std::atomic<void*> g_create_ev_exw{nullptr};
std::atomic<void*> g_create_mtx_exa{nullptr};
std::atomic<void*> g_create_mtx_exw{nullptr};
std::atomic<void*> g_create_map_a{nullptr};
std::atomic<void*> g_create_map_w{nullptr};
std::atomic<void*> g_open_ev_a{nullptr};
std::atomic<void*> g_open_ev_w{nullptr};
std::atomic<void*> g_open_mtx_a{nullptr};
std::atomic<void*> g_open_mtx_w{nullptr};
std::atomic<void*> g_open_map_a{nullptr};
std::atomic<void*> g_open_map_w{nullptr};
std::atomic<void*> g_find_win_w{nullptr};
std::atomic<void*> g_find_win_exw{nullptr};
std::atomic<void*> g_find_win_a{nullptr};
std::atomic<void*> g_find_win_exa{nullptr};
std::atomic<void*> g_get_wintxt_w{nullptr};
std::atomic<void*> g_get_wintxt_a{nullptr};
std::atomic<void*> g_get_wintxtlen_w{nullptr};
std::atomic<void*> g_get_wintxtlen_a{nullptr};
std::atomic<void*> g_internal_get_wintxt{nullptr};
std::atomic<void*> g_get_clsname_w{nullptr};
std::atomic<void*> g_get_clsname_a{nullptr};
std::atomic<void*> g_real_get_cls_w{nullptr};
std::atomic<void*> g_real_get_cls_a{nullptr};
std::atomic<void*> g_enum_wins{nullptr};
std::atomic<void*> g_enum_child{nullptr};
std::atomic<void*> g_enum_thread_wins{nullptr};
std::atomic<void*> g_enum_desk_wins{nullptr};
std::atomic<void*> g_get_window{nullptr};
std::atomic<void*> g_get_top_win{nullptr};
std::atomic<void*> g_get_foreground{nullptr};
std::atomic<void*> g_get_shell_win{nullptr};
std::atomic<void*> g_capbt{nullptr};
std::atomic<void*> g_tick{nullptr};
std::atomic<void*> g_qpc{nullptr};
std::atomic<void*> g_unbiased{nullptr};
std::atomic<void*> g_precise_ft{nullptr};
std::atomic<void*> g_sys_ft{nullptr};
std::atomic<void*> g_sys_time{nullptr};
std::atomic<void*> g_local_time{nullptr};
std::atomic<void*> g_thread_times{nullptr};
std::atomic<void*> g_get_tctx{nullptr};
std::atomic<void*> g_wsasendto{nullptr};
std::atomic<void*> g_sendto{nullptr};
std::atomic<void*> g_ntqsi{nullptr};
std::atomic<void*> g_ntqvm{nullptr};
std::atomic<void*> g_ntpvm{nullptr};
std::atomic<void*> g_ntcont{nullptr};
std::atomic<void*> g_ntsif{nullptr};
std::atomic<void*> g_get_mitigation{nullptr};
std::atomic<void*> g_crdp{nullptr};
std::atomic<void*> g_ntqip{nullptr};
std::atomic<void*> g_ntqit{nullptr};
std::atomic<void*> g_ntqo{nullptr};
std::atomic<void*> g_ntgct{nullptr};
std::atomic<void*> g_ntsit{nullptr};
std::atomic<void*> g_ntopensec{nullptr};
std::atomic<void*> g_ntgnt{nullptr};
std::atomic<void*> g_ldrgpa{nullptr};
std::atomic<void*> g_ldrgetdll{nullptr};
std::atomic<void*> g_mfw{nullptr};
std::atomic<void*> g_mfa{nullptr};
std::atomic<void*> g_mapfw{nullptr};
std::atomic<void*> g_modinfo{nullptr};
std::atomic<void*> g_modbasea{nullptr};
std::atomic<void*> g_modbasew{nullptr};
std::atomic<void*> g_modexw{nullptr};
std::atomic<void*> g_modexa{nullptr};
std::atomic<void*> g_openthread{nullptr};
std::atomic<void*> g_thr32f{nullptr};
std::atomic<void*> g_thr32n{nullptr};
std::atomic<void*> g_tick32{nullptr};
std::atomic<void*> g_sym_base{nullptr};
std::atomic<void*> g_sym_base32{nullptr};
std::atomic<void*> g_sym_addr{nullptr};
std::atomic<void*> g_sym_tbl{nullptr};
std::atomic<void*> g_sym_line{nullptr};
std::atomic<void*> g_sym_sym{nullptr};
std::atomic<void*> g_stack_walk{nullptr};
std::atomic<void*> g_thread_desc{nullptr};
std::atomic<void*> g_load_lib_a{nullptr};
std::atomic<void*> g_load_lib_w{nullptr};
std::atomic<void*> g_load_lib_ex_a{nullptr};
std::atomic<void*> g_load_lib_ex_w{nullptr};
std::atomic<void*> g_ldr_load_dll{nullptr};
std::atomic<void*> g_nt_openthread{nullptr};
std::atomic<void*> g_nt_openprocess{nullptr};
std::atomic<void*> g_nt_suspend{nullptr};
std::atomic<void*> g_nt_resume{nullptr};
std::atomic<void*> g_nt_setctx{nullptr};
std::atomic<void*> g_nt_readvm{nullptr};
std::atomic<void*> g_nt_writevm{nullptr};
std::atomic<void*> g_nt_freevm{nullptr};
std::atomic<void*> g_nt_dupobj{nullptr};
std::atomic<void*> g_find_first_w{nullptr};
std::atomic<void*> g_find_first_a{nullptr};
std::atomic<void*> g_find_first_ex_w{nullptr};
std::atomic<void*> g_find_first_ex_a{nullptr};
std::atomic<void*> g_find_next_w{nullptr};
std::atomic<void*> g_find_next_a{nullptr};
std::atomic<void*> g_file_attr_w{nullptr};
std::atomic<void*> g_file_attr_a{nullptr};
std::atomic<void*> g_file_attr_ex_w{nullptr};
std::atomic<void*> g_file_attr_ex_a{nullptr};
std::atomic<void*> g_create_file_w{nullptr};
std::atomic<void*> g_create_file_a{nullptr};
std::atomic<void*> g_create_file2{nullptr};
std::atomic<void*> g_nt_querydir{nullptr};
std::atomic<void*> g_nt_querydir_ex{nullptr};

struct NtTarget {
    const char* name;
    std::atomic<void*>* slot;
    void* wrap;
};

struct NtSsnEntry {
    uint32_t ssn = 0;
    void* wrap = nullptr;
    uint8_t* relay = nullptr;
};

constexpr size_t NT_SSN_CAP = 32;
NtSsnEntry g_nt_ssn[NT_SSN_CAP]{};
std::atomic<size_t> g_nt_ssn_count{0};
std::mutex g_nt_ssn_mu;

constexpr uint32_t RAW_STUB_INVALID = 0xFFFFFFFFu;

uint32_t raw_stub_ssn_impl(const uint8_t* p, size_t len) {
    if (!p || len < 11) return RAW_STUB_INVALID;
    static constexpr uint8_t kHead[4] = {0x4C, 0x8B, 0xD1, 0xB8};
    static constexpr uint8_t kTail[3] = {0x0F, 0x05, 0xC3};
    if (std::memcmp(p, kHead, sizeof(kHead)) != 0 || std::memcmp(p + 8, kTail, sizeof(kTail)) != 0) {
        return RAW_STUB_INVALID;
    }
    uint32_t ssn = 0;
    std::memcpy(&ssn, p + 4, sizeof(ssn));
    return ssn;
}

uint8_t* alloc_relay_page_near(uintptr_t anchor, size_t size) {
    if (size == 0) return nullptr;
    SYSTEM_INFO si{};
    GetNativeSystemInfo(&si);
    uintptr_t lo = reinterpret_cast<uintptr_t>(si.lpMinimumApplicationAddress);
    uintptr_t hi = reinterpret_cast<uintptr_t>(si.lpMaximumApplicationAddress);
    uintptr_t gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000u;
    constexpr uintptr_t kSpan = 0x70000000ull;

    uintptr_t min_a = anchor > kSpan ? anchor - kSpan : lo;
    if (min_a < lo) min_a = lo;
    uintptr_t max_a = (hi > anchor && hi - anchor > kSpan) ? anchor + kSpan : hi;

    auto align_up = [gran](uintptr_t v) -> uintptr_t {
        uintptr_t mask = gran - 1;
        if (v > UINTPTR_MAX - mask) return UINTPTR_MAX;
        return (v + mask) & ~mask;
    };
    auto align_down = [gran](uintptr_t v) -> uintptr_t { return v & ~(gran - 1); };

    auto scan = [&](uintptr_t start, int dir) -> uint8_t* {
        uintptr_t cur = start;
        for (int iter = 0; iter < 4096 && cur >= min_a && cur < max_a; ++iter) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQuery(reinterpret_cast<LPCVOID>(cur), &mbi, sizeof(mbi))) break;
            uintptr_t base = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
            uintptr_t end = base + mbi.RegionSize;
            if (end <= base) break;
            if (mbi.State == MEM_FREE) {
                uintptr_t want = dir > 0 ? align_up(cur) : align_down(cur);
                if (want >= min_a && want < max_a && want + size <= end) {
                    void* p = VirtualAlloc(reinterpret_cast<LPVOID>(want), size, MEM_COMMIT | MEM_RESERVE,
                                           PAGE_EXECUTE_READWRITE);
                    if (p) return static_cast<uint8_t*>(p);
                }
            }
            if (dir > 0) {
                uintptr_t next = align_up(end);
                if (next <= cur) break;
                cur = next;
            } else {
                if (base <= gran) break;
                uintptr_t next = align_down(base - gran);
                if (next >= cur && cur != start) break;
                cur = next;
            }
        }
        return nullptr;
    };

    uintptr_t up_start = align_up(anchor + gran);
    if (up_start > anchor) {
        if (uint8_t* p = scan(up_start, 1)) return p;
    }
    if (anchor > gran) {
        uintptr_t down_start = align_down(anchor - gran);
        if (uint8_t* p = scan(down_start, -1)) return p;
    }
    return nullptr;
}

std::atomic<uint64_t> g_tick_prev_real{0};
std::atomic<uint64_t> g_tick_prev_virt{0};
std::atomic<uint64_t> g_qpc_prev_real{0};
std::atomic<uint64_t> g_qpc_prev_virt{0};
std::atomic<uint64_t> g_unb_prev_real{0};
std::atomic<uint64_t> g_unb_prev_virt{0};
std::atomic<uint64_t> g_wall_prev_real{0};
std::atomic<uint64_t> g_wall_prev_virt{0};
std::atomic<int64_t> g_qpc_freq{0};

constexpr ULONG PROCESS_DEBUG_PORT = 7;
constexpr ULONG PROCESS_DEBUG_OBJECT_HANDLE = 30;
constexpr ULONG PROCESS_DEBUG_FLAGS = 31;
constexpr ULONG THREAD_QUERY_SET_WIN32_START_ADDR = 9;
constexpr ULONG THREAD_HIDE_FROM_DEBUGGER = 17;

void store_once(std::atomic<void*>& slot, void* real) {
    if (!real) return;
    void* expected = nullptr;
    slot.compare_exchange_strong(expected, real, std::memory_order_acq_rel, std::memory_order_acquire);
}

uint64_t pack_name(const char* name) {
    if (!name) return 0;
    uintptr_t raw = reinterpret_cast<uintptr_t>(name);
    if (raw <= 0xFFFF) return static_cast<uint64_t>(raw);
    uint64_t val = 0;
    for (size_t i = 0; i < 8 && name[i] != '\0'; ++i) {
        val |= static_cast<uint64_t>(static_cast<uint8_t>(name[i])) << (i * 8);
    }
    return val;
}

uint8_t ascii_lower(uint8_t c) {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32) : c;
}

const wchar_t* base_name_w(const wchar_t* path, size_t& out_len) {
    if (!path) {
        out_len = 0;
        return nullptr;
    }
    size_t n = 0;
    size_t start = 0;
    while (path[n] != L'\0') {
        if (n >= 260) {
            out_len = 0;
            return nullptr;
        }
        if (path[n] == L'\\' || path[n] == L'/') start = n + 1;
        ++n;
    }
    out_len = n - start;
    return path + start;
}

bool match_base_w(const wchar_t* query, size_t qlen, const wchar_t* target, size_t tlen) {
    if (!query || !target || qlen == 0 || qlen != tlen) return false;
    for (size_t i = 0; i < qlen; ++i) {
        wchar_t a = query[i];
        wchar_t b = target[i];
        if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a + 32);
        if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b + 32);
        if (a != b) return false;
    }
    return true;
}

bool match_base_aw(const char* query, size_t qlen, const wchar_t* target, size_t tlen) {
    if (!query || !target || qlen == 0 || qlen != tlen) return false;
    for (size_t i = 0; i < qlen; ++i) {
        wchar_t b = target[i];
        if (b > 0x7F) return false;
        if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b + 32);
        if (ascii_lower(static_cast<uint8_t>(query[i])) != static_cast<uint8_t>(b)) return false;
    }
    return true;
}

bool self_name_a(const char* name) {
    if (reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    if (state::is_hidden_name_a(name)) return true;

    size_t n = 0;
    size_t start = 0;
    while (name[n] != '\0') {
        if (name[n] == '\\' || name[n] == '/') start = n + 1;
        if (++n > 260) return false;
    }
    const char* q = name + start;
    size_t qlen = n - start;

    for (const auto& item : config::parse_module_list(config::module_dll())) {
        size_t mlen = 0;
        const wchar_t* mod_base = base_name_w(item.c_str(), mlen);
        if (match_base_aw(q, qlen, mod_base, mlen)) return true;
    }

    size_t slen = 0;
    const wchar_t* self_base = base_name_w(config::self_dll_name(), slen);
    if (match_base_aw(q, qlen, self_base, slen)) return true;
    return false;
}

bool self_name_w(const wchar_t* name) {
    if (reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    if (state::is_hidden_name_w(name)) return true;

    size_t qlen = 0;
    const wchar_t* q = base_name_w(name, qlen);
    if (!q || qlen == 0) return false;

    for (const auto& item : config::parse_module_list(config::module_dll())) {
        size_t mlen = 0;
        const wchar_t* mod_base = base_name_w(item.c_str(), mlen);
        if (match_base_w(q, qlen, mod_base, mlen)) return true;
    }

    size_t slen = 0;
    const wchar_t* self_base = base_name_w(config::self_dll_name(), slen);
    if (match_base_w(q, qlen, self_base, slen)) return true;
    return false;
}

bool is_hidden_addr(uintptr_t addr) {
    return state::is_hidden_addr(addr);
}

SIZE_T WINAPI vq(LPCVOID addr, PMEMORY_BASIC_INFORMATION mbi, SIZE_T len) {
    auto fn = reinterpret_cast<VirtualQueryFn>(g_vq.load(std::memory_order_acquire));
    SIZE_T r = fn ? fn(addr, mbi, len) : 0;
    if (config::stealth() && r != 0 && mbi &&
        (is_hidden_addr(reinterpret_cast<uintptr_t>(addr)) ||
         is_hidden_addr(reinterpret_cast<uintptr_t>(mbi->BaseAddress)))) {
        mbi->AllocationBase = nullptr;
        mbi->AllocationProtect = 0;
        mbi->State = MEM_FREE;
        mbi->Protect = PAGE_NOACCESS;
        mbi->Type = 0;
        // A free region that runs to the top of the address space is a hole no
        // scanner ever sees on a real process. Stop at the next page we can name.
        MEMORY_BASIC_INFORMATION next{};
        SIZE_T np = fn ? fn(reinterpret_cast<LPCVOID>(mbi->BaseAddress), &next, sizeof(next)) : 0;
        if (np != 0 && next.RegionSize != 0) {
            mbi->RegionSize = next.RegionSize;
        }
        return r;
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::MemQuery, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), reinterpret_cast<uintptr_t>(addr), r, mbi ? mbi->Protect : 0,
                mbi ? mbi->RegionSize : 0);
    return r;
}

BOOL WINAPI vp(LPVOID addr, SIZE_T len, DWORD new_prot, PDWORD old_prot) {
    auto fn = reinterpret_cast<VirtualProtectFn>(g_vp.load(std::memory_order_acquire));
    BOOL r = fn ? fn(addr, len, new_prot, old_prot) : FALSE;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::ProtChange, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), reinterpret_cast<uintptr_t>(addr), len, new_prot, old_prot ? *old_prot : 0);
    return r;
}

NTSTATUS WINAPI nt_pvm(HANDLE proc, PVOID* base_addr, PSIZE_T region_size, ULONG new_prot, PULONG old_prot) {
    auto fn = reinterpret_cast<NtPvmFn>(g_ntpvm.load(std::memory_order_acquire));
    NTSTATUS st = fn ? fn(proc, base_addr, region_size, new_prot, old_prot) : static_cast<NTSTATUS>(0xC0000001L);
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::ProtChange, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), base_addr ? reinterpret_cast<uintptr_t>(*base_addr) : 0,
                region_size ? *region_size : 0, new_prot, old_prot ? *old_prot : 0);
    return st;
}

NTSTATUS WINAPI nt_continue(PCONTEXT ctx, BOOLEAN test_alert) {
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), ctx ? ctx->Rip : 0, static_cast<uint64_t>(test_alert), 0, 0);
    auto fn = reinterpret_cast<NtContFn>(g_ntcont.load(std::memory_order_acquire));
    return fn ? fn(ctx, test_alert) : static_cast<NTSTATUS>(0xC0000001L);
}

NTSTATUS WINAPI nt_sif(HANDLE file, PVOID io_status, PVOID file_info, ULONG len, ULONG info_class) {
    auto fn = reinterpret_cast<NtSifFn>(g_ntsif.load(std::memory_order_acquire));
    NTSTATUS st = fn ? fn(file, io_status, file_info, len, info_class) : static_cast<NTSTATUS>(0xC0000001L);
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::HandleQuery, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), reinterpret_cast<uintptr_t>(file), info_class, len,
                static_cast<uint64_t>(static_cast<uint32_t>(st)));
    return st;
}

BOOL WINAPI get_mitigation_policy(HANDLE proc, PROCESS_MITIGATION_POLICY policy, PVOID buf, SIZE_T len) {
    auto fn = reinterpret_cast<GetMitigationFn>(g_get_mitigation.load(std::memory_order_acquire));
    BOOL r = fn ? fn(proc, policy, buf, len) : FALSE;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::EnvAccess, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), static_cast<uint64_t>(policy), len, static_cast<uint64_t>(r), 0);
    return r;
}

BOOL WINAPI dbg() {
    if (config::stealth()) return FALSE;
    auto fn = reinterpret_cast<DebuggerFn>(g_dbg.load(std::memory_order_acquire));
    BOOL r = fn ? fn() : FALSE;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Suspicious,
                EMU_RETURN_ADDRESS(), static_cast<uint64_t>(r), 0, 0, 0);
    return r;
}

FARPROC WINAPI gpa(HMODULE module, LPCSTR name) {
    auto fn = reinterpret_cast<ProcAddrFn>(g_gpa.load(std::memory_order_acquire));
    FARPROC r = fn ? fn(module, name) : nullptr;
    if (name) {
        detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::Resolve, detlog::DetVerdict::Observed,
                    EMU_RETURN_ADDRESS(), pack_name(name), reinterpret_cast<uintptr_t>(r),
                    reinterpret_cast<uintptr_t>(module), 0);
    }
    if (config::stealth() && r && reinterpret_cast<uintptr_t>(name) > 0xFFFF &&
        !image::is_iat_clean_symbol(name)) {
        void* wrapped = reinterpret_cast<void*>(r);
        if (hook(name, reinterpret_cast<void*>(r), &wrapped)) {
            return reinterpret_cast<FARPROC>(image::trampoline(wrapped));
        }
    }
    return r;
}

HANDLE WINAPI snap(DWORD flags, DWORD pid) {
    auto fn = reinterpret_cast<ToolhelpFn>(g_snap.load(std::memory_order_acquire));
    HANDLE r = fn ? fn(flags, pid) : INVALID_HANDLE_VALUE;
    auto kind = (flags & TH32CS_SNAPTHREAD) ? detlog::DetKind::ThreadEnum : detlog::DetKind::ModuleEnum;
    detlog::det(detlog::DetSource::Hyperion, kind, detlog::DetVerdict::Observed, EMU_RETURN_ADDRESS(), flags, pid,
                reinterpret_cast<uintptr_t>(r), 0);
    return r;
}

void filter_hmodule_list(HMODULE* modules, DWORD size, LPDWORD needed) {
    if (!needed || *needed < sizeof(HMODULE) || !modules || size < sizeof(HMODULE)) return;
    size_t cap = std::min(size, *needed) / sizeof(HMODULE);
    size_t out = 0;
    for (size_t i = 0; i < cap; ++i) {
        if (state::is_hidden_base(reinterpret_cast<uintptr_t>(modules[i]))) continue;
        modules[out++] = modules[i];
    }
    if (out < cap) {
        *needed -= static_cast<DWORD>((cap - out) * sizeof(HMODULE));
    }
}

BOOL WINAPI enum_mods(HANDLE process, HMODULE* modules, DWORD size, LPDWORD needed) {
    auto fn = reinterpret_cast<EnumModFn>(g_enum.load(std::memory_order_acquire));
    BOOL r = fn ? fn(process, modules, size, needed) : FALSE;
    if (config::stealth() && r) {
        filter_hmodule_list(modules, size, needed);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::ModuleEnum, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), reinterpret_cast<uintptr_t>(process), needed ? *needed : 0, size,
                static_cast<uint64_t>(r));
    return r;
}

BOOL WINAPI enum_mods_ex(HANDLE process, HMODULE* modules, DWORD size, LPDWORD needed, DWORD filter_flag) {
    auto fn = reinterpret_cast<EnumModExFn>(g_enum_ex.load(std::memory_order_acquire));
    BOOL r = fn ? fn(process, modules, size, needed, filter_flag) : FALSE;
    if (config::stealth() && r) {
        filter_hmodule_list(modules, size, needed);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::ModuleEnum, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), reinterpret_cast<uintptr_t>(process), needed ? *needed : 0, filter_flag,
                static_cast<uint64_t>(r));
    return r;
}

bool hidden_mod32_w(const MODULEENTRY32W* me) {
    if (!me) return false;
    return state::is_hidden_base(reinterpret_cast<uintptr_t>(me->modBaseAddr)) || self_name_w(me->szModule);
}

bool hidden_mod32_a(const MODULEENTRY32* me) {
    if (!me) return false;
    return state::is_hidden_base(reinterpret_cast<uintptr_t>(me->modBaseAddr)) || self_name_a(me->szModule);
}

BOOL WINAPI mod32_first_w(HANDLE snap_h, LPMODULEENTRY32W me) {
    auto first_fn = reinterpret_cast<Mod32WFn>(g_mod32fw.load(std::memory_order_acquire));
    auto next_fn = reinterpret_cast<Mod32WFn>(g_mod32nw.load(std::memory_order_acquire));
    BOOL r = first_fn ? first_fn(snap_h, me) : FALSE;
    if (config::stealth()) {
        while (r && hidden_mod32_w(me)) {
            r = next_fn ? next_fn(snap_h, me) : Module32NextW(snap_h, me);
        }
    }
    return r;
}

BOOL WINAPI mod32_next_w(HANDLE snap_h, LPMODULEENTRY32W me) {
    auto next_fn = reinterpret_cast<Mod32WFn>(g_mod32nw.load(std::memory_order_acquire));
    BOOL r = next_fn ? next_fn(snap_h, me) : FALSE;
    if (config::stealth()) {
        while (r && hidden_mod32_w(me)) {
            r = next_fn(snap_h, me);
        }
    }
    return r;
}

BOOL WINAPI mod32_first_a(HANDLE snap_h, LPMODULEENTRY32 me) {
    auto first_fn = reinterpret_cast<Mod32AFn>(g_mod32fa.load(std::memory_order_acquire));
    auto next_fn = reinterpret_cast<Mod32AFn>(g_mod32na.load(std::memory_order_acquire));
    BOOL r = first_fn ? first_fn(snap_h, me) : FALSE;
    if (config::stealth()) {
        while (r && hidden_mod32_a(me)) {
            r = next_fn ? next_fn(snap_h, me) : Module32Next(snap_h, me);
        }
    }
    return r;
}

BOOL WINAPI mod32_next_a(HANDLE snap_h, LPMODULEENTRY32 me) {
    auto next_fn = reinterpret_cast<Mod32AFn>(g_mod32na.load(std::memory_order_acquire));
    BOOL r = next_fn ? next_fn(snap_h, me) : FALSE;
    if (config::stealth()) {
        while (r && hidden_mod32_a(me)) {
            r = next_fn(snap_h, me);
        }
    }
    return r;
}

bool hidden_proc32_w(const PROCESSENTRY32W* pe) {
    if (!pe || pe->th32ProcessID == GetCurrentProcessId()) return false;
    return _wcsicmp(pe->szExeFile, L"RobloxPlayerBeta.exe") == 0;
}

bool hidden_proc32_a(const PROCESSENTRY32* pe) {
    if (!pe || pe->th32ProcessID == GetCurrentProcessId()) return false;
    return _stricmp(pe->szExeFile, "RobloxPlayerBeta.exe") == 0;
}

BOOL WINAPI proc32_first_w(HANDLE snap_h, LPPROCESSENTRY32W pe) {
    auto first_fn = reinterpret_cast<Proc32WFn>(g_proc32fw.load(std::memory_order_acquire));
    auto next_fn = reinterpret_cast<Proc32WFn>(g_proc32nw.load(std::memory_order_acquire));
    BOOL r = first_fn ? first_fn(snap_h, pe) : FALSE;
    if (config::multi_instance()) {
        while (r && hidden_proc32_w(pe)) {
            r = next_fn ? next_fn(snap_h, pe) : Process32NextW(snap_h, pe);
        }
    }
    return r;
}

BOOL WINAPI proc32_next_w(HANDLE snap_h, LPPROCESSENTRY32W pe) {
    auto next_fn = reinterpret_cast<Proc32WFn>(g_proc32nw.load(std::memory_order_acquire));
    BOOL r = next_fn ? next_fn(snap_h, pe) : FALSE;
    if (config::multi_instance()) {
        while (r && hidden_proc32_w(pe)) {
            r = next_fn(snap_h, pe);
        }
    }
    return r;
}

BOOL WINAPI proc32_first_a(HANDLE snap_h, LPPROCESSENTRY32 pe) {
    auto first_fn = reinterpret_cast<Proc32AFn>(g_proc32fa.load(std::memory_order_acquire));
    auto next_fn = reinterpret_cast<Proc32AFn>(g_proc32na.load(std::memory_order_acquire));
    BOOL r = first_fn ? first_fn(snap_h, pe) : FALSE;
    if (config::multi_instance()) {
        while (r && hidden_proc32_a(pe)) {
            r = next_fn ? next_fn(snap_h, pe) : Process32Next(snap_h, pe);
        }
    }
    return r;
}

BOOL WINAPI proc32_next_a(HANDLE snap_h, LPPROCESSENTRY32 pe) {
    auto next_fn = reinterpret_cast<Proc32AFn>(g_proc32na.load(std::memory_order_acquire));
    BOOL r = next_fn ? next_fn(snap_h, pe) : FALSE;
    if (config::multi_instance()) {
        while (r && hidden_proc32_a(pe)) {
            r = next_fn(snap_h, pe);
        }
    }
    return r;
}

HMODULE WINAPI mhw(LPCWSTR name) {
    bool seen = self_name_w(name);
    if (config::stealth() && seen) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    auto fn = reinterpret_cast<ModHandleWFn>(g_mhw.load(std::memory_order_acquire));
    HMODULE r = fn ? fn(name) : nullptr;
    detlog::det(detlog::DetSource::Hyperion, seen ? detlog::DetKind::SelfSeen : detlog::DetKind::ModuleEnum,
                seen ? detlog::DetVerdict::Confirmed : detlog::DetVerdict::Observed, EMU_RETURN_ADDRESS(),
                reinterpret_cast<uintptr_t>(name), reinterpret_cast<uintptr_t>(r), 0, 0);
    return r;
}

HMODULE WINAPI mha(LPCSTR name) {
    bool seen = self_name_a(name);
    if (config::stealth() && seen) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    auto fn = reinterpret_cast<ModHandleAFn>(g_mha.load(std::memory_order_acquire));
    HMODULE r = fn ? fn(name) : nullptr;
    detlog::det(detlog::DetSource::Hyperion, seen ? detlog::DetKind::SelfSeen : detlog::DetKind::ModuleEnum,
                seen ? detlog::DetVerdict::Confirmed : detlog::DetVerdict::Observed, EMU_RETURN_ADDRESS(),
                pack_name(name), reinterpret_cast<uintptr_t>(r), 0, 0);
    return r;
}

BOOL WINAPI mhx(DWORD flags, LPCWSTR name, HMODULE* out) {
    bool from_addr = (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0;
    bool seen = from_addr ? is_hidden_addr(reinterpret_cast<uintptr_t>(name)) : self_name_w(name);
    if (config::stealth() && seen) {
        if (out) *out = nullptr;
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    auto fn = reinterpret_cast<ModHandleExWFn>(g_mhx.load(std::memory_order_acquire));
    BOOL r = fn ? fn(flags, name, out) : FALSE;
    detlog::det(detlog::DetSource::Hyperion, seen ? detlog::DetKind::SelfSeen : detlog::DetKind::ModuleEnum,
                seen ? detlog::DetVerdict::Confirmed : detlog::DetVerdict::Observed, EMU_RETURN_ADDRESS(), flags,
                reinterpret_cast<uintptr_t>(name), static_cast<uint64_t>(r), 0);
    return r;
}

BOOL WINAPI mhxa(DWORD flags, LPCSTR name, HMODULE* out) {
    bool from_addr = (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0;
    bool seen = from_addr ? is_hidden_addr(reinterpret_cast<uintptr_t>(name)) : self_name_a(name);
    if (config::stealth() && seen) {
        if (out) *out = nullptr;
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    auto fn = reinterpret_cast<ModHandleExAFn>(g_mhxa.load(std::memory_order_acquire));
    BOOL r = fn ? fn(flags, name, out) : FALSE;
    detlog::det(detlog::DetSource::Hyperion, seen ? detlog::DetKind::SelfSeen : detlog::DetKind::ModuleEnum,
                seen ? detlog::DetVerdict::Confirmed : detlog::DetVerdict::Observed, EMU_RETURN_ADDRESS(), flags,
                pack_name(name), static_cast<uint64_t>(r), 0);
    return r;
}

HANDLE WINAPI open_proc(DWORD access, BOOL inherit, DWORD pid) {
    auto fn = reinterpret_cast<OpenProcFn>(g_open.load(std::memory_order_acquire));
    HANDLE r = fn ? fn(access, inherit, pid) : nullptr;
    bool me = (pid == GetCurrentProcessId());
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::ProcOpen,
                me ? detlog::DetVerdict::Suspicious : detlog::DetVerdict::Observed, EMU_RETURN_ADDRESS(), pid, access,
                reinterpret_cast<uintptr_t>(r), 0);
    return r;
}

PVOID WINAPI lookup(DWORD64 pc, PDWORD64 image_base, PVOID history) {
    if (config::stealth() && is_hidden_addr(static_cast<uintptr_t>(pc))) {
        return nullptr;
    }
    auto fn = reinterpret_cast<LookupFn>(g_lookup.load(std::memory_order_acquire));
    PVOID r = fn ? fn(pc, image_base, history) : nullptr;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::PdataCheck, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), pc, image_base ? *image_base : 0, reinterpret_cast<uintptr_t>(r), 0);
    return r;
}

USHORT WINAPI cap_bt(ULONG skip, ULONG capture, PVOID* backtrace, PULONG hash) {
    auto fn = reinterpret_cast<CapBtFn>(g_capbt.load(std::memory_order_acquire));
    USHORT n = fn ? fn(skip, capture, backtrace, hash) : 0;
    if (config::stealth() && backtrace && n > 0) {
        USHORT out = 0;
        for (USHORT i = 0; i < n; ++i) {
            if (!is_hidden_addr(reinterpret_cast<uintptr_t>(backtrace[i]))) {
                backtrace[out++] = backtrace[i];
            }
        }
        for (USHORT i = out; i < n; ++i) {
            backtrace[i] = nullptr;
        }
        if (out != n) {
            detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::StackWalk, detlog::DetVerdict::Suspicious,
                        EMU_RETURN_ADDRESS(), n, out, 0, 0);
        }
        n = out;
    }
    return n;
}

PVOID WINAPI pc_to_file_header(PVOID pc, PVOID* base_out) {
    if (config::stealth() && is_hidden_addr(reinterpret_cast<uintptr_t>(pc))) {
        if (base_out) *base_out = nullptr;
        return nullptr;
    }
    auto fn = reinterpret_cast<PcToFileHdrFn>(g_pctofh.load(std::memory_order_acquire));
    return fn ? fn(pc, base_out) : nullptr;
}

bool ends_with_ci_a(const char* s, const char* suffix) {
    if (!s || !suffix) return false;
    size_t len = std::strlen(s);
    size_t slen = std::strlen(suffix);
    if (len < slen) return false;
    return _stricmp(s + (len - slen), suffix) == 0;
}

bool is_singleton_name_a(const char* name) {
    if (!name || reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    return std::strstr(name, "ROBLOX_singleton") != nullptr ||
           std::strstr(name, "robloxStartedEvent") != nullptr ||
           std::strstr(name, "RBXMAINWND-") != nullptr ||
           ends_with_ci_a(name, ".mtx") || ends_with_ci_a(name, ".shm");
}

bool ends_with_ci_w_str(const wchar_t* s, size_t len, const wchar_t* suffix) {
    if (!s || !suffix) return false;
    size_t slen = std::wcslen(suffix);
    if (len < slen) return false;
    return _wcsicmp(s + (len - slen), suffix) == 0;
}

bool is_singleton_name_w(const wchar_t* name) {
    if (!name || reinterpret_cast<uintptr_t>(name) <= 0xFFFF) return false;
    size_t wlen = std::wcslen(name);
    return std::wcsstr(name, L"ROBLOX_singleton") != nullptr ||
           std::wcsstr(name, L"robloxStartedEvent") != nullptr ||
           std::wcsstr(name, L"RBXMAINWND-") != nullptr ||
           ends_with_ci_w_str(name, wlen, L".mtx") || ends_with_ci_w_str(name, wlen, L".shm");
}

// A name too long to scope is used as it came: copying half of it into a fixed
// buffer would hand the client a different object under the same prefix.
const char* isolate_name_a(const char* name, char (&buf)[MAX_PATH]) {
    if (config::multi_instance() && is_singleton_name_a(name)) {
        int n = std::snprintf(buf, sizeof(buf), "%s_%lu", name, GetCurrentProcessId());
        if (n > 0 && static_cast<size_t>(n) < sizeof(buf)) return buf;
    }
    return name;
}

const wchar_t* isolate_name_w(const wchar_t* name, wchar_t (&buf)[MAX_PATH]) {
    if (config::multi_instance() && is_singleton_name_w(name)) {
        int n = _snwprintf_s(buf, MAX_PATH, _TRUNCATE, L"%s_%lu", name, GetCurrentProcessId());
        if (n > 0) return buf;
    }
    return name;
}

HANDLE WINAPI create_event_a(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL initial, LPCSTR name) {
    auto fn = reinterpret_cast<CreateEventAFn>(g_create_ev_a.load(std::memory_order_acquire));
    char buf[MAX_PATH]{};
    return fn ? fn(sa, manual, initial, isolate_name_a(name, buf)) : nullptr;
}

HANDLE WINAPI create_event_w(LPSECURITY_ATTRIBUTES sa, BOOL manual, BOOL initial, LPCWSTR name) {
    auto fn = reinterpret_cast<CreateEventWFn>(g_create_ev_w.load(std::memory_order_acquire));
    wchar_t buf[MAX_PATH]{};
    return fn ? fn(sa, manual, initial, isolate_name_w(name, buf)) : nullptr;
}

HANDLE WINAPI create_mutex_a(LPSECURITY_ATTRIBUTES sa, BOOL owner, LPCSTR name) {
    auto fn = reinterpret_cast<CreateMutexAFn>(g_create_mtx_a.load(std::memory_order_acquire));
    char buf[MAX_PATH]{};
    return fn ? fn(sa, owner, isolate_name_a(name, buf)) : nullptr;
}

HANDLE WINAPI create_mutex_w(LPSECURITY_ATTRIBUTES sa, BOOL owner, LPCWSTR name) {
    auto fn = reinterpret_cast<CreateMutexWFn>(g_create_mtx_w.load(std::memory_order_acquire));
    wchar_t buf[MAX_PATH]{};
    return fn ? fn(sa, owner, isolate_name_w(name, buf)) : nullptr;
}

HANDLE WINAPI create_event_exa(LPSECURITY_ATTRIBUTES sa, LPCSTR name, DWORD flags, DWORD access) {
    auto fn = reinterpret_cast<CreateSyncExAFn>(g_create_ev_exa.load(std::memory_order_acquire));
    char buf[MAX_PATH]{};
    return fn ? fn(sa, isolate_name_a(name, buf), flags, access) : nullptr;
}

HANDLE WINAPI create_event_exw(LPSECURITY_ATTRIBUTES sa, LPCWSTR name, DWORD flags, DWORD access) {
    auto fn = reinterpret_cast<CreateSyncExWFn>(g_create_ev_exw.load(std::memory_order_acquire));
    wchar_t buf[MAX_PATH]{};
    return fn ? fn(sa, isolate_name_w(name, buf), flags, access) : nullptr;
}

HANDLE WINAPI create_mutex_exa(LPSECURITY_ATTRIBUTES sa, LPCSTR name, DWORD flags, DWORD access) {
    auto fn = reinterpret_cast<CreateSyncExAFn>(g_create_mtx_exa.load(std::memory_order_acquire));
    char buf[MAX_PATH]{};
    return fn ? fn(sa, isolate_name_a(name, buf), flags, access) : nullptr;
}

HANDLE WINAPI create_mutex_exw(LPSECURITY_ATTRIBUTES sa, LPCWSTR name, DWORD flags, DWORD access) {
    auto fn = reinterpret_cast<CreateSyncExWFn>(g_create_mtx_exw.load(std::memory_order_acquire));
    wchar_t buf[MAX_PATH]{};
    return fn ? fn(sa, isolate_name_w(name, buf), flags, access) : nullptr;
}

HANDLE WINAPI create_map_a(HANDLE file, LPSECURITY_ATTRIBUTES sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name) {
    auto fn = reinterpret_cast<CreateMapAFn>(g_create_map_a.load(std::memory_order_acquire));
    char buf[MAX_PATH]{};
    return fn ? fn(file, sa, prot, hi, lo, isolate_name_a(name, buf)) : nullptr;
}

HANDLE WINAPI create_map_w(HANDLE file, LPSECURITY_ATTRIBUTES sa, DWORD prot, DWORD hi, DWORD lo, LPCWSTR name) {
    auto fn = reinterpret_cast<CreateMapWFn>(g_create_map_w.load(std::memory_order_acquire));
    wchar_t buf[MAX_PATH]{};
    return fn ? fn(file, sa, prot, hi, lo, isolate_name_w(name, buf)) : nullptr;
}

HANDLE WINAPI open_ev_a(DWORD access, BOOL inherit, LPCSTR name) {
    auto fn = reinterpret_cast<OpenSyncAFn>(g_open_ev_a.load(std::memory_order_acquire));
    char buf[MAX_PATH]{};
    return fn ? fn(access, inherit, isolate_name_a(name, buf)) : nullptr;
}

HANDLE WINAPI open_ev_w(DWORD access, BOOL inherit, LPCWSTR name) {
    auto fn = reinterpret_cast<OpenSyncWFn>(g_open_ev_w.load(std::memory_order_acquire));
    wchar_t buf[MAX_PATH]{};
    return fn ? fn(access, inherit, isolate_name_w(name, buf)) : nullptr;
}

HANDLE WINAPI open_mtx_a(DWORD access, BOOL inherit, LPCSTR name) {
    auto fn = reinterpret_cast<OpenSyncAFn>(g_open_mtx_a.load(std::memory_order_acquire));
    char buf[MAX_PATH]{};
    return fn ? fn(access, inherit, isolate_name_a(name, buf)) : nullptr;
}

HANDLE WINAPI open_mtx_w(DWORD access, BOOL inherit, LPCWSTR name) {
    auto fn = reinterpret_cast<OpenSyncWFn>(g_open_mtx_w.load(std::memory_order_acquire));
    wchar_t buf[MAX_PATH]{};
    return fn ? fn(access, inherit, isolate_name_w(name, buf)) : nullptr;
}

HANDLE WINAPI open_map_a(DWORD access, BOOL inherit, LPCSTR name) {
    auto fn = reinterpret_cast<OpenSyncAFn>(g_open_map_a.load(std::memory_order_acquire));
    char buf[MAX_PATH]{};
    return fn ? fn(access, inherit, isolate_name_a(name, buf)) : nullptr;
}

HANDLE WINAPI open_map_w(DWORD access, BOOL inherit, LPCWSTR name) {
    auto fn = reinterpret_cast<OpenSyncWFn>(g_open_map_w.load(std::memory_order_acquire));
    wchar_t buf[MAX_PATH]{};
    return fn ? fn(access, inherit, isolate_name_w(name, buf)) : nullptr;
}

bool is_other_roblox_window(HWND hwnd) {
    if (!hwnd) return false;
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0 || pid == GetCurrentProcessId()) return false;
    wchar_t cls[64]{};
    wchar_t title[64]{};
    GetClassNameW(hwnd, cls, 64);
    GetWindowTextW(hwnd, title, 64);
    return _wcsicmp(cls, L"WINDOWSCLIENT") == 0 || _wcsicmp(title, L"Roblox") == 0 ||
           std::wcsstr(cls, L"Roblox") != nullptr || std::wcsstr(title, L"Roblox") != nullptr;
}

HWND WINAPI find_win_w(LPCWSTR cls, LPCWSTR title) {
    auto fn = reinterpret_cast<FindWinWFn>(g_find_win_w.load(std::memory_order_acquire));
    HWND r = fn ? fn(cls, title) : nullptr;
    if (config::multi_instance() && is_other_roblox_window(r)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return r;
}

HWND WINAPI find_win_exw(HWND parent, HWND child, LPCWSTR cls, LPCWSTR title) {
    auto fn = reinterpret_cast<FindWinExWFn>(g_find_win_exw.load(std::memory_order_acquire));
    HWND r = fn ? fn(parent, child, cls, title) : nullptr;
    if (config::multi_instance()) {
        while (r && is_other_roblox_window(r)) {
            r = fn(parent, r, cls, title);
        }
    }
    return r;
}

HWND WINAPI find_win_a(LPCSTR cls, LPCSTR title) {
    auto fn = reinterpret_cast<FindWinAFn>(g_find_win_a.load(std::memory_order_acquire));
    HWND r = fn ? fn(cls, title) : nullptr;
    if (config::multi_instance() && is_other_roblox_window(r)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return nullptr;
    }
    return r;
}

HWND WINAPI find_win_exa(HWND parent, HWND child, LPCSTR cls, LPCSTR title) {
    auto fn = reinterpret_cast<FindWinExAFn>(g_find_win_exa.load(std::memory_order_acquire));
    HWND r = fn ? fn(parent, child, cls, title) : nullptr;
    if (config::multi_instance()) {
        while (r && is_other_roblox_window(r)) {
            r = fn(parent, r, cls, title);
        }
    }
    return r;
}

bool hide_window(HWND hwnd) {
    return config::multi_instance() && is_other_roblox_window(hwnd);
}

int WINAPI get_wintxt_w(HWND hwnd, LPWSTR buf, int cap) {
    if (hide_window(hwnd)) {
        if (buf && cap > 0) buf[0] = L'\0';
        return 0;
    }
    auto fn = reinterpret_cast<GetWinTextWFn>(g_get_wintxt_w.load(std::memory_order_acquire));
    return fn ? fn(hwnd, buf, cap) : 0;
}

int WINAPI get_wintxt_a(HWND hwnd, LPSTR buf, int cap) {
    if (hide_window(hwnd)) {
        if (buf && cap > 0) buf[0] = '\0';
        return 0;
    }
    auto fn = reinterpret_cast<GetWinTextAFn>(g_get_wintxt_a.load(std::memory_order_acquire));
    return fn ? fn(hwnd, buf, cap) : 0;
}

int WINAPI get_wintxtlen_w(HWND hwnd) {
    if (hide_window(hwnd)) return 0;
    auto fn = reinterpret_cast<GetWinTextLenWFn>(g_get_wintxtlen_w.load(std::memory_order_acquire));
    return fn ? fn(hwnd) : 0;
}

int WINAPI get_wintxtlen_a(HWND hwnd) {
    if (hide_window(hwnd)) return 0;
    auto fn = reinterpret_cast<GetWinTextLenAFn>(g_get_wintxtlen_a.load(std::memory_order_acquire));
    return fn ? fn(hwnd) : 0;
}

int WINAPI internal_get_wintxt(HWND hwnd, LPWSTR buf, int cap) {
    if (hide_window(hwnd)) {
        if (buf && cap > 0) buf[0] = L'\0';
        return 0;
    }
    auto fn = reinterpret_cast<InternalGetWinTextFn>(g_internal_get_wintxt.load(std::memory_order_acquire));
    return fn ? fn(hwnd, buf, cap) : 0;
}

int WINAPI get_clsname_w(HWND hwnd, LPWSTR buf, int cap) {
    if (hide_window(hwnd)) {
        if (buf && cap > 0) buf[0] = L'\0';
        return 0;
    }
    auto fn = reinterpret_cast<GetClsNameWFn>(g_get_clsname_w.load(std::memory_order_acquire));
    return fn ? fn(hwnd, buf, cap) : 0;
}

int WINAPI get_clsname_a(HWND hwnd, LPSTR buf, int cap) {
    if (hide_window(hwnd)) {
        if (buf && cap > 0) buf[0] = '\0';
        return 0;
    }
    auto fn = reinterpret_cast<GetClsNameAFn>(g_get_clsname_a.load(std::memory_order_acquire));
    return fn ? fn(hwnd, buf, cap) : 0;
}

UINT WINAPI real_get_cls_w(HWND hwnd, LPWSTR buf, UINT cap) {
    if (hide_window(hwnd)) {
        if (buf && cap > 0) buf[0] = L'\0';
        return 0;
    }
    auto fn = reinterpret_cast<RealGetClsWFn>(g_real_get_cls_w.load(std::memory_order_acquire));
    return fn ? fn(hwnd, buf, cap) : 0;
}

UINT WINAPI real_get_cls_a(HWND hwnd, LPSTR buf, UINT cap) {
    if (hide_window(hwnd)) {
        if (buf && cap > 0) buf[0] = '\0';
        return 0;
    }
    auto fn = reinterpret_cast<RealGetClsAFn>(g_real_get_cls_a.load(std::memory_order_acquire));
    return fn ? fn(hwnd, buf, cap) : 0;
}

struct EnumFilterCtx {
    EnumWinProc proc;
    LPARAM lparam;
};

BOOL CALLBACK enum_filter_proc(HWND hwnd, LPARAM lparam) {
    auto* ctx = reinterpret_cast<EnumFilterCtx*>(lparam);
    if (!ctx || !ctx->proc) return TRUE;
    if (hide_window(hwnd)) return TRUE;
    return ctx->proc(hwnd, ctx->lparam);
}

BOOL WINAPI enum_windows(EnumWinProc proc, LPARAM lparam) {
    auto fn = reinterpret_cast<EnumWinsFn>(g_enum_wins.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    EnumFilterCtx ctx{proc, lparam};
    return fn(enum_filter_proc, reinterpret_cast<LPARAM>(&ctx));
}

BOOL WINAPI enum_child_windows(HWND parent, EnumWinProc proc, LPARAM lparam) {
    auto fn = reinterpret_cast<EnumChildFn>(g_enum_child.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    EnumFilterCtx ctx{proc, lparam};
    return fn(parent, enum_filter_proc, reinterpret_cast<LPARAM>(&ctx));
}

BOOL WINAPI enum_thread_windows(DWORD tid, EnumWinProc proc, LPARAM lparam) {
    auto fn = reinterpret_cast<EnumThreadWinsFn>(g_enum_thread_wins.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    EnumFilterCtx ctx{proc, lparam};
    return fn(tid, enum_filter_proc, reinterpret_cast<LPARAM>(&ctx));
}

BOOL WINAPI enum_desktop_windows(HDESK desk, EnumWinProc proc, LPARAM lparam) {
    auto fn = reinterpret_cast<EnumDeskWinsFn>(g_enum_desk_wins.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    EnumFilterCtx ctx{proc, lparam};
    return fn(desk, enum_filter_proc, reinterpret_cast<LPARAM>(&ctx));
}

HWND WINAPI get_window(HWND hwnd, UINT cmd) {
    auto fn = reinterpret_cast<GetWindowFn>(g_get_window.load(std::memory_order_acquire));
    if (!fn) return nullptr;
    HWND r = fn(hwnd, cmd);
    if (config::multi_instance() && (cmd == GW_HWNDNEXT || cmd == GW_HWNDPREV)) {
        while (r && is_other_roblox_window(r)) {
            r = fn(r, cmd);
        }
    }
    return r;
}

HWND WINAPI get_top_window(HWND hwnd) {
    auto fn = reinterpret_cast<GetTopWinFn>(g_get_top_win.load(std::memory_order_acquire));
    if (!fn) return nullptr;
    auto next_fn = reinterpret_cast<GetWindowFn>(g_get_window.load(std::memory_order_acquire));
    HWND r = fn(hwnd);
    if (config::multi_instance() && next_fn) {
        while (r && is_other_roblox_window(r)) {
            r = next_fn(r, GW_HWNDNEXT);
        }
    }
    return r;
}

HWND WINAPI get_foreground_window() {
    auto fn = reinterpret_cast<GetForegroundFn>(g_get_foreground.load(std::memory_order_acquire));
    HWND r = fn ? fn() : nullptr;
    if (config::multi_instance() && is_other_roblox_window(r)) return nullptr;
    return r;
}

HWND WINAPI get_shell_window() {
    auto fn = reinterpret_cast<GetShellWinFn>(g_get_shell_win.load(std::memory_order_acquire));
    HWND r = fn ? fn() : nullptr;
    if (config::multi_instance() && is_other_roblox_window(r)) return nullptr;
    return r;
}

uint64_t smooth_atomic_clock(std::atomic<uint64_t>& prev_real_a, std::atomic<uint64_t>& prev_virt_a, uint64_t cur_real,
                             uint64_t max_jump, uint64_t clamp_step) {
    uint64_t pr = prev_real_a.load(std::memory_order_acquire);
    uint64_t pv = prev_virt_a.load(std::memory_order_acquire);
    if (pr == 0) {
        prev_real_a.store(cur_real, std::memory_order_release);
        prev_virt_a.store(cur_real, std::memory_order_release);
        return cur_real;
    }
    uint64_t next_v = smooth_timing_step(pr, cur_real, pv, max_jump, clamp_step);
    prev_real_a.store(cur_real, std::memory_order_release);
    prev_virt_a.store(next_v, std::memory_order_release);
    return next_v;
}

ULONGLONG WINAPI tick() {
    auto fn = reinterpret_cast<Tick64Fn>(g_tick.load(std::memory_order_acquire));
    ULONGLONG r = fn ? fn() : 0;
    if (config::stealth() && r > 0) {
        r = smooth_atomic_clock(g_tick_prev_real, g_tick_prev_virt, r, 2000ULL, 16ULL);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::TimingProbe, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), r, 0, 0, 0);
    return r;
}

BOOL WINAPI qpc(LARGE_INTEGER* out) {
    auto fn = reinterpret_cast<QpcFn>(g_qpc.load(std::memory_order_acquire));
    BOOL r = fn ? fn(out) : FALSE;
    if (config::stealth() && r && out && out->QuadPart > 0) {
        int64_t freq = g_qpc_freq.load(std::memory_order_acquire);
        if (freq == 0) {
            LARGE_INTEGER f{};
            QueryPerformanceFrequency(&f);
            freq = (f.QuadPart > 0) ? f.QuadPart : 10000000LL;
            g_qpc_freq.store(freq, std::memory_order_release);
        }
        uint64_t max_jump = static_cast<uint64_t>(freq) * 2ULL;
        uint64_t clamp_step = static_cast<uint64_t>(freq) / 60ULL;
        if (clamp_step == 0) clamp_step = 1;
        out->QuadPart = static_cast<LONGLONG>(smooth_atomic_clock(
            g_qpc_prev_real, g_qpc_prev_virt, static_cast<uint64_t>(out->QuadPart), max_jump, clamp_step));
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::TimingProbe, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), static_cast<uint64_t>(r), out ? static_cast<uint64_t>(out->QuadPart) : 0, 0, 0);
    return r;
}

BOOL WINAPI unbiased_time(PULONGLONG out) {
    auto fn = reinterpret_cast<UnbiasedFn>(g_unbiased.load(std::memory_order_acquire));
    BOOL r = fn ? fn(out) : FALSE;
    if (config::stealth() && r && out && *out > 0) {
        *out = smooth_atomic_clock(g_unb_prev_real, g_unb_prev_virt, *out, 20000000ULL, 160000ULL);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::TimingProbe, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), static_cast<uint64_t>(r), out ? *out : 0, 0, 0);
    return r;
}

uint64_t filetime_to_u64(const FILETIME& ft) {
    return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) | static_cast<uint64_t>(ft.dwLowDateTime);
}

void u64_to_filetime(uint64_t v, FILETIME& ft) {
    ft.dwLowDateTime = static_cast<DWORD>(v & 0xFFFFFFFFu);
    ft.dwHighDateTime = static_cast<DWORD>(v >> 32);
}

uint64_t smooth_wall_filetime(uint64_t raw) {
    if (raw == 0) return raw;
    return smooth_atomic_clock(g_wall_prev_real, g_wall_prev_virt, raw, 20000000ULL, 160000ULL);
}

void WINAPI precise_ft(LPFILETIME out) {
    auto fn = reinterpret_cast<FileTimeFn>(g_precise_ft.load(std::memory_order_acquire));
    if (fn) fn(out);
    if (config::stealth() && out) {
        uint64_t v = smooth_wall_filetime(filetime_to_u64(*out));
        if (v != 0) u64_to_filetime(v, *out);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::TimingProbe, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), out ? out->dwLowDateTime : 0, out ? out->dwHighDateTime : 0, 0, 0);
}

void WINAPI sys_ft(LPFILETIME out) {
    auto fn = reinterpret_cast<FileTimeFn>(g_sys_ft.load(std::memory_order_acquire));
    if (fn) fn(out);
    if (config::stealth() && out) {
        uint64_t v = smooth_wall_filetime(filetime_to_u64(*out));
        if (v != 0) u64_to_filetime(v, *out);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::TimingProbe, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), out ? out->dwLowDateTime : 0, out ? out->dwHighDateTime : 0, 0, 0);
}

void WINAPI sys_time(LPSYSTEMTIME out) {
    auto fn = reinterpret_cast<SysTimeFn>(g_sys_time.load(std::memory_order_acquire));
    if (!fn) return;
    fn(out);
    if (!config::stealth() || !out) return;
    FILETIME ft{};
    if (!SystemTimeToFileTime(out, &ft)) return;
    uint64_t v = smooth_wall_filetime(filetime_to_u64(ft));
    FILETIME sft{};
    u64_to_filetime(v, sft);
    SYSTEMTIME st{};
    if (FileTimeToSystemTime(&sft, &st)) *out = st;
}

void WINAPI local_time(LPSYSTEMTIME out) {
    auto fn = reinterpret_cast<SysTimeFn>(g_local_time.load(std::memory_order_acquire));
    if (!fn) return;
    fn(out);
    if (!config::stealth() || !out) return;
    SYSTEMTIME utc{};
    GetSystemTime(&utc);
    FILETIME ft{};
    if (!SystemTimeToFileTime(&utc, &ft)) return;
    uint64_t v = smooth_wall_filetime(filetime_to_u64(ft));
    FILETIME sft{};
    u64_to_filetime(v, sft);
    SYSTEMTIME utc2{};
    SYSTEMTIME loc{};
    if (FileTimeToSystemTime(&sft, &utc2) && SystemTimeToTzSpecificLocalTime(nullptr, &utc2, &loc)) {
        *out = loc;
    }
}

BOOL WINAPI get_thread_times(HANDLE thread, LPFILETIME creation, LPFILETIME exit_time, LPFILETIME kernel,
                             LPFILETIME user) {
    if (config::stealth() && thread && state::is_hidden_tid(GetThreadId(thread))) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    auto fn = reinterpret_cast<ThreadTimesFn>(g_thread_times.load(std::memory_order_acquire));
    return fn ? fn(thread, creation, exit_time, kernel, user) : FALSE;
}

int WINAPI wsa_send_to(SOCKET s, LPWSABUF bufs, DWORD cnt, LPDWORD sent, DWORD flags, const sockaddr* to, int to_len,
                       LPWSAOVERLAPPED ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE comp) {
    auto fn = reinterpret_cast<WsaSendToFn>(g_wsasendto.load(std::memory_order_acquire));
    return fn ? fn(s, bufs, cnt, sent, flags, to, to_len, ov, comp) : -1;
}

int WINAPI send_to(SOCKET s, const char* buf, int len, int flags, const sockaddr* to, int to_len) {
    auto fn = reinterpret_cast<SendToFn>(g_sendto.load(std::memory_order_acquire));
    return fn ? fn(s, buf, len, flags, to, to_len) : -1;
}

struct RtlProcessModuleInformation {
    void* section;
    void* mapped_base;
    void* image_base;
    uint32_t image_size;
    uint32_t flags;
    uint16_t load_order_index;
    uint16_t init_order_index;
    uint16_t load_count;
    uint16_t offset_to_file_name;
    uint8_t full_path_name[256];
};
static_assert(sizeof(RtlProcessModuleInformation) == 0x128);

struct RtlProcessModules {
    uint32_t number_of_modules;
    uint32_t pad;
};
static_assert(sizeof(RtlProcessModules) == 8);

NTSTATUS WINAPI nt_qsi(ULONG cls, PVOID info, ULONG len, PULONG ret_len) {
    auto fn = reinterpret_cast<NtQsiFn>(g_ntqsi.load(std::memory_order_acquire));
    NTSTATUS st = fn ? fn(cls, info, len, ret_len) : win::STATUS_INVALID_ADDRESS_VAL;
    if (config::stealth() && st >= 0 && cls == 11) {
        filter_modules(info, len, 0);
    }
    return st;
}

NTSTATUS WINAPI nt_qvm(HANDLE process, PVOID base_addr, ULONG cls, PVOID buf, SIZE_T len, PSIZE_T ret_len) {
    if (config::stealth()) {
        HANDLE cur = GetCurrentProcess();
        bool self_proc = (process == cur || reinterpret_cast<intptr_t>(process) == -1);
        if (self_proc && cls == 2 && is_hidden_addr(reinterpret_cast<uintptr_t>(base_addr))) {
            return win::STATUS_INVALID_ADDRESS_VAL;
        }
    }
    auto fn = reinterpret_cast<NtQvmFn>(g_ntqvm.load(std::memory_order_acquire));
    NTSTATUS st = fn ? fn(process, base_addr, cls, buf, len, ret_len) : win::STATUS_INVALID_ADDRESS_VAL;
    if (config::stealth() && st >= 0 && cls == 0 && buf && len >= sizeof(MEMORY_BASIC_INFORMATION)) {
        auto* mbi = static_cast<PMEMORY_BASIC_INFORMATION>(buf);
        if (is_hidden_addr(reinterpret_cast<uintptr_t>(base_addr)) ||
            is_hidden_addr(reinterpret_cast<uintptr_t>(mbi->BaseAddress))) {
            mbi->AllocationBase = nullptr;
            mbi->AllocationProtect = 0;
            mbi->State = MEM_FREE;
            mbi->Protect = PAGE_NOACCESS;
            mbi->Type = 0;
        }
    }
    return st;
}

BOOL WINAPI crdp(HANDLE process, PBOOL present) {
    if (config::stealth()) {
        (void)process;
        if (present) *present = FALSE;
        return TRUE;
    }
    auto fn = reinterpret_cast<CrdpFn>(g_crdp.load(std::memory_order_acquire));
    return fn ? fn(process, present) : FALSE;
}

NTSTATUS WINAPI nt_qip(HANDLE process, ULONG cls, PVOID info, ULONG len, PULONG ret_len) {
    if (config::stealth()) {
        size_t sz = 0;
        if (cls == PROCESS_DEBUG_PORT || cls == PROCESS_DEBUG_OBJECT_HANDLE)
            sz = 8;
        else if (cls == PROCESS_DEBUG_FLAGS)
            sz = 4;
        if (sz != 0) {
            (void)process;
            if (!info || len < sz) return win::STATUS_INVALID_PARAMETER_VAL;
            uint64_t val = (cls == PROCESS_DEBUG_FLAGS) ? 1 : 0;
            if (sz == 8)
                std::memcpy(info, &val, 8);
            else {
                uint32_t v32 = static_cast<uint32_t>(val);
                std::memcpy(info, &v32, 4);
            }
            if (ret_len) *ret_len = static_cast<ULONG>(sz);
            detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Suspicious,
                        EMU_RETURN_ADDRESS(), cls, val, sz, 0);
            return 0;
        }
    }
    auto fn = reinterpret_cast<NtQipFn>(g_ntqip.load(std::memory_order_acquire));
    NTSTATUS r = fn ? fn(process, cls, info, len, ret_len) : win::STATUS_PROCEDURE_NOT_FOUND_VAL;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), cls, reinterpret_cast<uintptr_t>(info), static_cast<uint32_t>(r), 0);
    return r;
}

NTSTATUS WINAPI nt_qo(HANDLE handle, ULONG cls, PVOID info, ULONG len, PULONG ret_len) {
    auto fn = reinterpret_cast<NtQoFn>(g_ntqo.load(std::memory_order_acquire));
    NTSTATUS r = fn ? fn(handle, cls, info, len, ret_len) : win::STATUS_PROCEDURE_NOT_FOUND_VAL;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), cls, reinterpret_cast<uintptr_t>(info), static_cast<uint32_t>(r), 0);
    return r;
}

void scrub_debug_context(PCONTEXT ctx) {
    if (!ctx) return;
    if ((ctx->ContextFlags & 0x10u) != 0) {
        ctx->Dr0 = 0;
        ctx->Dr1 = 0;
        ctx->Dr2 = 0;
        ctx->Dr3 = 0;
        ctx->Dr6 = 0;
        ctx->Dr7 = 0;
    }
}

BOOL WINAPI get_thread_ctx(HANDLE thread, LPCONTEXT ctx) {
    auto fn = reinterpret_cast<GetThreadCtxFn>(g_get_tctx.load(std::memory_order_acquire));
    BOOL r = fn ? fn(thread, ctx) : FALSE;
    if (config::stealth() && r && ctx) {
        scrub_debug_context(ctx);
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), reinterpret_cast<uintptr_t>(ctx), static_cast<uint64_t>(r), 0, 0);
    return r;
}

NTSTATUS WINAPI nt_gct(HANDLE thread, PVOID context) {
    auto fn = reinterpret_cast<NtGctFn>(g_ntgct.load(std::memory_order_acquire));
    NTSTATUS r = fn ? fn(thread, context) : win::STATUS_PROCEDURE_NOT_FOUND_VAL;
    if (config::stealth() && r >= 0 && context) {
        scrub_debug_context(static_cast<PCONTEXT>(context));
    }
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), reinterpret_cast<uintptr_t>(context), static_cast<uint32_t>(r), 0, 0);
    return r;
}

NTSTATUS WINAPI nt_sit(HANDLE thread, ULONG cls, PVOID info, ULONG len) {
    auto fn = reinterpret_cast<NtSitFn>(g_ntsit.load(std::memory_order_acquire));
    NTSTATUS r = fn ? fn(thread, cls, info, len) : win::STATUS_PROCEDURE_NOT_FOUND_VAL;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::DebugCheck, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), cls, (cls == THREAD_HIDE_FROM_DEBUGGER) ? 1 : 0, static_cast<uint32_t>(r), 0);
    return r;
}

NTSTATUS WINAPI nt_qit(HANDLE thread, ULONG cls, PVOID info, ULONG len, PULONG ret_len) {
    auto fn = reinterpret_cast<NtQitFn>(g_ntqit.load(std::memory_order_acquire));
    NTSTATUS r = fn ? fn(thread, cls, info, len, ret_len) : win::STATUS_PROCEDURE_NOT_FOUND_VAL;
    if (config::stealth() && r >= 0 && cls == THREAD_QUERY_SET_WIN32_START_ADDR && info && len >= sizeof(uintptr_t)) {
        uintptr_t start = 0;
        std::memcpy(&start, info, sizeof(uintptr_t));
        if (is_hidden_addr(start)) {
            HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
            uintptr_t benign = ntdll ? reinterpret_cast<uintptr_t>(GetProcAddress(ntdll, "RtlUserThreadStart")) : 0;
            std::memcpy(info, &benign, sizeof(uintptr_t));
            detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::ThreadEnum, detlog::DetVerdict::Suspicious,
                        EMU_RETURN_ADDRESS(), start, benign, 0, 0);
        }
    }
    return r;
}

bool ends_with_ci_w(const wchar_t* s, size_t len, const wchar_t* suffix) {
    size_t slen = wcslen(suffix);
    if (!s || len < slen) return false;
    const wchar_t* tail = s + (len - slen);
    for (size_t i = 0; i < slen; ++i) {
        wchar_t a = tail[i];
        wchar_t b = suffix[i];
        if (a >= L'A' && a <= L'Z') a = static_cast<wchar_t>(a + 32);
        if (b >= L'A' && b <= L'Z') b = static_cast<wchar_t>(b + 32);
        if (a != b) return false;
    }
    return true;
}

NTSTATUS WINAPI nt_open_sec(PHANDLE section_handle, ACCESS_MASK access, PVOID obj_attr_raw) {
    if (config::stealth() && obj_attr_raw) {
        const auto* oa = static_cast<const NtObjectAttributes*>(obj_attr_raw);
        if (oa->ObjectName && oa->ObjectName->Buffer && oa->ObjectName->Length >= 2) {
            size_t wlen = oa->ObjectName->Length / sizeof(wchar_t);
            const wchar_t* buf = oa->ObjectName->Buffer;
            if (ends_with_ci_w(buf, wlen, L"\\ntdll.dll") || ends_with_ci_w(buf, wlen, L"\\kernel32.dll")) {
                if (section_handle) *section_handle = nullptr;
                detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::Resolve, detlog::DetVerdict::Suspicious,
                            EMU_RETURN_ADDRESS(), access, wlen, 0, 0);
                return win::STATUS_OBJECT_NAME_NOT_FOUND_VAL;
            }
        }
    }
    auto fn = reinterpret_cast<NtOpenSecFn>(g_ntopensec.load(std::memory_order_acquire));
    return fn ? fn(section_handle, access, obj_attr_raw) : win::STATUS_PROCEDURE_NOT_FOUND_VAL;
}

bool is_self_proc(HANDLE process) {
    if (process == GetCurrentProcess() || reinterpret_cast<intptr_t>(process) == -1) return true;
    return process && GetProcessId(process) == GetCurrentProcessId();
}

SIZE_T WINAPI vq_ex(HANDLE process, LPCVOID addr, PMEMORY_BASIC_INFORMATION mbi, SIZE_T len) {
    auto fn = reinterpret_cast<VirtualQueryExFn>(g_vqex.load(std::memory_order_acquire));
    SIZE_T r = fn ? fn(process, addr, mbi, len) : 0;
    if (config::stealth() && r != 0 && mbi && is_self_proc(process) &&
        (is_hidden_addr(reinterpret_cast<uintptr_t>(addr)) ||
         is_hidden_addr(reinterpret_cast<uintptr_t>(mbi->BaseAddress)))) {
        mbi->AllocationBase = nullptr;
        mbi->AllocationProtect = 0;
        mbi->State = MEM_FREE;
        mbi->Protect = PAGE_NOACCESS;
        mbi->Type = 0;
        return r;
    }
    return r;
}

DWORD WINAPI mod_file_w(HMODULE mod, LPWSTR buf, DWORD size) {
    if (config::stealth() && mod && state::is_hidden_base(reinterpret_cast<uintptr_t>(mod))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    auto fn = reinterpret_cast<ModFileWFn>(g_mfw.load(std::memory_order_acquire));
    return fn ? fn(mod, buf, size) : 0;
}

// MachineGuid is the hardware fingerprint the client reads straight out of the
// registry. Nothing else in the tree needs the real one, so hand out ours.
void spoof_guid_a(uint8_t* buf, size_t cap) {
    if (!buf || cap < 37) return;
    uint8_t hex[32]{};
    uint32_t s = state::seed() ^ 0x7F4A7C15u;
    for (size_t i = 0; i < 16; ++i) {
        if ((i & 3) == 0) util::xors(s);
        hex[i] = static_cast<uint8_t>(s >> ((i & 3) * 8));
    }
    hex[6] = static_cast<uint8_t>((hex[6] & 0x0F) | 0x40);
    hex[8] = static_cast<uint8_t>((hex[8] & 0x3F) | 0x80);

    static constexpr char digits[] = "0123456789abcdef";
    size_t n = 0;
    for (size_t i = 0; i < 16; ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) buf[n++] = '-';
        buf[n++] = static_cast<uint8_t>(digits[hex[i] >> 4]);
        buf[n++] = static_cast<uint8_t>(digits[hex[i] & 0x0F]);
    }
    buf[n] = 0;
}
LSTATUS WINAPI reg_query_a(HKEY key, LPCSTR sub, LPCSTR name, LPDWORD type, LPBYTE data, LPDWORD size) {
    if (config::stealth() && name && hwid::is_guid_key_a(name) && size) {
        constexpr DWORD need = 37;
        if (type) *type = REG_SZ;
        if (!data) {
            *size = need;
            return ERROR_SUCCESS;
        }
        const DWORD cap = *size;
        *size = need;
        if (cap < need) return ERROR_MORE_DATA;
        uint8_t tmp[40]{};
        spoof_guid_a(tmp, sizeof(tmp));
        size_t n = 0;
        while (n < sizeof(tmp) && tmp[n] != '\0') ++n;
        std::memcpy(data, tmp, n + 1);
        *size = static_cast<DWORD>(n + 1);
        return ERROR_SUCCESS;
    }
    auto fn = reinterpret_cast<RegQueryFnA>(g_reg_query_a.load(std::memory_order_acquire));
    return fn ? fn(key, sub, name, type, data, size) : ERROR_FILE_NOT_FOUND;
}

LSTATUS WINAPI reg_query_w(HKEY key, LPCWSTR sub, LPCWSTR name, LPDWORD type, LPBYTE data, LPDWORD size) {
    if (config::stealth() && name && hwid::is_guid_key_w(name) && size) {
        constexpr DWORD need_chars = 37;
        constexpr DWORD need_bytes = need_chars * sizeof(wchar_t);
        if (type) *type = REG_SZ;
        if (!data) {
            *size = need_bytes;
            return ERROR_SUCCESS;
        }
        const DWORD cap = *size;
        *size = need_bytes;
        if (cap < need_bytes) return ERROR_MORE_DATA;
        uint8_t tmp[40]{};
        spoof_guid_a(tmp, sizeof(tmp));
        size_t n = 0;
        while (n < sizeof(tmp) && tmp[n] != '\0') ++n;
        auto* out = reinterpret_cast<wchar_t*>(data);
        for (size_t i = 0; i <= n; ++i) {
            out[i] = static_cast<wchar_t>(tmp[i]);
        }
        *size = static_cast<DWORD>((n + 1) * sizeof(wchar_t));
        return ERROR_SUCCESS;
    }
    auto fn = reinterpret_cast<RegQueryFnW>(g_reg_query_w.load(std::memory_order_acquire));
    return fn ? fn(key, sub, name, type, data, size) : ERROR_FILE_NOT_FOUND;
}

DWORD WINAPI mod_file_a(HMODULE mod, LPSTR buf, DWORD size) {
    if (config::stealth() && mod && state::is_hidden_base(reinterpret_cast<uintptr_t>(mod))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    auto fn = reinterpret_cast<ModFileAFn>(g_mfa.load(std::memory_order_acquire));
    return fn ? fn(mod, buf, size) : 0;
}

DWORD WINAPI mapped_file_w(HANDLE process, LPVOID addr, LPWSTR buf, DWORD size) {
    if (config::stealth() && is_self_proc(process) && is_hidden_addr(reinterpret_cast<uintptr_t>(addr))) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return 0;
    }
    auto fn = reinterpret_cast<MappedFileWFn>(g_mapfw.load(std::memory_order_acquire));
    return fn ? fn(process, addr, buf, size) : 0;
}

BOOL WINAPI mod_info(HANDLE process, HMODULE mod, PVOID info, DWORD cb) {
    if (config::stealth() && is_self_proc(process) && state::is_hidden_base(reinterpret_cast<uintptr_t>(mod))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    auto fn = reinterpret_cast<ModInfoFn>(g_modinfo.load(std::memory_order_acquire));
    return fn ? fn(process, mod, info, cb) : FALSE;
}

DWORD WINAPI mod_base_a(HANDLE process, HMODULE mod, LPSTR buf, DWORD size) {
    if (config::stealth() && is_self_proc(process) && state::is_hidden_base(reinterpret_cast<uintptr_t>(mod))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    auto fn = reinterpret_cast<ModBaseAFn>(g_modbasea.load(std::memory_order_acquire));
    return fn ? fn(process, mod, buf, size) : 0;
}

DWORD WINAPI mod_base_w(HANDLE process, HMODULE mod, LPWSTR buf, DWORD size) {
    if (config::stealth() && is_self_proc(process) && state::is_hidden_base(reinterpret_cast<uintptr_t>(mod))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    auto fn = reinterpret_cast<ModBaseWFn>(g_modbasew.load(std::memory_order_acquire));
    return fn ? fn(process, mod, buf, size) : 0;
}

DWORD WINAPI mod_file_ex_w(HANDLE process, HMODULE mod, LPWSTR buf, DWORD size) {
    if (config::stealth() && is_self_proc(process) && state::is_hidden_base(reinterpret_cast<uintptr_t>(mod))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    auto fn = reinterpret_cast<ModFileExWFn>(g_modexw.load(std::memory_order_acquire));
    return fn ? fn(process, mod, buf, size) : 0;
}

DWORD WINAPI mod_file_ex_a(HANDLE process, HMODULE mod, LPSTR buf, DWORD size) {
    if (config::stealth() && is_self_proc(process) && state::is_hidden_base(reinterpret_cast<uintptr_t>(mod))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return 0;
    }
    auto fn = reinterpret_cast<ModFileExAFn>(g_modexa.load(std::memory_order_acquire));
    return fn ? fn(process, mod, buf, size) : 0;
}

HANDLE WINAPI open_thread(DWORD access, BOOL inherit, DWORD tid) {
    if (config::stealth() && state::is_hidden_tid(tid)) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    auto fn = reinterpret_cast<OpenThreadFn>(g_openthread.load(std::memory_order_acquire));
    return fn ? fn(access, inherit, tid) : nullptr;
}

HRESULT WINAPI get_thread_desc(HANDLE thread, PWSTR* desc) {
    if (config::stealth() && state::is_hidden_tid(GetThreadId(thread))) {
        if (desc) *desc = nullptr;
        return S_OK;
    }
    auto fn = reinterpret_cast<GetThreadDescFn>(g_thread_desc.load(std::memory_order_acquire));
    return fn ? fn(thread, desc) : E_FAIL;
}

HMODULE WINAPI load_lib_a(LPCSTR name) {
    if (config::stealth() && self_name_a(name)) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    auto fn = reinterpret_cast<LoadLibAFn>(g_load_lib_a.load(std::memory_order_acquire));
    return fn ? fn(name) : nullptr;
}

HMODULE WINAPI load_lib_w(LPCWSTR name) {
    if (config::stealth() && self_name_w(name)) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    auto fn = reinterpret_cast<LoadLibWFn>(g_load_lib_w.load(std::memory_order_acquire));
    return fn ? fn(name) : nullptr;
}

HMODULE WINAPI load_lib_ex_a(LPCSTR name, HANDLE file, DWORD flags) {
    if (config::stealth() && self_name_a(name)) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    auto fn = reinterpret_cast<LoadLibExAFn>(g_load_lib_ex_a.load(std::memory_order_acquire));
    return fn ? fn(name, file, flags) : nullptr;
}

HMODULE WINAPI load_lib_ex_w(LPCWSTR name, HANDLE file, DWORD flags) {
    if (config::stealth() && self_name_w(name)) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return nullptr;
    }
    auto fn = reinterpret_cast<LoadLibExWFn>(g_load_lib_ex_w.load(std::memory_order_acquire));
    return fn ? fn(name, file, flags) : nullptr;
}

NTSTATUS WINAPI ldr_load_dll(PWSTR path, PULONG flags, PVOID name_raw, PHANDLE out) {
    if (config::stealth() && name_raw) {
        const auto* u = static_cast<const NtUnicodeString*>(name_raw);
        if (u->Buffer && u->Length >= 2) {
            wchar_t wbuf[260]{};
            size_t n = std::min<size_t>(u->Length / sizeof(wchar_t), 259);
            std::memcpy(wbuf, u->Buffer, n * sizeof(wchar_t));
            wbuf[n] = L'\0';
            if (self_name_w(wbuf)) {
                if (out) *out = nullptr;
                return static_cast<NTSTATUS>(0xC0000135L); // STATUS_DLL_NOT_FOUND
            }
        }
    }
    auto fn = reinterpret_cast<LdrLoadDllFn>(g_ldr_load_dll.load(std::memory_order_acquire));
    return fn ? fn(path, flags, name_raw, out) : static_cast<NTSTATUS>(0xC0000135L);
}

constexpr NTSTATUS STATUS_ACCESS_DENIED_VAL = static_cast<NTSTATUS>(0xC0000022L);
constexpr NTSTATUS STATUS_INVALID_PARAMETER_VAL = static_cast<NTSTATUS>(0xC000000DL);

bool hidden_thread_handle(HANDLE thread) {
    return config::stealth() && thread && state::is_hidden_tid(GetThreadId(thread));
}

bool range_hits_hidden(const void* base, SIZE_T len) {
    uintptr_t a = reinterpret_cast<uintptr_t>(base);
    if (!a) return false;
    if (is_hidden_addr(a)) return true;
    if (len == 0) return false;
    if (len - 1 > UINTPTR_MAX - a) return true;
    return is_hidden_addr(a + len - 1);
}

NTSTATUS WINAPI nt_open_thread(PHANDLE out, ACCESS_MASK access, PVOID oa, ClientId* cid) {
    if (config::stealth() && cid && cid->UniqueThread &&
        state::is_hidden_tid(static_cast<DWORD>(reinterpret_cast<uintptr_t>(cid->UniqueThread)))) {
        if (out) *out = nullptr;
        return STATUS_INVALID_PARAMETER_VAL;
    }
    auto fn = reinterpret_cast<NtOpenThreadFn>(g_nt_openthread.load(std::memory_order_acquire));
    return fn ? fn(out, access, oa, cid) : STATUS_INVALID_PARAMETER_VAL;
}

NTSTATUS WINAPI nt_open_process(PHANDLE out, ACCESS_MASK access, PVOID oa, ClientId* cid) {
    auto fn = reinterpret_cast<NtOpenProcessFn>(g_nt_openprocess.load(std::memory_order_acquire));
    if (!fn) return STATUS_INVALID_PARAMETER_VAL;
    NTSTATUS st = fn(out, access, oa, cid);
    if (st >= 0 && config::stealth() && config::multi_instance() && cid && out && *out) {
        uintptr_t pid = reinterpret_cast<uintptr_t>(cid->UniqueProcess);
        if (pid != GetCurrentProcessId()) {
            wchar_t path[MAX_PATH]{};
            DWORD sz = MAX_PATH;
            bool hide = false;
            if (QueryFullProcessImageNameW(*out, 0, path, &sz)) {
                const wchar_t* base = path;
                for (const wchar_t* p = path; *p; ++p) {
                    if (*p == L'\\' || *p == L'/') base = p + 1;
                }
                hide = _wcsicmp(base, L"RobloxPlayerBeta.exe") == 0;
            }
            if (hide) {
                CloseHandle(*out);
                *out = nullptr;
                return STATUS_ACCESS_DENIED_VAL;
            }
        }
    }
    return st;
}

NTSTATUS WINAPI nt_suspend(HANDLE thread, PULONG prev) {
    if (hidden_thread_handle(thread)) return STATUS_ACCESS_DENIED_VAL;
    auto fn = reinterpret_cast<NtThreadOpFn>(g_nt_suspend.load(std::memory_order_acquire));
    return fn ? fn(thread, prev) : STATUS_ACCESS_DENIED_VAL;
}

NTSTATUS WINAPI nt_resume(HANDLE thread, PULONG prev) {
    if (hidden_thread_handle(thread)) return STATUS_ACCESS_DENIED_VAL;
    auto fn = reinterpret_cast<NtThreadOpFn>(g_nt_resume.load(std::memory_order_acquire));
    return fn ? fn(thread, prev) : STATUS_ACCESS_DENIED_VAL;
}

NTSTATUS WINAPI nt_set_ctx(HANDLE thread, PCONTEXT ctx) {
    if (hidden_thread_handle(thread)) return STATUS_ACCESS_DENIED_VAL;
    auto fn = reinterpret_cast<NtSetCtxThreadFn>(g_nt_setctx.load(std::memory_order_acquire));
    return fn ? fn(thread, ctx) : STATUS_ACCESS_DENIED_VAL;
}

NTSTATUS WINAPI nt_read_vm(HANDLE process, PVOID base, PVOID buf, SIZE_T len, PSIZE_T got) {
    if (config::stealth() && is_self_proc(process) && range_hits_hidden(base, len)) {
        if (got) *got = 0;
        return STATUS_ACCESS_DENIED_VAL;
    }
    auto fn = reinterpret_cast<NtReadVmFn>(g_nt_readvm.load(std::memory_order_acquire));
    return fn ? fn(process, base, buf, len, got) : STATUS_ACCESS_DENIED_VAL;
}

NTSTATUS WINAPI nt_write_vm(HANDLE process, PVOID base, PVOID buf, SIZE_T len, PSIZE_T written) {
    if (config::stealth() && is_self_proc(process) && range_hits_hidden(base, len)) {
        if (written) *written = 0;
        return STATUS_ACCESS_DENIED_VAL;
    }
    auto fn = reinterpret_cast<NtWriteVmFn>(g_nt_writevm.load(std::memory_order_acquire));
    return fn ? fn(process, base, buf, len, written) : STATUS_ACCESS_DENIED_VAL;
}

NTSTATUS WINAPI nt_free_vm(HANDLE process, PVOID* base, PSIZE_T size, ULONG type) {
    if (config::stealth() && is_self_proc(process) && base && *base &&
        is_hidden_addr(reinterpret_cast<uintptr_t>(*base))) {
        return STATUS_ACCESS_DENIED_VAL;
    }
    auto fn = reinterpret_cast<NtFreeVmFn>(g_nt_freevm.load(std::memory_order_acquire));
    return fn ? fn(process, base, size, type) : STATUS_ACCESS_DENIED_VAL;
}

NTSTATUS WINAPI nt_dup_obj(HANDLE src_proc, HANDLE src_handle, HANDLE dst_proc, PHANDLE dst_handle,
                           ACCESS_MASK access, ULONG attrs, ULONG opts) {
    if (hidden_thread_handle(src_handle)) return STATUS_ACCESS_DENIED_VAL;
    auto fn = reinterpret_cast<NtDupObjFn>(g_nt_dupobj.load(std::memory_order_acquire));
    return fn ? fn(src_proc, src_handle, dst_proc, dst_handle, access, attrs, opts) : STATUS_ACCESS_DENIED_VAL;
}

bool hidden_file_w(const wchar_t* path) {
    return config::stealth() && path && self_name_w(path);
}

bool hidden_file_a(const char* path) {
    return config::stealth() && path && self_name_a(path);
}

BOOL next_find_w(HANDLE search, LPWIN32_FIND_DATAW data) {
    auto fn = reinterpret_cast<FindNextWFn>(g_find_next_w.load(std::memory_order_acquire));
    return fn ? fn(search, data) : FindNextFileW(search, data);
}

BOOL next_find_a(HANDLE search, LPWIN32_FIND_DATAA data) {
    auto fn = reinterpret_cast<FindNextAFn>(g_find_next_a.load(std::memory_order_acquire));
    return fn ? fn(search, data) : FindNextFileA(search, data);
}

HANDLE skip_hidden_find_w(HANDLE search, LPWIN32_FIND_DATAW data) {
    if (!config::stealth() || search == INVALID_HANDLE_VALUE) return search;
    while (data && hidden_file_w(data->cFileName)) {
        if (!next_find_w(search, data)) {
            DWORD err = GetLastError();
            CloseHandle(search);
            SetLastError(err == ERROR_NO_MORE_FILES ? ERROR_FILE_NOT_FOUND : err);
            return INVALID_HANDLE_VALUE;
        }
    }
    return search;
}

HANDLE skip_hidden_find_a(HANDLE search, LPWIN32_FIND_DATAA data) {
    if (!config::stealth() || search == INVALID_HANDLE_VALUE) return search;
    while (data && hidden_file_a(data->cFileName)) {
        if (!next_find_a(search, data)) {
            DWORD err = GetLastError();
            CloseHandle(search);
            SetLastError(err == ERROR_NO_MORE_FILES ? ERROR_FILE_NOT_FOUND : err);
            return INVALID_HANDLE_VALUE;
        }
    }
    return search;
}

HANDLE WINAPI find_first_w(LPCWSTR pattern, LPWIN32_FIND_DATAW data) {
    auto fn = reinterpret_cast<FindFirstWFn>(g_find_first_w.load(std::memory_order_acquire));
    HANDLE h = fn ? fn(pattern, data) : INVALID_HANDLE_VALUE;
    return skip_hidden_find_w(h, data);
}

HANDLE WINAPI find_first_a(LPCSTR pattern, LPWIN32_FIND_DATAA data) {
    auto fn = reinterpret_cast<FindFirstAFn>(g_find_first_a.load(std::memory_order_acquire));
    HANDLE h = fn ? fn(pattern, data) : INVALID_HANDLE_VALUE;
    return skip_hidden_find_a(h, data);
}

HANDLE WINAPI find_first_ex_w(LPCWSTR name, FINDEX_INFO_LEVELS level, LPVOID data, FINDEX_SEARCH_OPS op,
                              LPVOID filter, DWORD flags) {
    auto fn = reinterpret_cast<FindFirstExWFn>(g_find_first_ex_w.load(std::memory_order_acquire));
    HANDLE h = fn ? fn(name, level, data, op, filter, flags) : INVALID_HANDLE_VALUE;
    return skip_hidden_find_w(h, static_cast<LPWIN32_FIND_DATAW>(data));
}

HANDLE WINAPI find_first_ex_a(LPCSTR name, FINDEX_INFO_LEVELS level, LPVOID data, FINDEX_SEARCH_OPS op,
                              LPVOID filter, DWORD flags) {
    auto fn = reinterpret_cast<FindFirstExAFn>(g_find_first_ex_a.load(std::memory_order_acquire));
    HANDLE h = fn ? fn(name, level, data, op, filter, flags) : INVALID_HANDLE_VALUE;
    return skip_hidden_find_a(h, static_cast<LPWIN32_FIND_DATAA>(data));
}

BOOL WINAPI find_next_w(HANDLE search, LPWIN32_FIND_DATAW data) {
    auto fn = reinterpret_cast<FindNextWFn>(g_find_next_w.load(std::memory_order_acquire));
    BOOL r = fn ? fn(search, data) : FALSE;
    if (!config::stealth()) return r;
    while (r && data && hidden_file_w(data->cFileName)) {
        r = next_find_w(search, data);
    }
    return r;
}

BOOL WINAPI find_next_a(HANDLE search, LPWIN32_FIND_DATAA data) {
    auto fn = reinterpret_cast<FindNextAFn>(g_find_next_a.load(std::memory_order_acquire));
    BOOL r = fn ? fn(search, data) : FALSE;
    if (!config::stealth()) return r;
    while (r && data && hidden_file_a(data->cFileName)) {
        r = next_find_a(search, data);
    }
    return r;
}

DWORD WINAPI file_attr_w(LPCWSTR path) {
    if (hidden_file_w(path)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    }
    auto fn = reinterpret_cast<FileAttrWFn>(g_file_attr_w.load(std::memory_order_acquire));
    return fn ? fn(path) : INVALID_FILE_ATTRIBUTES;
}

DWORD WINAPI file_attr_a(LPCSTR path) {
    if (hidden_file_a(path)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    }
    auto fn = reinterpret_cast<FileAttrAFn>(g_file_attr_a.load(std::memory_order_acquire));
    return fn ? fn(path) : INVALID_FILE_ATTRIBUTES;
}

BOOL WINAPI file_attr_ex_w(LPCWSTR path, GET_FILEEX_INFO_LEVELS level, LPVOID info) {
    if (hidden_file_w(path)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    auto fn = reinterpret_cast<FileAttrExWFn>(g_file_attr_ex_w.load(std::memory_order_acquire));
    return fn ? fn(path, level, info) : FALSE;
}

BOOL WINAPI file_attr_ex_a(LPCSTR path, GET_FILEEX_INFO_LEVELS level, LPVOID info) {
    if (hidden_file_a(path)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }
    auto fn = reinterpret_cast<FileAttrExAFn>(g_file_attr_ex_a.load(std::memory_order_acquire));
    return fn ? fn(path, level, info) : FALSE;
}

HANDLE WINAPI create_file_w(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp,
                            DWORD flags, HANDLE tmpl) {
    if (hidden_file_w(name)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    auto fn = reinterpret_cast<CreateFileWFn>(g_create_file_w.load(std::memory_order_acquire));
    return fn ? fn(name, access, share, sa, disp, flags, tmpl) : INVALID_HANDLE_VALUE;
}

HANDLE WINAPI create_file_a(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa, DWORD disp,
                            DWORD flags, HANDLE tmpl) {
    if (hidden_file_a(name)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    auto fn = reinterpret_cast<CreateFileAFn>(g_create_file_a.load(std::memory_order_acquire));
    return fn ? fn(name, access, share, sa, disp, flags, tmpl) : INVALID_HANDLE_VALUE;
}

HANDLE WINAPI create_file2(LPCWSTR name, DWORD access, DWORD share, DWORD disp, PVOID params) {
    if (hidden_file_w(name)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    auto fn = reinterpret_cast<CreateFile2Fn>(g_create_file2.load(std::memory_order_acquire));
    return fn ? fn(name, access, share, disp, params) : INVALID_HANDLE_VALUE;
}

constexpr NTSTATUS STATUS_NO_MORE_FILES_VAL = static_cast<NTSTATUS>(0x80000006L);

uint32_t load_u32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void store_u32(uint8_t* p, uint32_t v) {
    std::memcpy(p, &v, sizeof(v));
}

bool dir_entry_layout(ULONG cls, ULONG& name_len_off, ULONG& name_off) {
    switch (cls) {
    case 1: // FileDirectoryInformation
        name_len_off = 60;
        name_off = 64;
        return true;
    case 2: // FileFullDirectoryInformation
        name_len_off = 60;
        name_off = 68;
        return true;
    case 3: // FileBothDirectoryInformation
        name_len_off = 60;
        name_off = 94;
        return true;
    case 12: // FileNamesInformation
        name_len_off = 8;
        name_off = 12;
        return true;
    case 37: // FileIdBothDirectoryInformation
        name_len_off = 60;
        name_off = 104;
        return true;
    case 38: // FileIdFullDirectoryInformation
        name_len_off = 60;
        name_off = 80;
        return true;
    case 60: // FileIdExtdDirectoryInformation
        name_len_off = 60;
        name_off = 88;
        return true;
    case 63: // FileIdExtdBothDirectoryInformation
        name_len_off = 60;
        name_off = 114;
        return true;
    case 78: // FileId64ExtdDirectoryInformation
        name_len_off = 60;
        name_off = 80;
        return true;
    case 79: // FileId64ExtdBothDirectoryInformation
        name_len_off = 60;
        name_off = 106;
        return true;
    case 80: // FileIdAllExtdDirectoryInformation
        name_len_off = 60;
        name_off = 96;
        return true;
    case 81: // FileIdAllExtdBothDirectoryInformation
        name_len_off = 60;
        name_off = 122;
        return true;
    default:
        return false;
    }
}

void filter_dir_buffer(void* buffer, ULONG& bytes, ULONG cls) {
    ULONG len_off = 0;
    ULONG name_off = 0;
    if (!dir_entry_layout(cls, len_off, name_off) || !buffer || bytes == 0) return;
    auto* base = static_cast<uint8_t*>(buffer);
    ULONG pos = 0;
    ULONG prev = 0;
    bool has_prev = false;
    while (pos < bytes) {
        if (name_off + 2 > bytes - pos) break;
        uint32_t next = load_u32(base + pos);
        if (next != 0) {
            if (next < name_off + 2 || next > bytes - pos) break;
        }
        ULONG rec_size = next ? next : (bytes - pos);
        uint32_t name_len = load_u32(base + pos + len_off);
        bool hidden = false;
        if (name_len <= rec_size - name_off && name_len <= 510 && (name_len & 1u) == 0) {
            wchar_t tmp[256]{};
            size_t chars = name_len / 2;
            if (chars > 0 && chars < 256) {
                std::memcpy(tmp, base + pos + name_off, chars * sizeof(wchar_t));
                tmp[chars] = L'\0';
                hidden = hidden_file_w(tmp);
            }
        }
        if (hidden) {
            if (!has_prev) {
                if (next == 0) {
                    bytes = 0;
                    return;
                }
                ULONG remain = bytes - next;
                std::memmove(base, base + next, remain);
                bytes = remain;
                continue;
            }
            if (next == 0) {
                store_u32(base + prev, 0);
                bytes = pos;
                return;
            }
            uint32_t prev_next = load_u32(base + prev);
            store_u32(base + prev, prev_next + next);
            pos += next;
            continue;
        }
        prev = pos;
        has_prev = true;
        if (next == 0) break;
        pos += next;
    }
}

NTSTATUS finish_dir_query(NTSTATUS st, IoStatusBlock* iosb, PVOID buf, ULONG cls) {
    if (!config::stealth() || st < 0 || !iosb || !buf) return st;
    ULONG bytes = static_cast<ULONG>(iosb->Information);
    if (bytes == 0) return st;
    filter_dir_buffer(buf, bytes, cls);
    iosb->Information = bytes;
    if (bytes == 0) {
        iosb->Status = STATUS_NO_MORE_FILES_VAL;
        return STATUS_NO_MORE_FILES_VAL;
    }
    return st;
}

NTSTATUS WINAPI nt_query_dir(HANDLE file, HANDLE event, PVOID apc, PVOID ctx, IoStatusBlock* iosb, PVOID buf,
                             ULONG len, ULONG cls, BOOLEAN single, PVOID name, BOOLEAN restart) {
    auto fn = reinterpret_cast<NtQueryDirFn>(g_nt_querydir.load(std::memory_order_acquire));
    if (!fn) return STATUS_INVALID_PARAMETER_VAL;
    NTSTATUS st = fn(file, event, apc, ctx, iosb, buf, len, cls, single, name, restart);
    return finish_dir_query(st, iosb, buf, cls);
}

NTSTATUS WINAPI nt_query_dir_ex(HANDLE file, HANDLE event, PVOID apc, PVOID ctx, IoStatusBlock* iosb, PVOID buf,
                                ULONG len, ULONG cls, ULONG flags, PVOID name) {
    auto fn = reinterpret_cast<NtQueryDirExFn>(g_nt_querydir_ex.load(std::memory_order_acquire));
    if (!fn) return STATUS_INVALID_PARAMETER_VAL;
    NTSTATUS st = fn(file, event, apc, ctx, iosb, buf, len, cls, flags, name);
    return finish_dir_query(st, iosb, buf, cls);
}

BOOL WINAPI thr32_first(HANDLE snap_h, LPTHREADENTRY32 te) {
    auto first_fn = reinterpret_cast<Thr32Fn>(g_thr32f.load(std::memory_order_acquire));
    auto next_fn = reinterpret_cast<Thr32Fn>(g_thr32n.load(std::memory_order_acquire));
    BOOL r = first_fn ? first_fn(snap_h, te) : FALSE;
    if (config::stealth()) {
        DWORD me = GetCurrentProcessId();
        while (r && te && te->th32OwnerProcessID == me && state::is_hidden_tid(te->th32ThreadID)) {
            r = next_fn ? next_fn(snap_h, te) : Thread32Next(snap_h, te);
        }
    }
    return r;
}

BOOL WINAPI thr32_next(HANDLE snap_h, LPTHREADENTRY32 te) {
    auto next_fn = reinterpret_cast<Thr32Fn>(g_thr32n.load(std::memory_order_acquire));
    BOOL r = next_fn ? next_fn(snap_h, te) : FALSE;
    if (config::stealth()) {
        DWORD me = GetCurrentProcessId();
        while (r && te && te->th32OwnerProcessID == me && state::is_hidden_tid(te->th32ThreadID)) {
            r = next_fn(snap_h, te);
        }
    }
    return r;
}

NTSTATUS WINAPI nt_gnt(HANDLE process, HANDLE thread, ACCESS_MASK access, ULONG attr, ULONG flags, PHANDLE out) {
    auto fn = reinterpret_cast<NtGetNextThrFn>(g_ntgnt.load(std::memory_order_acquire));
    if (!fn) return win::STATUS_PROCEDURE_NOT_FOUND_VAL;
    HANDLE cur = thread;
    bool close_cur = false;
    NTSTATUS st = 0;
    for (int tries = 0; tries < 32; ++tries) {
        HANDLE nxt = nullptr;
        st = fn(process, cur, access, attr, flags, &nxt);
        if (close_cur && cur) CloseHandle(cur);
        if (st < 0 || !nxt) {
            if (out) *out = nxt;
            return st;
        }
        if (!config::stealth() || !is_self_proc(process) || !state::is_hidden_tid(GetThreadId(nxt))) {
            if (out) *out = nxt;
            else CloseHandle(nxt);
            return st;
        }
        cur = nxt;
        close_cur = true;
    }
    if (close_cur && cur) CloseHandle(cur);
    if (out) *out = nullptr;
    return static_cast<NTSTATUS>(0x8000001AL); // STATUS_NO_MORE_ENTRIES
}

NTSTATUS WINAPI ldr_get_dll(PWSTR path, PULONG flags, PVOID name_raw, HMODULE* out) {
    if (config::stealth() && name_raw) {
        const auto* u = static_cast<const NtUnicodeString*>(name_raw);
        if (u->Buffer && u->Length >= 2) {
            wchar_t wbuf[260]{};
            size_t n = std::min<size_t>(u->Length / sizeof(wchar_t), 259);
            std::memcpy(wbuf, u->Buffer, n * sizeof(wchar_t));
            wbuf[n] = L'\0';
            if (self_name_w(wbuf)) {
                if (out) *out = nullptr;
                return static_cast<NTSTATUS>(0xC0000135L); // STATUS_DLL_NOT_FOUND
            }
        }
    }
    auto fn = reinterpret_cast<LdrGetDllFn>(g_ldrgetdll.load(std::memory_order_acquire));
    return fn ? fn(path, flags, name_raw, out) : win::STATUS_PROCEDURE_NOT_FOUND_VAL;
}

NTSTATUS WINAPI ldr_gpa(HMODULE mod, PVOID name_raw, ULONG ord, PVOID* out) {
    if (config::stealth() && mod && state::is_hidden_base(reinterpret_cast<uintptr_t>(mod))) {
        if (out) *out = nullptr;
        return win::STATUS_PROCEDURE_NOT_FOUND_VAL;
    }
    auto fn = reinterpret_cast<LdrGpaFn>(g_ldrgpa.load(std::memory_order_acquire));
    NTSTATUS st = fn ? fn(mod, name_raw, ord, out) : win::STATUS_PROCEDURE_NOT_FOUND_VAL;
    if (config::stealth() && st >= 0 && out && *out && name_raw) {
        const auto* a = static_cast<const NtAnsiString*>(name_raw);
        if (a->Buffer && a->Length > 0 && a->Length < 96) {
            char sym[96]{};
            std::memcpy(sym, a->Buffer, a->Length);
            sym[a->Length] = '\0';
            void* wrapped = *out;
            if (!image::is_iat_clean_symbol(sym) && hook(sym, *out, &wrapped)) {
                *out = image::trampoline(wrapped);
            }
        }
    }
    return st;
}

DWORD64 WINAPI sym_mod_base(HANDLE process, DWORD64 addr) {
    if (config::stealth() && is_self_proc(process) && is_hidden_addr(static_cast<uintptr_t>(addr))) {
        return 0;
    }
    auto fn = reinterpret_cast<SymModBaseFn>(g_sym_base.load(std::memory_order_acquire));
    return fn ? fn(process, addr) : 0;
}

DWORD WINAPI sym_mod_base32(HANDLE process, DWORD addr) {
    if (config::stealth() && is_self_proc(process) && is_hidden_addr(static_cast<uintptr_t>(addr))) {
        return 0;
    }
    auto fn = reinterpret_cast<SymModBase32Fn>(g_sym_base32.load(std::memory_order_acquire));
    return fn ? fn(process, addr) : 0;
}

BOOL WINAPI sym_line(HANDLE process, DWORD64 addr, PDWORD disp, PVOID line) {
    if (config::stealth() && is_self_proc(process) && is_hidden_addr(static_cast<uintptr_t>(addr))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    auto fn = reinterpret_cast<SymLineFn>(g_sym_line.load(std::memory_order_acquire));
    return fn ? fn(process, addr, disp, line) : FALSE;
}

BOOL WINAPI sym_sym(HANDLE process, DWORD64 addr, PDWORD64 disp, PVOID symbol) {
    if (config::stealth() && is_self_proc(process) && is_hidden_addr(static_cast<uintptr_t>(addr))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    auto fn = reinterpret_cast<SymSymFn>(g_sym_sym.load(std::memory_order_acquire));
    return fn ? fn(process, addr, disp, symbol) : FALSE;
}

struct StackFramePrefix {
    DWORD64 pc;
    WORD pc_seg;
    DWORD pc_mode;
};

// Walk past any frame that lives inside a hidden module so dbghelp callers
// never see one of our addresses in the trace.
BOOL WINAPI stack_walk64(DWORD machine, HANDLE process, HANDLE thread, PVOID frame, PVOID ctx, PVOID read,
                         PVOID fta, PVOID gmb, PVOID trans) {
    auto fn = reinterpret_cast<StackWalk64Fn>(g_stack_walk.load(std::memory_order_acquire));
    if (!fn) return FALSE;
    BOOL r = fn(machine, process, thread, frame, ctx, read, fta, gmb, trans);
    if (!config::stealth() || !frame || !is_self_proc(process)) return r;
    int skipped = 0;
    while (r && skipped < 64) {
        const auto* f = static_cast<const StackFramePrefix*>(frame);
        if (!is_hidden_addr(static_cast<uintptr_t>(f->pc))) break;
        r = fn(machine, process, thread, frame, ctx, read, fta, gmb, trans);
        ++skipped;
    }
    return r;
}

BOOL WINAPI sym_from_addr(HANDLE process, DWORD64 addr, PDWORD64 disp, PVOID symbol) {
    if (config::stealth() && is_self_proc(process) && is_hidden_addr(static_cast<uintptr_t>(addr))) {
        SetLastError(ERROR_MOD_NOT_FOUND);
        return FALSE;
    }
    auto fn = reinterpret_cast<SymFromAddrFn>(g_sym_addr.load(std::memory_order_acquire));
    return fn ? fn(process, addr, disp, symbol) : FALSE;
}

PVOID WINAPI sym_func_tbl(HANDLE process, DWORD64 addr) {
    if (config::stealth() && is_self_proc(process) && is_hidden_addr(static_cast<uintptr_t>(addr))) {
        return nullptr;
    }
    auto fn = reinterpret_cast<SymFuncTblFn>(g_sym_tbl.load(std::memory_order_acquire));
    return fn ? fn(process, addr) : nullptr;
}

DWORD WINAPI tick32() {
    auto fn = reinterpret_cast<Tick32Fn>(g_tick32.load(std::memory_order_acquire));
    DWORD r = fn ? fn() : 0;
    detlog::det(detlog::DetSource::Hyperion, detlog::DetKind::TimingProbe, detlog::DetVerdict::Observed,
                EMU_RETURN_ADDRESS(), r, 0, 0, 0);
    return r;
}

const NtTarget* nt_targets(size_t& count) {
    static const NtTarget kTargets[] = {
        {"NtQuerySystemInformation", &g_ntqsi, reinterpret_cast<void*>(&nt_qsi)},
        {"NtQueryVirtualMemory", &g_ntqvm, reinterpret_cast<void*>(&nt_qvm)},
        {"NtProtectVirtualMemory", &g_ntpvm, reinterpret_cast<void*>(&nt_pvm)},
        {"NtContinue", &g_ntcont, reinterpret_cast<void*>(&nt_continue)},
        {"NtSetInformationFile", &g_ntsif, reinterpret_cast<void*>(&nt_sif)},
        {"NtQueryInformationProcess", &g_ntqip, reinterpret_cast<void*>(&nt_qip)},
        {"NtQueryInformationThread", &g_ntqit, reinterpret_cast<void*>(&nt_qit)},
        {"NtQueryObject", &g_ntqo, reinterpret_cast<void*>(&nt_qo)},
        {"NtGetContextThread", &g_ntgct, reinterpret_cast<void*>(&nt_gct)},
        {"NtSetInformationThread", &g_ntsit, reinterpret_cast<void*>(&nt_sit)},
        {"NtOpenSection", &g_ntopensec, reinterpret_cast<void*>(&nt_open_sec)},
        {"NtOpenThread", &g_nt_openthread, reinterpret_cast<void*>(&nt_open_thread)},
        {"NtOpenProcess", &g_nt_openprocess, reinterpret_cast<void*>(&nt_open_process)},
        {"NtSuspendThread", &g_nt_suspend, reinterpret_cast<void*>(&nt_suspend)},
        {"NtResumeThread", &g_nt_resume, reinterpret_cast<void*>(&nt_resume)},
        {"NtSetContextThread", &g_nt_setctx, reinterpret_cast<void*>(&nt_set_ctx)},
        {"NtReadVirtualMemory", &g_nt_readvm, reinterpret_cast<void*>(&nt_read_vm)},
        {"NtWriteVirtualMemory", &g_nt_writevm, reinterpret_cast<void*>(&nt_write_vm)},
        {"NtFreeVirtualMemory", &g_nt_freevm, reinterpret_cast<void*>(&nt_free_vm)},
        {"NtDuplicateObject", &g_nt_dupobj, reinterpret_cast<void*>(&nt_dup_obj)},
        {"NtQueryDirectoryFile", &g_nt_querydir, reinterpret_cast<void*>(&nt_query_dir)},
        {"NtQueryDirectoryFileEx", &g_nt_querydir_ex, reinterpret_cast<void*>(&nt_query_dir_ex)},
        {"NtGetNextThread", &g_ntgnt, reinterpret_cast<void*>(&nt_gnt)},
    };
    count = sizeof(kTargets) / sizeof(kTargets[0]);
    return kTargets;
}

bool ntdll_stub_shape(const uint8_t* addr) {
    static constexpr uint8_t kHead[16] = {0x4C, 0x8B, 0xD1, 0xB8, 0, 0, 0, 0,
                                          0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01};
    if (!addr) return false;
    for (size_t i = 0; i < 16; ++i) {
        if (i >= 4 && i <= 7) continue;
        if (addr[i] != kHead[i]) return false;
    }
    return true;
}

} // namespace

size_t populate_nt_ssn_map() {
    std::lock_guard<std::mutex> lock(g_nt_ssn_mu);
    size_t existing = g_nt_ssn_count.load(std::memory_order_acquire);
    if (existing != 0) return existing;
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return 0;
    size_t target_count = 0;
    const NtTarget* targets = nt_targets(target_count);
    size_t count = 0;
    for (size_t ti = 0; ti < target_count && count < NT_SSN_CAP; ++ti) {
        FARPROC p = GetProcAddress(nt, targets[ti].name);
        if (!p) continue;
        const auto* addr = reinterpret_cast<const uint8_t*>(p);
        if (!ntdll_stub_shape(addr)) continue;
        uint32_t ssn = 0;
        std::memcpy(&ssn, addr + 4, sizeof(ssn));
        bool seen = false;
        for (size_t i = 0; i < count; ++i) {
            if (g_nt_ssn[i].ssn == ssn) {
                seen = true;
                break;
            }
        }
        if (seen) continue;
        g_nt_ssn[count].ssn = ssn;
        g_nt_ssn[count].wrap = targets[ti].wrap;
        g_nt_ssn[count].relay = nullptr;
        ++count;
    }
    g_nt_ssn_count.store(count, std::memory_order_release);
    return count;
}

void* nt_wrapper_for_ssn(uint32_t ssn) {
    size_t count = g_nt_ssn_count.load(std::memory_order_acquire);
    for (size_t i = 0; i < count && i < NT_SSN_CAP; ++i) {
        if (g_nt_ssn[i].ssn == ssn) return g_nt_ssn[i].wrap;
    }
    return nullptr;
}

uint32_t raw_stub_ssn(const uint8_t* bytes, size_t len) {
    return raw_stub_ssn_impl(bytes, len);
}

bool dir_entry_layout_for(uint32_t cls, uint32_t& name_len_off, uint32_t& name_off) {
    ULONG len_off = 0;
    ULONG off = 0;
    if (!dir_entry_layout(static_cast<ULONG>(cls), len_off, off)) return false;
    name_len_off = len_off;
    name_off = off;
    return true;
}

void filter_directory_raw(void* buffer, uint32_t& bytes, uint32_t cls) {
    ULONG len = bytes;
    filter_dir_buffer(buffer, len, static_cast<ULONG>(cls));
    bytes = len;
}

void filter_modules(void* info, uint32_t len, uintptr_t hidden) {
    constexpr size_t ENTRY = sizeof(RtlProcessModuleInformation);
    if (!info || len < 8 + ENTRY) return;
    auto* header = static_cast<RtlProcessModules*>(info);
    auto* modules = reinterpret_cast<RtlProcessModuleInformation*>(static_cast<uint8_t*>(info) + 8);
    size_t max_fit = (len - 8) / ENTRY;
    size_t count = std::min<size_t>(header->number_of_modules, max_fit);
    size_t out = 0;
    for (size_t i = 0; i < count; ++i) {
        uintptr_t base = reinterpret_cast<uintptr_t>(modules[i].image_base);
        if ((hidden != 0 && base == hidden) || state::is_hidden_base(base)) continue;
        if (out != i) modules[out] = modules[i];
        ++out;
    }
    header->number_of_modules = static_cast<uint32_t>(out);
}

bool is_self_module_name_a(const char* name) {
    return self_name_a(name);
}

bool is_self_module_name_w(const wchar_t* name) {
    return self_name_w(name);
}

uint64_t smooth_timing_step(uint64_t prev_real, uint64_t cur_real, uint64_t prev_virt, uint64_t max_jump,
                            uint64_t clamp_step) {
    if (cur_real <= prev_real) return prev_virt;
    uint64_t delta = cur_real - prev_real;
    if (max_jump > 0 && delta > max_jump) {
        delta = clamp_step;
    }
    return prev_virt + delta;
}

bool install_nt_inline() {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return false;
    populate_nt_ssn_map();
    size_t target_count = 0;
    const NtTarget* targets = nt_targets(target_count);
    struct Installed {
        uint8_t* addr;
        uint8_t* tramp;
    };
    Installed installed[32]{};
    size_t count = 0;
    for (size_t ti = 0; ti < target_count; ++ti) {
        const NtTarget& t = targets[ti];
        FARPROC p = GetProcAddress(nt, t.name);
        if (!p) continue;
        auto* addr = reinterpret_cast<uint8_t*>(p);
        uint8_t* tramp = nullptr;
        for (size_t i = 0; i < count; ++i) {
            if (installed[i].addr == addr) {
                tramp = installed[i].tramp;
                break;
            }
        }
        if (!tramp) {
            if (count >= 32) continue;
            if (!ntdll_stub_shape(addr)) continue;
            auto* tr = static_cast<uint8_t*>(
                VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE));
            if (!tr) continue;
            std::memcpy(tr, addr, 16);
            // RIP-relative indirect jump: must not clobber RAX, the stub has
            // already loaded the syscall number into EAX.
            uint64_t back = reinterpret_cast<uint64_t>(addr + 16);
            tr[16] = 0xFF;
            tr[17] = 0x25;
            tr[18] = 0x00;
            tr[19] = 0x00;
            tr[20] = 0x00;
            tr[21] = 0x00;
            std::memcpy(tr + 22, &back, 8);
            DWORD old = 0;
            if (!VirtualProtect(addr, 16, PAGE_EXECUTE_READWRITE, &old)) {
                VirtualFree(tr, 0, MEM_RELEASE);
                continue;
            }
            uint8_t jmp[16];
            std::memset(jmp, 0x90, sizeof(jmp));
            jmp[0] = 0xFF;
            jmp[1] = 0x25;
            jmp[2] = 0x00;
            jmp[3] = 0x00;
            jmp[4] = 0x00;
            jmp[5] = 0x00;
            uint64_t w = reinterpret_cast<uint64_t>(t.wrap);
            std::memcpy(jmp + 6, &w, 8);
            std::memcpy(addr, jmp, sizeof(jmp));
            FlushInstructionCache(GetCurrentProcess(), addr, 16);
            DWORD dummy = 0;
            VirtualProtect(addr, 16, old, &dummy);
            tramp = tr;
            installed[count++] = {addr, tramp};
        }
        t.slot->store(tramp, std::memory_order_release);
    }
    return count != 0;
}

size_t install_raw_syscall_guard(uint8_t* base) {
    if (!base) return 0;
    if (g_nt_ssn_count.load(std::memory_order_acquire) == 0) populate_nt_ssn_map();
    size_t ssn_count = g_nt_ssn_count.load(std::memory_order_acquire);
    if (ssn_count == 0) return 0;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew >= 0x1000) return 0;
    const auto* nt = win::nt_headers(base);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;

    uint8_t* relay = alloc_relay_page_near(reinterpret_cast<uintptr_t>(base), 0x1000);
    if (!relay) return 0;
    std::memset(relay, 0x90, 0x1000);
    for (size_t i = 0; i < ssn_count && i < NT_SSN_CAP; ++i) {
        uint8_t* thunk = relay + i * 16;
        uint64_t wrap = reinterpret_cast<uint64_t>(g_nt_ssn[i].wrap);
        thunk[0] = 0x48; // mov rax, imm64
        thunk[1] = 0xB8;
        std::memcpy(thunk + 2, &wrap, sizeof(wrap));
        thunk[10] = 0xFF; // jmp rax
        thunk[11] = 0xE0;
        thunk[12] = 0x90;
        thunk[13] = 0x90;
        thunk[14] = 0x90;
        thunk[15] = 0x90;
        g_nt_ssn[i].relay = thunk;
    }
    DWORD relay_old = 0;
    if (!VirtualProtect(relay, 0x1000, PAGE_EXECUTE_READ, &relay_old)) return 0;
    FlushInstructionCache(GetCurrentProcess(), relay, 0x1000);

    size_t patched = 0;
    const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
    const size_t image_size = nt->OptionalHeader.SizeOfImage;
    for (WORD si = 0; si < nt->FileHeader.NumberOfSections; ++si, ++sec) {
        if ((sec->Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
        size_t span = sec->Misc.VirtualSize ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        if (span < 11 || sec->VirtualAddress >= image_size) continue;
        if (span > image_size - sec->VirtualAddress) span = image_size - sec->VirtualAddress;
        uint8_t* start = base + sec->VirtualAddress;
        for (size_t off = 0; off + 11 <= span; ++off) {
            uint32_t ssn = raw_stub_ssn_impl(start + off, 11);
            if (ssn == RAW_STUB_INVALID) continue;
            uint8_t* relay_slot = nullptr;
            for (size_t i = 0; i < ssn_count && i < NT_SSN_CAP; ++i) {
                if (g_nt_ssn[i].ssn == ssn) {
                    relay_slot = g_nt_ssn[i].relay;
                    break;
                }
            }
            if (!relay_slot) continue;
            uint8_t* stub = start + off;
            intptr_t diff = reinterpret_cast<intptr_t>(relay_slot) - reinterpret_cast<intptr_t>(stub + 5);
            if (diff < INT32_MIN || diff > INT32_MAX) continue;
            uintptr_t page = reinterpret_cast<uintptr_t>(stub) & ~uintptr_t(0xFFF);
            DWORD old = 0;
            if (!VirtualProtect(reinterpret_cast<void*>(page), 0x1000, PAGE_EXECUTE_READWRITE, &old)) continue;
            uint8_t patch[10];
            patch[0] = 0xE9;
            int32_t rel32 = static_cast<int32_t>(diff);
            std::memcpy(patch + 1, &rel32, sizeof(rel32));
            std::memset(patch + 5, 0x90, 5);
            std::memcpy(stub, patch, sizeof(patch));
            DWORD dummy = 0;
            VirtualProtect(reinterpret_cast<void*>(page), 0x1000, old, &dummy);
            FlushInstructionCache(GetCurrentProcess(), stub, sizeof(patch));
            ++patched;
            off += 9;
        }
    }
    return patched;
}

bool nt_install_check(void* gpa_ptr) {
    if (!config::stealth()) return true;
    if (!gpa_ptr) return false;
    HMODULE mod = GetModuleHandleW(L"ntdll.dll");
    if (!mod) return false;
    auto proc_addr = reinterpret_cast<ProcAddrFn>(gpa_ptr);
    FARPROC detour = proc_addr(mod, "NtQueryInformationProcess");
    if (reinterpret_cast<uintptr_t>(detour) != reinterpret_cast<uintptr_t>(&nt_qip)) return false;
    auto query = reinterpret_cast<NtQipFn>(detour);
    ULONG flags = 0;
    NTSTATUS st = query(reinterpret_cast<HANDLE>(-1), PROCESS_DEBUG_FLAGS, &flags, 4, nullptr);
    return st == 0 && flags == 1;
}

bool nt_selftest(uint8_t* base) {
    if (!base || profile::GETPROC_RVA == 0) return false;
    auto* slot = reinterpret_cast<void* const*>(base + profile::GETPROC_RVA);
    return nt_install_check(*slot);
}

bool hook(const char* name, void* real, void** out) {
    if (!name || !out) return false;
    size_t n = 0;
    while (name[n] != '\0') {
        if (++n > 96) return false;
    }
    uintptr_t hwid_wrap = hwid::wrap_import(name, reinterpret_cast<uintptr_t>(real));
    if (hwid_wrap != 0) {
        *out = reinterpret_cast<void*>(hwid_wrap);
        return true;
    }

    struct Entry {
        const char* sym;
        std::atomic<void*>& slot;
        void* wrap;
    };
    Entry table[] = {
        {"VirtualQuery", g_vq, reinterpret_cast<void*>(&vq)},
        {"VirtualQueryEx", g_vqex, reinterpret_cast<void*>(&vq_ex)},
        {"VirtualProtect", g_vp, reinterpret_cast<void*>(&vp)},
        {"IsDebuggerPresent", g_dbg, reinterpret_cast<void*>(&dbg)},
        {"GetProcAddress", g_gpa, reinterpret_cast<void*>(&gpa)},
        {"RegQueryValueExA", g_reg_query_a, reinterpret_cast<void*>(&reg_query_a)},
        {"RegQueryValueExW", g_reg_query_w, reinterpret_cast<void*>(&reg_query_w)},
        {"CreateToolhelp32Snapshot", g_snap, reinterpret_cast<void*>(&snap)},
        {"K32EnumProcessModules", g_enum, reinterpret_cast<void*>(&enum_mods)},
        {"EnumProcessModules", g_enum, reinterpret_cast<void*>(&enum_mods)},
        {"K32EnumProcessModulesEx", g_enum_ex, reinterpret_cast<void*>(&enum_mods_ex)},
        {"EnumProcessModulesEx", g_enum_ex, reinterpret_cast<void*>(&enum_mods_ex)},
        {"Module32FirstW", g_mod32fw, reinterpret_cast<void*>(&mod32_first_w)},
        {"Module32NextW", g_mod32nw, reinterpret_cast<void*>(&mod32_next_w)},
        {"Module32First", g_mod32fa, reinterpret_cast<void*>(&mod32_first_a)},
        {"Module32Next", g_mod32na, reinterpret_cast<void*>(&mod32_next_a)},
        {"Process32FirstW", g_proc32fw, reinterpret_cast<void*>(&proc32_first_w)},
        {"Process32NextW", g_proc32nw, reinterpret_cast<void*>(&proc32_next_w)},
        {"Process32First", g_proc32fa, reinterpret_cast<void*>(&proc32_first_a)},
        {"Process32Next", g_proc32na, reinterpret_cast<void*>(&proc32_next_a)},
        {"GetModuleHandleW", g_mhw, reinterpret_cast<void*>(&mhw)},
        {"GetModuleHandleA", g_mha, reinterpret_cast<void*>(&mha)},
        {"GetModuleHandleExW", g_mhx, reinterpret_cast<void*>(&mhx)},
        {"GetModuleHandleExA", g_mhxa, reinterpret_cast<void*>(&mhxa)},
        {"OpenProcess", g_open, reinterpret_cast<void*>(&open_proc)},
        {"RtlLookupFunctionEntry", g_lookup, reinterpret_cast<void*>(&lookup)},
        {"RtlPcToFileHeader", g_pctofh, reinterpret_cast<void*>(&pc_to_file_header)},
        {"CreateEventA", g_create_ev_a, reinterpret_cast<void*>(&create_event_a)},
        {"CreateEventW", g_create_ev_w, reinterpret_cast<void*>(&create_event_w)},
        {"CreateMutexA", g_create_mtx_a, reinterpret_cast<void*>(&create_mutex_a)},
        {"CreateMutexW", g_create_mtx_w, reinterpret_cast<void*>(&create_mutex_w)},
        {"CreateEventExA", g_create_ev_exa, reinterpret_cast<void*>(&create_event_exa)},
        {"CreateEventExW", g_create_ev_exw, reinterpret_cast<void*>(&create_event_exw)},
        {"CreateMutexExA", g_create_mtx_exa, reinterpret_cast<void*>(&create_mutex_exa)},
        {"CreateMutexExW", g_create_mtx_exw, reinterpret_cast<void*>(&create_mutex_exw)},
        {"CreateFileMappingA", g_create_map_a, reinterpret_cast<void*>(&create_map_a)},
        {"CreateFileMappingW", g_create_map_w, reinterpret_cast<void*>(&create_map_w)},
        {"OpenEventA", g_open_ev_a, reinterpret_cast<void*>(&open_ev_a)},
        {"OpenEventW", g_open_ev_w, reinterpret_cast<void*>(&open_ev_w)},
        {"OpenMutexA", g_open_mtx_a, reinterpret_cast<void*>(&open_mtx_a)},
        {"OpenMutexW", g_open_mtx_w, reinterpret_cast<void*>(&open_mtx_w)},
        {"OpenFileMappingA", g_open_map_a, reinterpret_cast<void*>(&open_map_a)},
        {"OpenFileMappingW", g_open_map_w, reinterpret_cast<void*>(&open_map_w)},
        {"FindWindowW", g_find_win_w, reinterpret_cast<void*>(&find_win_w)},
        {"FindWindowExW", g_find_win_exw, reinterpret_cast<void*>(&find_win_exw)},
        {"FindWindowA", g_find_win_a, reinterpret_cast<void*>(&find_win_a)},
        {"FindWindowExA", g_find_win_exa, reinterpret_cast<void*>(&find_win_exa)},
        {"GetWindowTextW", g_get_wintxt_w, reinterpret_cast<void*>(&get_wintxt_w)},
        {"GetWindowTextA", g_get_wintxt_a, reinterpret_cast<void*>(&get_wintxt_a)},
        {"GetWindowTextLengthW", g_get_wintxtlen_w, reinterpret_cast<void*>(&get_wintxtlen_w)},
        {"GetWindowTextLengthA", g_get_wintxtlen_a, reinterpret_cast<void*>(&get_wintxtlen_a)},
        {"InternalGetWindowText", g_internal_get_wintxt, reinterpret_cast<void*>(&internal_get_wintxt)},
        {"GetClassNameW", g_get_clsname_w, reinterpret_cast<void*>(&get_clsname_w)},
        {"GetClassNameA", g_get_clsname_a, reinterpret_cast<void*>(&get_clsname_a)},
        {"RealGetWindowClassW", g_real_get_cls_w, reinterpret_cast<void*>(&real_get_cls_w)},
        {"RealGetWindowClassA", g_real_get_cls_a, reinterpret_cast<void*>(&real_get_cls_a)},
        {"EnumWindows", g_enum_wins, reinterpret_cast<void*>(&enum_windows)},
        {"EnumChildWindows", g_enum_child, reinterpret_cast<void*>(&enum_child_windows)},
        {"EnumThreadWindows", g_enum_thread_wins, reinterpret_cast<void*>(&enum_thread_windows)},
        {"EnumDesktopWindows", g_enum_desk_wins, reinterpret_cast<void*>(&enum_desktop_windows)},
        {"GetWindow", g_get_window, reinterpret_cast<void*>(&get_window)},
        {"GetTopWindow", g_get_top_win, reinterpret_cast<void*>(&get_top_window)},
        {"GetForegroundWindow", g_get_foreground, reinterpret_cast<void*>(&get_foreground_window)},
        {"GetShellWindow", g_get_shell_win, reinterpret_cast<void*>(&get_shell_window)},
        {"FindFirstFileW", g_find_first_w, reinterpret_cast<void*>(&find_first_w)},
        {"FindFirstFileA", g_find_first_a, reinterpret_cast<void*>(&find_first_a)},
        {"FindFirstFileExW", g_find_first_ex_w, reinterpret_cast<void*>(&find_first_ex_w)},
        {"FindFirstFileExA", g_find_first_ex_a, reinterpret_cast<void*>(&find_first_ex_a)},
        {"FindNextFileW", g_find_next_w, reinterpret_cast<void*>(&find_next_w)},
        {"FindNextFileA", g_find_next_a, reinterpret_cast<void*>(&find_next_a)},
        {"GetFileAttributesW", g_file_attr_w, reinterpret_cast<void*>(&file_attr_w)},
        {"GetFileAttributesA", g_file_attr_a, reinterpret_cast<void*>(&file_attr_a)},
        {"GetFileAttributesExW", g_file_attr_ex_w, reinterpret_cast<void*>(&file_attr_ex_w)},
        {"GetFileAttributesExA", g_file_attr_ex_a, reinterpret_cast<void*>(&file_attr_ex_a)},
        {"CreateFileW", g_create_file_w, reinterpret_cast<void*>(&create_file_w)},
        {"CreateFileA", g_create_file_a, reinterpret_cast<void*>(&create_file_a)},
        {"CreateFile2", g_create_file2, reinterpret_cast<void*>(&create_file2)},
        {"NtQueryDirectoryFile", g_nt_querydir, reinterpret_cast<void*>(&nt_query_dir)},
        {"ZwQueryDirectoryFile", g_nt_querydir, reinterpret_cast<void*>(&nt_query_dir)},
        {"NtQueryDirectoryFileEx", g_nt_querydir_ex, reinterpret_cast<void*>(&nt_query_dir_ex)},
        {"ZwQueryDirectoryFileEx", g_nt_querydir_ex, reinterpret_cast<void*>(&nt_query_dir_ex)},
        {"RtlCaptureStackBackTrace", g_capbt, reinterpret_cast<void*>(&cap_bt)},
        {"GetTickCount64", g_tick, reinterpret_cast<void*>(&tick)},
        {"QueryPerformanceCounter", g_qpc, reinterpret_cast<void*>(&qpc)},
        {"QueryUnbiasedInterruptTime", g_unbiased, reinterpret_cast<void*>(&unbiased_time)},
        {"GetSystemTimePreciseAsFileTime", g_precise_ft, reinterpret_cast<void*>(&precise_ft)},
        {"GetSystemTimeAsFileTime", g_sys_ft, reinterpret_cast<void*>(&sys_ft)},
        {"GetSystemTime", g_sys_time, reinterpret_cast<void*>(&sys_time)},
        {"GetLocalTime", g_local_time, reinterpret_cast<void*>(&local_time)},
        {"GetThreadTimes", g_thread_times, reinterpret_cast<void*>(&get_thread_times)},
        {"GetThreadContext", g_get_tctx, reinterpret_cast<void*>(&get_thread_ctx)},
        {"WSASendTo", g_wsasendto, reinterpret_cast<void*>(&wsa_send_to)},
        {"sendto", g_sendto, reinterpret_cast<void*>(&send_to)},
        {"#20", g_sendto, reinterpret_cast<void*>(&send_to)},
        {"NtQuerySystemInformation", g_ntqsi, reinterpret_cast<void*>(&nt_qsi)},
        {"NtQueryVirtualMemory", g_ntqvm, reinterpret_cast<void*>(&nt_qvm)},
        {"NtProtectVirtualMemory", g_ntpvm, reinterpret_cast<void*>(&nt_pvm)},
        {"NtContinue", g_ntcont, reinterpret_cast<void*>(&nt_continue)},
        {"NtSetInformationFile", g_ntsif, reinterpret_cast<void*>(&nt_sif)},
        {"GetProcessMitigationPolicy", g_get_mitigation, reinterpret_cast<void*>(&get_mitigation_policy)},
        {"CheckRemoteDebuggerPresent", g_crdp, reinterpret_cast<void*>(&crdp)},
        {"NtQueryInformationProcess", g_ntqip, reinterpret_cast<void*>(&nt_qip)},
        {"NtQueryInformationThread", g_ntqit, reinterpret_cast<void*>(&nt_qit)},
        {"NtQueryObject", g_ntqo, reinterpret_cast<void*>(&nt_qo)},
        {"NtGetContextThread", g_ntgct, reinterpret_cast<void*>(&nt_gct)},
        {"NtSetInformationThread", g_ntsit, reinterpret_cast<void*>(&nt_sit)},
        {"NtOpenSection", g_ntopensec, reinterpret_cast<void*>(&nt_open_sec)},
        {"NtOpenThread", g_nt_openthread, reinterpret_cast<void*>(&nt_open_thread)},
        {"ZwOpenThread", g_nt_openthread, reinterpret_cast<void*>(&nt_open_thread)},
        {"NtOpenProcess", g_nt_openprocess, reinterpret_cast<void*>(&nt_open_process)},
        {"ZwOpenProcess", g_nt_openprocess, reinterpret_cast<void*>(&nt_open_process)},
        {"NtSuspendThread", g_nt_suspend, reinterpret_cast<void*>(&nt_suspend)},
        {"ZwSuspendThread", g_nt_suspend, reinterpret_cast<void*>(&nt_suspend)},
        {"NtResumeThread", g_nt_resume, reinterpret_cast<void*>(&nt_resume)},
        {"ZwResumeThread", g_nt_resume, reinterpret_cast<void*>(&nt_resume)},
        {"NtSetContextThread", g_nt_setctx, reinterpret_cast<void*>(&nt_set_ctx)},
        {"ZwSetContextThread", g_nt_setctx, reinterpret_cast<void*>(&nt_set_ctx)},
        {"NtReadVirtualMemory", g_nt_readvm, reinterpret_cast<void*>(&nt_read_vm)},
        {"ZwReadVirtualMemory", g_nt_readvm, reinterpret_cast<void*>(&nt_read_vm)},
        {"NtWriteVirtualMemory", g_nt_writevm, reinterpret_cast<void*>(&nt_write_vm)},
        {"ZwWriteVirtualMemory", g_nt_writevm, reinterpret_cast<void*>(&nt_write_vm)},
        {"NtFreeVirtualMemory", g_nt_freevm, reinterpret_cast<void*>(&nt_free_vm)},
        {"ZwFreeVirtualMemory", g_nt_freevm, reinterpret_cast<void*>(&nt_free_vm)},
        {"NtDuplicateObject", g_nt_dupobj, reinterpret_cast<void*>(&nt_dup_obj)},
        {"ZwDuplicateObject", g_nt_dupobj, reinterpret_cast<void*>(&nt_dup_obj)},
        {"ZwQuerySystemInformation", g_ntqsi, reinterpret_cast<void*>(&nt_qsi)},
        {"ZwQueryVirtualMemory", g_ntqvm, reinterpret_cast<void*>(&nt_qvm)},
        {"ZwProtectVirtualMemory", g_ntpvm, reinterpret_cast<void*>(&nt_pvm)},
        {"ZwContinue", g_ntcont, reinterpret_cast<void*>(&nt_continue)},
        {"ZwSetInformationFile", g_ntsif, reinterpret_cast<void*>(&nt_sif)},
        {"ZwQueryInformationProcess", g_ntqip, reinterpret_cast<void*>(&nt_qip)},
        {"ZwQueryInformationThread", g_ntqit, reinterpret_cast<void*>(&nt_qit)},
        {"ZwGetContextThread", g_ntgct, reinterpret_cast<void*>(&nt_gct)},
        {"ZwSetInformationThread", g_ntsit, reinterpret_cast<void*>(&nt_sit)},
        {"ZwOpenSection", g_ntopensec, reinterpret_cast<void*>(&nt_open_sec)},
        {"NtGetNextThread", g_ntgnt, reinterpret_cast<void*>(&nt_gnt)},
        {"ZwGetNextThread", g_ntgnt, reinterpret_cast<void*>(&nt_gnt)},
        {"LdrGetDllHandle", g_ldrgetdll, reinterpret_cast<void*>(&ldr_get_dll)},
        {"LdrGetProcedureAddress", g_ldrgpa, reinterpret_cast<void*>(&ldr_gpa)},
        {"GetModuleFileNameW", g_mfw, reinterpret_cast<void*>(&mod_file_w)},
        {"GetModuleFileNameA", g_mfa, reinterpret_cast<void*>(&mod_file_a)},
        {"K32GetMappedFileNameW", g_mapfw, reinterpret_cast<void*>(&mapped_file_w)},
        {"GetMappedFileNameW", g_mapfw, reinterpret_cast<void*>(&mapped_file_w)},
        {"K32GetModuleInformation", g_modinfo, reinterpret_cast<void*>(&mod_info)},
        {"GetModuleInformation", g_modinfo, reinterpret_cast<void*>(&mod_info)},
        {"K32GetModuleBaseNameA", g_modbasea, reinterpret_cast<void*>(&mod_base_a)},
        {"GetModuleBaseNameA", g_modbasea, reinterpret_cast<void*>(&mod_base_a)},
        {"K32GetModuleBaseNameW", g_modbasew, reinterpret_cast<void*>(&mod_base_w)},
        {"GetModuleBaseNameW", g_modbasew, reinterpret_cast<void*>(&mod_base_w)},
        {"K32GetModuleFileNameExW", g_modexw, reinterpret_cast<void*>(&mod_file_ex_w)},
        {"GetModuleFileNameExW", g_modexw, reinterpret_cast<void*>(&mod_file_ex_w)},
        {"K32GetModuleFileNameExA", g_modexa, reinterpret_cast<void*>(&mod_file_ex_a)},
        {"GetModuleFileNameExA", g_modexa, reinterpret_cast<void*>(&mod_file_ex_a)},
        {"OpenThread", g_openthread, reinterpret_cast<void*>(&open_thread)},
        {"GetThreadDescription", g_thread_desc, reinterpret_cast<void*>(&get_thread_desc)},
        {"LoadLibraryA", g_load_lib_a, reinterpret_cast<void*>(&load_lib_a)},
        {"LoadLibraryW", g_load_lib_w, reinterpret_cast<void*>(&load_lib_w)},
        {"LoadLibraryExA", g_load_lib_ex_a, reinterpret_cast<void*>(&load_lib_ex_a)},
        {"LoadLibraryExW", g_load_lib_ex_w, reinterpret_cast<void*>(&load_lib_ex_w)},
        {"LdrLoadDll", g_ldr_load_dll, reinterpret_cast<void*>(&ldr_load_dll)},
        {"Thread32First", g_thr32f, reinterpret_cast<void*>(&thr32_first)},
        {"Thread32Next", g_thr32n, reinterpret_cast<void*>(&thr32_next)},
        {"GetTickCount", g_tick32, reinterpret_cast<void*>(&tick32)},
        {"SymGetModuleBase64", g_sym_base, reinterpret_cast<void*>(&sym_mod_base)},
        {"SymGetModuleBase", g_sym_base32, reinterpret_cast<void*>(&sym_mod_base32)},
        {"SymGetLineFromAddr", g_sym_line, reinterpret_cast<void*>(&sym_line)},
        {"SymGetLineFromAddr64", g_sym_line, reinterpret_cast<void*>(&sym_line)},
        {"SymGetSymFromAddr", g_sym_sym, reinterpret_cast<void*>(&sym_sym)},
        {"SymGetSymFromAddr64", g_sym_sym, reinterpret_cast<void*>(&sym_sym)},
        {"SymFromAddr", g_sym_addr, reinterpret_cast<void*>(&sym_from_addr)},
        {"SymFunctionTableAccess64", g_sym_tbl, reinterpret_cast<void*>(&sym_func_tbl)},
        {"StackWalk64", g_stack_walk, reinterpret_cast<void*>(&stack_walk64)},
    };
    for (auto& e : table) {
        if (std::strcmp(name, e.sym) == 0) {
            store_once(e.slot, real);
            *out = e.wrap;
            return true;
        }
    }
    return false;
}

uintptr_t wrapper_for(const char* symbol) {
    if (!symbol) return 0;
    struct Entry {
        const char* sym;
        void* wrap;
    };
    static const Entry table[] = {
        {"VirtualQuery", reinterpret_cast<void*>(&vq)},
        {"VirtualQueryEx", reinterpret_cast<void*>(&vq_ex)},
        {"VirtualProtect", reinterpret_cast<void*>(&vp)},
        {"IsDebuggerPresent", reinterpret_cast<void*>(&dbg)},
        {"GetProcAddress", reinterpret_cast<void*>(&gpa)},
        {"RegQueryValueExA", reinterpret_cast<void*>(&reg_query_a)},
        {"RegQueryValueExW", reinterpret_cast<void*>(&reg_query_w)},
        {"CreateToolhelp32Snapshot", reinterpret_cast<void*>(&snap)},
        {"K32EnumProcessModules", reinterpret_cast<void*>(&enum_mods)},
        {"EnumProcessModules", reinterpret_cast<void*>(&enum_mods)},
        {"K32EnumProcessModulesEx", reinterpret_cast<void*>(&enum_mods_ex)},
        {"EnumProcessModulesEx", reinterpret_cast<void*>(&enum_mods_ex)},
        {"Module32FirstW", reinterpret_cast<void*>(&mod32_first_w)},
        {"Module32NextW", reinterpret_cast<void*>(&mod32_next_w)},
        {"Module32First", reinterpret_cast<void*>(&mod32_first_a)},
        {"Module32Next", reinterpret_cast<void*>(&mod32_next_a)},
        {"Process32FirstW", reinterpret_cast<void*>(&proc32_first_w)},
        {"Process32NextW", reinterpret_cast<void*>(&proc32_next_w)},
        {"Process32First", reinterpret_cast<void*>(&proc32_first_a)},
        {"Process32Next", reinterpret_cast<void*>(&proc32_next_a)},
        {"GetModuleHandleW", reinterpret_cast<void*>(&mhw)},
        {"GetModuleHandleA", reinterpret_cast<void*>(&mha)},
        {"GetModuleHandleExW", reinterpret_cast<void*>(&mhx)},
        {"GetModuleHandleExA", reinterpret_cast<void*>(&mhxa)},
        {"OpenProcess", reinterpret_cast<void*>(&open_proc)},
        {"RtlLookupFunctionEntry", reinterpret_cast<void*>(&lookup)},
        {"RtlPcToFileHeader", reinterpret_cast<void*>(&pc_to_file_header)},
        {"CreateEventA", reinterpret_cast<void*>(&create_event_a)},
        {"CreateEventW", reinterpret_cast<void*>(&create_event_w)},
        {"CreateMutexA", reinterpret_cast<void*>(&create_mutex_a)},
        {"CreateMutexW", reinterpret_cast<void*>(&create_mutex_w)},
        {"CreateEventExA", reinterpret_cast<void*>(&create_event_exa)},
        {"CreateEventExW", reinterpret_cast<void*>(&create_event_exw)},
        {"CreateMutexExA", reinterpret_cast<void*>(&create_mutex_exa)},
        {"CreateMutexExW", reinterpret_cast<void*>(&create_mutex_exw)},
        {"CreateFileMappingA", reinterpret_cast<void*>(&create_map_a)},
        {"CreateFileMappingW", reinterpret_cast<void*>(&create_map_w)},
        {"OpenEventA", reinterpret_cast<void*>(&open_ev_a)},
        {"OpenEventW", reinterpret_cast<void*>(&open_ev_w)},
        {"OpenMutexA", reinterpret_cast<void*>(&open_mtx_a)},
        {"OpenMutexW", reinterpret_cast<void*>(&open_mtx_w)},
        {"OpenFileMappingA", reinterpret_cast<void*>(&open_map_a)},
        {"OpenFileMappingW", reinterpret_cast<void*>(&open_map_w)},
        {"FindWindowW", reinterpret_cast<void*>(&find_win_w)},
        {"FindWindowExW", reinterpret_cast<void*>(&find_win_exw)},
        {"FindWindowA", reinterpret_cast<void*>(&find_win_a)},
        {"FindWindowExA", reinterpret_cast<void*>(&find_win_exa)},
        {"GetWindowTextW", reinterpret_cast<void*>(&get_wintxt_w)},
        {"GetWindowTextA", reinterpret_cast<void*>(&get_wintxt_a)},
        {"GetWindowTextLengthW", reinterpret_cast<void*>(&get_wintxtlen_w)},
        {"GetWindowTextLengthA", reinterpret_cast<void*>(&get_wintxtlen_a)},
        {"InternalGetWindowText", reinterpret_cast<void*>(&internal_get_wintxt)},
        {"GetClassNameW", reinterpret_cast<void*>(&get_clsname_w)},
        {"GetClassNameA", reinterpret_cast<void*>(&get_clsname_a)},
        {"RealGetWindowClassW", reinterpret_cast<void*>(&real_get_cls_w)},
        {"RealGetWindowClassA", reinterpret_cast<void*>(&real_get_cls_a)},
        {"EnumWindows", reinterpret_cast<void*>(&enum_windows)},
        {"EnumChildWindows", reinterpret_cast<void*>(&enum_child_windows)},
        {"EnumThreadWindows", reinterpret_cast<void*>(&enum_thread_windows)},
        {"EnumDesktopWindows", reinterpret_cast<void*>(&enum_desktop_windows)},
        {"GetWindow", reinterpret_cast<void*>(&get_window)},
        {"GetTopWindow", reinterpret_cast<void*>(&get_top_window)},
        {"GetForegroundWindow", reinterpret_cast<void*>(&get_foreground_window)},
        {"GetShellWindow", reinterpret_cast<void*>(&get_shell_window)},
        {"FindFirstFileW", reinterpret_cast<void*>(&find_first_w)},
        {"FindFirstFileA", reinterpret_cast<void*>(&find_first_a)},
        {"FindFirstFileExW", reinterpret_cast<void*>(&find_first_ex_w)},
        {"FindFirstFileExA", reinterpret_cast<void*>(&find_first_ex_a)},
        {"FindNextFileW", reinterpret_cast<void*>(&find_next_w)},
        {"FindNextFileA", reinterpret_cast<void*>(&find_next_a)},
        {"GetFileAttributesW", reinterpret_cast<void*>(&file_attr_w)},
        {"GetFileAttributesA", reinterpret_cast<void*>(&file_attr_a)},
        {"GetFileAttributesExW", reinterpret_cast<void*>(&file_attr_ex_w)},
        {"GetFileAttributesExA", reinterpret_cast<void*>(&file_attr_ex_a)},
        {"CreateFileW", reinterpret_cast<void*>(&create_file_w)},
        {"CreateFileA", reinterpret_cast<void*>(&create_file_a)},
        {"CreateFile2", reinterpret_cast<void*>(&create_file2)},
        {"NtQueryDirectoryFile", reinterpret_cast<void*>(&nt_query_dir)},
        {"ZwQueryDirectoryFile", reinterpret_cast<void*>(&nt_query_dir)},
        {"NtQueryDirectoryFileEx", reinterpret_cast<void*>(&nt_query_dir_ex)},
        {"ZwQueryDirectoryFileEx", reinterpret_cast<void*>(&nt_query_dir_ex)},
        {"RtlCaptureStackBackTrace", reinterpret_cast<void*>(&cap_bt)},
        {"GetTickCount64", reinterpret_cast<void*>(&tick)},
        {"QueryPerformanceCounter", reinterpret_cast<void*>(&qpc)},
        {"QueryUnbiasedInterruptTime", reinterpret_cast<void*>(&unbiased_time)},
        {"GetSystemTimePreciseAsFileTime", reinterpret_cast<void*>(&precise_ft)},
        {"GetSystemTimeAsFileTime", reinterpret_cast<void*>(&sys_ft)},
        {"GetSystemTime", reinterpret_cast<void*>(&sys_time)},
        {"GetLocalTime", reinterpret_cast<void*>(&local_time)},
        {"GetThreadTimes", reinterpret_cast<void*>(&get_thread_times)},
        {"GetThreadContext", reinterpret_cast<void*>(&get_thread_ctx)},
        {"WSASendTo", reinterpret_cast<void*>(&wsa_send_to)},
        {"sendto", reinterpret_cast<void*>(&send_to)},
        {"#20", reinterpret_cast<void*>(&send_to)},
        {"NtQuerySystemInformation", reinterpret_cast<void*>(&nt_qsi)},
        {"NtQueryVirtualMemory", reinterpret_cast<void*>(&nt_qvm)},
        {"NtProtectVirtualMemory", reinterpret_cast<void*>(&nt_pvm)},
        {"NtContinue", reinterpret_cast<void*>(&nt_continue)},
        {"NtSetInformationFile", reinterpret_cast<void*>(&nt_sif)},
        {"GetProcessMitigationPolicy", reinterpret_cast<void*>(&get_mitigation_policy)},
        {"CheckRemoteDebuggerPresent", reinterpret_cast<void*>(&crdp)},
        {"NtQueryInformationProcess", reinterpret_cast<void*>(&nt_qip)},
        {"NtQueryInformationThread", reinterpret_cast<void*>(&nt_qit)},
        {"NtQueryObject", reinterpret_cast<void*>(&nt_qo)},
        {"NtGetContextThread", reinterpret_cast<void*>(&nt_gct)},
        {"NtSetInformationThread", reinterpret_cast<void*>(&nt_sit)},
        {"NtOpenSection", reinterpret_cast<void*>(&nt_open_sec)},
        {"NtOpenThread", reinterpret_cast<void*>(&nt_open_thread)},
        {"ZwOpenThread", reinterpret_cast<void*>(&nt_open_thread)},
        {"NtOpenProcess", reinterpret_cast<void*>(&nt_open_process)},
        {"ZwOpenProcess", reinterpret_cast<void*>(&nt_open_process)},
        {"NtSuspendThread", reinterpret_cast<void*>(&nt_suspend)},
        {"ZwSuspendThread", reinterpret_cast<void*>(&nt_suspend)},
        {"NtResumeThread", reinterpret_cast<void*>(&nt_resume)},
        {"ZwResumeThread", reinterpret_cast<void*>(&nt_resume)},
        {"NtSetContextThread", reinterpret_cast<void*>(&nt_set_ctx)},
        {"ZwSetContextThread", reinterpret_cast<void*>(&nt_set_ctx)},
        {"NtReadVirtualMemory", reinterpret_cast<void*>(&nt_read_vm)},
        {"ZwReadVirtualMemory", reinterpret_cast<void*>(&nt_read_vm)},
        {"NtWriteVirtualMemory", reinterpret_cast<void*>(&nt_write_vm)},
        {"ZwWriteVirtualMemory", reinterpret_cast<void*>(&nt_write_vm)},
        {"NtFreeVirtualMemory", reinterpret_cast<void*>(&nt_free_vm)},
        {"ZwFreeVirtualMemory", reinterpret_cast<void*>(&nt_free_vm)},
        {"NtDuplicateObject", reinterpret_cast<void*>(&nt_dup_obj)},
        {"ZwDuplicateObject", reinterpret_cast<void*>(&nt_dup_obj)},
        {"ZwQuerySystemInformation", reinterpret_cast<void*>(&nt_qsi)},
        {"ZwQueryVirtualMemory", reinterpret_cast<void*>(&nt_qvm)},
        {"ZwProtectVirtualMemory", reinterpret_cast<void*>(&nt_pvm)},
        {"ZwContinue", reinterpret_cast<void*>(&nt_continue)},
        {"ZwSetInformationFile", reinterpret_cast<void*>(&nt_sif)},
        {"ZwQueryInformationProcess", reinterpret_cast<void*>(&nt_qip)},
        {"ZwQueryInformationThread", reinterpret_cast<void*>(&nt_qit)},
        {"ZwGetContextThread", reinterpret_cast<void*>(&nt_gct)},
        {"ZwSetInformationThread", reinterpret_cast<void*>(&nt_sit)},
        {"ZwOpenSection", reinterpret_cast<void*>(&nt_open_sec)},
        {"NtGetNextThread", reinterpret_cast<void*>(&nt_gnt)},
        {"ZwGetNextThread", reinterpret_cast<void*>(&nt_gnt)},
        {"LdrGetDllHandle", reinterpret_cast<void*>(&ldr_get_dll)},
        {"LdrGetProcedureAddress", reinterpret_cast<void*>(&ldr_gpa)},
        {"GetModuleFileNameW", reinterpret_cast<void*>(&mod_file_w)},
        {"GetModuleFileNameA", reinterpret_cast<void*>(&mod_file_a)},
        {"K32GetMappedFileNameW", reinterpret_cast<void*>(&mapped_file_w)},
        {"GetMappedFileNameW", reinterpret_cast<void*>(&mapped_file_w)},
        {"K32GetModuleInformation", reinterpret_cast<void*>(&mod_info)},
        {"GetModuleInformation", reinterpret_cast<void*>(&mod_info)},
        {"K32GetModuleBaseNameA", reinterpret_cast<void*>(&mod_base_a)},
        {"GetModuleBaseNameA", reinterpret_cast<void*>(&mod_base_a)},
        {"K32GetModuleBaseNameW", reinterpret_cast<void*>(&mod_base_w)},
        {"GetModuleBaseNameW", reinterpret_cast<void*>(&mod_base_w)},
        {"K32GetModuleFileNameExW", reinterpret_cast<void*>(&mod_file_ex_w)},
        {"GetModuleFileNameExW", reinterpret_cast<void*>(&mod_file_ex_w)},
        {"K32GetModuleFileNameExA", reinterpret_cast<void*>(&mod_file_ex_a)},
        {"GetModuleFileNameExA", reinterpret_cast<void*>(&mod_file_ex_a)},
        {"OpenThread", reinterpret_cast<void*>(&open_thread)},
        {"GetThreadDescription", reinterpret_cast<void*>(&get_thread_desc)},
        {"LoadLibraryA", reinterpret_cast<void*>(&load_lib_a)},
        {"LoadLibraryW", reinterpret_cast<void*>(&load_lib_w)},
        {"LoadLibraryExA", reinterpret_cast<void*>(&load_lib_ex_a)},
        {"LoadLibraryExW", reinterpret_cast<void*>(&load_lib_ex_w)},
        {"LdrLoadDll", reinterpret_cast<void*>(&ldr_load_dll)},
        {"Thread32First", reinterpret_cast<void*>(&thr32_first)},
        {"Thread32Next", reinterpret_cast<void*>(&thr32_next)},
        {"GetTickCount", reinterpret_cast<void*>(&tick32)},
        {"SymGetModuleBase64", reinterpret_cast<void*>(&sym_mod_base)},
        {"SymGetModuleBase", reinterpret_cast<void*>(&sym_mod_base32)},
        {"SymGetLineFromAddr", reinterpret_cast<void*>(&sym_line)},
        {"SymGetLineFromAddr64", reinterpret_cast<void*>(&sym_line)},
        {"SymGetSymFromAddr", reinterpret_cast<void*>(&sym_sym)},
        {"SymGetSymFromAddr64", reinterpret_cast<void*>(&sym_sym)},
        {"SymFromAddr", reinterpret_cast<void*>(&sym_from_addr)},
        {"SymFunctionTableAccess64", reinterpret_cast<void*>(&sym_func_tbl)},
        {"StackWalk64", reinterpret_cast<void*>(&stack_walk64)},
    };
    for (const auto& e : table) {
        if (std::strcmp(symbol, e.sym) == 0) {
            return reinterpret_cast<uintptr_t>(e.wrap);
        }
    }
    return 0;
}

namespace {

// Hardware-breakpoint arming mirroring stock Hyperion: DR0 points at a
// read-only data word inside the client image and DR7 enables an 8-byte
// write watchpoint on it. The watched page is never written, so the
// watchpoint never traps, but every thread carries the DR footprint a
// stock client has. Threads that already carry a DR0 keep theirs.
uint64_t g_dr_target = 0;

const uint64_t dr_watch_fallback[8] = {0xC382300000000001ULL, 0xC382300000000002ULL, 0xC382300000000003ULL,
                                       0xC382300000000004ULL, 0xC382300000000005ULL, 0xC382300000000006ULL,
                                       0xC382300000000007ULL, 0xC382300000000008ULL};

uint64_t dr_watch_target() {
    if (g_dr_target) return g_dr_target;
    const auto* base = reinterpret_cast<const uint8_t*>(GetModuleHandleW(nullptr));
    if (base) {
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && dos->e_lfanew < 0x1000) {
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
            if (nt->Signature == IMAGE_NT_SIGNATURE) {
                const IMAGE_SECTION_HEADER* sec = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i, ++sec) {
                    if (std::memcmp(sec->Name, ".rdata", 6) == 0) {
                        g_dr_target = reinterpret_cast<uint64_t>(base + sec->VirtualAddress + 0x40);
                        return g_dr_target;
                    }
                }
            }
        }
    }
    g_dr_target = reinterpret_cast<uint64_t>(&dr_watch_fallback[0]);
    return g_dr_target;
}

std::atomic<DWORD> g_dr_arming_tids[2]{};
std::atomic<HANDLE> g_dr_stop{nullptr};
std::atomic<HANDLE> g_dr_threads[2]{};

void arm_thread_dr(DWORD tid, uint64_t target) {
    if (!tid || !target) return;
    HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
    if (!h) return;
    if (SuspendThread(h) != static_cast<DWORD>(-1)) {
        CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
        if (GetThreadContext(h, &ctx)) {
            if (ctx.Dr0 == 0) {
                ctx.Dr0 = target;
                ctx.Dr7 = (ctx.Dr7 & ~0xD0001ULL) | 0xD0001ULL; // L0, write, 8 bytes
                if (!SetThreadContext(h, &ctx)) {
                    // Next pass retries; the thread resumes with its old DR state.
                }
            }
        }
        ResumeThread(h);
    }
    CloseHandle(h);
}

DWORD WINAPI dr_arming_loop(LPVOID param) {
    const size_t slot = (reinterpret_cast<uintptr_t>(param) & 1u);
    const DWORD self = GetCurrentThreadId();
    g_dr_arming_tids[slot].store(self, std::memory_order_release);
    const DWORD pid = GetCurrentProcessId();
    const HANDLE stop = g_dr_stop.load(std::memory_order_acquire);
    for (;;) {
        if (stop && WaitForSingleObject(stop, 0) == WAIT_OBJECT_0) break;
        const DWORD peer = g_dr_arming_tids[slot ^ 1u].load(std::memory_order_acquire);
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            if (Thread32First(snap, &te)) {
                do {
                    if (te.th32OwnerProcessID == pid && te.th32ThreadID != self &&
                        (peer == 0 || te.th32ThreadID != peer)) {
                        arm_thread_dr(te.th32ThreadID, g_dr_target);
                    }
                } while (Thread32Next(snap, &te));
            }
            CloseHandle(snap);
        }
        if (stop) {
            if (WaitForSingleObject(stop, 50) == WAIT_OBJECT_0) break;
        } else {
            Sleep(50);
        }
    }
    return 0;
}

} // namespace

void prepare_dr_watch() {
    if (!config::stealth()) return;
    dr_watch_target();
}

void start_dr_arming() {
    if (!config::stealth()) return;
    static std::once_flag once;
    std::call_once(once, [] {
        g_dr_target = dr_watch_target();
        HANDLE stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!stop) return;
        g_dr_stop.store(stop, std::memory_order_release);
        // Two loops: each skips only its own TID, so they arm each other.
        // A single loop would leave itself unarmed (a thread cannot suspend
        // and recontext itself), and a one-shot arm races thread creation.
        for (size_t i = 0; i < 2; ++i) {
            HANDLE t = CreateThread(nullptr, 0, dr_arming_loop, reinterpret_cast<LPVOID>(i), 0, nullptr);
            g_dr_threads[i].store(t, std::memory_order_release);
            if (t) arm_thread_dr(GetThreadId(t), g_dr_target);
        }
    });
}

void stop_dr_arming() {
    HANDLE stop = g_dr_stop.exchange(nullptr, std::memory_order_acq_rel);
    if (stop) SetEvent(stop);
    for (auto& slot : g_dr_threads) {
        HANDLE t = slot.exchange(nullptr, std::memory_order_acq_rel);
        if (t) {
            if (t != GetCurrentThread()) WaitForSingleObject(t, 5000);
            CloseHandle(t);
        }
    }
    if (stop) CloseHandle(stop);
}

} // namespace probes
