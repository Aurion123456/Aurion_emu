// rblx_dumper.cpp
// C++20 / Windows x64 / MSVC (cl /std:c++20 /O2 /W4 /EHsc rblx_dumper.cpp)
// Runtime PE, RTTI vtable, and engine anchor dumper for RobloxPlayerBeta.exe.

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <dbghelp.h>
#pragma comment(lib, "dbghelp.lib")

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "rblx_fault_ipc.h"
#include "driver/rblx_kdrv_ioctl.h"

namespace fs = std::filesystem;

namespace rbx_dump {

struct HandleGuard {
    HANDLE handle = nullptr;
    HandleGuard() = default;
    explicit HandleGuard(HANDLE h) : handle(h) {}
    ~HandleGuard() {
        if (handle && handle != INVALID_HANDLE_VALUE) {
            CloseHandle(handle);
        }
    }
    HandleGuard(const HandleGuard&) = delete;
    HandleGuard& operator=(const HandleGuard&) = delete;
    HandleGuard(HandleGuard&& other) noexcept : handle(other.handle) { other.handle = nullptr; }
    HandleGuard& operator=(HandleGuard&& other) noexcept {
        if (this != &other) {
            if (handle && handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
            handle = other.handle;
            other.handle = nullptr;
        }
        return *this;
    }
    explicit operator bool() const { return handle != nullptr && handle != INVALID_HANDLE_VALUE; }
};

struct ModuleInfo {
    std::string name;
    std::string path;
    std::uintptr_t base = 0;
    std::uint32_t size = 0;
};

struct SectionSlice {
    std::string name;
    std::uint32_t rva = 0;
    std::uint32_t virtual_size = 0;
    std::uint32_t characteristics = 0;
};

struct RttiVtableEntry {
    std::string class_name;
    std::uint32_t type_desc_rva = 0;
    std::uint32_t col_rva = 0;
    std::uint32_t vtable_rva = 0;
    std::vector<std::uint32_t> methods_rva;
};

struct AnchorMatch {
    std::string anchor;
    std::uint32_t string_rva = 0;
    std::vector<std::uint32_t> xref_func_rvas;
};

struct InstanceCandidate {
    std::uintptr_t address = 0;
    std::uintptr_t vtable_va = 0;
    std::string demangled_name;
};

static std::string demangle_rtti_name(const std::string& mangled) {
    // Strip leading '.' from ".?AV..." / ".?AU..." and try UnDecorateSymbolName first.
    if (mangled.size() > 4 && mangled[0] == '.' && mangled[1] == '?') {
        char buf[512]{};
        std::string sym = "??_R0" + mangled.substr(1) + "@8";
        if (UnDecorateSymbolName(sym.c_str(), buf, sizeof(buf), UNDNAME_NO_ARGUMENTS | UNDNAME_NAME_ONLY)) {
            std::string res(buf);
            const std::string prefix = "`RTTI Type Descriptor Name' for ";
            if (res.rfind(prefix, 0) == 0) res.erase(0, prefix.size());
            if (!res.empty() && res != "<unknown>" && res.find("?A") == std::string::npos) return res;
        }
        // Fallback: simple namespace reversal for .?AVClass@Ns@RBX@@ -> RBX::Ns::Class
        std::string_view sv(mangled);
        sv.remove_prefix(4); // drop .?AV or .?AU
        std::vector<std::string_view> parts;
        while (!sv.empty()) {
            auto pos = sv.find('@');
            if (pos == std::string_view::npos) break;
            if (pos > 0) parts.push_back(sv.substr(0, pos));
            sv.remove_prefix(pos + 1);
        }
        if (!parts.empty()) {
            std::string out;
            for (auto it = parts.rbegin(); it != parts.rend(); ++it) {
                if (!out.empty()) out += "::";
                out.append(*it);
            }
            return out;
        }
    }
    return mangled;
}

static std::string last_error_str(DWORD err = GetLastError()) {
    LPSTR buf = nullptr;
    DWORD len = FormatMessageA(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
        reinterpret_cast<LPSTR>(&buf), 0, nullptr);
    std::string msg = (len && buf) ? std::string(buf, len) : "Unknown error";
    if (buf) LocalFree(buf);
    while (!msg.empty() && (msg.back() == '\r' || msg.back() == '\n')) msg.pop_back();
    return msg + " (0x" + [&] {
        std::ostringstream oss;
        oss << std::hex << err;
        return oss.str();
    }() + ")";
}

static std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static std::uintptr_t find_ldrp_vector_handler_list() {
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (!nt) return 0;
    const auto* fn = reinterpret_cast<const std::uint8_t*>(GetProcAddress(nt, "RtlAddVectoredExceptionHandler"));
    if (!fn) return 0;

    // Follow jmp rel32 inside RtlAddVectoredExceptionHandler (within first 16 bytes)
    const std::uint8_t* sub = nullptr;
    for (int i = 0; i < 16; ++i) {
        if (fn[i] == 0xE9) {
            std::int32_t rel = 0;
            std::memcpy(&rel, fn + i + 1, 4);
            sub = fn + i + 5 + rel;
            break;
        }
    }
    if (!sub) sub = fn;

    // First lea reg, [rip + disp32] in RtlpAddVectoredHandler points to LdrpVectorHandlerList
    for (int i = 0; i < 0x80; ++i) {
        if ((sub[i] == 0x4C || sub[i] == 0x48) && sub[i + 1] == 0x8D && (sub[i + 2] & 0xC7) == 0x05) {
            std::int32_t disp = 0;
            std::memcpy(&disp, sub + i + 3, 4);
            return reinterpret_cast<std::uintptr_t>(sub + i + 7 + disp);
        }
    }
    return 0;
}

static std::vector<std::uintptr_t> read_remote_veh_handlers(HANDLE proc_handle) {
    std::vector<std::uintptr_t> out;
    const std::uintptr_t veh_list_base = find_ldrp_vector_handler_list();
    if (!veh_list_base) return out;

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    using FnNtQIP = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    auto nt_qip = reinterpret_cast<FnNtQIP>(GetProcAddress(nt, "NtQueryInformationProcess"));
    if (!nt_qip) return out;

    std::uint32_t cookie = 0;
    if (nt_qip(proc_handle, 36 /*ProcessCookie*/, &cookie, sizeof(cookie), nullptr) < 0 || cookie == 0) {
        return out;
    }

    auto rpm_u64 = [proc_handle](std::uintptr_t addr, std::uint64_t& val) -> bool {
        SIZE_T n = 0;
        return ReadProcessMemory(proc_handle, reinterpret_cast<LPCVOID>(addr), &val, sizeof(val), &n) && n == sizeof(val);
    };

    const std::uintptr_t list_head = veh_list_base + 8; // skip SRWLOCK
    std::uint64_t cur = 0;
    if (!rpm_u64(list_head, cur) || cur == 0) return out;

    const unsigned rot = cookie & 0x3FU;
    for (int i = 0; i < 64 && cur != list_head && cur != 0; ++i) {
        std::uint64_t encoded_fn = 0;
        if (rpm_u64(cur + 0x20, encoded_fn) && encoded_fn != 0) {
            const std::uint64_t decoded = std::rotr<std::uint64_t>(encoded_fn, static_cast<int>(rot)) ^ cookie;
            out.push_back(static_cast<std::uintptr_t>(decoded));
        }
        std::uint64_t next = 0;
        if (!rpm_u64(cur, next)) break;
        cur = next;
    }
    return out;
}

static std::optional<DWORD> find_process_by_name(std::string_view target_name) {
    HandleGuard snap(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) return std::nullopt;

    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    if (!Process32First(snap.handle, &pe)) return std::nullopt;

    const std::string want = to_lower(std::string(target_name));
    do {
        if (to_lower(pe.szExeFile) == want) {
            return pe.th32ProcessID;
        }
    } while (Process32Next(snap.handle, &pe));

    return std::nullopt;
}

static std::vector<ModuleInfo> enumerate_modules(DWORD pid) {
    std::vector<ModuleInfo> out;
    HandleGuard snap(CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid));
    if (!snap) return out;

    MODULEENTRY32 me{};
    me.dwSize = sizeof(me);
    if (!Module32First(snap.handle, &me)) return out;

    do {
        ModuleInfo mi;
        mi.name = me.szModule;
        mi.path = me.szExePath;
        mi.base = reinterpret_cast<std::uintptr_t>(me.modBaseAddr);
        mi.size = me.modBaseSize;
        out.push_back(std::move(mi));
    } while (Module32Next(snap.handle, &me));

    return out;
}

struct DumpStats {
    std::uint32_t direct = 0;
    std::uint32_t faulted = 0;
    std::uint32_t unprotected = 0;
    std::uint32_t failed = 0;
    std::uint32_t uncommitted = 0;
    bool used_fault_agent = false;

    std::uint32_t recovered() const { return direct + faulted + unprotected; }
    std::uint32_t total_committed() const { return direct + faulted + unprotected + failed; }
};

class RemoteProcess {
public:
    explicit RemoteProcess(DWORD pid) : pid_(pid) {
        proc_ = HandleGuard(OpenProcess(
            PROCESS_VM_READ | PROCESS_VM_OPERATION | PROCESS_QUERY_INFORMATION, FALSE, pid));
        if (!proc_) {
            proc_ = HandleGuard(OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid));
            can_protect_ = false;
        } else {
            can_protect_ = true;
        }
    }

    bool valid() const { return static_cast<bool>(proc_); }
    HANDLE handle() const { return proc_.handle; }
    DWORD pid() const { return pid_; }
    bool can_protect() const { return can_protect_; }

    bool is_x64() const {
        BOOL wow64 = FALSE;
        if (!IsWow64Process(proc_.handle, &wow64)) return false;
        return wow64 == FALSE;
    }

    template <typename T>
    bool read(std::uintptr_t addr, T& out) const {
        SIZE_T n = 0;
        return ReadProcessMemory(proc_.handle, reinterpret_cast<LPCVOID>(addr), &out, sizeof(T), &n) && n == sizeof(T);
    }

    bool read_bytes(std::uintptr_t addr, void* dst, std::size_t size, std::size_t* out_read = nullptr) const {
        SIZE_T n = 0;
        BOOL ok = ReadProcessMemory(proc_.handle, reinterpret_cast<LPCVOID>(addr), dst, size, &n);
        if (out_read) *out_read = static_cast<std::size_t>(n);
        return ok && n == size;
    }

    // External page-aware dump with VirtualProtectEx fallback for guarded/noaccess pages.
    std::vector<std::uint8_t> dump_region_external(std::uintptr_t base, std::uint32_t size,
                                                   DumpStats& stats) const {
        std::vector<std::uint8_t> image(size, 0);
        stats = DumpStats{};

        constexpr std::size_t kPageSize = rbx_fault::kPageSize;
        std::uintptr_t cursor = base;
        const std::uintptr_t end = base + size;

        while (cursor < end) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQueryEx(proc_.handle, reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi))) {
                cursor += kPageSize;
                ++stats.failed;
                continue;
            }

            std::uintptr_t region_end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
            std::uintptr_t chunk_end = std::min(end, region_end);

            if (mbi.State != MEM_COMMIT) {
                std::size_t pages = static_cast<std::size_t>((chunk_end - cursor + kPageSize - 1) / kPageSize);
                stats.uncommitted += static_cast<std::uint32_t>(pages);
                cursor = chunk_end;
                continue;
            }

            const bool guarded = (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0;
            while (cursor < chunk_end) {
                std::size_t step = std::min<std::size_t>(kPageSize, chunk_end - cursor);
                std::size_t offset = static_cast<std::size_t>(cursor - base);
                std::size_t n = 0;

                if (!guarded && read_bytes(cursor, image.data() + offset, step, &n) && n > 0) {
                    ++stats.direct;
                } else if (can_protect_) {
                    DWORD old_prot = 0;
                    bool prot_ok = VirtualProtectEx(proc_.handle, reinterpret_cast<LPVOID>(cursor), step,
                                                    PAGE_EXECUTE_READ, &old_prot) ||
                                   VirtualProtectEx(proc_.handle, reinterpret_cast<LPVOID>(cursor), step,
                                                    PAGE_READONLY, &old_prot);
                    if (prot_ok) {
                        bool r_ok = read_bytes(cursor, image.data() + offset, step, &n) && n > 0;
                        DWORD dummy = 0;
                        VirtualProtectEx(proc_.handle, reinterpret_cast<LPVOID>(cursor), step, old_prot, &dummy);
                        if (r_ok) {
                            ++stats.unprotected;
                        } else {
                            ++stats.failed;
                        }
                    } else {
                        ++stats.failed;
                    }
                } else {
                    ++stats.failed;
                }
                cursor += step;
            }
        }
        return image;
    }

private:
    DWORD pid_ = 0;
    bool can_protect_ = false;
    HandleGuard proc_;
};

static bool dump_via_fault_agent(DWORD pid,
                                 std::uintptr_t base,
                                 std::uint32_t size,
                                 const fs::path& agent_dll,
                                 DumpStats& stats,
                                 std::vector<std::uint8_t>& out_image,
                                 std::string& out_err) {
    std::error_code ec;
    fs::path abs_dll = fs::weakly_canonical(agent_dll, ec);
    if (ec || !fs::exists(abs_dll)) {
        out_err = "Agent DLL not found: " + agent_dll.string();
        return false;
    }

    HandleGuard proc(OpenProcess(
        PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
        FALSE, pid));
    if (!proc) {
        out_err = "OpenProcess(CREATE_THREAD|VM_WRITE) failed: " + last_error_str();
        return false;
    }

    const std::uint32_t total_pages =
        static_cast<std::uint32_t>((static_cast<std::size_t>(size) + rbx_fault::kPageSize - 1) / rbx_fault::kPageSize);
    const std::size_t shm_size = rbx_fault::calc_shm_size(total_pages, size);

    const std::wstring shm_name = rbx_fault::make_shm_name(pid);
    const std::wstring evt_name = rbx_fault::make_event_name(pid);

    HandleGuard hEvent(CreateEventW(nullptr, TRUE, FALSE, evt_name.c_str()));
    if (!hEvent) {
        out_err = "CreateEventW failed: " + last_error_str();
        return false;
    }
    ResetEvent(hEvent.handle);

    HandleGuard hMap(CreateFileMappingW(
        INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
        static_cast<DWORD>((shm_size >> 32) & 0xFFFFFFFFULL),
        static_cast<DWORD>(shm_size & 0xFFFFFFFFULL),
        shm_name.c_str()));
    if (!hMap) {
        out_err = "CreateFileMappingW failed: " + last_error_str();
        return false;
    }

    auto* hdr = reinterpret_cast<rbx_fault::SharedHeader*>(
        MapViewOfFile(hMap.handle, FILE_MAP_ALL_ACCESS, 0, 0, shm_size));
    if (!hdr) {
        out_err = "MapViewOfFile failed: " + last_error_str();
        return false;
    }

    std::memset(hdr, 0, sizeof(rbx_fault::SharedHeader));
    hdr->magic = rbx_fault::kShmMagic;
    hdr->version = rbx_fault::kShmVersion;
    hdr->target_base = static_cast<std::uint64_t>(base);
    hdr->target_size = static_cast<std::uint64_t>(size);
    hdr->page_size = static_cast<std::uint32_t>(rbx_fault::kPageSize);
    hdr->total_pages = total_pages;
    hdr->status = static_cast<std::uint32_t>(rbx_fault::DumpStatus::Pending);

    const std::wstring dll_w = abs_dll.wstring();
    const std::size_t path_bytes = (dll_w.size() + 1) * sizeof(wchar_t);

    LPVOID remote_buf = VirtualAllocEx(proc.handle, nullptr, path_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote_buf) {
        UnmapViewOfFile(hdr);
        out_err = "VirtualAllocEx failed: " + last_error_str();
        return false;
    }

    SIZE_T written = 0;
    if (!WriteProcessMemory(proc.handle, remote_buf, dll_w.c_str(), path_bytes, &written) || written != path_bytes) {
        VirtualFreeEx(proc.handle, remote_buf, 0, MEM_RELEASE);
        UnmapViewOfFile(hdr);
        out_err = "WriteProcessMemory failed: " + last_error_str();
        return false;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    auto load_lib = reinterpret_cast<LPTHREAD_START_ROUTINE>(GetProcAddress(k32, "LoadLibraryW"));
    std::cout << "[*] Injecting page-fault agent into PID " << pid << "..." << std::endl;
    HandleGuard remote_thread(CreateRemoteThread(proc.handle, nullptr, 0, load_lib, remote_buf, 0, nullptr));
    if (!remote_thread) {
        VirtualFreeEx(proc.handle, remote_buf, 0, MEM_RELEASE);
        UnmapViewOfFile(hdr);
        out_err = "CreateRemoteThread(LoadLibraryW) failed: " + last_error_str();
        return false;
    }

    auto start_tp = std::chrono::steady_clock::now();
    auto last_progress_tp = start_tp;
    std::uint32_t last_page = 0;
    bool completed = false;

    while (true) {
        DWORD w = WaitForSingleObject(hEvent.handle, 100);
        if (w == WAIT_OBJECT_0) {
            completed = (hdr->status == static_cast<std::uint32_t>(rbx_fault::DumpStatus::Done));
            break;
        }

        if (WaitForSingleObject(proc.handle, 0) == WAIT_OBJECT_0) {
            out_err = "Target process exited during agent execution";
            break;
        }

        const auto now = std::chrono::steady_clock::now();
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - start_tp).count();

        if (hdr->status == static_cast<std::uint32_t>(rbx_fault::DumpStatus::Pending)) {
            if (WaitForSingleObject(remote_thread.handle, 0) == WAIT_OBJECT_0) {
                DWORD exit_code = 0;
                GetExitCodeThread(remote_thread.handle, &exit_code);
                if (exit_code == 0) {
                    out_err = "LoadLibraryW returned NULL (unsigned DLL or LdrLoadDll blocked)";
                    break;
                }
            }
            if (elapsed_ms > 3000) {
                out_err = "Agent handshake timeout after 3000 ms (CreateRemoteThread blocked/suspended)";
                break;
            }
        } else if (hdr->status == static_cast<std::uint32_t>(rbx_fault::DumpStatus::Running)) {
            std::uint32_t cur = hdr->current_page;
            if (cur != last_page) {
                last_page = cur;
                last_progress_tp = now;
                if ((cur % 4096) == 0 && cur > 0) {
                    std::cout << "\r[*] Faulting pages: " << cur << "/" << total_pages << std::flush;
                }
            } else {
                auto stall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - last_progress_tp).count();
                if (stall_ms > 5000) {
                    out_err = "Agent stalled at page " + std::to_string(cur) + "/" + std::to_string(total_pages);
                    break;
                }
            }
        }

        if (elapsed_ms > 30000) {
            out_err = "Fault agent timed out after 30000 ms";
            break;
        }
    }
    if (last_page >= 4096) std::cout << "\n";

    VirtualFreeEx(proc.handle, remote_buf, 0, MEM_RELEASE);

    if (!completed) {
        UnmapViewOfFile(hdr);
        if (out_err.empty()) {
            out_err = "Fault agent did not complete (status=" + std::to_string(hdr->status) + ")";
        }
        return false;
    }

    stats.direct = hdr->pages_direct;
    stats.faulted = hdr->pages_faulted;
    stats.unprotected = hdr->pages_unprotected;
    stats.failed = hdr->pages_failed;
    stats.uncommitted = hdr->pages_uncommitted;
    stats.used_fault_agent = true;

    const std::uint8_t* img_ptr = rbx_fault::get_image_data_ptr(hdr);
    out_image.assign(img_ptr, img_ptr + size);

    UnmapViewOfFile(hdr);
    return true;
}

static bool extract_pic_stub_text(const fs::path& stub_dll,
                                  std::vector<std::uint8_t>& out_text,
                                  std::uint32_t& out_entry_offset,
                                  std::string& out_err) {
    std::ifstream ifs(stub_dll, std::ios::binary);
    if (!ifs) {
        out_err = "PIC stub DLL not found: " + stub_dll.string();
        return false;
    }
    std::vector<std::uint8_t> raw((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) {
        out_err = "Invalid PIC stub file";
        return false;
    }
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        out_err = "Invalid PIC stub DOS signature";
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        out_err = "Invalid PIC stub NT64 header";
        return false;
    }
    const std::uint32_t ep_rva = nt->OptionalHeader.AddressOfEntryPoint;
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::strncmp(reinterpret_cast<const char*>(sec[i].Name), ".text", 5) == 0) {
            if (sec[i].PointerToRawData + sec[i].SizeOfRawData > raw.size() || ep_rva < sec[i].VirtualAddress) {
                out_err = "Invalid .text bounds in PIC stub";
                return false;
            }
            const std::size_t len = std::max<std::size_t>(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
            out_text.assign(len, 0);
            std::memcpy(out_text.data(), raw.data() + sec[i].PointerToRawData, sec[i].SizeOfRawData);
            out_entry_offset = ep_rva - sec[i].VirtualAddress;
            return true;
        }
    }
    out_err = ".text section missing in PIC stub";
    return false;
}

static bool dump_via_pic_stub(DWORD pid,
                              std::uintptr_t base,
                              std::uint32_t size,
                              const fs::path& stub_dll,
                              bool enable_exec_fault,
                              bool use_kdrv_apc,
                              DumpStats& stats,
                              std::vector<std::uint8_t>& out_image,
                              std::string& out_err) {
    std::vector<std::uint8_t> stub_bytes;
    std::uint32_t entry_offset = 0;
    if (!extract_pic_stub_text(stub_dll, stub_bytes, entry_offset, out_err)) {
        return false;
    }

    HandleGuard proc(OpenProcess(
        PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE,
        FALSE, pid));
    if (!proc) {
        out_err = "OpenProcess(VM_OPERATION|VM_WRITE) failed: " + last_error_str();
        return false;
    }

    const std::uint32_t total_pages =
        static_cast<std::uint32_t>((static_cast<std::size_t>(size) + rbx_fault::kPageSize - 1) / rbx_fault::kPageSize);
    const std::size_t shm_size = rbx_fault::calc_shm_size(total_pages, size);
    const std::wstring shm_name = rbx_fault::make_shm_name(pid);
    const std::wstring evt_name = rbx_fault::make_event_name(pid);

    HandleGuard hEvent(CreateEventW(nullptr, TRUE, FALSE, evt_name.c_str()));
    if (!hEvent) {
        out_err = "CreateEventW failed: " + last_error_str();
        return false;
    }
    ResetEvent(hEvent.handle);

    HandleGuard hMap(CreateFileMappingW(
        INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
        static_cast<DWORD>((shm_size >> 32) & 0xFFFFFFFFULL),
        static_cast<DWORD>(shm_size & 0xFFFFFFFFULL),
        shm_name.c_str()));
    if (!hMap) {
        out_err = "CreateFileMappingW failed: " + last_error_str();
        return false;
    }

    auto* hdr = reinterpret_cast<rbx_fault::SharedHeader*>(
        MapViewOfFile(hMap.handle, FILE_MAP_ALL_ACCESS, 0, 0, shm_size));
    if (!hdr) {
        out_err = "MapViewOfFile failed: " + last_error_str();
        return false;
    }

    std::memset(hdr, 0, sizeof(rbx_fault::SharedHeader));
    hdr->magic = rbx_fault::kShmMagic;
    hdr->version = rbx_fault::kShmVersion;
    hdr->target_base = static_cast<std::uint64_t>(base);
    hdr->target_size = static_cast<std::uint64_t>(size);
    hdr->page_size = static_cast<std::uint32_t>(rbx_fault::kPageSize);
    hdr->total_pages = total_pages;
    hdr->status = static_cast<std::uint32_t>(rbx_fault::DumpStatus::Pending);

    const std::size_t stub_aligned = (stub_bytes.size() + 15ULL) & ~15ULL;
    const std::size_t params_aligned = (sizeof(rbx_fault::PicStubParams) + 15ULL) & ~15ULL;
    const std::size_t total_alloc = stub_aligned + params_aligned + sizeof(CONTEXT);

    LPVOID remote_mem = VirtualAllocEx(proc.handle, nullptr, total_alloc, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!remote_mem) {
        UnmapViewOfFile(hdr);
        out_err = "VirtualAllocEx(ERW) failed: " + last_error_str();
        return false;
    }

    const std::uintptr_t remote_stub = reinterpret_cast<std::uintptr_t>(remote_mem);
    const std::uintptr_t remote_params = remote_stub + stub_aligned;
    const std::uintptr_t remote_saved_ctx = remote_params + params_aligned;

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");

    rbx_fault::PicStubParams params{};
    params.pVirtualQuery = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "VirtualQuery"));
    params.pVirtualProtect = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "VirtualProtect"));
    params.pOpenFileMappingW = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "OpenFileMappingW"));
    params.pMapViewOfFile = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "MapViewOfFile"));
    params.pUnmapViewOfFile = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "UnmapViewOfFile"));
    params.pOpenEventW = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "OpenEventW"));
    params.pSetEvent = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "SetEvent"));
    params.pCloseHandle = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "CloseHandle"));
    params.pAddVeh = reinterpret_cast<std::uint64_t>(GetProcAddress(nt, "RtlAddVectoredExceptionHandler"));
    params.pRemoveVeh = reinterpret_cast<std::uint64_t>(GetProcAddress(nt, "RtlRemoveVectoredExceptionHandler"));
    params.pNtContinue = reinterpret_cast<std::uint64_t>(GetProcAddress(nt, "NtContinue"));
    params.pGetThreadContext = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "GetThreadContext"));
    params.pSetThreadContext = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "SetThreadContext"));

    wcsncpy_s(params.shm_name, shm_name.c_str(), 63);
    wcsncpy_s(params.evt_name, evt_name.c_str(), 63);
    params.stub_base = remote_stub;
    params.stub_size = stub_bytes.size();
    params.use_nt_continue = 1;
    params.enable_exec_fault = enable_exec_fault ? 1U : 0U;
    params.saved_ctx_offset = params_aligned;

    // Collect candidate threads of target PID
    HandleGuard snap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!snap) {
        VirtualFreeEx(proc.handle, remote_mem, 0, MEM_RELEASE);
        UnmapViewOfFile(hdr);
        out_err = "CreateToolhelp32Snapshot(SNAPTHREAD) failed: " + last_error_str();
        return false;
    }

    std::vector<DWORD> tids;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap.handle, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) {
                tids.push_back(te.th32ThreadID);
            }
        } while (Thread32Next(snap.handle, &te));
    }

    if (tids.empty()) {
        VirtualFreeEx(proc.handle, remote_mem, 0, MEM_RELEASE);
        UnmapViewOfFile(hdr);
        out_err = "No threads found in target PID";
        return false;
    }

    SIZE_T wr = 0;
    if (!WriteProcessMemory(proc.handle, reinterpret_cast<LPVOID>(remote_stub), stub_bytes.data(), stub_bytes.size(), &wr) ||
        !WriteProcessMemory(proc.handle, reinterpret_cast<LPVOID>(remote_params), &params, sizeof(params), &wr)) {
        VirtualFreeEx(proc.handle, remote_mem, 0, MEM_RELEASE);
        UnmapViewOfFile(hdr);
        out_err = "WriteProcessMemory(PIC stub) failed: " + last_error_str();
        return false;
    }

    bool started = false;
    bool entered_stub = false;
    DWORD active_tid = 0;
    // Try newest threads first (active worker/render threads are usually later in the list)
    std::reverse(tids.begin(), tids.end());
    const std::size_t max_try = std::min<std::size_t>(tids.size(), 32);

    if (use_kdrv_apc) {
        HandleGuard drv(CreateFileW(
            RBLX_KDRV_USER_PATH, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (drv) {
            params.use_nt_continue = 0;
            WriteProcessMemory(proc.handle, reinterpret_cast<LPVOID>(remote_params), &params, sizeof(params), &wr);
            std::cout << "[*] Queuing kernel user-mode APC across " << tids.size() << " threads..." << std::endl;
            for (DWORD tid : tids) {
                RblxQueueApcReq apc_req{};
                apc_req.tid = tid;
                apc_req.normal_routine = remote_stub + entry_offset;
                apc_req.normal_context = remote_params;
                DWORD ret_b = 0;
                DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_QUEUE_USER_APC),
                                &apc_req, sizeof(apc_req), nullptr, 0, &ret_b, nullptr);
            }
            for (int ms = 0; ms < 2000; ms += 25) {
                if (hdr->status != static_cast<std::uint32_t>(rbx_fault::DumpStatus::Pending)) {
                    started = true;
                    break;
                }
                Sleep(25);
            }
            if (!started) {
                std::uint64_t flag_val = 0;
                SIZE_T rd = 0;
                if (ReadProcessMemory(proc.handle,
                                      reinterpret_cast<LPCVOID>(remote_params + offsetof(rbx_fault::PicStubParams, probe_fault_flag)),
                                      &flag_val, sizeof(flag_val), &rd) &&
                    flag_val == 0x1337) {
                    entered_stub = true;
                } else {
                    // Diagnostic: test if a signed MEM_IMAGE APC (kernel32!SetEvent) is delivered
                    HandleGuard test_evt(CreateEventW(nullptr, TRUE, FALSE, nullptr));
                    HANDLE dup_evt = nullptr;
                    if (test_evt && DuplicateHandle(GetCurrentProcess(), test_evt.handle, proc.handle, &dup_evt, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                        auto fn_set_event = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "SetEvent"));
                        for (DWORD tid : tids) {
                            RblxQueueApcReq apc_req{};
                            apc_req.tid = tid;
                            apc_req.normal_routine = fn_set_event;
                            apc_req.normal_context = reinterpret_cast<std::uint64_t>(dup_evt);
                            DWORD ret_b = 0;
                            DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_QUEUE_USER_APC),
                                            &apc_req, sizeof(apc_req), nullptr, 0, &ret_b, nullptr);
                        }
                        if (WaitForSingleObject(test_evt.handle, 1000) == WAIT_OBJECT_0) {
                            std::cout << "[diag] MEM_IMAGE APC (SetEvent) FIRED -> unbacked RWX was blocked, MEM_IMAGE works!" << std::endl;
                        } else {
                            std::cout << "[diag] MEM_IMAGE APC (SetEvent) did NOT fire -> threads not alertable or APCs blocked." << std::endl;
                        }
                    } else {
                        std::cout << "[diag] DuplicateHandle failed: " << last_error_str() << std::endl;
                    }
                }
            }
        }
    }

    for (std::size_t ti = 0; ti < max_try && !started && !use_kdrv_apc; ++ti) {
        DWORD tid = tids[ti];
        HandleGuard th(OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid));
        if (!th) continue;
        if (SuspendThread(th.handle) == static_cast<DWORD>(-1)) continue;

        alignas(16) CONTEXT saved_ctx{};
        saved_ctx.ContextFlags = CONTEXT_ALL;
        if (!GetThreadContext(th.handle, &saved_ctx)) {
            ResumeThread(th.handle);
            continue;
        }

        if (!WriteProcessMemory(proc.handle, reinterpret_cast<LPVOID>(remote_saved_ctx), &saved_ctx, sizeof(saved_ctx), &wr)) {
            ResumeThread(th.handle);
            continue;
        }

        alignas(16) CONTEXT hijack_ctx = saved_ctx;
        hijack_ctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        hijack_ctx.Rip = remote_stub + entry_offset;
        hijack_ctx.Rcx = remote_params;
        hijack_ctx.Rsp = ((saved_ctx.Rsp - 0x120ULL) & ~0xFULL) - 8ULL;

        if (!SetThreadContext(th.handle, &hijack_ctx)) {
            ResumeThread(th.handle);
            continue;
        }
        ResumeThread(th.handle);

        // Wait up to 150ms for this thread to start the stub
        for (int ms = 0; ms < 150; ms += 15) {
            if (hdr->status != static_cast<std::uint32_t>(rbx_fault::DumpStatus::Pending)) {
                started = true;
                active_tid = tid;
                break;
            }
            Sleep(15);
        }

        if (!started) {
            std::uint64_t flag_val = 0;
            SIZE_T rd = 0;
            if (ReadProcessMemory(proc.handle,
                                  reinterpret_cast<LPCVOID>(remote_params + offsetof(rbx_fault::PicStubParams, probe_fault_flag)),
                                  &flag_val, sizeof(flag_val), &rd) &&
                flag_val == 0x1337) {
                entered_stub = true;
            }
            // Thread was blocked/sleeping in kernel wait; restore its original context cleanly
            if (SuspendThread(th.handle) != static_cast<DWORD>(-1)) {
                SetThreadContext(th.handle, &saved_ctx);
                ResumeThread(th.handle);
            }
            if (entered_stub) break;
        }
    }

    if (!started) {
        // Fallback: try CreateRemoteThread directly on the PIC stub (no LoadLibraryW)
        params.use_nt_continue = 0;
        WriteProcessMemory(proc.handle, reinterpret_cast<LPVOID>(remote_params), &params, sizeof(params), &wr);
        HandleGuard rt(CreateRemoteThread(
            proc.handle, nullptr, 0,
            reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_stub + entry_offset),
            reinterpret_cast<LPVOID>(remote_params), 0, nullptr));
        if (rt) {
            for (int ms = 0; ms < 1000; ms += 25) {
                if (hdr->status != static_cast<std::uint32_t>(rbx_fault::DumpStatus::Pending)) {
                    started = true;
                    break;
                }
                Sleep(25);
            }
        }
    }

    if (!started) {
        VirtualFreeEx(proc.handle, remote_mem, 0, MEM_RELEASE);
        UnmapViewOfFile(hdr);
        out_err = entered_stub
            ? "PIC stub entered (0x1337) but blocked before MapViewOfFile (VEH/section hook)"
            : "PIC stub never entered across " + std::to_string(max_try) + " threads + CreateRemoteThread";
        return false;
    }

    if (active_tid != 0) {
        std::cout << "[*] PIC page-fault stub active on TID " << active_tid << "..." << std::endl;
    } else {
        std::cout << "[*] PIC page-fault stub active on remote thread..." << std::endl;
    }

    auto start_tp = std::chrono::steady_clock::now();
    auto last_progress_tp = start_tp;
    std::uint32_t last_page = 0;
    bool completed = false;

    while (true) {
        DWORD w = WaitForSingleObject(hEvent.handle, 100);
        if (w == WAIT_OBJECT_0) {
            completed = (hdr->status == static_cast<std::uint32_t>(rbx_fault::DumpStatus::Done));
            break;
        }
        if (WaitForSingleObject(proc.handle, 0) == WAIT_OBJECT_0) {
            out_err = "Target process exited during PIC stub execution";
            break;
        }
        const auto now = std::chrono::steady_clock::now();
        const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - start_tp).count();
        if (hdr->status == static_cast<std::uint32_t>(rbx_fault::DumpStatus::Pending)) {
            if (elapsed_ms > 4000) {
                out_err = "PIC stub handshake timeout after 4000 ms (hijacked thread idle/blocked)";
                break;
            }
        } else if (hdr->status == static_cast<std::uint32_t>(rbx_fault::DumpStatus::Running)) {
            std::uint32_t cur = hdr->current_page;
            if (cur != last_page) {
                last_page = cur;
                last_progress_tp = now;
                if ((cur % 4096) == 0 && cur > 0) {
                    std::cout << "\r[*] Faulting pages: " << cur << "/" << total_pages << std::flush;
                }
            } else if (std::chrono::duration_cast<std::chrono::milliseconds>(now - last_progress_tp).count() > 5000) {
                out_err = "PIC stub stalled at page " + std::to_string(cur) + "/" + std::to_string(total_pages);
                break;
            }
        }
        if (elapsed_ms > 30000) {
            out_err = "PIC stub timed out after 30000 ms";
            break;
        }
    }
    if (last_page >= 4096) std::cout << "\n";

    if (!completed) {
        UnmapViewOfFile(hdr);
        if (out_err.empty()) out_err = "PIC stub did not complete";
        return false;
    }

    stats.direct = hdr->pages_direct;
    stats.faulted = hdr->pages_faulted;
    stats.unprotected = hdr->pages_unprotected;
    stats.failed = hdr->pages_failed;
    stats.uncommitted = hdr->pages_uncommitted;
    stats.used_fault_agent = true;

    const std::uint8_t* img_ptr = rbx_fault::get_image_data_ptr(hdr);
    out_image.assign(img_ptr, img_ptr + size);

    UnmapViewOfFile(hdr);
    return true;
}

static bool parse_pe_sections(const std::vector<std::uint8_t>& img,
                              std::vector<SectionSlice>& sections,
                              std::uint32_t& out_image_size) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0 || static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > img.size())
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    out_image_size = nt->OptionalHeader.SizeOfImage;
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    sections.clear();
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (reinterpret_cast<const std::uint8_t*>(&sec[i + 1]) > img.data() + img.size()) break;
        SectionSlice s;
        char name_buf[9]{};
        std::memcpy(name_buf, sec[i].Name, 8);
        s.name = name_buf;
        s.rva = sec[i].VirtualAddress;
        s.virtual_size = sec[i].Misc.VirtualSize;
        s.characteristics = sec[i].Characteristics;
        sections.push_back(std::move(s));
    }
    return true;
}

static bool write_reconstructed_pe(const fs::path& out_path, std::vector<std::uint8_t> img) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    // Align raw offsets to virtual addresses so static tools (IDA/Ghidra/Binja) map sections 1:1.
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        sec[i].PointerToRawData = sec[i].VirtualAddress;
        sec[i].SizeOfRawData = sec[i].Misc.VirtualSize;
    }

    std::ofstream ofs(out_path, std::ios::binary);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char*>(img.data()), static_cast<std::streamsize>(img.size()));
    return static_cast<bool>(ofs);
}

static const SectionSlice* find_section(const std::vector<SectionSlice>& secs, std::string_view name) {
    for (const auto& s : secs) {
        if (s.name == name) return &s;
    }
    return nullptr;
}

static bool rva_in_section(std::uint32_t rva, const SectionSlice& s) {
    return rva >= s.rva && rva < s.rva + s.virtual_size;
}

// MSVC x64 RTTI layout
#pragma pack(push, 1)
struct MsvcCompleteObjectLocator64 {
    std::uint32_t signature;        // 1 for x64
    std::uint32_t offset;           // offset of this vtable in complete class
    std::uint32_t cd_offset;        // constructor displacement offset
    std::uint32_t p_type_desc;      // RVA of TypeDescriptor
    std::uint32_t p_class_desc;     // RVA of RTTIClassHierarchyDescriptor
    std::uint32_t p_self;           // RVA of this CompleteObjectLocator
};
#pragma pack(pop)

static std::vector<RttiVtableEntry> scan_msvc_rtti(const std::vector<std::uint8_t>& img,
                                                   std::uintptr_t image_base,
                                                   const std::vector<SectionSlice>& secs) {
    std::vector<RttiVtableEntry> results;
    const SectionSlice* rdata = find_section(secs, ".rdata");
    const SectionSlice* text = find_section(secs, ".text");
    if (!rdata) return results;

    const std::uint32_t rdata_begin = rdata->rva;
    const std::uint32_t rdata_end = std::min<std::uint32_t>(
        static_cast<std::uint32_t>(img.size()), rdata_begin + rdata->virtual_size);

    // 1. Collect all CompleteObjectLocators in .rdata via self-referential p_self check.
    std::map<std::uint32_t, std::pair<std::string, std::uint32_t>> col_map; // col_rva -> (name, type_desc_rva)

    for (std::uint32_t rva = rdata_begin; rva + sizeof(MsvcCompleteObjectLocator64) <= rdata_end; rva += 4) {
        const auto* col = reinterpret_cast<const MsvcCompleteObjectLocator64*>(img.data() + rva);
        if (col->signature != 1 || col->p_self != rva) continue;
        if (col->p_type_desc == 0 || col->p_type_desc + 0x18 >= img.size()) continue;

        // TypeDescriptor layout (x64): [8B pVFTable][8B spare][char name[]]
        const std::uint32_t name_rva = col->p_type_desc + 16;
        if (name_rva + 4 >= img.size()) continue;
        const char* name_ptr = reinterpret_cast<const char*>(img.data() + name_rva);
        if (name_ptr[0] != '.' || name_ptr[1] != '?') continue;

        std::size_t max_len = std::min<std::size_t>(256, img.size() - name_rva);
        std::size_t len = strnlen(name_ptr, max_len);
        if (len < 4 || len == max_len) continue;

        col_map.emplace(rva, std::make_pair(std::string(name_ptr, len), col->p_type_desc));
    }

    if (col_map.empty()) return results;

    // 2. Scan .rdata for 8-byte pointers to any discovered CompleteObjectLocator.
    // The address immediately after that pointer (rva + 8) is vtable[0].
    for (std::uint32_t rva = rdata_begin; rva + 16 <= rdata_end; rva += 8) {
        std::uint64_t ptr = 0;
        std::memcpy(&ptr, img.data() + rva, sizeof(ptr));
        if (ptr < image_base || ptr >= image_base + img.size()) continue;

        std::uint32_t target_rva = static_cast<std::uint32_t>(ptr - image_base);
        auto it = col_map.find(target_rva);
        if (it == col_map.end()) continue;

        std::uint32_t vtable_rva = rva + 8;
        if (vtable_rva + 8 > rdata_end) continue;

        RttiVtableEntry entry;
        entry.class_name = it->second.first;
        entry.type_desc_rva = it->second.second;
        entry.col_rva = target_rva;
        entry.vtable_rva = vtable_rva;

        // Collect up to 64 virtual method RVAs pointing into .text (or executable image range).
        for (std::uint32_t slot = 0; slot < 64 && (vtable_rva + (slot + 1) * 8) <= rdata_end; ++slot) {
            std::uint64_t fn_va = 0;
            std::memcpy(&fn_va, img.data() + vtable_rva + slot * 8, sizeof(fn_va));
            if (fn_va < image_base || fn_va >= image_base + img.size()) break;
            std::uint32_t fn_rva = static_cast<std::uint32_t>(fn_va - image_base);
            if (text && !rva_in_section(fn_rva, *text)) break;
            entry.methods_rva.push_back(fn_rva);
        }

        if (!entry.methods_rva.empty()) {
            results.push_back(std::move(entry));
        }
    }

    std::sort(results.begin(), results.end(), [](const RttiVtableEntry& a, const RttiVtableEntry& b) {
        return a.class_name < b.class_name;
    });
    return results;
}

static std::vector<AnchorMatch> scan_string_anchors(const std::vector<std::uint8_t>& img,
                                                    const std::vector<SectionSlice>& secs,
                                                    const std::vector<std::string>& anchors) {
    std::vector<AnchorMatch> matches;
    const SectionSlice* rdata = find_section(secs, ".rdata");
    const SectionSlice* text = find_section(secs, ".text");
    if (!rdata || !text) return matches;

    const std::uint32_t rdata_begin = rdata->rva;
    const std::uint32_t rdata_end = std::min<std::uint32_t>(
        static_cast<std::uint32_t>(img.size()), rdata_begin + rdata->virtual_size);

    std::map<std::uint32_t, std::size_t> str_rva_to_idx;

    for (const auto& anchor : anchors) {
        auto it = std::search(
            img.begin() + rdata_begin,
            img.begin() + rdata_end,
            anchor.begin(), anchor.end());

        while (it != img.begin() + rdata_end) {
            std::uint32_t rva = static_cast<std::uint32_t>(it - img.begin());
            bool null_before = (rva == 0 || img[rva - 1] == 0);
            bool null_after = (rva + anchor.size() < img.size() && img[rva + anchor.size()] == 0);
            if (null_before && null_after) {
                AnchorMatch m;
                m.anchor = anchor;
                m.string_rva = rva;
                str_rva_to_idx[rva] = matches.size();
                matches.push_back(std::move(m));
                break;
            }
            it = std::search(it + 1, img.begin() + rdata_end, anchor.begin(), anchor.end());
        }
    }

    if (matches.empty()) return matches;

    // Scan .text for x64 RIP-relative LEA (48 8D / 4C 8D + ModRM [reg, RIP+disp32], i.e. (modrm & 0xC7) == 0x05)
    const std::uint32_t text_begin = text->rva;
    const std::uint32_t text_end = std::min<std::uint32_t>(
        static_cast<std::uint32_t>(img.size()), text_begin + text->virtual_size);

    for (std::uint32_t rva = text_begin; rva + 7 <= text_end; ++rva) {
        const std::uint8_t rex = img[rva];
        if ((rex != 0x48 && rex != 0x4C) || img[rva + 1] != 0x8D) continue;
        const std::uint8_t modrm = img[rva + 2];
        if ((modrm & 0xC7) != 0x05) continue;

        std::int32_t disp = 0;
        std::memcpy(&disp, img.data() + rva + 3, sizeof(disp));
        std::int64_t target = static_cast<std::int64_t>(rva) + 7 + disp;
        if (target < 0 || target >= static_cast<std::int64_t>(img.size())) continue;

        auto found = str_rva_to_idx.find(static_cast<std::uint32_t>(target));
        if (found != str_rva_to_idx.end()) {
            auto& vec = matches[found->second].xref_func_rvas;
            if (vec.size() < 16) vec.push_back(rva);
        }
    }

    return matches;
}

static void print_usage() {
    std::cout << "Usage: rblx_dumper.exe [options]\n"
              << "  --pid <id>        Attach to specific PID instead of RobloxPlayerBeta.exe\n"
              << "  --proc <name>     Target process name (default: RobloxPlayerBeta.exe)\n"
              << "  --module <name>   Target module to dump (default: main process exe, e.g. RobloxPlayerBeta.dll)\n"
              << "  --out <dir>       Output directory (default: dump_out)\n"
              << "  --agent <dll>     Path to rblx_fault_agent.dll (default: next to exe)\n"
              << "  --kdrv            Use kernel driver (\\\\.\\RblxDumpDrv via kdmapper)\n"
              << "  --unload-kdrv     Unload/detach \\\\.\\RblxDumpDrv device & symlink\n"
              << "  --external-only   Skip in-process page-fault agent; use VirtualProtectEx + RPM\n"
              << "  --no-pe           Skip writing reconstructed PE binary\n"
              << "  --no-instances    Skip live memory instance vtable scan\n";
}

static bool touch_pages_via_mem_image_apc(DWORD pid,
                                          std::uintptr_t base,
                                          std::uint32_t size,
                                          std::string& out_err) {
    HandleGuard drv(CreateFileW(
        RBLX_KDRV_USER_PATH, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!drv) {
        out_err = "Failed to open kernel driver: " + last_error_str();
        return false;
    }

    HandleGuard proc(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE, FALSE, pid));
    if (!proc) {
        out_err = "OpenProcess(QUERY|DUP_HANDLE) failed: " + last_error_str();
        return false;
    }

    HandleGuard snap(CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0));
    if (!snap) {
        out_err = "CreateToolhelp32Snapshot(SNAPTHREAD) failed: " + last_error_str();
        return false;
    }

    std::vector<DWORD> tids;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap.handle, &te)) {
        do {
            if (te.th32OwnerProcessID == pid) tids.push_back(te.th32ThreadID);
        } while (Thread32Next(snap.handle, &te));
    }
    if (tids.empty()) {
        out_err = "No threads in target PID";
        return false;
    }

    HandleGuard evt(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    HANDLE dup_evt = nullptr;
    if (!evt || !DuplicateHandle(GetCurrentProcess(), evt.handle, proc.handle, &dup_evt, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
        out_err = "DuplicateHandle(event) failed: " + last_error_str();
        return false;
    }

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    const auto fn_set_event = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "SetEvent"));
    const auto fn_is_bad_read = reinterpret_cast<std::uint64_t>(GetProcAddress(k32, "IsBadReadPtr"));

    // 1. Find an alertable thread using binary-grouped SetEvent APCs
    DWORD alertable_tid = 0;
    std::size_t lo = 0, hi = tids.size();
    while (lo < hi) {
        if (lo + 1 == hi) {
            ResetEvent(evt.handle);
            RblxQueueApcReq req{tids[lo], fn_set_event, reinterpret_cast<std::uint64_t>(dup_evt), 0};
            DWORD rb = 0;
            DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_QUEUE_USER_APC), &req, sizeof(req), nullptr, 0, &rb, nullptr);
            if (WaitForSingleObject(evt.handle, 250) == WAIT_OBJECT_0) {
                alertable_tid = tids[lo];
            }
            break;
        }
        std::size_t mid = lo + (hi - lo) / 2;
        ResetEvent(evt.handle);
        for (std::size_t i = lo; i < mid; ++i) {
            RblxQueueApcReq req{tids[i], fn_set_event, reinterpret_cast<std::uint64_t>(dup_evt), 0};
            DWORD rb = 0;
            DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_QUEUE_USER_APC), &req, sizeof(req), nullptr, 0, &rb, nullptr);
        }
        if (WaitForSingleObject(evt.handle, 200) == WAIT_OBJECT_0) {
            hi = mid;
        } else {
            lo = mid;
        }
    }

    if (alertable_tid == 0) {
        out_err = "No alertable thread found for MEM_IMAGE APC";
        return false;
    }

    // 2. Collect all PAGE_NOACCESS / PAGE_GUARD committed pages
    std::vector<std::uintptr_t> guarded_pages;
    std::uintptr_t cursor = base;
    const std::uintptr_t end = base + size;
    while (cursor < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(proc.handle, reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi))) {
            cursor += rbx_fault::kPageSize;
            continue;
        }
        std::uintptr_t region_end = std::min(end, reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize);
        if (mbi.State == MEM_COMMIT && ((mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)) {
            for (std::uintptr_t p = cursor; p < region_end; p += rbx_fault::kPageSize) {
                guarded_pages.push_back(p);
            }
        }
        cursor = region_end;
    }

    std::cout << "[*] Found alertable TID " << alertable_tid << " | Touching "
              << guarded_pages.size() << " guarded pages via MEM_IMAGE APC (IsBadReadPtr)..." << std::endl;

    constexpr std::size_t kBatch = 512;
    for (std::size_t i = 0; i < guarded_pages.size(); i += kBatch) {
        std::size_t batch_end = std::min(guarded_pages.size(), i + kBatch);
        ResetEvent(evt.handle);
        for (std::size_t j = i; j < batch_end; ++j) {
            RblxQueueApcReq req{alertable_tid, fn_is_bad_read, static_cast<std::uint64_t>(guarded_pages[j]), 1ULL};
            DWORD rb = 0;
            DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_QUEUE_USER_APC), &req, sizeof(req), nullptr, 0, &rb, nullptr);
        }
        RblxQueueApcReq done_req{alertable_tid, fn_set_event, reinterpret_cast<std::uint64_t>(dup_evt), 0};
        DWORD rb = 0;
        DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_QUEUE_USER_APC), &done_req, sizeof(done_req), nullptr, 0, &rb, nullptr);
        if (WaitForSingleObject(evt.handle, 3000) != WAIT_OBJECT_0) {
            out_err = "MEM_IMAGE APC batch timed out at " + std::to_string(i) + "/" + std::to_string(guarded_pages.size());
            return false;
        }
        if ((batch_end % 4096) == 0 || batch_end == guarded_pages.size()) {
            std::cout << "\r[*] MEM_IMAGE APC faulted: " << batch_end << "/" << guarded_pages.size() << std::flush;
        }
    }
    if (!guarded_pages.empty()) std::cout << "\n";
    return true;
}

static bool dump_via_kdrv(DWORD pid,
                          std::uintptr_t base,
                          std::uint32_t size,
                          DumpStats& stats,
                          std::vector<std::uint8_t>& out_image,
                          std::string& out_err) {
    HandleGuard drv(CreateFileW(
        RBLX_KDRV_USER_PATH, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!drv) {
        out_err = "CreateFileW(\\\\.\\RblxDumpDrv) failed: " + last_error_str();
        return false;
    }

    RblxPingOut ping{};
    DWORD bytes = 0;
    if (!DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_PING), nullptr, 0, &ping, sizeof(ping), &bytes, nullptr) ||
        ping.magic != 0x5242584B) {
        out_err = "Kernel driver ping failed: " + last_error_str();
        return false;
    }

    out_image.assign(size, 0);
    stats = DumpStats{};
    const std::uint32_t total_pages =
        static_cast<std::uint32_t>((static_cast<std::size_t>(size) + rbx_fault::kPageSize - 1) / rbx_fault::kPageSize);

    RblxDumpPageResp resp{};
    for (std::uint32_t idx = 0; idx < total_pages; ++idx) {
        const std::size_t offset = static_cast<std::size_t>(idx) * rbx_fault::kPageSize;
        const std::uint32_t step = static_cast<std::uint32_t>(
            std::min<std::size_t>(rbx_fault::kPageSize, size - offset));

        RblxDumpPageReq req{};
        req.pid = pid;
        req.page_va = static_cast<unsigned long long>(base + offset);
        req.size = step;
        req.allow_unprotect = 1;

        DWORD ret_bytes = 0;
        if (DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_DUMP_PAGE), &req, sizeof(req), &resp, sizeof(resp), &ret_bytes, nullptr) &&
            resp.bytes_read > 0) {
            std::memcpy(out_image.data() + offset, resp.data, std::min<std::size_t>(step, resp.bytes_read));
            if (resp.status_tag == 0) {
                ++stats.direct;
            } else {
                ++stats.unprotected;
            }
        } else {
            ++stats.failed;
        }

        if ((idx % 4096) == 0 && idx > 0) {
            std::cout << "\r[*] Kernel dumping pages: " << idx << "/" << total_pages << std::flush;
        }
    }
    if (total_pages >= 4096) std::cout << "\n";
    return true;
}

static std::vector<InstanceCandidate> scan_live_instances(
    const RemoteProcess& proc,
    std::uintptr_t image_base,
    const std::vector<RttiVtableEntry>& rtti) {

    static const char* kKeyClasses[] = {
        "DataModel@RBX@@",
        "VisualEngine@",
        "TaskScheduler@RBX@@",
        "ScriptContext@RBX@@",
        "Workspace@RBX@@",
        "Players@RBX@@",
        "Lighting@RBX@@",
        "RunService@RBX@@"
    };

    std::unordered_map<std::uintptr_t, std::string> vtable_map;
    for (const auto& e : rtti) {
        for (const char* key : kKeyClasses) {
            if (e.class_name.find(key) != std::string::npos) {
                vtable_map.emplace(image_base + e.vtable_rva, demangle_rtti_name(e.class_name));
                break;
            }
        }
    }

    std::vector<InstanceCandidate> hits;
    if (vtable_map.empty()) return hits;

    SYSTEM_INFO si{};
    GetSystemInfo(&si);
    std::uintptr_t addr = reinterpret_cast<std::uintptr_t>(si.lpMinimumApplicationAddress);
    const std::uintptr_t max_addr = reinterpret_cast<std::uintptr_t>(si.lpMaximumApplicationAddress);

    constexpr std::size_t kChunkSize = 1024 * 1024;
    std::vector<std::uint8_t> buf(kChunkSize);
    std::unordered_map<std::string, int> per_class_count;

    while (addr < max_addr && hits.size() < 512) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(proc.handle(), reinterpret_cast<LPCVOID>(addr), &mbi, sizeof(mbi))) {
            addr += 0x10000;
            continue;
        }

        const std::uintptr_t region_end = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        const bool readable = (mbi.State == MEM_COMMIT) &&
                              ((mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE)) != 0) &&
                              ((mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) == 0);

        if (readable && mbi.RegionSize <= 64ULL * 1024 * 1024) {
            std::uintptr_t cur = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            while (cur < region_end && hits.size() < 512) {
                std::size_t to_read = std::min<std::size_t>(kChunkSize, region_end - cur);
                std::size_t n = 0;
                if (proc.read_bytes(cur, buf.data(), to_read, &n) && n >= 8) {
                    for (std::size_t off = 0; off + 8 <= n; off += 8) {
                        std::uintptr_t val = 0;
                        std::memcpy(&val, buf.data() + off, sizeof(val));
                        auto it = vtable_map.find(val);
                        if (it != vtable_map.end()) {
                            int& cnt = per_class_count[it->second];
                            if (cnt < 16) {
                                ++cnt;
                                hits.push_back({cur + off, val, it->second});
                            }
                        }
                    }
                }
                cur += to_read;
            }
        }
        addr = region_end;
    }

    std::sort(hits.begin(), hits.end(), [](const InstanceCandidate& a, const InstanceCandidate& b) {
        if (a.demangled_name != b.demangled_name) return a.demangled_name < b.demangled_name;
        return a.address < b.address;
    });
    return hits;
}

struct IatThunkBlock {
    std::uint32_t first_thunk_rva = 0;
    std::string dll_name;
    std::vector<std::string> func_names;
};

static std::uint32_t pe_rva_to_raw(const IMAGE_NT_HEADERS64* nt, std::uint32_t rva, std::size_t file_sz) {
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        std::uint32_t start = sec[i].VirtualAddress;
        std::uint32_t span = std::max(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
        if (rva >= start && rva < start + span) {
            std::uint32_t raw = sec[i].PointerToRawData + (rva - start);
            return (raw < file_sz) ? raw : 0;
        }
    }
    return 0;
}

static std::uint32_t reconstruct_iat(std::vector<std::uint8_t>& image,
                                     const std::vector<ModuleInfo>& modules,
                                     const ModuleInfo* main_mod,
                                     const std::vector<SectionSlice>& sections,
                                     std::uint32_t& out_dll_count) {
    out_dll_count = 0;
    if (image.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
    const std::size_t hdr_needed = static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) +
                                   static_cast<std::size_t>(nt->FileHeader.NumberOfSections + 1) * sizeof(IMAGE_SECTION_HEADER);
    if (hdr_needed > nt->OptionalHeader.SizeOfHeaders) return 0;

    // 1. Map live export VAs -> (dll_name, func_name) from all loaded system/dependency DLLs
    std::unordered_map<std::uintptr_t, std::pair<std::string, std::string>> export_map;
    for (const auto& m : modules) {
        if (&m == main_mod) continue;
        std::string low = to_lower(m.name);
        if (low == "robloxplayerbeta.dll" || low == "robloxplayerbeta.exe") continue;

        std::ifstream ifs(m.path, std::ios::binary | std::ios::ate);
        if (!ifs) continue;
        const auto fsz = static_cast<std::size_t>(ifs.tellg());
        if (fsz < sizeof(IMAGE_DOS_HEADER)) continue;
        ifs.seekg(0);
        std::vector<std::uint8_t> dll(fsz);
        ifs.read(reinterpret_cast<char*>(dll.data()), static_cast<std::streamsize>(fsz));

        const auto* d_dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(dll.data());
        if (d_dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
        const auto* d_nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(dll.data() + d_dos->e_lfanew);
        if (d_nt->Signature != IMAGE_NT_SIGNATURE || d_nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) continue;

        const auto& exp_dir_dd = d_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (exp_dir_dd.VirtualAddress == 0 || exp_dir_dd.Size == 0) continue;
        std::uint32_t exp_raw = pe_rva_to_raw(d_nt, exp_dir_dd.VirtualAddress, fsz);
        if (!exp_raw || exp_raw + sizeof(IMAGE_EXPORT_DIRECTORY) > fsz) continue;

        const auto* exp_dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(dll.data() + exp_raw);
        std::uint32_t funcs_raw = pe_rva_to_raw(d_nt, exp_dir->AddressOfFunctions, fsz);
        std::uint32_t names_raw = pe_rva_to_raw(d_nt, exp_dir->AddressOfNames, fsz);
        std::uint32_t ords_raw = pe_rva_to_raw(d_nt, exp_dir->AddressOfNameOrdinals, fsz);
        if (!funcs_raw || !names_raw || !ords_raw) continue;

        for (DWORD i = 0; i < exp_dir->NumberOfNames; ++i) {
            if (names_raw + (i + 1) * 4 > fsz || ords_raw + (i + 1) * 2 > fsz) break;
            std::uint32_t name_rva = 0;
            std::uint16_t ord = 0;
            std::memcpy(&name_rva, dll.data() + names_raw + i * 4, 4);
            std::memcpy(&ord, dll.data() + ords_raw + i * 2, 2);
            if (ord >= exp_dir->NumberOfFunctions || funcs_raw + (ord + 1) * 4 > fsz) continue;

            std::uint32_t fn_rva = 0;
            std::memcpy(&fn_rva, dll.data() + funcs_raw + ord * 4, 4);
            if (fn_rva == 0) continue;
            // Skip forwarded exports
            if (fn_rva >= exp_dir_dd.VirtualAddress && fn_rva < exp_dir_dd.VirtualAddress + exp_dir_dd.Size) continue;

            std::uint32_t name_raw = pe_rva_to_raw(d_nt, name_rva, fsz);
            if (!name_raw) continue;
            std::string fn_name(reinterpret_cast<const char*>(dll.data() + name_raw));
            if (fn_name.empty()) continue;

            std::uintptr_t va = m.base + fn_rva;
            auto it = export_map.find(va);
            if (it == export_map.end() || (!fn_name.empty() && fn_name[0] != '_' && it->second.second[0] == '_')) {
                export_map[va] = {m.name, std::move(fn_name)};
            }
        }

        // Also index ordinal-only exports not covered by AddressOfNames
        for (DWORD ord_idx = 0; ord_idx < exp_dir->NumberOfFunctions; ++ord_idx) {
            if (funcs_raw + (ord_idx + 1) * 4 > fsz) break;
            std::uint32_t fn_rva = 0;
            std::memcpy(&fn_rva, dll.data() + funcs_raw + ord_idx * 4, 4);
            if (fn_rva == 0) continue;
            if (fn_rva >= exp_dir_dd.VirtualAddress && fn_rva < exp_dir_dd.VirtualAddress + exp_dir_dd.Size) continue;
            std::uintptr_t va = m.base + fn_rva;
            if (export_map.find(va) == export_map.end()) {
                export_map[va] = {m.name, "ord_" + std::to_string(exp_dir->Base + ord_idx)};
            }
        }
    }
    if (export_map.empty()) return 0;

    // 2. Scan .rdata and .didat for live IAT thunk blocks
    std::vector<IatThunkBlock> blocks;
    for (const char* sec_name : {".rdata", ".didat"}) {
        const SectionSlice* s = find_section(sections, sec_name);
        if (!s) continue;
        const std::uint32_t s_begin = s->rva;
        const std::uint32_t s_end = std::min<std::uint32_t>(static_cast<std::uint32_t>(image.size()), s_begin + s->virtual_size);

        IatThunkBlock cur{};
        for (std::uint32_t rva = s_begin; rva + 8 <= s_end; rva += 8) {
            std::uint64_t val = 0;
            std::memcpy(&val, image.data() + rva, 8);
            auto it = export_map.find(static_cast<std::uintptr_t>(val));
            if (it != export_map.end()) {
                if (cur.func_names.empty()) {
                    cur.first_thunk_rva = rva;
                    cur.dll_name = it->second.first;
                    cur.func_names.push_back(it->second.second);
                } else if (cur.dll_name == it->second.first) {
                    cur.func_names.push_back(it->second.second);
                } else {
                    if (cur.func_names.size() >= 2) blocks.push_back(std::move(cur));
                    cur = IatThunkBlock{rva, it->second.first, {it->second.second}};
                }
            } else {
                if (!cur.func_names.empty()) {
                    if (cur.func_names.size() >= 2 || val == 0 ||
                        (!blocks.empty() && cur.first_thunk_rva - (blocks.back().first_thunk_rva +
                         static_cast<std::uint32_t>(blocks.back().func_names.size()) * 8) <= 0x200)) {
                        blocks.push_back(std::move(cur));
                    }
                    cur = IatThunkBlock{};
                }
            }
        }
        if (!cur.func_names.empty() &&
            (cur.func_names.size() >= 2 ||
             (!blocks.empty() && cur.first_thunk_rva - (blocks.back().first_thunk_rva +
              static_cast<std::uint32_t>(blocks.back().func_names.size()) * 8) <= 0x200))) {
            blocks.push_back(std::move(cur));
        }
    }

    if (blocks.empty()) return 0;

    // 3. Build .idata section (IMAGE_IMPORT_DESCRIPTOR[] + ILT[] + DLL names + IMAGE_IMPORT_BY_NAME[])
    const std::uint32_t idata_va = static_cast<std::uint32_t>((image.size() + 0xFFFULL) & ~0xFFFULL);
    std::vector<std::uint8_t> idata;
    const std::size_t desc_bytes = (blocks.size() + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR);
    idata.resize(desc_bytes, 0);

    std::uint32_t total_imports = 0;
    for (std::size_t bi = 0; bi < blocks.size(); ++bi) {
        const auto& blk = blocks[bi];
        total_imports += static_cast<std::uint32_t>(blk.func_names.size());

        // Write DLL name
        const std::uint32_t dll_name_rva = idata_va + static_cast<std::uint32_t>(idata.size());
        idata.insert(idata.end(), blk.dll_name.begin(), blk.dll_name.end());
        idata.push_back(0);
        while ((idata.size() & 7) != 0) idata.push_back(0);

        // Reserve ILT (OriginalFirstThunk)
        const std::uint32_t ilt_off = static_cast<std::uint32_t>(idata.size());
        const std::uint32_t ilt_rva = idata_va + ilt_off;
        idata.resize(idata.size() + (blk.func_names.size() + 1) * 8, 0);

        for (std::size_t fi = 0; fi < blk.func_names.size(); ++fi) {
            if ((idata.size() & 1) != 0) idata.push_back(0);
            const std::uint32_t ibn_rva = idata_va + static_cast<std::uint32_t>(idata.size());
            idata.push_back(0); // Hint low
            idata.push_back(0); // Hint high
            idata.insert(idata.end(), blk.func_names[fi].begin(), blk.func_names[fi].end());
            idata.push_back(0);

            std::uint64_t thunk_val = ibn_rva;
            std::memcpy(idata.data() + ilt_off + fi * 8, &thunk_val, 8);
        }

        IMAGE_IMPORT_DESCRIPTOR desc{};
        desc.OriginalFirstThunk = ilt_rva;
        desc.Name = dll_name_rva;
        desc.FirstThunk = blk.first_thunk_rva;
        std::memcpy(idata.data() + bi * sizeof(IMAGE_IMPORT_DESCRIPTOR), &desc, sizeof(desc));
    }

    const std::uint32_t idata_vsize = static_cast<std::uint32_t>(idata.size());
    const std::uint32_t idata_aligned = (idata_vsize + 0xFFFU) & ~0xFFFU;
    image.resize(idata_va + idata_aligned, 0);
    std::memcpy(image.data() + idata_va, idata.data(), idata.size());

    // Refresh headers after resize
    dos = reinterpret_cast<IMAGE_DOS_HEADER*>(image.data());
    nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(image.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    WORD idx = nt->FileHeader.NumberOfSections;
    std::memset(&sec[idx], 0, sizeof(IMAGE_SECTION_HEADER));
    std::memcpy(sec[idx].Name, ".idata", 6);
    sec[idx].Misc.VirtualSize = idata_vsize;
    sec[idx].VirtualAddress = idata_va;
    sec[idx].SizeOfRawData = idata_vsize;
    sec[idx].PointerToRawData = idata_va;
    sec[idx].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    nt->FileHeader.NumberOfSections = idx + 1;
    nt->OptionalHeader.SizeOfImage = idata_va + idata_aligned;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = idata_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size = static_cast<DWORD>(desc_bytes);

    out_dll_count = static_cast<std::uint32_t>(blocks.size());
    return total_imports;
}

} // namespace rbx_dump

int main(int argc, char* argv[]) {
    using namespace rbx_dump;

    std::string proc_name = "RobloxPlayerBeta.exe";
    std::string target_mod_name;
    std::optional<DWORD> explicit_pid;
    fs::path out_dir = "dump_out";
    fs::path exe_dir = fs::path(argv[0]).parent_path();
    fs::path stub_dll = exe_dir.empty() ? fs::path("rblx_pic_stub.dll") : (exe_dir / "rblx_pic_stub.dll");
    fs::path agent_dll = exe_dir.empty() ? fs::path("rblx_fault_agent.dll") : (exe_dir / "rblx_fault_agent.dll");
    bool external_only = false;
    bool use_kdrv = false;
    bool unload_kdrv = false;
    bool write_pe = true;
    bool scan_instances = true;

    for (int i = 1; i < argc; ++i) {
        std::string_view arg = argv[i];
        if (arg == "--pid" && i + 1 < argc) {
            explicit_pid = static_cast<DWORD>(std::stoul(argv[++i]));
        } else if (arg == "--proc" && i + 1 < argc) {
            proc_name = argv[++i];
        } else if (arg == "--module" && i + 1 < argc) {
            target_mod_name = argv[++i];
        } else if (arg == "--out" && i + 1 < argc) {
            out_dir = argv[++i];
        } else if (arg == "--agent" && i + 1 < argc) {
            agent_dll = argv[++i];
        } else if (arg == "--kdrv") {
            use_kdrv = true;
        } else if (arg == "--unload-kdrv") {
            unload_kdrv = true;
        } else if (arg == "--external-only") {
            external_only = true;
        } else if (arg == "--no-pe") {
            write_pe = false;
        } else if (arg == "--no-instances") {
            scan_instances = false;
        } else if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        }
    }

    if (unload_kdrv) {
        HandleGuard drv(CreateFileW(
            RBLX_KDRV_USER_PATH, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!drv) {
            std::cerr << "[!] Failed to open " << "\\\\.\\RblxDumpDrv" << ": " << last_error_str() << "\n";
            return 1;
        }
        DWORD ret_b = 0;
        if (!DeviceIoControl(drv.handle, static_cast<DWORD>(IOCTL_RBLX_UNLOAD), nullptr, 0, nullptr, 0, &ret_b, nullptr)) {
            std::cerr << "[!] IOCTL_RBLX_UNLOAD failed: " << last_error_str() << "\n";
            return 1;
        }
        std::cout << "[+] Unloaded \\\\.\\RblxDumpDrv device and driver object cleanly.\n";
        return 0;
    }

    std::optional<DWORD> pid = explicit_pid ? explicit_pid : find_process_by_name(proc_name);
    if (!pid) {
        std::cerr << "[!] Target process not found: " << proc_name << "\n";
        return 1;
    }

    RemoteProcess proc(*pid);
    if (!proc.valid()) {
        std::cerr << "[!] OpenProcess failed for PID " << *pid << ": " << last_error_str() << "\n";
        return 1;
    }

    if (!proc.is_x64()) {
        std::cerr << "[!] Target process is WoW64 (32-bit); x64 target required.\n";
        return 1;
    }

    auto modules = enumerate_modules(*pid);
    if (modules.empty()) {
        std::cerr << "[!] Failed to enumerate modules: " << last_error_str() << "\n";
        return 1;
    }

    const std::string wanted_mod = target_mod_name.empty() ? proc_name : target_mod_name;
    const ModuleInfo* main_mod = nullptr;
    for (const auto& m : modules) {
        if (to_lower(m.name) == to_lower(wanted_mod)) {
            main_mod = &m;
            break;
        }
    }
    if (!main_mod) {
        if (!target_mod_name.empty()) {
            std::cerr << "[!] Module not found in PID " << *pid << ": " << target_mod_name << "\n";
            return 1;
        }
        main_mod = &modules.front();
    }

    std::cout << "[+] Attached PID " << *pid << " | Main: " << main_mod->name
              << " @ 0x" << std::hex << main_mod->base
              << " (size: 0x" << main_mod->size << std::dec
              << ", vm_op=" << (proc.can_protect() ? "yes" : "no") << ")" << std::endl;

    fs::create_directories(out_dir);

    auto t0 = std::chrono::steady_clock::now();
    DumpStats stats{};
    std::vector<std::uint8_t> image;

    if (use_kdrv) {
        std::string touch_err;
        if (touch_pages_via_mem_image_apc(*pid, main_mod->base, main_mod->size, touch_err)) {
            std::cout << "[+] MEM_IMAGE APC page-fault touch completed.\n";
        } else {
            std::cerr << "[!] MEM_IMAGE APC touch skipped (" << touch_err << ")\n";
        }

        std::string kdrv_err;
        if (dump_via_kdrv(*pid, main_mod->base, main_mod->size, stats, image, kdrv_err)) {
            std::cout << "[+] Kernel driver dump completed.\n";
        } else {
            std::cerr << "[!] Kernel driver unavailable (" << kdrv_err
                      << "); falling back...\n";
        }
    }

    if (image.empty() && !external_only) {
        std::string stub_err;
        if (dump_via_pic_stub(*pid, main_mod->base, main_mod->size, stub_dll, true, false, stats, image, stub_err)) {
            std::cout << "[+] In-process PIC page-fault stub completed.\n";
        } else {
            std::cerr << "[!] PIC stub unavailable (" << stub_err << "); trying DLL agent...\n";
            std::string agent_err;
            if (dump_via_fault_agent(*pid, main_mod->base, main_mod->size, agent_dll, stats, image, agent_err)) {
                std::cout << "[+] In-process page-fault agent completed.\n";
            } else {
                std::cerr << "[!] Page-fault agent unavailable (" << agent_err
                          << "); falling back to external VirtualProtectEx + RPM.\n";
            }
        }
    }

    if (image.empty()) {
        image = proc.dump_region_external(main_mod->base, main_mod->size, stats);
    }

    auto t1 = std::chrono::steady_clock::now();
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

    const double pct = stats.total_committed() > 0
        ? (100.0 * static_cast<double>(stats.recovered()) / static_cast<double>(stats.total_committed()))
        : 0.0;

    std::cout << "[+] Snapshot complete in " << ms << " ms ("
              << (stats.used_fault_agent ? "page-fault agent" : "external")
              << ") | coverage: " << std::fixed << std::setprecision(2) << pct << "% "
              << "(direct=" << stats.direct
              << ", faulted=" << stats.faulted
              << ", unprotected=" << stats.unprotected
              << ", failed=" << stats.failed
              << ", uncommitted=" << stats.uncommitted << ")\n";

    std::vector<SectionSlice> sections;
    std::uint32_t pe_size = 0;
    if (!parse_pe_sections(image, sections, pe_size)) {
        std::cerr << "[!] Failed to parse PE64 headers from dumped image.\n";
        return 1;
    }

    if (write_pe) {
        if (to_lower(main_mod->name).ends_with(".exe")) {
            std::uint32_t iat_dlls = 0;
            std::uint32_t iat_funcs = reconstruct_iat(image, modules, main_mod, sections, iat_dlls);
            if (iat_funcs > 0) {
                std::cout << "[+] Reconstructed IAT (.idata): " << iat_funcs
                          << " imports across " << iat_dlls << " DLL blocks.\n";
            }
        }
        fs::path pe_path = out_dir / (main_mod->name + ".dump.exe");
        if (write_reconstructed_pe(pe_path, image)) {
            std::cout << "[+] Reconstructed PE written: " << pe_path.string() << "\n";
        } else {
            std::cerr << "[!] Failed to write PE file: " << pe_path.string() << "\n";
        }
    }

    auto rtti = scan_msvc_rtti(image, main_mod->base, sections);
    std::cout << "[+] Discovered " << rtti.size() << " RTTI vtables.\n";

    const std::vector<std::string> anchors = {
        "DataModel", "TaskScheduler", "VisualEngine", "ScriptContext",
        "Workspace", "Players", "Humanoid", "Camera",
        "FFlag", "FInt", "FString", "Luau"
    };
    auto anchor_hits = scan_string_anchors(image, sections, anchors);
    std::cout << "[+] Matched " << anchor_hits.size() << " string anchors with RIP-relative xrefs.\n";

    std::vector<InstanceCandidate> instances;
    if (scan_instances) {
        instances = scan_live_instances(proc, main_mod->base, rtti);
        std::cout << "[+] Found " << instances.size() << " live instance candidates.\n";
    }

    // Write structured summary report
    fs::path report_path = out_dir / "dump_report.txt";
    std::ofstream rep(report_path);
    rep << "Roblox Runtime Dump Report\n";
    rep << "Process: " << main_mod->name << " (PID " << *pid << ")\n";
    rep << "ImageBase: 0x" << std::hex << main_mod->base << " | SizeOfImage: 0x" << pe_size << std::dec << "\n";
    rep << "Pages: " << stats.recovered() << "/" << stats.total_committed()
        << " committed (" << std::fixed << std::setprecision(2) << pct << "%) | "
        << "direct=" << stats.direct
        << ", faulted=" << stats.faulted
        << ", unprotected=" << stats.unprotected
        << ", failed=" << stats.failed
        << ", uncommitted=" << stats.uncommitted << "\n\n";

    rep << "=== Loaded Modules (" << modules.size() << ") ===\n";
    for (const auto& m : modules) {
        rep << "  0x" << std::hex << std::setw(16) << std::setfill('0') << m.base
            << "  0x" << std::setw(8) << m.size << std::dec
            << "  " << m.name << " (" << m.path << ")\n";
    }

    rep << "\n=== PE Sections (" << sections.size() << ") ===\n";
    for (const auto& s : sections) {
        rep << "  " << std::left << std::setw(10) << std::setfill(' ') << s.name << std::right
            << " RVA=0x" << std::hex << std::setw(8) << std::setfill('0') << s.rva
            << " VSize=0x" << std::setw(8) << s.virtual_size
            << " Flags=0x" << std::setw(8) << s.characteristics << std::dec << std::setfill(' ') << "\n";
    }

    rep << "\n=== String Anchors & .text LEA Xrefs ===\n";
    for (const auto& a : anchor_hits) {
        rep << "  \"" << a.anchor << "\" @ RVA 0x" << std::hex << a.string_rva << " -> xrefs:";
        for (std::uint32_t xr : a.xref_func_rvas) {
            rep << " 0x" << xr;
        }
        rep << std::dec << "\n";
    }

    rep << "\n=== Live Instance Candidates (" << instances.size() << ") ===\n";
    for (const auto& inst : instances) {
        rep << "  0x" << std::right << std::hex << std::setw(16) << std::setfill('0') << inst.address
            << "  vtable=0x" << std::setw(16) << inst.vtable_va << std::dec << std::setfill(' ')
            << "  " << inst.demangled_name << "\n";
    }

    rep << "\n=== MSVC RTTI VTables (" << rtti.size() << ") ===\n";
    for (const auto& e : rtti) {
        rep << "  " << demangle_rtti_name(e.class_name)
            << " | VTable=0x" << std::hex << e.vtable_rva
            << " | COL=0x" << e.col_rva
            << " | Methods=" << std::dec << e.methods_rva.size();
        if (!e.methods_rva.empty()) {
            rep << " [0]=0x" << std::hex << e.methods_rva[0] << std::dec;
        }
        rep << "\n";
    }

    rep.close();
    std::cout << "[+] Report written: " << report_path.string() << "\n";

    // Extract live VEH handlers from ntdll!LdrpVectorHandlerList (update-proof KuedHandler RVA)
    const ModuleInfo* hyp_mod = nullptr;
    for (const auto& m : modules) {
        if (to_lower(m.name) == "robloxplayerbeta.dll") {
            hyp_mod = &m;
            break;
        }
    }
    auto vehs = read_remote_veh_handlers(proc.handle());
    if (!vehs.empty()) {
        std::ofstream rep_app(report_path, std::ios::app);
        rep_app << "\n=== Live VEH Handlers (" << vehs.size() << ") ===\n";
        for (std::uintptr_t vh : vehs) {
            if (hyp_mod && vh >= hyp_mod->base && vh < hyp_mod->base + hyp_mod->size) {
                std::uint32_t rva = static_cast<std::uint32_t>(vh - hyp_mod->base);
                std::cout << "[+] Hyperion VEH (KuedHandler): 0x" << std::hex << vh
                          << " (RobloxPlayerBeta.dll+0x" << rva << ")" << std::dec << "\n";
                rep_app << "  0x" << std::hex << vh << " (RobloxPlayerBeta.dll+0x" << rva << ")" << std::dec << "\n";
            } else {
                rep_app << "  0x" << std::hex << vh << std::dec << "\n";
            }
        }
    }

    // Also inspect ntdll!KiUserExceptionDispatcher in target for Hyperion's direct hook
    HMODULE nt_mod = GetModuleHandleW(L"ntdll.dll");
    if (nt_mod) {
        auto kued_va = reinterpret_cast<std::uintptr_t>(GetProcAddress(nt_mod, "KiUserExceptionDispatcher"));
        std::uint8_t remote_kued[32]{};
        std::uint8_t local_kued[32]{};
        if (kued_va && proc.read_bytes(kued_va, remote_kued, sizeof(remote_kued))) {
            std::memcpy(local_kued, reinterpret_cast<const void*>(kued_va), sizeof(local_kued));
            if (std::memcmp(remote_kued, local_kued, sizeof(local_kued)) != 0) {
                auto decode_jmp = [&](std::uintptr_t at, const std::uint8_t* code) -> std::uintptr_t {
                    if (code[0] == 0xE9) {
                        std::int32_t rel = 0;
                        std::memcpy(&rel, code + 1, 4);
                        return at + 5 + rel;
                    }
                    if (code[0] == 0xFF && code[1] == 0x25) {
                        std::int32_t disp = 0;
                        std::memcpy(&disp, code + 2, 4);
                        std::uint64_t ptr = 0;
                        if (proc.read(at + 6 + disp, ptr)) return static_cast<std::uintptr_t>(ptr);
                    }
                    if (code[0] == 0x48 && code[1] == 0xB8 && code[10] == 0xFF && code[11] == 0xE0) {
                        std::uint64_t imm = 0;
                        std::memcpy(&imm, code + 2, 8);
                        return static_cast<std::uintptr_t>(imm);
                    }
                    if (code[0] == 0x49 && code[1] == 0xBB && code[10] == 0x41 && code[11] == 0xFF && code[12] == 0xE3) {
                        std::uint64_t imm = 0;
                        std::memcpy(&imm, code + 2, 8);
                        return static_cast<std::uintptr_t>(imm);
                    }
                    return 0;
                };

                std::uintptr_t hook_target = decode_jmp(kued_va, remote_kued);
                for (int hop = 0; hop < 3 && hook_target; ++hop) {
                    if (hyp_mod && hook_target >= hyp_mod->base && hook_target < hyp_mod->base + hyp_mod->size) break;
                    std::uint8_t hop_bytes[32]{};
                    if (!proc.read_bytes(hook_target, hop_bytes, sizeof(hop_bytes))) break;
                    std::uintptr_t next = decode_jmp(hook_target, hop_bytes);
                    if (!next) break;
                    hook_target = next;
                }

                std::ofstream rep_app(report_path, std::ios::app);
                rep_app << "\n=== KiUserExceptionDispatcher Hook ===\n  bytes:";
                std::cout << "[+] ntdll!KiUserExceptionDispatcher patched in target -> ";
                if (hook_target && hyp_mod && hook_target >= hyp_mod->base && hook_target < hyp_mod->base + hyp_mod->size) {
                    // Check if wrapper starts with cld; lea rcx, [rsp+...]; mov rdx, rsp; call rel32
                    std::uint8_t wrap[32]{};
                    if (proc.read_bytes(hook_target, wrap, sizeof(wrap))) {
                        for (int wi = 0; wi < 24; ++wi) {
                            if (wrap[wi] == 0xE8) {
                                std::int32_t rel = 0;
                                std::memcpy(&rel, wrap + wi + 1, 4);
                                std::uintptr_t inner = hook_target + wi + 5 + rel;
                                if (inner >= hyp_mod->base && inner < hyp_mod->base + hyp_mod->size) {
                                    hook_target = inner;
                                }
                                break;
                            }
                        }
                    }
                    std::uint32_t rva = static_cast<std::uint32_t>(hook_target - hyp_mod->base);
                    std::cout << "[+] ntdll!KiUserExceptionDispatcher -> 0x" << std::hex << hook_target
                              << " (RobloxPlayerBeta.dll+0x" << rva << ")" << std::dec << "\n";
                    rep_app << " target=0x" << std::hex << hook_target << " (RobloxPlayerBeta.dll+0x" << rva << ")" << std::dec << "\n";
                } else {
                    std::cout << "target=0x" << std::hex << hook_target << std::dec << "\n";
                    for (int i = 0; i < 16; ++i) rep_app << " " << std::hex << std::setw(2) << std::setfill('0') << (int)remote_kued[i];
                    rep_app << std::dec << "\n";
                }
            }
        }
    }
    return 0;
}
