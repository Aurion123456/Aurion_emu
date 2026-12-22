// tools/rblx_dumper/decrypt_rbx.cpp
// C++20 / Windows x64 / MSVC
// Update-proof native static+live-paged .text decryptor using Unicorn Engine.

#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <tlhelp32.h>
#include <intrin.h>
#include <unicorn/unicorn.h>
#include <unicorn/x86.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr std::uint32_t kPageSize = 0x1000;
constexpr std::uint32_t kClusterSize = 0x8000;
constexpr std::uint64_t kHeapBase = 0x3000000000ULL;
constexpr std::uint64_t kStackBase = 0x0000001000000000ULL;
constexpr std::uint64_t kTebBase = 0x0000002000000000ULL;
constexpr std::uint64_t kPebBase = 0x0000002000010000ULL;
constexpr std::uint64_t kKuserShared = 0x7ffe0000ULL;

struct SectionEntry {
    std::string name;
    std::uint32_t va = 0;
    std::uint32_t vsize = 0;
    std::uint32_t ra = 0;
    std::uint32_t rsize = 0;
};

struct DecryptConfig {
    std::uint64_t exe_base = 0;
    std::uint32_t exe_size = 0;
    std::uint32_t text_rva = 0;
    std::uint32_t text_size = 0;
    std::uint32_t text_end = 0;
    std::uint32_t pdata_rva = 0;
    std::uint32_t pdata_size = 0;
    std::uint32_t pdata_end = 0;

    std::uint64_t dll_base = 0;
    std::uint32_t dll_size = 0;
    std::uint32_t data_va = 0;
    std::uint32_t data_end = 0;
    std::uint32_t byf_va = 0;
    std::uint32_t byf_end = 0;
    std::uint32_t ret1 = 0;
    std::uint32_t rep_memset_rva = 0;

    std::vector<std::uint32_t> heap_calls;
    std::vector<std::uint32_t> kued_cands;

    std::uint64_t secret_base = 0;
    std::uint32_t kued_handler = 0;
};

class LivePageCache {
public:
    explicit LivePageCache(DWORD pid) {
        if (pid != 0) {
            proc_ = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        }
    }
    ~LivePageCache() {
        if (proc_) CloseHandle(proc_);
    }
    bool valid() const { return proc_ != nullptr; }

    bool get_page(std::uint64_t page_va, std::vector<std::uint8_t>& out_page) {
        if (!proc_) return false;
        {
            std::shared_lock lock(mtx_);
            auto it = cache_.find(page_va);
            if (it != cache_.end()) {
                if (it->second.empty()) return false;
                out_page = it->second;
                return true;
            }
        }
        std::vector<std::uint8_t> buf(kPageSize, 0);
        SIZE_T n = 0;
        bool ok = ReadProcessMemory(proc_, reinterpret_cast<LPCVOID>(page_va), buf.data(), kPageSize, &n) && n > 0;
        {
            std::unique_lock lock(mtx_);
            if (ok) {
                cache_[page_va] = buf;
                out_page = std::move(buf);
            } else {
                cache_[page_va] = {};
            }
        }
        return ok;
    }

private:
    HANDLE proc_ = nullptr;
    std::shared_mutex mtx_;
    std::unordered_map<std::uint64_t, std::vector<std::uint8_t>> cache_;
};

static DWORD find_roblox_pid() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32 pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (_stricmp(pe.szExeFile, "RobloxPlayerBeta.exe") == 0) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

static std::vector<std::uint8_t> read_file_bytes(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary | std::ios::ate);
    if (!ifs) return {};
    const auto sz = static_cast<std::size_t>(ifs.tellg());
    ifs.seekg(0);
    std::vector<std::uint8_t> buf(sz);
    ifs.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz));
    return buf;
}

static bool parse_pe64(const std::vector<std::uint8_t>& data,
                       std::uint64_t& image_base,
                       std::uint32_t& image_size,
                       std::vector<SectionEntry>& sections,
                       const IMAGE_NT_HEADERS64*& out_nt) {
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0 || static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > data.size())
        return false;

    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return false;

    image_base = nt->OptionalHeader.ImageBase;
    image_size = nt->OptionalHeader.SizeOfImage;
    out_nt = nt;

    sections.clear();
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char nm[9]{};
        std::memcpy(nm, sec[i].Name, 8);
        sections.push_back({nm, sec[i].VirtualAddress, sec[i].Misc.VirtualSize, sec[i].PointerToRawData, sec[i].SizeOfRawData});
    }
    return true;
}

static const SectionEntry* find_sec(const std::vector<SectionEntry>& secs, const char* name) {
    for (const auto& s : secs) {
        if (s.name == name) return &s;
    }
    return nullptr;
}

static double calc_entropy(const std::uint8_t* data, std::size_t len) {
    if (len == 0) return 0.0;
    std::uint32_t counts[256]{};
    for (std::size_t i = 0; i < len; ++i) ++counts[data[i]];
    double ent = 0.0;
    const double n = static_cast<double>(len);
    for (std::uint32_t c : counts) {
        if (c > 0) {
            double p = static_cast<double>(c) / n;
            ent -= p * std::log2(p);
        }
    }
    return ent;
}

static std::uint32_t find_heap_alloc_iat_rva(const std::vector<std::uint8_t>& h_bytes, const IMAGE_NT_HEADERS64* nt) {
    const auto& imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0 || imp_dir.Size == 0) return 0;

    for (std::size_t off = imp_dir.VirtualAddress; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= h_bytes.size(); off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        const auto* desc = reinterpret_cast<const IMAGE_IMPORT_DESCRIPTOR*>(h_bytes.data() + off);
        if (desc->Name == 0 && desc->FirstThunk == 0) break;
        std::uint32_t oft = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        std::uint32_t ft = desc->FirstThunk;
        if (!oft || !ft) continue;

        for (std::size_t idx = 0; oft + idx * 8 + 8 <= h_bytes.size() && ft + idx * 8 + 8 <= h_bytes.size(); ++idx) {
            std::uint64_t thunk = 0;
            std::memcpy(&thunk, h_bytes.data() + oft + idx * 8, 8);
            if (thunk == 0) break;
            if ((thunk & IMAGE_ORDINAL_FLAG64) != 0) continue;
            const std::size_t hint_rva = static_cast<std::size_t>(thunk & 0x7FFFFFFFULL);
            if (hint_rva + 2 + 9 <= h_bytes.size()) {
                if (std::strcmp(reinterpret_cast<const char*>(h_bytes.data() + hint_rva + 2), "HeapAlloc") == 0) {
                    return static_cast<std::uint32_t>(ft + idx * 8);
                }
            }
        }
    }
    return 0;
}

static bool analyze_binaries(const std::vector<std::uint8_t>& client_bytes,
                             const std::vector<std::uint8_t>& h_bytes,
                             DecryptConfig& cfg) {
    std::vector<SectionEntry> c_secs, h_secs;
    const IMAGE_NT_HEADERS64* c_nt = nullptr;
    const IMAGE_NT_HEADERS64* h_nt = nullptr;

    if (!parse_pe64(client_bytes, cfg.exe_base, cfg.exe_size, c_secs, c_nt)) return false;
    if (!parse_pe64(h_bytes, cfg.dll_base, cfg.dll_size, h_secs, h_nt)) return false;

    const auto* text_sec = find_sec(c_secs, ".text");
    const auto* data_sec = find_sec(h_secs, ".data");
    const auto* byf_sec = find_sec(h_secs, ".byfron");
    if (!text_sec || !data_sec || !byf_sec) return false;

    cfg.text_rva = text_sec->va;
    cfg.text_size = text_sec->vsize;
    cfg.text_end = (text_sec->va + text_sec->vsize + 0xFFFU) & ~0xFFFU;

    const auto* pdata_sec = find_sec(c_secs, ".pdata");
    if (!pdata_sec) {
        for (const auto& s : c_secs) {
            if (s.name.empty() && s.vsize >= 0x10000 && s.va + 0x1000 <= client_bytes.size() &&
                calc_entropy(client_bytes.data() + s.va, 0x1000) > 7.2) {
                pdata_sec = &s;
                break;
            }
        }
    }
    if (pdata_sec) {
        cfg.pdata_rva = pdata_sec->va;
        cfg.pdata_size = pdata_sec->vsize;
        cfg.pdata_end = (pdata_sec->va + pdata_sec->vsize + 0xFFFU) & ~0xFFFU;
    }
    cfg.data_va = data_sec->va;
    cfg.data_end = (data_sec->va + data_sec->vsize + 0xFFFU) & ~0xFFFU;

    cfg.byf_va = byf_sec->va;
    cfg.byf_end = std::min<std::uint32_t>(static_cast<std::uint32_t>(h_bytes.size()), byf_sec->va + byf_sec->vsize);

    for (std::uint32_t p = cfg.byf_va; p < cfg.byf_end; ++p) {
        if (h_bytes[p] == 0xC3) {
            cfg.ret1 = p;
            break;
        }
    }

    // Locate non-AVX rep stosb memset fallback: push rdi; mov eax, edx; mov rdi, rcx; mov rcx, r8; rep stosb
    static const std::uint8_t kRepMemset[] = {0x57, 0x8B, 0xC2, 0x48, 0x8B, 0xF9, 0x49, 0x8B, 0xC8, 0xF3, 0xAA};
    for (std::uint32_t p = cfg.byf_va; p + sizeof(kRepMemset) <= cfg.byf_end; ++p) {
        if (std::memcmp(h_bytes.data() + p, kRepMemset, sizeof(kRepMemset)) == 0) {
            cfg.rep_memset_rva = p;
            break;
        }
    }

    const std::uint32_t heap_iat_rva = find_heap_alloc_iat_rva(h_bytes, h_nt);
    if (heap_iat_rva != 0) {
        for (std::uint32_t pos = cfg.byf_va; pos + 6 <= cfg.byf_end; ++pos) {
            if (h_bytes[pos] == 0xFF && h_bytes[pos + 1] == 0x15) {
                std::int32_t disp = 0;
                std::memcpy(&disp, h_bytes.data() + pos + 2, 4);
                if (static_cast<std::int64_t>(pos) + 6 + disp == static_cast<std::int64_t>(heap_iat_rva)) {
                    cfg.heap_calls.push_back(pos);
                }
            }
        }
    }

    // Fallback __chkstk prologues if dump_report.txt didn't supply live KuedHandler
    for (std::uint32_t pos = cfg.byf_va + 10; pos + 3 <= cfg.byf_end; ++pos) {
        if (h_bytes[pos] == 0x48 && h_bytes[pos + 1] == 0x29 && h_bytes[pos + 2] == 0xC4 &&
            h_bytes[pos - 10] == 0xB8 && h_bytes[pos - 5] == 0xE8) {
            std::uint32_t fn = pos - 10;
            while (fn > cfg.byf_va) {
                if (fn >= cfg.byf_va + 2 && h_bytes[fn - 2] == 0x41 && h_bytes[fn - 1] >= 0x50 && h_bytes[fn - 1] <= 0x57) {
                    fn -= 2;
                } else if (h_bytes[fn - 1] >= 0x50 && h_bytes[fn - 1] <= 0x57) {
                    fn -= 1;
                } else {
                    break;
                }
            }
            cfg.kued_cands.push_back(fn);
        }
    }

    return cfg.ret1 != 0;
}

struct UcEnvState {
    std::uint64_t heap_ptr = kHeapBase;
    LivePageCache* live_cache = nullptr;
    const DecryptConfig* cfg = nullptr;
    bool capture_ntcontinue = false;
    std::uint64_t last_ntcontinue_rip = 0;
    std::uint64_t last_ntcontinue_rsp = 0;
    std::unordered_map<std::uint64_t, std::vector<std::uint8_t>> mapped_pages;
};

static std::uint32_t get_ntcontinue_ssn() {
    static const std::uint32_t cached = []() -> std::uint32_t {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");
        if (!ntdll) return UINT32_MAX;
        const auto* p = reinterpret_cast<const std::uint8_t*>(GetProcAddress(ntdll, "NtContinue"));
        if (!p) return UINT32_MAX;
        if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8) {
            std::uint32_t ssn = 0;
            std::memcpy(&ssn, p + 4, 4);
            return ssn;
        }
        return UINT32_MAX;
    }();
    return cached;
}

static std::uint32_t patch_dynamic_rsp_traps(std::vector<std::uint8_t>& dll_img) {
    // Dynamically neutralize all `sub rsp, imm8/imm32; jmp short` anti-tamper traps before `pushfq; and [rsp], ~0x100; popfq`
    static constexpr std::uint8_t kTfAnchor[10] = {0x9C, 0x48, 0x81, 0x24, 0x24, 0xFF, 0xFE, 0xFF, 0xFF, 0x9D};
    std::uint32_t patched_traps = 0;
    for (std::size_t p = 9; p + sizeof(kTfAnchor) <= dll_img.size(); ++p) {
        if (std::memcmp(dll_img.data() + p, kTfAnchor, sizeof(kTfAnchor)) != 0) continue;
        if (dll_img[p - 6] == 0x48 && dll_img[p - 5] == 0x83 && dll_img[p - 4] == 0xEC && dll_img[p - 2] == 0xEB) {
            std::memset(dll_img.data() + p - 6, 0x90, 4);
            ++patched_traps;
        } else if (dll_img[p - 9] == 0x48 && dll_img[p - 8] == 0x81 && dll_img[p - 7] == 0xEC && dll_img[p - 2] == 0xEB) {
            std::memset(dll_img.data() + p - 9, 0x90, 7);
            ++patched_traps;
        }
    }
    return patched_traps;
}

static bool hook_unmapped_cb(uc_engine* uc, uc_mem_type type, std::uint64_t address, int, std::int64_t, void* ud) {
    auto* st = reinterpret_cast<UcEnvState*>(ud);
    const std::uint64_t page = address & ~0xFFFULL;
    if (st->mapped_pages.find(page) == st->mapped_pages.end()) {
        uc_mem_map(uc, page, 0x1000, UC_PROT_ALL);
        std::vector<std::uint8_t> live_buf;
        if (st->live_cache && st->live_cache->get_page(page, live_buf)) {
            uc_mem_write(uc, page, live_buf.data(), 0x1000);
            st->mapped_pages.emplace(page, std::move(live_buf));
        } else {
            if (type == UC_MEM_FETCH_UNMAPPED) {
                std::vector<std::uint8_t> rets(0x1000, 0xC3);
                uc_mem_write(uc, page, rets.data(), 0x1000);
            }
            st->mapped_pages.emplace(page, std::vector<std::uint8_t>(0x1000, 0));
        }
    }
    return true;
}

static bool hook_insn_invalid_cb(uc_engine* uc, void* ud) {
    auto* st = reinterpret_cast<UcEnvState*>(ud);
    std::uint64_t rip = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    std::uint8_t b[8]{};
    if (uc_mem_read(uc, rip, b, sizeof(b)) == UC_ERR_OK) {
        // Redirect AVX2 vinsertf128 (C4 E3 7D 18 ...) inside memset to rep stosb fallback
        if (b[0] == 0xC4 && b[1] == 0xE3 && b[2] == 0x7D && b[3] == 0x18 && st->cfg->rep_memset_rva != 0) {
            const std::uint64_t next_ip = st->cfg->dll_base + st->cfg->rep_memset_rva;
            uc_reg_write(uc, UC_X86_REG_RIP, &next_ip);
            return true;
        }
    }
    return false;
}

static void hook_syscall_cb(uc_engine* uc, void* ud) {
    auto* st = reinterpret_cast<UcEnvState*>(ud);
    if (st && st->capture_ntcontinue) {
        std::uint64_t rax = 0;
        uc_reg_read(uc, UC_X86_REG_RAX, &rax);
        const std::uint32_t ntcont_ssn = get_ntcontinue_ssn();
        if (ntcont_ssn != UINT32_MAX && static_cast<std::uint32_t>(rax) == ntcont_ssn) {
            std::uint64_t r10 = 0;
            uc_reg_read(uc, UC_X86_REG_R10, &r10);
            if (r10 != 0) {
                std::uint8_t ctx[0x100]{};
                if (uc_mem_read(uc, r10, ctx, sizeof(ctx)) == UC_ERR_OK) {
                    const std::uint64_t new_rip = *reinterpret_cast<const std::uint64_t*>(ctx + 0xF8);
                    const std::uint64_t new_rsp = *reinterpret_cast<const std::uint64_t*>(ctx + 0x98);
                    if (new_rip != 0) {
                        st->last_ntcontinue_rip = new_rip;
                        st->last_ntcontinue_rsp = new_rsp;
                        uc_emu_stop(uc);
                        return;
                    }
                }
            }
        }
    }
    std::uint64_t zero = 0;
    uc_reg_write(uc, UC_X86_REG_RAX, &zero);
}

static void hook_alloc_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void* ud) {
    auto* st = reinterpret_cast<UcEnvState*>(ud);
    std::uint64_t req_sz = 0;
    uc_reg_read(uc, UC_X86_REG_R8, &req_sz);
    if (req_sz > 0x4000000ULL) {
        uc_emu_stop(uc);
        return;
    }
    const std::uint64_t alloc_sz = (req_sz + 0xFFFULL) & ~0xFFFULL;
    const std::uint64_t alloc_addr = st->heap_ptr;
    st->heap_ptr += alloc_sz + 0x1000ULL;
    if (alloc_sz > 0) {
        std::vector<std::uint8_t> zeros(static_cast<std::size_t>(alloc_sz), 0);
        uc_mem_write(uc, alloc_addr, zeros.data(), zeros.size());
    }
    uc_reg_write(uc, UC_X86_REG_RAX, &alloc_addr);
    const std::uint64_t next_ip = addr + 6;
    uc_reg_write(uc, UC_X86_REG_RIP, &next_ip);
}

struct UcInstance {
    uc_engine* uc = nullptr;
    UcEnvState state;
    ~UcInstance() {
        if (uc) uc_close(uc);
    }
};

static bool init_uc_env(UcInstance& inst,
                        const DecryptConfig& cfg,
                        const std::vector<std::uint8_t>& h_bytes,
                        const std::vector<std::uint8_t>& client_bytes,
                        LivePageCache* live_cache) {
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &inst.uc) != UC_ERR_OK) return false;
    inst.state.live_cache = live_cache;
    inst.state.cfg = &cfg;
    uc_engine* uc = inst.uc;

    const std::size_t dll_sz = (h_bytes.size() + 0xFFFULL) & ~0xFFFULL;
    uc_mem_map(uc, cfg.dll_base, dll_sz, UC_PROT_ALL);
    uc_mem_write(uc, cfg.dll_base, h_bytes.data(), h_bytes.size());

    const std::size_t exe_map_sz = (static_cast<std::size_t>(cfg.exe_size) + 0xFFFFFULL) & ~0xFFFFFULL;
    const std::size_t copy_sz = std::min(client_bytes.size(), exe_map_sz);
    uc_mem_map(uc, cfg.exe_base, exe_map_sz, UC_PROT_ALL);
    uc_mem_write(uc, cfg.exe_base, client_bytes.data(), copy_sz);

    if (cfg.secret_base != 0) {
        uc_mem_map(uc, cfg.secret_base, exe_map_sz, UC_PROT_ALL);
        uc_mem_write(uc, cfg.secret_base, client_bytes.data(), copy_sz);
    }

    uc_mem_map(uc, kStackBase, 0x100000, UC_PROT_ALL);
    uc_mem_map(uc, kTebBase, 0x10000, UC_PROT_ALL);
    uc_mem_map(uc, kPebBase, 0x10000, UC_PROT_ALL);

    std::uint64_t val = kStackBase + 0x100000;
    uc_mem_write(uc, kTebBase + 0x08, &val, 8);
    val = kStackBase;
    uc_mem_write(uc, kTebBase + 0x10, &val, 8);
    val = kTebBase;
    uc_mem_write(uc, kTebBase + 0x30, &val, 8);
    val = kPebBase;
    uc_mem_write(uc, kTebBase + 0x60, &val, 8);
    val = cfg.exe_base;
    uc_mem_write(uc, kPebBase + 0x10, &val, 8);

    uc_mem_map(uc, kKuserShared, 0x1000, UC_PROT_ALL);
    val = 123456;
    uc_mem_write(uc, kKuserShared + 0x320, &val, 8);
    val = kTebBase;
    uc_reg_write(uc, UC_X86_REG_GS_BASE, &val);

    uc_mem_map(uc, kHeapBase, 0x1000000, UC_PROT_ALL);

    uc_hook hh = 0;
    uc_hook_add(uc, &hh, UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
                reinterpret_cast<void*>(hook_unmapped_cb), &inst.state, 1, 0);
    uc_hook_add(uc, &hh, UC_HOOK_INSN_INVALID, reinterpret_cast<void*>(hook_insn_invalid_cb), &inst.state, 1, 0);
    uc_hook_add(uc, &hh, UC_HOOK_INSN, reinterpret_cast<void*>(hook_syscall_cb), &inst.state, 1, 0, UC_X86_INS_SYSCALL);
    for (std::uint32_t hc : cfg.heap_calls) {
        uc_hook_add(uc, &hh, UC_HOOK_CODE, reinterpret_cast<void*>(hook_alloc_cb), &inst.state,
                    cfg.dll_base + hc, cfg.dll_base + hc);
    }
    return true;
}

static void run_fault_cluster(UcInstance& inst,
                              const DecryptConfig& cfg,
                              const std::vector<std::uint8_t>& h_bytes,
                              const std::vector<std::uint8_t>& client_bytes,
                              std::uint32_t rva,
                              int attempts,
                              std::size_t max_insns = 1000000,
                              std::uint64_t access_type = 8) {
    uc_engine* uc = inst.uc;
    const std::uint64_t ravasp = kStackBase + 0x80000;
    const std::uint64_t ret_addr = cfg.dll_base + cfg.ret1;

    std::vector<std::uint8_t> a2(0x4D0, 0);
    *reinterpret_cast<std::uint32_t*>(a2.data() + 0x30) = 0x10001F;
    *reinterpret_cast<std::uint16_t*>(a2.data() + 0x38) = 0x33;
    *reinterpret_cast<std::uint16_t*>(a2.data() + 0x42) = 0x2B;
    *reinterpret_cast<std::uint32_t*>(a2.data() + 0x44) = 0x10202;
    *reinterpret_cast<std::uint64_t*>(a2.data() + 0x98) = kStackBase + 0x90000;

    std::vector<std::uint8_t> a1(0x98, 0);
    *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0xC0000005;
    *reinterpret_cast<std::uint32_t*>(a1.data() + 0x18) = 2;
    *reinterpret_cast<std::uint64_t*>(a1.data() + 0x20) = access_type;

    const std::vector<std::uint8_t> zero_stack(0x100000, 0);

    for (int att = 0; att < attempts; ++att) {
        inst.state.heap_ptr = kHeapBase;
        uc_mem_write(uc, cfg.dll_base + cfg.data_va, h_bytes.data() + cfg.data_va, cfg.data_end - cfg.data_va);
        for (const auto& kv : inst.state.mapped_pages) {
            if (cfg.secret_base != 0 && kv.first >= cfg.secret_base && kv.first < cfg.secret_base + cfg.exe_size) {
                continue;
            }
            uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
        }
        uc_mem_write(uc, kStackBase, zero_stack.data(), zero_stack.size());

        std::uint64_t eflags = 0x202;
        uc_reg_write(uc, UC_X86_REG_EFLAGS, &eflags);

        const std::uint64_t fault_va = cfg.exe_base + rva;
        *reinterpret_cast<std::uint64_t*>(a2.data() + 0xF8) = fault_va;
        uc_mem_write(uc, ravasp, a2.data(), a2.size());

        const std::uint32_t stk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};
        uc_mem_write(uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));

        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x10) = fault_va;
        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x28) = fault_va;
        uc_mem_write(uc, ravasp + 0x4F0, a1.data(), a1.size());

        const std::uint64_t frame[5] = {fault_va, 0x33, 0x10202, kStackBase + 0x90000, 0x2B};
        uc_mem_write(uc, ravasp + 0x4F0 + 0xA0, frame, sizeof(frame));
        uc_mem_write(uc, ravasp - 8, &ret_addr, 8);

        std::uint64_t rsp = ravasp - 8;
        std::uint64_t rcx = ravasp + 0x4F0;
        std::uint64_t rdx = ravasp;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
        uc_reg_write(uc, UC_X86_REG_RCX, &rcx);
        uc_reg_write(uc, UC_X86_REG_RDX, &rdx);

        uc_emu_start(uc, cfg.dll_base + cfg.kued_handler, ret_addr, 0, max_insns);

        if (cfg.secret_base != 0) {
            std::uint8_t out16[16]{};
            uc_mem_read(uc, cfg.secret_base + rva, out16, 16);
            if (std::memcmp(out16, client_bytes.data() + rva, 16) != 0) break;
        }
    }
}

static bool auto_resolve_live(DecryptConfig& cfg,
                              const std::vector<std::uint8_t>& h_bytes,
                              const std::vector<std::uint8_t>& client_bytes,
                              LivePageCache* live_cache) {
    std::vector<std::uint32_t> test_rvas;
    for (std::uint32_t rva = cfg.text_rva; rva + 0x1000 <= cfg.text_end; rva += kClusterSize) {
        if (calc_entropy(client_bytes.data() + rva, 0x1000) > 7.2) {
            test_rvas.push_back(rva);
            if (test_rvas.size() >= 5) break;
        }
    }
    if (test_rvas.empty()) return false;

    for (std::uint32_t kued : cfg.kued_cands) {
        cfg.kued_handler = kued;
        cfg.secret_base = 0;

        for (std::uint32_t test_rva : test_rvas) {
            UcInstance inst;
            if (!init_uc_env(inst, cfg, h_bytes, client_bytes, live_cache)) continue;
            run_fault_cluster(inst, cfg, h_bytes, client_bytes, test_rva, 2);

            std::vector<std::uint8_t> cur(0x1000, 0);
            std::uint64_t best_secret = 0;
            int best_hits = 0;
            for (const auto& kv : inst.state.mapped_pages) {
                if (kv.first <= test_rva) continue;
                const std::uint64_t cand_secret = kv.first - test_rva;
                if ((cand_secret & 0xFFFFULL) != 0) continue; // VirtualAlloc base is 64KB-aligned
                int hits = 0;
                for (std::uint32_t off = 0; off < kClusterSize; off += 0x1000) {
                    auto it = inst.state.mapped_pages.find(cand_secret + test_rva + off);
                    if (it == inst.state.mapped_pages.end()) continue;
                    uc_mem_read(inst.uc, it->first, cur.data(), 0x1000);
                    if (cur == it->second) continue;
                    const double e = calc_entropy(cur.data(), 0x1000);
                    if (e > 3.5 && e < 6.8) ++hits;
                }
                if (hits > best_hits) {
                    best_hits = hits;
                    best_secret = cand_secret;
                }
            }
            if (best_secret != 0 && best_hits >= 1) {
                cfg.secret_base = best_secret;
                return true;
            }
        }
    }
    return false;
}

static std::uint32_t resolve_msvc_entrypoint(const std::vector<std::uint8_t>& img,
                                             std::uint32_t text_rva,
                                             std::uint32_t text_end) {
    const std::uint32_t limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(img.size()));
    for (std::uint32_t pos = text_rva; pos + 14 <= limit; ++pos) {
        if (img[pos] == 0x48 && img[pos + 1] == 0x83 && img[pos + 2] == 0xEC && img[pos + 3] == 0x28 && img[pos + 4] == 0xE8 &&
            img[pos + 9] == 0x48 && img[pos + 10] == 0x83 && img[pos + 11] == 0xC4 && img[pos + 12] == 0x28 && img[pos + 13] == 0xE9) {
            return pos;
        }
    }
    return 0;
}

static std::uint32_t rebase_pe64(std::vector<std::uint8_t>& img, std::uint64_t new_base) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const std::uint64_t old_base = nt->OptionalHeader.ImageBase;
    if (old_base == new_base) return 0;

    const std::uint64_t delta = new_base - old_base;
    const auto& rel_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (rel_dir.VirtualAddress == 0 || rel_dir.Size == 0) return 0;

    std::uint32_t cur = rel_dir.VirtualAddress;
    const std::uint32_t end = std::min<std::uint32_t>(cur + rel_dir.Size, static_cast<std::uint32_t>(img.size()));
    std::uint32_t applied = 0;

    while (cur + 8 <= end) {
        std::uint32_t page_rva = 0, blk_sz = 0;
        std::memcpy(&page_rva, img.data() + cur, 4);
        std::memcpy(&blk_sz, img.data() + cur + 4, 4);
        if (blk_sz < 8 || cur + blk_sz > end) break;

        const std::uint32_t count = (blk_sz - 8) / 2;
        for (std::uint32_t i = 0; i < count; ++i) {
            std::uint16_t entry = 0;
            std::memcpy(&entry, img.data() + cur + 8 + i * 2, 2);
            if ((entry >> 12) == IMAGE_REL_BASED_DIR64) {
                const std::uint32_t rva = page_rva + (entry & 0xFFFU);
                if (rva + 8 <= img.size()) {
                    std::uint64_t val = 0;
                    std::memcpy(&val, img.data() + rva, 8);
                    val += delta;
                    std::memcpy(img.data() + rva, &val, 8);
                    ++applied;
                }
            }
        }
        cur += blk_sz;
    }

    nt->OptionalHeader.ImageBase = new_base;
    return applied;
}

static std::uint32_t rebuild_pdata(std::vector<std::uint8_t>& img,
                                   std::uint32_t text_rva,
                                   std::uint32_t text_end) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    if (nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress != 0) return 0;

    const std::size_t hdr_needed = static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) +
                                   static_cast<std::size_t>(nt->FileHeader.NumberOfSections + 1) * sizeof(IMAGE_SECTION_HEADER);
    if (hdr_needed > nt->OptionalHeader.SizeOfHeaders) return 0;

    std::vector<std::uint32_t> starts;
    starts.push_back(text_rva);
    const std::uint32_t limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(img.size()));
    for (std::uint32_t p = text_rva + 16; p + 16 <= limit; p += 16) {
        if ((img[p - 1] == 0xCC && img[p - 2] == 0xCC) || (img[p - 1] == 0x90 && img[p - 2] == 0x90)) {
            if (img[p] != 0xCC && img[p] != 0x90 && img[p] != 0x00) starts.push_back(p);
        }
    }
    if (starts.size() < 2) return 0;

    const std::uint32_t pdata_va = static_cast<std::uint32_t>((img.size() + 0xFFFULL) & ~0xFFFULL);
    const std::uint32_t rt_bytes = static_cast<std::uint32_t>(starts.size() * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY));
    const std::uint32_t unwind_rva = pdata_va + rt_bytes;
    const std::uint32_t pdata_vsize = rt_bytes + 4;
    const std::uint32_t pdata_aligned = (pdata_vsize + 0xFFFU) & ~0xFFFU;

    img.resize(pdata_va + pdata_aligned, 0);
    auto* rt = reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(img.data() + pdata_va);
    for (std::size_t i = 0; i < starts.size(); ++i) {
        const std::uint32_t begin_rva = starts[i];
        std::uint32_t end_rva = (i + 1 < starts.size()) ? starts[i + 1] : limit;
        while (end_rva > begin_rva && (img[end_rva - 1] == 0xCC || img[end_rva - 1] == 0x90)) --end_rva;
        if (end_rva <= begin_rva) end_rva = begin_rva + 1;
        rt[i].BeginAddress = begin_rva;
        rt[i].EndAddress = end_rva;
        rt[i].UnwindInfoAddress = unwind_rva;
    }
    img[unwind_rva] = 0x01;

    dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    const WORD idx = nt->FileHeader.NumberOfSections;
    std::memset(&sec[idx], 0, sizeof(IMAGE_SECTION_HEADER));
    std::memcpy(sec[idx].Name, ".pdata", 6);
    sec[idx].Misc.VirtualSize = pdata_vsize;
    sec[idx].VirtualAddress = pdata_va;
    sec[idx].SizeOfRawData = pdata_vsize;
    sec[idx].PointerToRawData = pdata_va;
    sec[idx].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    nt->FileHeader.NumberOfSections = idx + 1;
    nt->OptionalHeader.SizeOfImage = pdata_va + pdata_aligned;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = rt_bytes;
    return static_cast<std::uint32_t>(starts.size());
}

static std::uint32_t apply_real_pdata(std::vector<std::uint8_t>& img,
                                      std::uint32_t pdata_rva,
                                      std::uint32_t pdata_size) {
    if (pdata_rva == 0 || pdata_size < 12 || pdata_rva + pdata_size > img.size()) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].VirtualAddress == pdata_rva && sec[i].Name[0] == '\0') {
            std::memcpy(sec[i].Name, ".pdata\0\0", 8);
            break;
        }
    }
    const std::uint32_t dir_sz = (pdata_size + 3U) & ~3U;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_rva;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = dir_sz;
    return pdata_size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
}

struct DelayImportStats {
    std::uint32_t descriptors = 0;
    std::uint32_t thunks_total = 0;
    std::uint32_t thunks_resolved = 0;
};

static DelayImportStats verify_or_resolve_delay_imports(std::vector<std::uint8_t>& img,
                                                        const fs::path& app_dir) {
    DelayImportStats st{};
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return st;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (dir.VirtualAddress == 0 || dir.Size < 32 || dir.VirtualAddress + dir.Size > img.size()) return st;

    struct ImgDelayDescr {
        std::uint32_t grAttrs;
        std::uint32_t rvaDLLName;
        std::uint32_t rvaHmod;
        std::uint32_t rvaIAT;
        std::uint32_t rvaINT;
        std::uint32_t rvaBoundIAT;
        std::uint32_t rvaUnloadIAT;
        std::uint32_t dwTimeStamp;
    };

    const std::uint64_t image_base = nt->OptionalHeader.ImageBase;
    for (std::uint32_t off = 0; off + sizeof(ImgDelayDescr) <= dir.Size; off += sizeof(ImgDelayDescr)) {
        ImgDelayDescr d{};
        std::memcpy(&d, img.data() + dir.VirtualAddress + off, sizeof(d));
        if (d.rvaDLLName == 0 || d.rvaIAT == 0 || d.rvaINT == 0) break;
        if (d.rvaDLLName >= img.size() || d.rvaIAT >= img.size() || d.rvaINT >= img.size()) break;
        ++st.descriptors;

        const char* dll_name = reinterpret_cast<const char*>(img.data() + d.rvaDLLName);
        HMODULE mod = LoadLibraryExA(dll_name, nullptr, DONT_RESOLVE_DLL_REFERENCES);
        if (!mod && !app_dir.empty()) {
            fs::path local = app_dir / dll_name;
            if (fs::exists(local)) {
                mod = LoadLibraryExA(local.string().c_str(), nullptr, DONT_RESOLVE_DLL_REFERENCES);
            }
        }

        for (std::uint32_t j = 0; d.rvaINT + (j + 1) * 8 <= img.size() && d.rvaIAT + (j + 1) * 8 <= img.size(); ++j) {
            std::uint64_t int_v = 0;
            std::memcpy(&int_v, img.data() + d.rvaINT + j * 8, 8);
            if (int_v == 0) break;
            ++st.thunks_total;
            std::uint64_t iat_v = 0;
            std::memcpy(&iat_v, img.data() + d.rvaIAT + j * 8, 8);
            const bool is_stub_ok = (iat_v >= image_base && iat_v < image_base + img.size());
            if (mod) {
                FARPROC p = nullptr;
                if (int_v & (1ULL << 63)) {
                    p = GetProcAddress(mod, reinterpret_cast<LPCSTR>(static_cast<std::uintptr_t>(int_v & 0xFFFFULL)));
                } else if ((int_v & 0xFFFFFFFFULL) + 2 < img.size()) {
                    const char* sym = reinterpret_cast<const char*>(img.data() + (int_v & 0xFFFFFFFFULL) + 2);
                    p = GetProcAddress(mod, sym);
                }
                if (p) {
                    const std::uint64_t va = reinterpret_cast<std::uint64_t>(p);
                    std::memcpy(img.data() + d.rvaIAT + j * 8, &va, 8);
                    ++st.thunks_resolved;
                    continue;
                }
            }
            if (is_stub_ok) ++st.thunks_resolved;
        }
        if (mod) FreeLibrary(mod);
    }
    return st;
}

static std::uint32_t resolve_int3_traps(std::vector<std::uint8_t>& img,
                                        std::uint32_t text_rva,
                                        std::uint32_t text_end,
                                        LivePageCache* live_cache,
                                        std::uint64_t exe_base,
                                        std::uint64_t secret_base) {
    if (!live_cache || !live_cache->valid()) return 0;
    std::uint32_t fixed = 0;
    std::vector<std::uint8_t> live_buf;
    const std::uint32_t limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(img.size()));
    for (std::uint32_t p = text_rva; p + 0x1000 <= limit; p += 0x1000) {
        std::size_t cc_count = 0;
        for (std::uint32_t i = 0; i < 0x1000; ++i) {
            if (img[p + i] == 0xCC) ++cc_count;
        }
        if (cc_count < 0x800) continue;
        for (const std::uint64_t base_va : {secret_base, exe_base}) {
            if (base_va == 0) continue;
            if (live_cache->get_page(base_va + p, live_buf)) {
                std::size_t live_cc = 0;
                for (std::uint8_t b : live_buf) {
                    if (b == 0xCC) ++live_cc;
                }
                if (live_cc < cc_count && calc_entropy(live_buf.data(), 0x1000) <= 7.2) {
                    std::memcpy(img.data() + p, live_buf.data(), 0x1000);
                    ++fixed;
                    break;
                }
            }
        }
    }
    return fixed;
}

static std::uint32_t recover_int3_branches(const DecryptConfig& cfg,
                                           const std::vector<std::uint8_t>& h_bytes,
                                           std::vector<std::uint8_t>& out_bytes,
                                           LivePageCache* live_cache) {
    struct CcRun { std::uint32_t rva; std::uint8_t eff_len; };
    std::vector<CcRun> runs;
    const std::uint32_t t_limit = std::min<std::uint32_t>(cfg.text_end, static_cast<std::uint32_t>(out_bytes.size()));
    for (std::uint32_t p = cfg.text_rva; p < t_limit;) {
        if (out_bytes[p] == 0xCC) {
            std::uint32_t q = p;
            while (q < t_limit && out_bytes[q] == 0xCC) ++q;
            const std::uint32_t len = q - p;
            if (len == 2) runs.push_back({p, 2});
            else if (len == 3) {
                runs.push_back({p, 2});
                runs.push_back({p + 1U, 2});
            }
            else if (len == 6) runs.push_back({p, 6});
            else if (len >= 5) {
                if (len <= 64 || (p & 15U) == 0) {
                    runs.push_back({p, 5});
                    if (len >= 7 && len <= 8) runs.push_back({p, 6});
                }
                if (len >= 7 && len <= 10) {
                    runs.push_back({p + 1U, 6});
                    runs.push_back({p + 1U, 5});
                }
                const std::uint32_t aligned4 = (p + 3U) & ~3U;
                const std::uint32_t aligned = (p + 15U) & ~15U;
                if (len <= 64 && aligned4 > p && aligned4 < aligned) {
                    if (aligned4 + 2U <= q) runs.push_back({aligned4, 2});
                    if (aligned4 + 5U <= q) runs.push_back({aligned4, 5});
                }
                if (aligned > p && aligned + 5U <= q) runs.push_back({aligned, 5});
                if (len <= 32 && aligned + 4U + 5U <= q) runs.push_back({aligned + 4U, 5});
                if (len <= 64 && aligned + 16U + 5U <= q) runs.push_back({aligned + 16U, 5});
            }
            p = q;
        } else {
            ++p;
        }
    }
    if (runs.empty()) return 0;

    unsigned int n_threads = std::thread::hardware_concurrency();
    if (n_threads == 0) n_threads = 8;
    if (n_threads > 16) n_threads = 16;
    std::cout << "[*] Recovering " << runs.size() << " INT3 branch candidates using " << n_threads << " workers...\n";

    std::atomic<std::size_t> next_idx{0};
    std::atomic<std::uint32_t> patched{0};

    auto eval_cc = [](int cc, std::uint32_t ef) -> int {
        const int cf = (ef >> 0) & 1;
        const int pf = (ef >> 2) & 1;
        const int zf = (ef >> 6) & 1;
        const int sf = (ef >> 7) & 1;
        const int of = (ef >> 11) & 1;
        int res = 0;
        switch (cc >> 1) {
            case 0: res = of; break;
            case 1: res = cf; break;
            case 2: res = zf; break;
            case 3: res = cf | zf; break;
            case 4: res = sf; break;
            case 5: res = pf; break;
            case 6: res = sf ^ of; break;
            case 7: res = zf | (sf ^ of); break;
        }
        return (cc & 1) ? (1 - res) : res;
    };

    const std::uint32_t vecs[6] = {0x202U, 0x242U, 0x203U, 0x282U, 0xA02U, 0x206U};
    const std::uint32_t stk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};
    const std::vector<std::uint8_t> zero_stack(0x20000, 0);

    auto worker_fn = [&]() {
        UcInstance inst;
        if (!init_uc_env(inst, cfg, h_bytes, out_bytes, live_cache)) return;
        uc_engine* uc = inst.uc;
        uc_hook h_stop_exe = 0;
        uc_hook_add(uc, &h_stop_exe, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                        uc_emu_stop(u);
                    }),
                    nullptr, cfg.exe_base, cfg.exe_base + cfg.exe_size - 1);

        const std::uint64_t ravasp = kStackBase + 0x80000ULL;
        const std::uint64_t ret_addr = cfg.dll_base + cfg.ret1;

        std::vector<std::uint8_t> a2(0x4D0, 0);
        *reinterpret_cast<std::uint32_t*>(a2.data() + 0x30) = 0x10001F;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x38) = 0x33;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x42) = 0x2B;
        *reinterpret_cast<std::uint64_t*>(a2.data() + 0x98) = kStackBase + 0x90000ULL;

        std::vector<std::uint8_t> a1(0x98, 0);
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0x80000003U;
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x18) = 1;

        auto probe = [&](std::uint32_t rva, std::uint32_t ef) -> std::pair<std::uint64_t, std::uint64_t> {
            inst.state.heap_ptr = kHeapBase;
            inst.state.capture_ntcontinue = true;
            inst.state.last_ntcontinue_rip = 0;
            inst.state.last_ntcontinue_rsp = 0;
            uc_mem_write(uc, cfg.dll_base + cfg.data_va, h_bytes.data() + cfg.data_va, cfg.data_end - cfg.data_va);
            uc_mem_write(uc, kStackBase + 0x78000ULL, zero_stack.data(), zero_stack.size());

            std::uint64_t eflags = 0x202;
            uc_reg_write(uc, UC_X86_REG_EFLAGS, &eflags);

            const std::uint64_t fva = cfg.exe_base + rva;
            *reinterpret_cast<std::uint32_t*>(a2.data() + 0x44) = ef;
            *reinterpret_cast<std::uint64_t*>(a2.data() + 0xF8) = fva;
            uc_mem_write(uc, ravasp, a2.data(), a2.size());
            uc_mem_write(uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x10) = fva;
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x28) = fva;
            uc_mem_write(uc, ravasp + 0x4F0, a1.data(), a1.size());
            const std::uint64_t frame[5] = {fva, 0x33, ef, kStackBase + 0x90000ULL, 0x2B};
            uc_mem_write(uc, ravasp + 0x4F0 + 0xA0, frame, sizeof(frame));
            uc_mem_write(uc, ravasp - 8, &ret_addr, 8);

            const std::uint64_t rsp_k = ravasp - 8, rcx_k = ravasp + 0x4F0, rdx_k = ravasp;
            uc_reg_write(uc, UC_X86_REG_RSP, &rsp_k);
            uc_reg_write(uc, UC_X86_REG_RCX, &rcx_k);
            uc_reg_write(uc, UC_X86_REG_RDX, &rdx_k);

            uc_emu_start(uc, cfg.dll_base + cfg.kued_handler, ret_addr, 0, 100000);
            inst.state.capture_ntcontinue = false;

            std::uint64_t new_rip = 0, new_rsp = 0, reg_rip = 0, reg_rsp = 0;
            uc_mem_read(uc, ravasp + 0xF8, &new_rip, 8);
            uc_mem_read(uc, ravasp + 0x98, &new_rsp, 8);
            uc_reg_read(uc, UC_X86_REG_RIP, &reg_rip);
            uc_reg_read(uc, UC_X86_REG_RSP, &reg_rsp);
            if (new_rip == fva) {
                if (inst.state.last_ntcontinue_rip != 0 && inst.state.last_ntcontinue_rip != fva) {
                    new_rip = inst.state.last_ntcontinue_rip;
                    if (inst.state.last_ntcontinue_rsp != 0) new_rsp = inst.state.last_ntcontinue_rsp;
                } else if (reg_rip >= cfg.exe_base + cfg.text_rva && reg_rip < cfg.exe_base + cfg.text_end && reg_rip != fva) {
                    new_rip = reg_rip;
                    new_rsp = reg_rsp;
                }
            }
            return {new_rip, new_rsp};
        };

        std::uint32_t local_patched = 0;
        while (true) {
            const std::size_t s = next_idx.fetch_add(64);
            if (s >= runs.size()) break;
            const std::size_t e = std::min(s + 64, runs.size());
            for (std::size_t idx = s; idx < e; ++idx) {
                const CcRun run = runs[idx];
                const std::uint64_t fva = cfg.exe_base + run.rva;
                const std::uint64_t fallthrough = fva + run.eff_len;
                auto [r0, sp0] = probe(run.rva, vecs[0]);
                if (r0 < cfg.exe_base + cfg.text_rva || r0 >= cfg.exe_base + cfg.text_end || r0 == fva) continue;

                if (run.eff_len == 5) {
                    if (r0 == fallthrough) continue;
                    const std::int64_t rel = static_cast<std::int64_t>(r0) - static_cast<std::int64_t>(fallthrough);
                    if (rel >= INT32_MIN && rel <= INT32_MAX) {
                        const std::uint8_t op = (sp0 == kStackBase + 0x90000ULL - 8ULL) ? 0xE8 : 0xE9;
                        const std::int32_t rel32 = static_cast<std::int32_t>(rel);
                        out_bytes[run.rva] = op;
                        std::memcpy(out_bytes.data() + run.rva + 1, &rel32, 4);
                        ++local_patched;
                    }
                    continue;
                }

                std::uint64_t target = (r0 != fallthrough) ? r0 : 0;
                std::uint32_t cand_mask = 0x1FFFFU;
                auto filter_mask = [&](int vi, int taken) {
                    std::uint32_t nm = 0;
                    for (int cc = 0; cc < 16; ++cc) {
                        if ((cand_mask & (1U << cc)) && eval_cc(cc, vecs[vi]) == taken) nm |= (1U << cc);
                    }
                    if ((cand_mask & (1U << 16)) && taken == 1) nm |= (1U << 16);
                    cand_mask = nm;
                };
                filter_mask(0, (r0 != fallthrough) ? 1 : 0);

                for (int vi = 1; vi < 6 && __popcnt(cand_mask) > 1; ++vi) {
                    bool has0 = false, has1 = false;
                    for (int cc = 0; cc < 16; ++cc) {
                        if (cand_mask & (1U << cc)) {
                            if (eval_cc(cc, vecs[vi])) has1 = true; else has0 = true;
                        }
                    }
                    if (cand_mask & (1U << 16)) has1 = true;
                    if (!has0 || !has1) continue;
                    auto [rv, spv] = probe(run.rva, vecs[vi]);
                    (void)spv;
                    if (rv < cfg.exe_base + cfg.text_rva || rv >= cfg.exe_base + cfg.text_end || rv == fva) {
                        cand_mask = 0;
                        break;
                    }
                    const int taken = (rv != fallthrough) ? 1 : 0;
                    if (taken && target == 0) target = rv;
                    filter_mask(vi, taken);
                }

                if (__popcnt(cand_mask) == 1 && target != 0) {
                    const std::int64_t rel = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(fallthrough);
                    int winner = 0;
                    for (int b = 0; b <= 16; ++b) {
                        if (cand_mask & (1U << b)) { winner = b; break; }
                    }
                    if (run.eff_len == 2 && rel >= -128 && rel <= 127) {
                        out_bytes[run.rva] = (winner == 16) ? 0xEB : static_cast<std::uint8_t>(0x70 + winner);
                        out_bytes[run.rva + 1] = static_cast<std::uint8_t>(static_cast<std::int8_t>(rel));
                        ++local_patched;
                    } else if (run.eff_len == 6 && winner < 16 && rel >= INT32_MIN && rel <= INT32_MAX) {
                        const std::int32_t rel32 = static_cast<std::int32_t>(rel);
                        out_bytes[run.rva] = 0x0F;
                        out_bytes[run.rva + 1] = static_cast<std::uint8_t>(0x80 + winner);
                        std::memcpy(out_bytes.data() + run.rva + 2, &rel32, 4);
                        ++local_patched;
                    } else if (run.eff_len == 6 && winner == 16) {
                        const std::int64_t rel5 = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(fva + 5ULL);
                        if (rel5 >= INT32_MIN && rel5 <= INT32_MAX) {
                            const std::int32_t rel32 = static_cast<std::int32_t>(rel5);
                            out_bytes[run.rva] = (sp0 == kStackBase + 0x90000ULL - 8ULL) ? 0xE8 : 0xE9;
                            std::memcpy(out_bytes.data() + run.rva + 1, &rel32, 4);
                            ++local_patched;
                        }
                    }
                }
            }
        }
        patched.fetch_add(local_patched);
    };

    std::vector<std::thread> pool;
    for (unsigned int t = 0; t < n_threads; ++t) pool.emplace_back(worker_fn);
    for (auto& th : pool) th.join();
    return patched.load();
}

static std::pair<std::uint32_t, std::uint32_t> resolve_lazy_iat(const DecryptConfig& cfg,
                                                                const std::vector<std::uint8_t>& h_bytes,
                                                                std::vector<std::uint8_t>& out_bytes,
                                                                LivePageCache* live_cache) {
    // Locate the .rdata IAT span (starts near text_end, contains >= 0x7FF000000000 pointers + lazy call targets)
    std::uint32_t iat_start = 0, iat_end = 0;
    const std::uint32_t scan_hi = std::min<std::uint32_t>(static_cast<std::uint32_t>(out_bytes.size()), cfg.text_end + 0x20000U);
    for (std::uint32_t rva = cfg.text_end; rva + 8 <= scan_hi; rva += 8) {
        std::uint64_t v = 0;
        std::memcpy(&v, out_bytes.data() + rva, 8);
        if (v >= 0x7FF000000000ULL) {
            if (iat_start == 0) iat_start = rva;
            iat_end = rva + 8;
        } else if (iat_start != 0 && rva - iat_end > 0x2000U) {
            break;
        }
    }
    // Also expand [iat_start, iat_end) using all FF 15 / FF 25 RIP-relative IAT references in .text
    {
        const std::uint32_t t_limit = std::min<std::uint32_t>(cfg.text_end, static_cast<std::uint32_t>(out_bytes.size()));
        for (std::uint32_t p = cfg.text_rva; p + 6 <= t_limit; ++p) {
            if (out_bytes[p] == 0xFF && (out_bytes[p + 1] == 0x15 || out_bytes[p + 1] == 0x25)) {
                std::int32_t disp = 0;
                std::memcpy(&disp, out_bytes.data() + p + 2, 4);
                const std::int64_t target = static_cast<std::int64_t>(p) + 6 + disp;
                if (target >= static_cast<std::int64_t>(cfg.text_end) &&
                    target < static_cast<std::int64_t>(cfg.text_end + 0x8000U) &&
                    (target & 7) == 0) {
                    const std::uint32_t srva = static_cast<std::uint32_t>(target);
                    if (iat_start == 0 || srva < iat_start) iat_start = srva;
                    if (srva + 8 > iat_end) iat_end = srva + 8;
                }
            }
        }
    }
    if (iat_start == 0 || iat_end <= iat_start) return {0, 0};
    // Include leading lazy slots just before the first resolved pointer (e.g. 0x0693B000)
    iat_start = (iat_start >= 0x100U) ? ((iat_start - 0x100U) & ~0xFFFU) : iat_start;

    // Map slot_rva -> call/jmp/mov [slot_rva] site in decrypted .text
    std::unordered_map<std::uint32_t, std::uint32_t> call_sites;
    const std::uint32_t t_limit = std::min<std::uint32_t>(cfg.text_end, static_cast<std::uint32_t>(out_bytes.size()));
    for (std::uint32_t p = cfg.text_rva; p + 7 <= t_limit; ++p) {
        if (out_bytes[p] == 0xFF && (out_bytes[p + 1] == 0x15 || out_bytes[p + 1] == 0x25)) {
            std::int32_t disp = 0;
            std::memcpy(&disp, out_bytes.data() + p + 2, 4);
            const std::int64_t target = static_cast<std::int64_t>(p) + 6 + disp;
            if (target >= iat_start && target < iat_end) {
                const std::uint32_t srva = static_cast<std::uint32_t>(target);
                if (call_sites.find(srva) == call_sites.end()) call_sites[srva] = p;
            }
        } else if ((out_bytes[p] == 0x48 || out_bytes[p] == 0x4C) && out_bytes[p + 1] == 0x8B &&
                   (out_bytes[p + 2] & 0xC7) == 0x05) {
            std::int32_t disp = 0;
            std::memcpy(&disp, out_bytes.data() + p + 3, 4);
            const std::int64_t target = static_cast<std::int64_t>(p) + 7 + disp;
            if (target >= iat_start && target < iat_end) {
                const std::uint32_t srva = static_cast<std::uint32_t>(target);
                if (call_sites.find(srva) == call_sites.end()) call_sites[srva] = p + 1;
            }
        }
    }

    std::vector<std::uint32_t> lazy_slots;
    for (std::uint32_t rva = iat_start; rva + 8 <= iat_end; rva += 8) {
        std::uint64_t v = 0;
        std::memcpy(&v, out_bytes.data() + rva, 8);
        if (v != 0 && v < 0x7FF000000000ULL &&
            !(v >= cfg.dll_base && v < cfg.dll_base + cfg.dll_size) &&
            (v < 0x100000ULL || call_sites.find(rva) != call_sites.end())) {
            lazy_slots.push_back(rva);
        }
    }
    if (lazy_slots.empty()) return {0, 0};

    UcInstance inst;
    if (!init_uc_env(inst, cfg, h_bytes, out_bytes, live_cache)) {
        return {0, static_cast<std::uint32_t>(lazy_slots.size())};
    }
    uc_engine* uc = inst.uc;
    uc_hook h_stop_exe = 0;
    uc_hook_add(uc, &h_stop_exe, UC_HOOK_CODE,
                reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                    uc_emu_stop(u);
                }),
                nullptr, cfg.exe_base, cfg.exe_base + cfg.exe_size - 1);
    const std::uint64_t ravasp = kStackBase + 0x80000;
    const std::uint64_t ret_addr = cfg.dll_base + cfg.ret1;

    std::vector<std::uint8_t> a2(0x4D0, 0);
    *reinterpret_cast<std::uint32_t*>(a2.data() + 0x30) = 0x10001F;
    *reinterpret_cast<std::uint16_t*>(a2.data() + 0x38) = 0x33;
    *reinterpret_cast<std::uint16_t*>(a2.data() + 0x42) = 0x2B;
    *reinterpret_cast<std::uint32_t*>(a2.data() + 0x44) = 0x10202;
    *reinterpret_cast<std::uint64_t*>(a2.data() + 0x98) = kStackBase + 0x90000;

    std::vector<std::uint8_t> a1(0x98, 0);
    *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0xC0000005;
    *reinterpret_cast<std::uint32_t*>(a1.data() + 0x18) = 2;

    const std::vector<std::uint8_t> zero_stack(0x100000, 0);
    std::uint32_t resolved = 0;

    for (std::uint32_t slot_rva : lazy_slots) {
        std::uint64_t token = 0;
        std::memcpy(&token, out_bytes.data() + slot_rva, 8);
        auto cs_it = call_sites.find(slot_rva);
        const std::uint64_t ret_site = (cs_it != call_sites.end()) ? (cfg.exe_base + cs_it->second + 6) : (cfg.exe_base + cfg.text_rva);
        const bool is_gp_iat = (token >= 0x100000ULL && cs_it != call_sites.end());
        const std::uint64_t fault_arg = is_gp_iat ? (cfg.exe_base + cs_it->second) : token;

        inst.state.heap_ptr = kHeapBase;
        inst.state.capture_ntcontinue = true;
        inst.state.last_ntcontinue_rip = 0;
        inst.state.last_ntcontinue_rsp = 0;
        uc_mem_write(uc, cfg.dll_base + cfg.data_va, h_bytes.data() + cfg.data_va, cfg.data_end - cfg.data_va);
        uc_mem_write(uc, kStackBase, zero_stack.data(), zero_stack.size());

        std::uint64_t eflags = 0x202;
        uc_reg_write(uc, UC_X86_REG_EFLAGS, &eflags);
        *reinterpret_cast<std::uint64_t*>(a2.data() + 0xF8) = ret_site;
        uc_mem_write(uc, ravasp, a2.data(), a2.size());

        const std::uint32_t stk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};
        uc_mem_write(uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));

        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x10) = fault_arg;
        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x20) = is_gp_iat ? 0ULL : 8ULL;
        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x28) = is_gp_iat ? 0xFFFFFFFFFFFFFFFFULL : token;
        uc_mem_write(uc, ravasp + 0x4F0, a1.data(), a1.size());

        const std::uint64_t frame[5] = {ret_site, 0x33, 0x10202, kStackBase + 0x90000, 0x2B};
        uc_mem_write(uc, ravasp + 0x4F0 + 0xA0, frame, sizeof(frame));
        uc_mem_write(uc, kStackBase + 0x90000, &ret_site, 8);
        uc_mem_write(uc, ravasp - 8, &ret_addr, 8);

        std::uint64_t rsp = ravasp - 8;
        std::uint64_t rcx = ravasp + 0x4F0;
        std::uint64_t rdx = ravasp;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
        uc_reg_write(uc, UC_X86_REG_RCX, &rcx);
        uc_reg_write(uc, UC_X86_REG_RDX, &rdx);

        uc_emu_start(uc, cfg.dll_base + cfg.kued_handler, ret_addr, 0, 1000000);
        inst.state.capture_ntcontinue = false;

        std::uint64_t new_slot = 0, new_rip = 0, reg_rip = 0;
        uc_mem_read(uc, cfg.exe_base + slot_rva, &new_slot, 8);
        uc_mem_read(uc, ravasp + 0xF8, &new_rip, 8);
        uc_reg_read(uc, UC_X86_REG_RIP, &reg_rip);
        auto is_sys_api = [](std::uint64_t v) { return v >= 0x7FF000000000ULL; };
        const std::uint64_t api_va = is_sys_api(new_slot) ? new_slot
                                   : is_sys_api(new_rip)  ? new_rip
                                   : is_sys_api(inst.state.last_ntcontinue_rip) ? inst.state.last_ntcontinue_rip
                                   : is_sys_api(reg_rip)  ? reg_rip
                                                          : 0;
        if (api_va != 0) {
            std::memcpy(out_bytes.data() + slot_rva, &api_va, 8);
            ++resolved;
        }
    }
    return {resolved, static_cast<std::uint32_t>(lazy_slots.size())};
}

static std::uint32_t pe_rva_to_raw_const(const IMAGE_NT_HEADERS64* nt, std::uint32_t rva, std::size_t file_sz) {
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const std::uint32_t va = sec[i].VirtualAddress;
        const std::uint32_t span = std::max(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
        if (rva >= va && rva < va + span) {
            const std::uint32_t raw = sec[i].PointerToRawData + (rva - va);
            return (raw < file_sz) ? raw : 0;
        }
    }
    return 0;
}

static std::uint32_t rebuild_idata_after_lazy(std::vector<std::uint8_t>& img,
                                            DWORD live_pid,
                                            std::uint32_t text_end,
                                            std::uint32_t& out_dll_blocks) {
    out_dll_blocks = 0;
    if (live_pid == 0 || img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;

    std::unordered_map<std::uint64_t, std::pair<std::string, std::string>> export_map;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, live_pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            std::wstring wname(me.szModule);
            std::string mname(wname.begin(), wname.end());
            std::string low = mname;
            for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (low == "robloxplayerbeta.exe" || low == "robloxplayerbeta.dll") continue;

            std::ifstream ifs(me.szExePath, std::ios::binary | std::ios::ate);
            if (!ifs) continue;
            const auto fsz = static_cast<std::size_t>(ifs.tellg());
            if (fsz < sizeof(IMAGE_DOS_HEADER)) continue;
            ifs.seekg(0);
            std::vector<std::uint8_t> dll(fsz);
            ifs.read(reinterpret_cast<char*>(dll.data()), static_cast<std::streamsize>(fsz));

            const auto* d_dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(dll.data());
            if (d_dos->e_magic != IMAGE_DOS_SIGNATURE || d_dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > fsz) continue;
            const auto* d_nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(dll.data() + d_dos->e_lfanew);
            if (d_nt->Signature != IMAGE_NT_SIGNATURE || d_nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) continue;

            const auto& exp_dd = d_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (exp_dd.VirtualAddress == 0 || exp_dd.Size == 0) continue;
            const std::uint32_t exp_raw = pe_rva_to_raw_const(d_nt, exp_dd.VirtualAddress, fsz);
            if (exp_raw == 0 || exp_raw + sizeof(IMAGE_EXPORT_DIRECTORY) > fsz) continue;

            const auto* exp_dir = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(dll.data() + exp_raw);
            const std::uint32_t funcs_raw = pe_rva_to_raw_const(d_nt, exp_dir->AddressOfFunctions, fsz);
            const std::uint32_t names_raw = pe_rva_to_raw_const(d_nt, exp_dir->AddressOfNames, fsz);
            const std::uint32_t ords_raw = pe_rva_to_raw_const(d_nt, exp_dir->AddressOfNameOrdinals, fsz);
            if (funcs_raw == 0) continue;

            const std::uint64_t mod_base = reinterpret_cast<std::uint64_t>(me.modBaseAddr);
            if (names_raw != 0 && ords_raw != 0) {
                for (DWORD i = 0; i < exp_dir->NumberOfNames; ++i) {
                    if (names_raw + (i + 1) * 4 > fsz || ords_raw + (i + 1) * 2 > fsz) break;
                    std::uint32_t nrva = 0;
                    std::uint16_t ord = 0;
                    std::memcpy(&nrva, dll.data() + names_raw + i * 4, 4);
                    std::memcpy(&ord, dll.data() + ords_raw + i * 2, 2);
                    if (ord >= exp_dir->NumberOfFunctions || funcs_raw + (ord + 1) * 4 > fsz) continue;
                    std::uint32_t frva = 0;
                    std::memcpy(&frva, dll.data() + funcs_raw + ord * 4, 4);
                    if (frva == 0 || (frva >= exp_dd.VirtualAddress && frva < exp_dd.VirtualAddress + exp_dd.Size)) continue;
                    const std::uint32_t nraw = pe_rva_to_raw_const(d_nt, nrva, fsz);
                    if (nraw == 0) continue;
                    const char* s = reinterpret_cast<const char*>(dll.data() + nraw);
                    std::size_t max_len = std::min<std::size_t>(256, fsz - nraw);
                    std::string fn(s, strnlen(s, max_len));
                    if (fn.empty()) continue;
                    const std::uint64_t va = mod_base + frva;
                    auto it = export_map.find(va);
                    if (it == export_map.end() || (fn[0] != '_' && it->second.second[0] == '_')) {
                        export_map[va] = {mname, std::move(fn)};
                    }
                }
            }
            for (DWORD oi = 0; oi < exp_dir->NumberOfFunctions; ++oi) {
                if (funcs_raw + (oi + 1) * 4 > fsz) break;
                std::uint32_t frva = 0;
                std::memcpy(&frva, dll.data() + funcs_raw + oi * 4, 4);
                if (frva == 0 || (frva >= exp_dd.VirtualAddress && frva < exp_dd.VirtualAddress + exp_dd.Size)) continue;
                const std::uint64_t va = mod_base + frva;
                if (export_map.find(va) == export_map.end()) {
                    export_map[va] = {mname, "ord_" + std::to_string(exp_dir->Base + oi)};
                }
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    if (export_map.empty()) return 0;

    std::uint32_t iat_start = 0, iat_end = 0;
    const std::uint32_t scan_hi = std::min<std::uint32_t>(static_cast<std::uint32_t>(img.size()), text_end + 0x20000U);
    for (std::uint32_t rva = text_end; rva + 8 <= scan_hi; rva += 8) {
        std::uint64_t v = 0;
        std::memcpy(&v, img.data() + rva, 8);
        if (export_map.find(v) != export_map.end()) {
            if (iat_start == 0) iat_start = rva;
            iat_end = rva + 8;
        } else if (iat_start != 0 && rva - iat_end > 0x2000U) {
            break;
        }
    }
    if (iat_start == 0 || iat_end <= iat_start) return 0;

    struct Block {
        std::uint32_t first_thunk = 0;
        std::string dll;
        std::vector<std::string> funcs;
    };
    std::vector<Block> blocks;
    std::uint32_t span_start = 0;
    std::vector<std::pair<std::string, std::string>> span_entries;
    auto flush_span = [&]() {
        if (span_entries.empty()) return;
        std::unordered_map<std::string, int> counts;
        for (const auto& [d, _] : span_entries) {
            std::string low = d;
            for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            counts[d] += (low == "kernelbase.dll" || low == "ntdll.dll") ? 1 : 3;
        }
        std::string best_dll = span_entries.front().first;
        int best_score = -1;
        for (const auto& [d, sc] : counts) {
            if (sc > best_score) {
                best_score = sc;
                best_dll = d;
            }
        }
        Block b{};
        b.first_thunk = span_start;
        b.dll = std::move(best_dll);
        for (const auto& [_, fn] : span_entries) b.funcs.push_back(fn);
        blocks.push_back(std::move(b));
        span_entries.clear();
    };
    for (std::uint32_t rva = iat_start; rva + 8 <= iat_end; rva += 8) {
        std::uint64_t v = 0;
        std::memcpy(&v, img.data() + rva, 8);
        auto it = export_map.find(v);
        if (it != export_map.end()) {
            if (span_entries.empty()) span_start = rva;
            span_entries.emplace_back(it->second.first, it->second.second);
        } else {
            flush_span();
        }
    }
    flush_span();
    if (blocks.empty()) return 0;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    WORD idata_idx = nt->FileHeader.NumberOfSections;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".idata", 6) == 0) {
            idata_idx = i;
            break;
        }
    }
    if (idata_idx != nt->FileHeader.NumberOfSections - 1) {
        return 0;
    }

    const std::uint32_t idata_va = sec[idata_idx].VirtualAddress;
    std::vector<std::uint8_t> idata((blocks.size() + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR), 0);
    std::uint32_t total = 0;
    for (std::size_t bi = 0; bi < blocks.size(); ++bi) {
        const auto& b = blocks[bi];
        total += static_cast<std::uint32_t>(b.funcs.size());
        const std::uint32_t dll_rva = idata_va + static_cast<std::uint32_t>(idata.size());
        idata.insert(idata.end(), b.dll.begin(), b.dll.end());
        idata.push_back(0);
        while ((idata.size() & 7) != 0) idata.push_back(0);

        const std::uint32_t ilt_off = static_cast<std::uint32_t>(idata.size());
        const std::uint32_t ilt_rva = idata_va + ilt_off;
        idata.resize(idata.size() + (b.funcs.size() + 1) * 8, 0);

        for (std::size_t fi = 0; fi < b.funcs.size(); ++fi) {
            if ((idata.size() & 1) != 0) idata.push_back(0);
            const std::uint32_t ibn_rva = idata_va + static_cast<std::uint32_t>(idata.size());
            idata.push_back(0);
            idata.push_back(0);
            idata.insert(idata.end(), b.funcs[fi].begin(), b.funcs[fi].end());
            idata.push_back(0);
            const std::uint64_t thunk_val = ibn_rva;
            std::memcpy(idata.data() + ilt_off + fi * 8, &thunk_val, 8);
        }
        IMAGE_IMPORT_DESCRIPTOR desc{};
        desc.OriginalFirstThunk = ilt_rva;
        desc.Name = dll_rva;
        desc.FirstThunk = b.first_thunk;
        std::memcpy(idata.data() + bi * sizeof(IMAGE_IMPORT_DESCRIPTOR), &desc, sizeof(desc));
    }

    const std::uint32_t raw_sz = static_cast<std::uint32_t>(idata.size());
    const std::uint32_t aligned_sz = (raw_sz + 0xFFFU) & ~0xFFFU;
    img.resize(idata_va + aligned_sz, 0);
    std::memcpy(img.data() + idata_va, idata.data(), raw_sz);

    dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    sec = IMAGE_FIRST_SECTION(nt);
    sec[idata_idx].Misc.VirtualSize = raw_sz;
    sec[idata_idx].SizeOfRawData = raw_sz;
    sec[idata_idx].PointerToRawData = idata_va;
    nt->OptionalHeader.SizeOfImage = idata_va + aligned_sz;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = idata_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size =
        static_cast<DWORD>((blocks.size() + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR));

    out_dll_blocks = static_cast<std::uint32_t>(blocks.size());
    return total;
}

} // namespace

int main(int argc, char* argv[]) {
    fs::path exe_dir = fs::path(argv[0]).parent_path();
    fs::path dump_dir = exe_dir.empty() ? fs::path("dump_out") : (exe_dir / "dump_out");

    bool no_int3 = false;
    std::vector<fs::path> pos_args;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--no-int3") {
            no_int3 = true;
        } else {
            pos_args.emplace_back(a);
        }
    }
    fs::path client_path = (pos_args.size() > 0) ? pos_args[0] : (dump_dir / "RobloxPlayerBeta.exe.dump.exe");
    fs::path hyperion_path = (pos_args.size() > 1) ? pos_args[1] : (dump_dir / "RobloxPlayerBeta.dll.dump.exe");
    fs::path out_path = (pos_args.size() > 2) ? pos_args[2] : (dump_dir / "RobloxPlayerBeta.exe.decrypted.exe");

    auto t0 = std::chrono::steady_clock::now();

    auto client_bytes = read_file_bytes(client_path);
    auto h_bytes = read_file_bytes(hyperion_path);
    if (client_bytes.empty() || h_bytes.empty()) {
        std::cerr << "[!] Failed to load input dump binaries.\n";
        return 1;
    }

    DecryptConfig cfg{};
    if (!analyze_binaries(client_bytes, h_bytes, cfg)) {
        std::cerr << "[!] Failed to analyze PE headers.\n";
        return 1;
    }
    if (const std::uint32_t rsp_traps = patch_dynamic_rsp_traps(h_bytes); rsp_traps > 0) {
        std::cout << "[+] Patched " << rsp_traps << " dynamic RSP anti-tamper trap(s).\n";
    }

    // Load live KuedHandler RVA from dump_report.txt
    fs::path rep_path = client_path.parent_path() / "dump_report.txt";
    if (std::ifstream rep_in(rep_path); rep_in) {
        std::string line;
        const std::string tag = "(RobloxPlayerBeta.dll+0x";
        while (std::getline(rep_in, line)) {
            auto pos = line.find(tag);
            if (pos != std::string::npos) {
                auto end_p = line.find(')', pos + tag.size());
                if (end_p != std::string::npos) {
                    std::uint32_t rva = static_cast<std::uint32_t>(
                        std::stoul(line.substr(pos + tag.size(), end_p - (pos + tag.size())), nullptr, 16));
                    cfg.kued_cands.insert(cfg.kued_cands.begin(), rva);
                    std::cout << "[+] Loaded live KuedHandler RVA from dump_report.txt: 0x" << std::hex << rva << std::dec << "\n";
                }
            }
        }
    }

    DWORD live_pid = find_roblox_pid();
    LivePageCache live_cache(live_pid);
    std::cout << "[*] Client .text=0x" << std::hex << cfg.text_rva << "..0x" << cfg.text_end
              << " @ 0x" << cfg.exe_base << " | Hyperion @ 0x" << cfg.dll_base << std::dec
              << " | LivePID=" << live_pid << " (" << (live_cache.valid() ? "attached" : "offline") << ")\n";

    if (!auto_resolve_live(cfg, h_bytes, client_bytes, live_cache.valid() ? &live_cache : nullptr)) {
        std::cerr << "[!] Failed to auto-resolve KuedHandler/SecretBase.\n";
        return 1;
    }

    std::cout << "[+] Auto-resolved: KuedHandler=0x" << std::hex << cfg.kued_handler
              << ", SecretBase=0x" << cfg.secret_base
              << ", RepMemset=0x" << cfg.rep_memset_rva
              << ", Ret1=0x" << cfg.ret1 << std::dec << std::endl;

    std::vector<std::uint8_t> out_bytes = client_bytes;
    std::vector<std::pair<std::uint32_t, std::uint32_t>> batches;
    const std::uint32_t batch_span = kClusterSize * 200;
    for (std::uint32_t s = cfg.text_rva; s < cfg.text_end; s += batch_span) {
        batches.emplace_back(s, std::min(s + batch_span, cfg.text_end));
    }

    const unsigned hw_threads = std::max(1u, std::min(8u, std::thread::hardware_concurrency()));
    std::atomic<std::size_t> next_idx{0};
    std::mutex out_mtx;

    auto worker = [&](const std::vector<std::pair<std::uint32_t, std::uint32_t>>& work_list, bool merge_better_only) {
        UcInstance shared_inst;
        bool shared_ready = false;
        std::size_t shared_uses = 0;
        while (true) {
            const std::size_t idx = next_idx.fetch_add(1);
            if (idx >= work_list.size()) break;

            const auto [b_start, b_end] = work_list[idx];
            UcInstance local_inst;
            UcInstance* inst_ptr = nullptr;
            if (merge_better_only) {
                if (!shared_ready || shared_uses >= 16) {
                    if (shared_inst.uc) {
                        uc_close(shared_inst.uc);
                        shared_inst.uc = nullptr;
                        shared_inst.state.mapped_pages.clear();
                        shared_inst.state.heap_ptr = kHeapBase;
                    }
                    shared_ready = init_uc_env(shared_inst, cfg, h_bytes, client_bytes, live_cache.valid() ? &live_cache : nullptr);
                    shared_uses = 0;
                }
                if (!shared_ready) continue;
                ++shared_uses;
                inst_ptr = &shared_inst;
            } else {
                if (!init_uc_env(local_inst, cfg, h_bytes, client_bytes, live_cache.valid() ? &live_cache : nullptr)) continue;
                inst_ptr = &local_inst;
            }
            UcInstance& inst = *inst_ptr;

            if (merge_better_only) {
                uc_mem_write(inst.uc, cfg.secret_base + b_start, client_bytes.data() + b_start, b_end - b_start);
                run_fault_cluster(inst, cfg, h_bytes, client_bytes, b_start, 4, 2000000);
            } else {
                for (std::uint32_t rva = b_start; rva < b_end; rva += kClusterSize) {
                    const std::uint32_t r_end = std::min(rva + kClusterSize, b_end);
                    std::uint32_t fault_rva = 0;
                    for (std::uint32_t p = rva; p + 0x1000 <= r_end; p += 0x1000) {
                        if (calc_entropy(client_bytes.data() + p, 0x1000) > 7.2) {
                            fault_rva = p;
                            break;
                        }
                    }
                    if (fault_rva != 0) {
                        run_fault_cluster(inst, cfg, h_bytes, client_bytes, fault_rva, 2);
                    }
                }
            }

            const std::uint32_t chunk_len = std::min<std::uint32_t>(
                b_end - b_start, static_cast<std::uint32_t>(client_bytes.size()) - b_start);
            std::vector<std::uint8_t> chunk(chunk_len);
            uc_mem_read(inst.uc, cfg.secret_base + b_start, chunk.data(), chunk_len);

            std::lock_guard<std::mutex> lock(out_mtx);
            for (std::uint32_t off = 0; off + 0x1000 <= chunk_len; off += 0x1000) {
                const double old_ent = calc_entropy(out_bytes.data() + b_start + off, 0x1000);
                if (old_ent > 7.2) {
                    const double new_ent = calc_entropy(chunk.data() + off, 0x1000);
                    if (!merge_better_only || new_ent < old_ent) {
                        std::memcpy(out_bytes.data() + b_start + off, chunk.data() + off, 0x1000);
                    }
                }
            }
            if (!merge_better_only) {
                auto dt = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                std::cout << "Decrypted Batch 0x" << std::hex << b_start << std::dec
                          << " in " << std::fixed << std::setprecision(1) << dt << "s" << std::endl;
            }
        }
    };

    {
        std::vector<std::thread> pool;
        for (unsigned t = 0; t < hw_threads; ++t) pool.emplace_back(worker, std::cref(batches), false);
        for (auto& th : pool) th.join();
    }

    std::vector<std::pair<std::uint32_t, std::uint32_t>> missed;
    for (std::uint32_t p = cfg.text_rva; p + 0x1000 <= cfg.text_end; p += 0x1000) {
        if (calc_entropy(out_bytes.data() + p, 0x1000) > 7.2) {
            missed.emplace_back(p, p + 0x1000);
        }
    }

    if (!missed.empty()) {
        std::cout << "[*] Pass 2: retrying " << missed.size() << " missed pages..." << std::endl;
        next_idx.store(0);
        std::vector<std::thread> pool;
        for (unsigned t = 0; t < hw_threads; ++t) pool.emplace_back(worker, std::cref(missed), true);
        for (auto& th : pool) th.join();
    }

    if (live_cache.valid()) {
        std::uint32_t live_recovered = 0;
        std::vector<std::uint8_t> live_buf;
        for (std::uint32_t p = cfg.text_rva; p + 0x1000 <= cfg.text_end; p += 0x1000) {
            const double old_ent = calc_entropy(out_bytes.data() + p, 0x1000);
            if (old_ent <= 7.2) continue;
            for (const std::uint64_t base_va : {cfg.secret_base, cfg.exe_base}) {
                if (base_va == 0) continue;
                if (live_cache.get_page(base_va + p, live_buf)) {
                    const double live_ent = calc_entropy(live_buf.data(), 0x1000);
                    if (live_ent < old_ent && live_ent <= 7.2) {
                        std::memcpy(out_bytes.data() + p, live_buf.data(), 0x1000);
                        ++live_recovered;
                        break;
                    }
                }
            }
        }
        if (live_recovered > 0) {
            std::cout << "[+] Pass 3 (live memory sync): recovered " << live_recovered << " pages.\n";
        }
    }

    std::vector<std::uint32_t> missed2;
    for (std::uint32_t p = cfg.text_rva; p + 0x1000 <= cfg.text_end; p += 0x1000) {
        if (calc_entropy(out_bytes.data() + p, 0x1000) > 7.2) {
            missed2.push_back(p);
        }
    }
    if (!missed2.empty() && missed2.size() <= 256) {
        std::cout << "[*] Pass 4: isolated retry on " << missed2.size() << " remaining pages..." << std::endl;
        std::atomic<std::size_t> m2_idx{0};
        auto worker2b = [&]() {
            while (true) {
                const std::size_t i = m2_idx.fetch_add(1);
                if (i >= missed2.size()) break;
                const std::uint32_t p = missed2[i];
                UcInstance inst;
                if (!init_uc_env(inst, cfg, h_bytes, client_bytes, live_cache.valid() ? &live_cache : nullptr)) continue;
                uc_mem_write(inst.uc, cfg.secret_base + p, client_bytes.data() + p, 0x1000);
                run_fault_cluster(inst, cfg, h_bytes, client_bytes, p, 2, 1000000, 8ULL);
                std::vector<std::uint8_t> page_buf(0x1000);
                if (uc_mem_read(inst.uc, cfg.secret_base + p, page_buf.data(), 0x1000) == UC_ERR_OK) {
                    const double new_ent = calc_entropy(page_buf.data(), 0x1000);
                    std::lock_guard<std::mutex> lock(out_mtx);
                    const double old_ent = calc_entropy(out_bytes.data() + p, 0x1000);
                    if (new_ent < old_ent && new_ent <= 7.2) {
                        std::memcpy(out_bytes.data() + p, page_buf.data(), 0x1000);
                    }
                }
            }
        };
        std::vector<std::thread> pool;
        for (unsigned t = 0; t < hw_threads; ++t) pool.emplace_back(worker2b);
        for (auto& th : pool) th.join();
    }

    const std::uint32_t int3_fixed = resolve_int3_traps(
        out_bytes, cfg.text_rva, cfg.text_end, live_cache.valid() ? &live_cache : nullptr, cfg.exe_base, cfg.secret_base);
    if (int3_fixed > 0) {
        std::cout << "[+] Resolved INT3-guarded pages: " << int3_fixed << "\n";
    }
    if (!no_int3) {
        const std::uint32_t int3_branches = recover_int3_branches(
            cfg, h_bytes, out_bytes, live_cache.valid() ? &live_cache : nullptr);
        if (int3_branches > 0) {
            std::cout << "[+] Recovered INT3 branch traps: " << int3_branches << "\n";
        }
    }

    const auto lazy_iat = resolve_lazy_iat(
        cfg, h_bytes, out_bytes, live_cache.valid() ? &live_cache : nullptr);
    if (lazy_iat.second > 0) {
        std::cout << "[+] Lazy IAT slots resolved: " << lazy_iat.first << "/" << lazy_iat.second << "\n";
    }
    std::uint32_t idata_blocks = 0;
    const std::uint32_t idata_imports = rebuild_idata_after_lazy(out_bytes, live_pid, cfg.text_end, idata_blocks);
    if (idata_imports > 0) {
        std::cout << "[+] Rebuilt .idata (IMPORT): " << idata_imports << " imports across "
                  << idata_blocks << " DLL blocks.\n";
    }
    const std::uint32_t relocs = rebase_pe64(out_bytes, 0x140000000ULL);
    if (relocs > 0) {
        std::cout << "[+] Rebased PE to 0x140000000 (" << relocs << " DIR64 relocations).\n";
    }
    const auto delay_st = verify_or_resolve_delay_imports(out_bytes, client_path.parent_path());
    if (delay_st.descriptors > 0) {
        std::cout << "[+] Delayed Imports: " << delay_st.descriptors << " descriptors ("
                  << delay_st.thunks_resolved << "/" << delay_st.thunks_total << " thunks resolved/verified).\n";
    }
    const std::uint32_t real_ep = resolve_msvc_entrypoint(out_bytes, cfg.text_rva, cfg.text_end);
    if (real_ep != 0) {
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out_bytes.data());
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out_bytes.data() + dos->e_lfanew);
        nt->OptionalHeader.AddressOfEntryPoint = real_ep;
        std::cout << "[+] Resolved MSVC EntryPoint: 0x" << std::hex << real_ep << std::dec << "\n";
    }

    std::uint32_t pdata_enc_after = 0;
    if (cfg.pdata_rva != 0 && cfg.pdata_end > cfg.pdata_rva) {
        for (std::uint32_t p = cfg.pdata_rva; p + 0x1000 <= cfg.pdata_end; p += 0x1000) {
            if (calc_entropy(out_bytes.data() + p, 0x1000) > 7.2) ++pdata_enc_after;
        }
        const std::uint32_t pdata_pages = (cfg.pdata_end - cfg.pdata_rva) / 0x1000;
        std::cout << "[+] Original .pdata decrypted: " << (pdata_pages - pdata_enc_after) << "/" << pdata_pages << " pages.\n";
    }
    if (cfg.pdata_rva != 0 && pdata_enc_after == 0) {
        const std::uint32_t pdata_cnt = apply_real_pdata(out_bytes, cfg.pdata_rva, cfg.pdata_size);
        std::cout << "[+] Restored original .pdata (EXCEPTION): " << pdata_cnt << " RUNTIME_FUNCTION entries.\n";
    } else {
        const std::uint32_t pdata_cnt = rebuild_pdata(out_bytes, cfg.text_rva, cfg.text_end);
        if (pdata_cnt > 0) {
            std::cout << "[+] Rebuilt .pdata (EXCEPTION): " << pdata_cnt << " RUNTIME_FUNCTION entries.\n";
        }
    }

    std::ofstream ofs(out_path, std::ios::binary);
    if (!ofs) {
        std::cerr << "[!] Failed to write output: " << out_path.string() << "\n";
        return 1;
    }
    ofs.write(reinterpret_cast<const char*>(out_bytes.data()), static_cast<std::streamsize>(out_bytes.size()));

    std::uint32_t enc_before = 0, enc_after = 0, total_pages = (cfg.text_end - cfg.text_rva) / 0x1000;
    for (std::uint32_t p = cfg.text_rva; p + 0x1000 <= cfg.text_end; p += 0x1000) {
        if (calc_entropy(client_bytes.data() + p, 0x1000) > 7.2) ++enc_before;
        if (calc_entropy(out_bytes.data() + p, 0x1000) > 7.2) ++enc_after;
    }

    auto total_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    std::cout << "[+] Finished in " << std::fixed << std::setprecision(1) << total_s << "s"
              << " | Encrypted > 7.2: before=" << enc_before << "/" << total_pages
              << ", after=" << enc_after << "/" << total_pages << "\n";
    return 0;
}
