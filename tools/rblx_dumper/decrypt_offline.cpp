#define NOMINMAX
#include <windows.h>
#include <intrin.h>
#include <unicorn/unicorn.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace fs = std::filesystem;

namespace {

constexpr std::uint64_t kExeBase = 0x140000000ULL;
constexpr std::uint64_t kDllBase = 0x7FF800000000ULL;
constexpr std::uint64_t kNtdllBase = 0x7FF900000000ULL;
constexpr std::uint64_t kK32Base = 0x7FF901000000ULL;
constexpr std::uint64_t kKbaseBase = 0x7FF902000000ULL;
constexpr std::uint64_t kUser32Base = 0x7FF903000000ULL;
constexpr std::uint64_t kStubBase = 0x7FFA00000000ULL;
constexpr std::uint64_t kStackBase = 0x0000001000000000ULL;
constexpr std::uint64_t kTebBase = 0x0000002000000000ULL;
constexpr std::uint64_t kPebBase = 0x0000002000010000ULL;
constexpr std::uint64_t kLdrBase = 0x0000002000020000ULL;
constexpr std::uint64_t kKuserShared = 0x000000007FFE0000ULL;
constexpr std::uint64_t kHeapBase = 0x0000010000000000ULL;
constexpr std::uint64_t kRetStop = 0x7FF90F000000ULL;

struct RawPe {
    std::vector<std::uint8_t> image;
    std::uint64_t orig_base = 0;
    std::uint32_t size_of_image = 0;
    std::uint32_t ep_rva = 0;
    std::vector<std::uint32_t> tls_callbacks_rva;
};

static std::vector<std::uint8_t> read_file(const fs::path& p) {
    std::ifstream f(p, std::ios::binary | std::ios::ate);
    if (!f) return {};
    auto sz = static_cast<std::size_t>(f.tellg());
    f.seekg(0);
    std::vector<std::uint8_t> buf(sz);
    if (sz > 0) f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz));
    return buf;
}

static std::string to_lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

static bool load_raw_pe(const std::vector<std::uint8_t>& raw, std::uint64_t new_base, RawPe& out) {
    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    out.orig_base = nt->OptionalHeader.ImageBase;
    out.size_of_image = (nt->OptionalHeader.SizeOfImage + 0xFFFU) & ~0xFFFU;
    out.ep_rva = nt->OptionalHeader.AddressOfEntryPoint;
    out.image.assign(out.size_of_image, 0);

    const std::size_t hdr_sz = std::min<std::size_t>(nt->OptionalHeader.SizeOfHeaders, raw.size());
    std::memcpy(out.image.data(), raw.data(), hdr_sz);

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].SizeOfRawData == 0 || sec[i].PointerToRawData >= raw.size()) continue;
        const std::size_t copy_sz = std::min<std::size_t>(sec[i].SizeOfRawData, raw.size() - sec[i].PointerToRawData);
        if (sec[i].VirtualAddress + copy_sz <= out.image.size()) {
            std::memcpy(out.image.data() + sec[i].VirtualAddress, raw.data() + sec[i].PointerToRawData, copy_sz);
        }
    }

    // Apply DIR64 relocations
    const std::int64_t delta = static_cast<std::int64_t>(new_base - out.orig_base);
    const auto& rel = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta != 0 && rel.VirtualAddress != 0 && rel.Size >= sizeof(IMAGE_BASE_RELOCATION)) {
        std::uint32_t off = rel.VirtualAddress;
        const std::uint32_t end = std::min<std::uint32_t>(rel.VirtualAddress + rel.Size, out.size_of_image);
        while (off + sizeof(IMAGE_BASE_RELOCATION) <= end) {
            IMAGE_BASE_RELOCATION blk{};
            std::memcpy(&blk, out.image.data() + off, sizeof(blk));
            if (blk.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
            const std::uint32_t cnt = (blk.SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
            for (std::uint32_t i = 0; i < cnt; ++i) {
                std::uint16_t e = 0;
                std::memcpy(&e, out.image.data() + off + sizeof(IMAGE_BASE_RELOCATION) + i * 2, 2);
                if ((e >> 12) == IMAGE_REL_BASED_DIR64) {
                    const std::uint32_t rva = blk.VirtualAddress + (e & 0xFFFU);
                    if (rva + 8 <= out.size_of_image) {
                        std::uint64_t v = 0;
                        std::memcpy(&v, out.image.data() + rva, 8);
                        v = static_cast<std::uint64_t>(static_cast<std::int64_t>(v) + delta);
                        std::memcpy(out.image.data() + rva, &v, 8);
                    }
                }
            }
            off += blk.SizeOfBlock;
        }
    }

    // Read TLS callbacks (already relocated by DIR64 pass above!)
    const auto& tls_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (tls_dd.VirtualAddress != 0 && tls_dd.VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY64) <= out.size_of_image) {
        IMAGE_TLS_DIRECTORY64 tls{};
        std::memcpy(&tls, out.image.data() + tls_dd.VirtualAddress, sizeof(tls));
        if (tls.AddressOfCallBacks >= new_base && tls.AddressOfCallBacks < new_base + out.size_of_image) {
            std::uint32_t cb_rva = static_cast<std::uint32_t>(tls.AddressOfCallBacks - new_base);
            while (cb_rva + 8 <= out.size_of_image) {
                std::uint64_t cb_va = 0;
                std::memcpy(&cb_va, out.image.data() + cb_rva, 8);
                if (cb_va == 0) break;
                if (cb_va >= new_base && cb_va < new_base + out.size_of_image) {
                    out.tls_callbacks_rva.push_back(static_cast<std::uint32_t>(cb_va - new_base));
                }
                cb_rva += 8;
            }
        }
    }
    return true;
}

struct StubEntry {
    std::string dll;
    std::string name;
};

struct EmuState {
    uc_engine* uc = nullptr;
    std::uint64_t heap_ptr = kHeapBase;
    std::uint64_t virt_ptr = 0x0000000040000000ULL;
    std::uint64_t last_error = 0;
    std::uint32_t next_fls = 1;
    std::unordered_map<std::uint32_t, std::uint64_t> fls_slots;
    std::unordered_map<std::uint64_t, std::size_t> alloc_sizes;
    std::vector<StubEntry> stubs;
    std::unordered_map<std::string, std::uint64_t> sym_to_stub;
    std::unordered_map<std::uint64_t, std::size_t> va_to_stub;
    std::unordered_map<std::uint64_t, std::string> mod_bases;
    std::unordered_map<std::uint64_t, std::uint64_t> sections;
    std::unordered_map<std::uint32_t, std::string> ssn_to_name;
    std::unordered_map<std::uint32_t, std::string> zw_to_name;
    std::unordered_map<std::string, std::uint32_t> name_to_ssn;
    std::uint64_t kued_va = 0;
    std::uint64_t kued_target = 0;
    std::uint32_t kued_rva = 0;
    bool dispatch_exe_int3 = false;
    bool lazy_iat_mode = false;
    std::uint64_t last_ntcontinue_rip = 0;
    std::uint64_t ntdll_kued_va = 0;
    std::uint64_t ntdll_image_size = 0x40000ULL;
    std::uint64_t dll_run_va = 0;
    std::string raw_dir;
    std::uint64_t next_sys_base = 0x7FF904000000ULL;
    std::uint64_t stub_calls = 0;
    std::size_t ldr_count = 0;
    bool thread_hidden = false;
    std::uint64_t resume_rip = 0;
    std::uint64_t tsc = 0x100000000ULL;
    std::uint64_t exe_file_size = 0;
    std::uint64_t dll_file_size = 0;
    std::uint64_t exe_image_size = 0;
    std::uint64_t dll_image_size = 0;
    std::uint32_t dll_int3_seh_dst = 0;
    std::uint32_t dll_ss_int3_dst = 0;
    std::uint32_t dll_int1_src = 0;
    std::uint32_t dll_int1_dst = 0;
    std::uint32_t dll_b85_r10_rva = 0;
    std::uint32_t dll_b85_r11_rva = 0;
    const std::vector<std::uint8_t>* exe_bytes = nullptr;
    const std::vector<std::uint8_t>* dll_bytes = nullptr;
    const std::vector<std::uint8_t>* dll_mapped = nullptr;
    std::unordered_map<std::uint64_t, std::uint64_t> file_sizes;
    std::unordered_map<std::uint64_t, std::uint64_t> file_pos;
    std::unordered_map<std::uint64_t, std::string> file_paths;
    std::unordered_map<std::string, std::vector<std::uint8_t>> temp_files;
    std::unordered_map<std::uint64_t, const std::vector<std::uint8_t>*> file_data;
    std::unordered_map<std::uint64_t, const std::vector<std::uint8_t>*> sec_data;
    std::unordered_map<std::uint64_t, std::uint64_t> sec_first_map;
    std::deque<std::vector<std::uint8_t>> owned_sec_bufs;
    std::uint64_t veh_handler = 0;
    std::uint64_t secret_base = 0;
    std::uint64_t last_thread_start = 0;
    std::uint64_t last_thread_arg = 0;
    bool quiet = false;
    std::vector<std::uint8_t>* out_text = nullptr;
    std::uint32_t out_text_rva = 0;
    std::uint32_t out_text_end = 0;
    std::unordered_map<std::uint64_t, std::pair<std::string, std::string>> va_to_export;
};

static std::uint32_t find_aob_rva(const std::vector<std::uint8_t>& img, std::initializer_list<int> pat) {
    const std::size_t n = pat.size();
    if (n == 0 || img.size() < n) return 0;
    const int* p = pat.begin();
    const std::size_t limit = img.size() - n;
    for (std::size_t i = 0; i <= limit; ++i) {
        if (p[0] >= 0 && img[i] != static_cast<std::uint8_t>(p[0])) continue;
        bool ok = true;
        for (std::size_t j = 1; j < n; ++j) {
            if (p[j] >= 0 && img[i + j] != static_cast<std::uint8_t>(p[j])) {
                ok = false;
                break;
            }
        }
        if (ok) return static_cast<std::uint32_t>(i);
    }
    return 0;
}

static bool dispatch_dll_seh(uc_engine* uc,
                             const EmuState& st,
                             std::uint64_t fault_rip,
                             std::uint32_t ex_code,
                             std::uint64_t& out_resume_rip,
                             bool run_filter = false) {
    if (!st.dll_mapped || st.dll_mapped->size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto& img = *st.dll_mapped;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > img.size()) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const auto& edd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (edd.VirtualAddress == 0 || edd.Size < 12 || edd.VirtualAddress + edd.Size > img.size()) return false;

    const auto* rfs = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(img.data() + edd.VirtualAddress);
    const std::size_t rf_cnt = edd.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    auto find_rf = [&](std::uint32_t rva) -> const IMAGE_RUNTIME_FUNCTION_ENTRY* {
        std::size_t lo = 0, hi = rf_cnt;
        while (lo < hi) {
            const std::size_t mid = lo + (hi - lo) / 2;
            if (rfs[mid].EndAddress <= rva) lo = mid + 1;
            else if (rfs[mid].BeginAddress > rva) hi = mid;
            else return &rfs[mid];
        }
        return nullptr;
    };

    std::uint64_t cur_rsp = 0, cur_rbp = 0;
    uc_reg_read(uc, UC_X86_REG_RSP, &cur_rsp);
    uc_reg_read(uc, UC_X86_REG_RBP, &cur_rbp);
    std::uint32_t cur_rva = static_cast<std::uint32_t>(fault_rip - kDllBase);

    for (int depth = 0; depth < 16; ++depth) {
        const auto* rf = find_rf(cur_rva);
        if (!rf || rf->UnwindInfoAddress + 4 > img.size()) {
            // Leaf function: return address is at [cur_rsp]
            std::uint64_t ret_va = 0;
            if (uc_mem_read(uc, cur_rsp, &ret_va, 8) != UC_ERR_OK) return false;
            if (ret_va < kDllBase || ret_va >= kDllBase + img.size()) return false;
            cur_rsp += 8;
            cur_rva = static_cast<std::uint32_t>(ret_va - kDllBase - 1ULL);
            continue;
        }
        std::uint32_t ui_rva = rf->UnwindInfoAddress;
        std::uint32_t alloc = 0;
        std::uint32_t frame_reg = 0, frame_off = 0;
        bool check_eh = false;
        std::uint32_t scope_off = 0;
        for (int chain = 0; chain < 8; ++chain) {
            if (ui_rva + 4 > img.size()) return false;
            const std::uint8_t* ui = img.data() + ui_rva;
            const std::uint8_t flags = ui[0] >> 3;
            const std::uint8_t ncodes = ui[2];
            if (chain == 0) {
                frame_reg = ui[3] & 0xF;
                frame_off = static_cast<std::uint32_t>(ui[3] >> 4) * 16U;
            }
            const std::uint32_t codes_bytes = ((static_cast<std::uint32_t>(ncodes) + 1U) & ~1U) * 2U;
            if (ui_rva + 4U + codes_bytes > img.size()) return false;
            const std::uint16_t* codes = reinterpret_cast<const std::uint16_t*>(ui + 4);
            for (std::uint32_t ci = 0; ci < ncodes;) {
                const std::uint16_t c = codes[ci];
                const std::uint8_t op = static_cast<std::uint8_t>((c >> 8) & 0xF);
                const std::uint8_t info = static_cast<std::uint8_t>((c >> 12) & 0xF);
                if (op == 0) { alloc += 8; ci += 1; }
                else if (op == 1) {
                    if (info == 0 && ci + 1 < ncodes) { alloc += static_cast<std::uint32_t>(codes[ci + 1]) * 8U; ci += 2; }
                    else if (info == 1 && ci + 2 < ncodes) {
                        std::uint32_t sz = 0;
                        std::memcpy(&sz, &codes[ci + 1], 4);
                        alloc += sz;
                        ci += 3;
                    } else ci += 1;
                }
                else if (op == 2) { alloc += static_cast<std::uint32_t>(info) * 8U + 8U; ci += 1; }
                else if (op == 3) { ci += 1; }
                else if (op == 4 || op == 6 || op == 8) { ci += 2; }
                else if (op == 5 || op == 9) { ci += 3; }
                else if (op == 10) { alloc += (info ? 48U : 40U); ci += 1; }
                else ci += 1;
            }
            if ((flags & 4) != 0) {
                if (ui_rva + 4U + codes_bytes + 12U > img.size()) return false;
                const auto* chained = reinterpret_cast<const IMAGE_RUNTIME_FUNCTION_ENTRY*>(ui + 4U + codes_bytes);
                ui_rva = chained->UnwindInfoAddress;
                continue;
            }
            if (depth > 0 && (flags & 1) != 0) {
                check_eh = true;
                scope_off = ui_rva + 4U + codes_bytes;
            }
            break;
        }
        const std::uint64_t est_rsp = (frame_reg == 5 && cur_rbp >= kStackBase && cur_rbp < kStackBase + 0x100000ULL)
                                          ? (cur_rbp - frame_off + alloc)
                                          : (cur_rsp + alloc);
        if (check_eh && scope_off + 8 <= img.size()) {
            const std::uint32_t cnt = *reinterpret_cast<const std::uint32_t*>(img.data() + scope_off + 4);
            if (cnt > 0 && cnt <= 64 && scope_off + 8 + cnt * 16 <= img.size()) {
                const std::uint32_t* tbl = reinterpret_cast<const std::uint32_t*>(img.data() + scope_off + 8);
                for (std::uint32_t si = 0; si < cnt; ++si) {
                    const std::uint32_t b = tbl[si * 4 + 0];
                    const std::uint32_t e = tbl[si * 4 + 1];
                    const std::uint32_t h = tbl[si * 4 + 2];
                    const std::uint32_t j = tbl[si * 4 + 3];
                    if (b <= cur_rva && cur_rva < e && h != 0 && j != 0) {
                        const std::uint64_t ex64 = ex_code;
                        const std::uint64_t target_rsp =
                            (frame_reg == 5 && cur_rbp >= kStackBase && cur_rbp < kStackBase + 0x100000ULL)
                                ? (cur_rbp - frame_off)
                                : cur_rsp;
                        const std::uint64_t est_frame = target_rsp;
                        if (run_filter && h > 1) {
                            uc_context* fctx = nullptr;
                            uc_context_alloc(uc, &fctx);
                            uc_context_save(uc, fctx);
                            const std::uint64_t ep_va = kStackBase + 0x98000ULL;
                            const std::uint64_t er_va = kStackBase + 0x98100ULL;
                            const std::uint64_t cx_va = kStackBase + 0x98200ULL;
                            std::uint8_t er[0x98]{};
                            *reinterpret_cast<std::uint32_t*>(er + 0x00) = ex_code;
                            *reinterpret_cast<std::uint64_t*>(er + 0x10) = fault_rip;
                            std::uint8_t cx[0x4D0]{};
                            *reinterpret_cast<std::uint32_t*>(cx + 0x30) = 0x10001FU;
                            *reinterpret_cast<std::uint64_t*>(cx + 0xF8) = fault_rip;
                            const std::uint64_t ep[2] = {er_va, cx_va};
                            uc_mem_write(uc, er_va, er, sizeof(er));
                            uc_mem_write(uc, cx_va, cx, sizeof(cx));
                            uc_mem_write(uc, ep_va, ep, sizeof(ep));
                            const std::uint64_t f_rsp = kStackBase + 0x98FF8ULL;
                            uc_mem_write(uc, f_rsp, &kRetStop, 8);
                            uc_reg_write(uc, UC_X86_REG_RCX, &ep_va);
                            uc_reg_write(uc, UC_X86_REG_RDX, &est_frame);
                            uc_reg_write(uc, UC_X86_REG_RSP, &f_rsp);
                            uc_emu_start(uc, kDllBase + h, kRetStop, 50000ULL, 10000);
                            std::uint64_t fres = 0;
                            uc_reg_read(uc, UC_X86_REG_RAX, &fres);
                            uc_context_restore(uc, fctx);
                            uc_context_free(fctx);
                            const std::uint64_t teb_b = kTebBase;
                            uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_b);
                            if (static_cast<std::int32_t>(fres) != 1) continue;
                        }
                        uc_reg_write(uc, UC_X86_REG_RSP, &target_rsp);
                        uc_reg_write(uc, UC_X86_REG_RBP, &cur_rbp);
                        uc_reg_write(uc, UC_X86_REG_RAX, &ex64);
                        out_resume_rip = kDllBase + j;
                        return true;
                    }
                }
            }
        }
        std::uint64_t ret_va = 0;
        if (uc_mem_read(uc, est_rsp, &ret_va, 8) != UC_ERR_OK) return false;
        if (ret_va < kDllBase || ret_va >= kDllBase + img.size()) return false;
        cur_rsp = est_rsp + 8ULL;
        cur_rva = static_cast<std::uint32_t>(ret_va - kDllBase - 1ULL);
    }
    return false;
}

static void build_fake_sys_dll(uc_engine* uc, EmuState& st, std::uint64_t base, const char* dll_name);

static std::uint64_t alloc_stub(EmuState& st, const std::string& dll, const std::string& name) {
    const std::string key = to_lower(dll) + "!" + name;
    auto it = st.sym_to_stub.find(key);
    if (it != st.sym_to_stub.end()) return it->second;
    const std::uint64_t addr = kStubBase + st.stubs.size() * 16ULL;
    st.stubs.push_back({dll, name});
    st.sym_to_stub[key] = addr;
    st.va_to_export[addr] = {dll, name};
    const std::uint8_t ret_op = 0xC3;
    uc_mem_write(st.uc, addr, &ret_op, 1);
    return addr;
}

static std::string read_cstr(uc_engine* uc, std::uint64_t addr, std::size_t max_len = 256) {
    if (addr == 0) return {};
    std::string s;
    for (std::size_t i = 0; i < max_len; ++i) {
        char c = 0;
        if (uc_mem_read(uc, addr + i, &c, 1) != UC_ERR_OK || c == '\0') break;
        s.push_back(c);
    }
    return s;
}

static std::string read_wstr_ascii(uc_engine* uc, std::uint64_t addr, std::size_t max_len = 256) {
    if (addr == 0) return {};
    std::string s;
    for (std::size_t i = 0; i < max_len; ++i) {
        std::uint16_t c = 0;
        if (uc_mem_read(uc, addr + i * 2, &c, 2) != UC_ERR_OK || c == 0) break;
        s.push_back(static_cast<char>(c & 0x7F));
    }
    return s;
}

static std::uint64_t emu_alloc(EmuState& st, std::uint64_t size, bool page_aligned) {
    if (size == 0) size = 16;
    if (page_aligned) {
        const std::uint64_t sz = (size + 0xFFFULL) & ~0xFFFULL;
        const std::uint64_t addr = st.virt_ptr;
        st.virt_ptr += sz + 0x10000ULL;
        uc_mem_map(st.uc, addr, sz, UC_PROT_ALL);
        std::vector<std::uint8_t> z(sz, 0);
        uc_mem_write(st.uc, addr, z.data(), sz);
        st.alloc_sizes[addr] = sz;
        return addr;
    }
    const std::uint64_t aligned = (size + 15ULL) & ~15ULL;
    const std::uint64_t addr = st.heap_ptr;
    st.heap_ptr += aligned + 16ULL;
    st.alloc_sizes[addr] = size;
    return addr;
}

static thread_local bool g_log_after_winsta = false;
static thread_local bool g_trace_blocks = false;
static thread_local std::uint64_t g_ring[64]{};
static thread_local std::size_t g_ring_pos = 0;

static void hook_trace_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void*) {
    if (g_trace_blocks && addr >= kDllBase && addr < kDllBase + 0x2000000ULL) {
        const std::uint64_t rva = addr - kDllBase;
        g_ring[g_ring_pos++ & 63] = rva;
        if (rva == 0x85a845ULL) {
            std::cout << "[TRACE at 0x85a845] last blocks:";
            for (std::size_t i = 0; i < 32; ++i) {
                std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
            }
            std::cout << std::dec << "\n";
        }
        if (rva == 0x2a7a00ULL) {
            std::uint64_t r10 = 0, r15 = 0, rbp_s = 0, rsp = 0;
            uc_reg_read(uc, UC_X86_REG_R10, &r10);
            uc_reg_read(uc, UC_X86_REG_R15, &r15);
            uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
            uc_mem_read(uc, rsp + 0x88, &rbp_s, 8);
            std::uint64_t buf = 0;
            std::uint16_t len = 0;
            uc_mem_read(uc, rbp_s + 0x58, &len, 2);
            uc_mem_read(uc, rbp_s + 0x60, &buf, 8);
            std::cout << "[0x2a79fa] mod='" << read_wstr_ascii(uc, buf, len / 2)
                      << "' r10=0x" << std::hex << r10 << " r15=0x" << r15 << std::dec << "\n";
        }
        if (rva == 0xac4babULL) {
            std::uint64_t r11 = 0, rax = 0, r14 = 0, rbx = 0;
            uc_reg_read(uc, UC_X86_REG_R11, &r11);
            uc_reg_read(uc, UC_X86_REG_RAX, &rax);
            uc_reg_read(uc, UC_X86_REG_R14, &r14);
            uc_reg_read(uc, UC_X86_REG_RBX, &rbx);
            std::string nm = read_cstr(uc, r11 - 64, 64);
            std::cout << "[0xac4bab] near r11='" << nm << "' rbx=" << rbx << " rax=" << rax << " r14=0x" << std::hex << r14 << std::dec << "\n";
        }
    }
}

static void hook_mask_watch_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void*) {
    static std::uint32_t prev = 0;
    std::uint64_t rbp = 0;
    uc_reg_read(uc, UC_X86_REG_RBP, &rbp);
    if (rbp >= kStackBase && rbp < kStackBase + 0x100000ULL) {
        std::uint32_t cur = 0;
        if (uc_mem_read(uc, rbp + 0x2070, &cur, 4) == UC_ERR_OK && cur != prev) {
            std::cout << "[MASK CHANGE] rva=0x" << std::hex << (addr - kDllBase)
                      << " 0x" << prev << " -> 0x" << cur << " | blocks:";
            for (std::size_t i = 0; i < 16; ++i) {
                std::cout << " 0x" << g_ring[(g_ring_pos - 16 + i) & 63];
            }
            std::cout << std::dec << "\n";
            prev = cur;
        }
    }
}

static void hook_stub_cb(uc_engine* uc, std::uint64_t addr, std::uint32_t, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    std::size_t idx = 0;
    bool from_sys_dll = false;
    bool from_ntdll_stub = false;
    if (addr >= kStubBase && addr < kStubBase + 0x200000ULL) {
        idx = static_cast<std::size_t>((addr - kStubBase) / 16ULL);
    } else {
        auto vit = st->va_to_stub.find(addr);
        if (vit == st->va_to_stub.end()) return;
        idx = vit->second;
        from_sys_dll = true;
        from_ntdll_stub = (addr >= kNtdllBase && addr < kNtdllBase + st->ntdll_image_size);
    }
    if (idx >= st->stubs.size()) return;
    if (from_sys_dll && !from_ntdll_stub) {
        std::uint64_t ret_ip = addr + 5; // points to C3 (ret)
        uc_reg_write(uc, UC_X86_REG_RIP, &ret_ip);
    }
    const std::string fn = st->stubs[idx].name;
    ++st->stub_calls;

    std::uint64_t rcx = 0, rdx = 0, r8 = 0, r9 = 0, rsp = 0;
    uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_read(uc, UC_X86_REG_R8, &r8);
    uc_reg_read(uc, UC_X86_REG_R9, &r9);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    if (g_log_after_winsta && fn != "HeapAlloc" && fn != "HeapFree" && fn != "RtlAllocateHeap" && fn != "RtlFreeHeap") {
        // quiet for speed; unhandled stubs still log below
    }

    auto arg5 = [&]() -> std::uint64_t {
        std::uint64_t v = 0;
        uc_mem_read(uc, rsp + 0x28, &v, 8);
        return v;
    };

    std::uint64_t ret = 0;
    if (fn == "GetCurrentProcess") {
        ret = ~0ULL;
    } else if (fn == "GetCurrentProcessId") {
        ret = 1234;
    } else if (fn == "GetCurrentThreadId") {
        ret = 5678;
    } else if (fn == "GetProcessHeap") {
        ret = kHeapBase;
    } else if (fn == "HeapAlloc" || fn == "RtlAllocateHeap") {
        ret = emu_alloc(*st, r8, false);
    } else if (fn == "HeapReAlloc") {
        const std::uint64_t n = emu_alloc(*st, r9, false);
        auto it = st->alloc_sizes.find(rdx);
        if (it != st->alloc_sizes.end() && it->second > 0) {
            const std::size_t cp = std::min<std::size_t>(it->second, r9);
            std::vector<std::uint8_t> tmp(cp);
            uc_mem_read(uc, rdx, tmp.data(), cp);
            uc_mem_write(uc, n, tmp.data(), cp);
        }
        ret = n;
    } else if (fn == "HeapFree" || fn == "RtlFreeHeap") {
        ret = 1;
    } else if (fn == "HeapSize") {
        auto it = st->alloc_sizes.find(r8);
        ret = (it != st->alloc_sizes.end()) ? it->second : 0;
    } else if (fn == "VirtualAlloc") {
        ret = emu_alloc(*st, rdx, true);
    } else if (fn == "VirtualAllocEx") {
        ret = emu_alloc(*st, r8, true);
    } else if (fn == "VirtualProtect" || fn == "VirtualProtectEx") {
        std::uint64_t old_p = 0x20;
        std::uint64_t out_ptr = (fn == "VirtualProtect") ? r9 : arg5();
        if (out_ptr != 0) uc_mem_write(uc, out_ptr, &old_p, 4);
        ret = 1;
    } else if (fn == "VirtualFree" || fn == "FreeLibrary" || fn == "CloseHandle" || fn == "FindClose" ||
               fn == "FlushFileBuffers" || fn == "FreeEnvironmentStringsW" || fn == "SetStdHandle" ||
               fn == "InitializeCriticalSectionEx" || fn == "DeleteCriticalSection" ||
               fn == "EnterCriticalSection" || fn == "LeaveCriticalSection" ||
               fn == "AcquireSRWLockExclusive" || fn == "ReleaseSRWLockExclusive" ||
               fn == "InitializeSListHead" || fn == "WakeConditionVariable" || fn == "WakeAllConditionVariable") {
        ret = 1;
    } else if (fn == "TryAcquireSRWLockExclusive") {
        ret = 1;
    } else if (fn == "FlsAlloc") {
        ret = st->next_fls++;
    } else if (fn == "FlsFree") {
        ret = 1;
    } else if (fn == "FlsGetValue" || fn == "FlsGetValue2") {
        auto it = st->fls_slots.find(static_cast<std::uint32_t>(rcx));
        ret = (it != st->fls_slots.end()) ? it->second : 0;
    } else if (fn == "AreFileApisANSI") {
        ret = 1;
    } else if (fn == "FlsSetValue") {
        st->fls_slots[static_cast<std::uint32_t>(rcx)] = rdx;
        ret = 1;
    } else if (fn == "GetLastError") {
        ret = st->last_error;
    } else if (fn == "SetLastError") {
        st->last_error = rcx;
        ret = 0;
    } else if (fn == "EncodePointer" || fn == "DecodePointer") {
        ret = rcx;
    } else if (fn == "IsDebuggerPresent") {
        ret = 0;
    } else if (fn == "IsProcessorFeaturePresent") {
        ret = (rcx == 10 || rcx == 23) ? 1 : 0;
    } else if (fn == "QueryPerformanceCounter") {
        static std::uint64_t qpc = 10000000;
        qpc += 1000;
        if (rcx != 0) uc_mem_write(uc, rcx, &qpc, 8);
        ret = 1;
    } else if (fn == "QueryPerformanceFrequency") {
        std::uint64_t freq = 10000000;
        if (rcx != 0) uc_mem_write(uc, rcx, &freq, 8);
        ret = 1;
    } else if (fn == "GetSystemTimeAsFileTime") {
        std::uint64_t ft = 0x01DB000000000000ULL;
        if (rcx != 0) uc_mem_write(uc, rcx, &ft, 8);
        ret = 0;
    } else if (fn == "GetModuleHandleW" || fn == "LoadLibraryExW" || fn == "LoadLibraryW" ||
               fn == "GetModuleHandleA" || fn == "LoadLibraryExA" || fn == "LoadLibraryA") {
        const bool is_a = (fn.back() == 'A');
        std::string m = to_lower(is_a ? read_cstr(uc, rcx) : read_wstr_ascii(uc, rcx));
        if (m.empty()) ret = kExeBase;
        else if (m.find("ntdll") != std::string::npos) ret = kNtdllBase;
        else if (m.find("kernel32") != std::string::npos) ret = kK32Base;
        else if (m.rfind("api-ms-win-", 0) == 0 || m.rfind("ext-ms-", 0) == 0) {
            std::string host_dll = "kernelbase.dll";
            if (HMODULE hm = LoadLibraryExA(m.c_str(), nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)) {
                char path_buf[MAX_PATH]{};
                if (GetModuleFileNameA(hm, path_buf, MAX_PATH) > 0) {
                    host_dll = to_lower(fs::path(path_buf).filename().string());
                }
            }
            for (const auto& kv : st->mod_bases) {
                if (to_lower(kv.second) == host_dll) { ret = kv.first; break; }
            }
            if (ret == 0) {
                std::uint64_t nb = st->next_sys_base;
                st->next_sys_base += 0x100000ULL;
                build_fake_sys_dll(uc, *st, nb, host_dll.c_str());
                ret = nb;
            }
        } else if (m.find("kernelbase") != std::string::npos) ret = kKbaseBase;
        else if (m.find("user32") != std::string::npos) ret = kUser32Base;
        else if (m.find("robloxplayerbeta.dll") != std::string::npos) ret = kDllBase;
        else {
            for (const auto& kv : st->mod_bases) {
                if (to_lower(kv.second) == m) {
                    ret = kv.first;
                    break;
                }
            }
            if (ret == 0 && (fn.rfind("LoadLibrary", 0) == 0)) {
                char sys_dir[MAX_PATH]{};
                GetSystemDirectoryA(sys_dir, MAX_PATH);
                std::string fname = m;
                if (fname.find('.') == std::string::npos) fname += ".dll";
                if (fs::exists(fs::path(sys_dir) / fname) ||
                    (!st->raw_dir.empty() && fs::exists(fs::path(st->raw_dir) / fname)) ||
                    m == "webview2loader.dll" || fname == "webview2loader.dll") {
                    std::uint64_t nb = st->next_sys_base;
                    st->next_sys_base += 0x100000ULL;
                    build_fake_sys_dll(uc, *st, nb, fname.c_str());
                    ret = nb;
                    if (m == "winsta.dll") g_log_after_winsta = true;
                } else {
                    st->last_error = 126; // ERROR_MOD_NOT_FOUND
                    ret = 0;
                }
            }
        }
        std::cout << "[" << fn << "] '" << m << "' -> 0x" << std::hex << ret << std::dec << "\n";
    } else if (fn == "GetModuleHandleExW") {
        std::uint64_t mod = kDllBase;
        if ((rcx & 4ULL) == 0) {
            std::string m = to_lower(read_wstr_ascii(uc, rdx));
            if (m.empty()) mod = kExeBase;
            else if (m.find("ntdll") != std::string::npos) mod = kNtdllBase;
            else if (m.find("kernel32") != std::string::npos) mod = kK32Base;
            else if (m.find("kernelbase") != std::string::npos) mod = kKbaseBase;
            else if (m.find("user32") != std::string::npos) mod = kUser32Base;
        }
        if (r8 != 0) uc_mem_write(uc, r8, &mod, 8);
        ret = 1;
    } else if (fn == "GetProcAddress") {
        std::string sym = (rdx > 0xFFFFULL) ? read_cstr(uc, rdx) : ("ord_" + std::to_string(rdx));
        auto mit = st->mod_bases.find(rcx);
        std::string dll = (mit != st->mod_bases.end()) ? mit->second : "unknown.dll";
        if (dll == "ntdll.dll" && sym == "KiUserExceptionDispatcher") {
            ret = st->ntdll_kued_va;
        } else {
            ret = alloc_stub(*st, dll, sym);
        }
        std::cout << "[GPA] " << dll << "!" << sym << " -> 0x" << std::hex << ret << std::dec << "\n";
    } else if (fn == "LdrGetProcedureAddress") {
        std::string sym;
        if (rdx != 0) {
            std::uint16_t slen = 0;
            std::uint64_t sbuf = 0;
            uc_mem_read(uc, rdx, &slen, 2);
            uc_mem_read(uc, rdx + 8, &sbuf, 8);
            if (sbuf != 0 && slen > 0) {
                sym.resize(std::min<std::size_t>(slen, 256));
                uc_mem_read(uc, sbuf, sym.data(), sym.size());
            }
        } else {
            sym = "ord_" + std::to_string(r8 & 0xFFFFU);
        }
        auto mit = st->mod_bases.find(rcx);
        std::string dll = (mit != st->mod_bases.end()) ? mit->second : "unknown.dll";
        std::uint64_t fn_va = 0;
        if (rcx == kNtdllBase) {
            IMAGE_DOS_HEADER dos{};
            uc_mem_read(uc, rcx, &dos, sizeof(dos));
            IMAGE_NT_HEADERS64 nt{};
            uc_mem_read(uc, rcx + dos.e_lfanew, &nt, sizeof(nt));
            const auto& edd = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (edd.VirtualAddress != 0) {
                IMAGE_EXPORT_DIRECTORY exp{};
                uc_mem_read(uc, rcx + edd.VirtualAddress, &exp, sizeof(exp));
                if (rdx == 0) {
                    const std::uint32_t idx_ord = static_cast<std::uint32_t>(r8 & 0xFFFFU) - exp.Base;
                    if (idx_ord < exp.NumberOfFunctions) {
                        std::uint32_t frva = 0;
                        uc_mem_read(uc, rcx + exp.AddressOfFunctions + idx_ord * 4ULL, &frva, 4);
                        if (frva != 0) fn_va = rcx + frva;
                    }
                    sym = "ord_" + std::to_string(r8 & 0xFFFFU);
                } else {
                    for (DWORD i = 0; i < exp.NumberOfNames; ++i) {
                        std::uint32_t nrva = 0;
                        uc_mem_read(uc, rcx + exp.AddressOfNames + i * 4ULL, &nrva, 4);
                        if (read_cstr(uc, rcx + nrva) == sym) {
                            std::uint16_t ord = 0;
                            std::uint32_t frva = 0;
                            uc_mem_read(uc, rcx + exp.AddressOfNameOrdinals + i * 2ULL, &ord, 2);
                            uc_mem_read(uc, rcx + exp.AddressOfFunctions + ord * 4ULL, &frva, 4);
                            if (frva != 0) fn_va = rcx + frva;
                            break;
                        }
                    }
                }
            }
        }
        if (fn_va == 0 && !sym.empty()) fn_va = alloc_stub(*st, dll, sym);
        if (r9 != 0) uc_mem_write(uc, r9, &fn_va, 8);
        std::cout << "[LdrGPA] " << dll << "!" << sym << " -> 0x" << std::hex << fn_va << std::dec << "\n";
        ret = (fn_va != 0) ? 0ULL : 0xC0000139ULL;
    } else if (fn == "GetModuleFileNameW") {
        const wchar_t path[] = L"C:\\Roblox\\RobloxPlayerBeta.exe";
        if (rdx != 0 && r8 > 0) {
            const std::size_t n = std::min<std::size_t>(std::size(path), r8);
            uc_mem_write(uc, rdx, path, n * 2);
            ret = n - 1;
        }
    } else if (fn == "GetCommandLineA") {
        static std::uint64_t cmd_a = 0;
        if (!cmd_a) {
            cmd_a = emu_alloc(*st, 64, false);
            const char s[] = "RobloxPlayerBeta.exe --app";
            uc_mem_write(uc, cmd_a, s, sizeof(s));
        }
        ret = cmd_a;
    } else if (fn == "GetCommandLineW") {
        static std::uint64_t cmd_w = 0;
        if (!cmd_w) {
            cmd_w = emu_alloc(*st, 128, false);
            const wchar_t s[] = L"RobloxPlayerBeta.exe --app";
            uc_mem_write(uc, cmd_w, s, sizeof(s));
        }
        ret = cmd_w;
    } else if (fn == "GetEnvironmentStringsW") {
        static std::uint64_t env_w = 0;
        if (!env_w) {
            const wchar_t env_data[] = L"PATH=C:\\Windows\\System32\0SYSTEMROOT=C:\\Windows\0";
            env_w = emu_alloc(*st, sizeof(env_data), false);
            uc_mem_write(uc, env_w, env_data, sizeof(env_data));
        }
        ret = env_w;
    } else if (fn == "GetStartupInfoW") {
        if (rcx != 0) {
            std::uint32_t cb = 104;
            uc_mem_write(uc, rcx, &cb, 4);
        }
        ret = 0;
    } else if (fn == "GetStdHandle") {
        ret = 0x100;
    } else if (fn == "GetFileType") {
        ret = 2; // FILE_TYPE_CHAR
    } else if (fn == "GetACP" || fn == "GetOEMCP" || fn == "GetConsoleOutputCP") {
        ret = 65001;
    } else if (fn == "IsValidCodePage") {
        ret = 1;
    } else if (fn == "GetCPInfo") {
        if (rdx != 0) {
            std::uint32_t max_ch = 4;
            uc_mem_write(uc, rdx, &max_ch, 4);
        }
        ret = 1;
    } else if (fn == "MultiByteToWideChar") {
        // rcx=cp, rdx=flags, r8=src, r9=srclen, arg5=dst, arg6=dstlen
        std::uint64_t dst = arg5(), dstlen = 0;
        uc_mem_read(uc, rsp + 0x30, &dstlen, 8);
        std::string s = read_cstr(uc, r8, (static_cast<std::int64_t>(r9) < 0) ? 512 : static_cast<std::size_t>(r9));
        if (static_cast<std::int64_t>(r9) < 0) s.push_back('\0');
        if (dst == 0 || dstlen == 0) {
            ret = s.size();
        } else {
            const std::size_t n = std::min<std::size_t>(s.size(), dstlen);
            std::vector<std::uint16_t> ws(n);
            for (std::size_t i = 0; i < n; ++i) ws[i] = static_cast<std::uint8_t>(s[i]);
            uc_mem_write(uc, dst, ws.data(), n * 2);
            ret = n;
        }
    } else if (fn == "WideCharToMultiByte") {
        std::uint64_t dst = arg5(), dstlen = 0;
        uc_mem_read(uc, rsp + 0x30, &dstlen, 8);
        std::string s = read_wstr_ascii(uc, r8, (static_cast<std::int64_t>(r9) < 0) ? 512 : static_cast<std::size_t>(r9));
        if (static_cast<std::int64_t>(r9) < 0) s.push_back('\0');
        if (dst == 0 || dstlen == 0) {
            ret = s.size();
        } else {
            const std::size_t n = std::min<std::size_t>(s.size(), dstlen);
            uc_mem_write(uc, dst, s.data(), n);
            ret = n;
        }
    } else if (fn == "CreateFileW" || fn == "FindFirstFileExW") {
        ret = ~0ULL;
        st->last_error = ERROR_FILE_NOT_FOUND;
    } else if (fn == "RtlPcToFileHeader") {
        std::uint64_t base = 0;
        if (rcx >= kDllBase && rcx < kDllBase + 0x2000000ULL) base = kDllBase;
        else if (rcx >= kExeBase && rcx < kExeBase + 0xB000000ULL) base = kExeBase;
        if (rdx != 0) uc_mem_write(uc, rdx, &base, 8);
        ret = base;
    } else if (fn == "memset") {
        // rcx=dst, rdx=val, r8=size
        if (rcx != 0 && r8 > 0 && r8 <= 0x4000000ULL) {
            std::vector<std::uint8_t> buf(static_cast<std::size_t>(r8), static_cast<std::uint8_t>(rdx & 0xFF));
            uc_mem_write(uc, rcx, buf.data(), buf.size());
        }
        ret = rcx;
    } else if (fn == "memcpy" || fn == "memmove") {
        // rcx=dst, rdx=src, r8=size
        if (rcx != 0 && rdx != 0 && r8 > 0 && r8 <= 0x4000000ULL) {
            std::vector<std::uint8_t> buf(static_cast<std::size_t>(r8));
            uc_mem_read(uc, rdx, buf.data(), buf.size());
            uc_mem_write(uc, rcx, buf.data(), buf.size());
        }
        ret = rcx;
    } else if (fn == "NtAllocateVirtualMemory") {
        // rcx=proc, rdx=*base, r8=zero, r9=*size
        std::uint64_t req_sz = 0;
        if (r9 != 0) uc_mem_read(uc, r9, &req_sz, 8);
        std::uint64_t base = emu_alloc(*st, req_sz ? req_sz : 0x1000, true);
        if (rdx != 0) uc_mem_write(uc, rdx, &base, 8);
        if (r9 != 0) {
            std::uint64_t aligned = (req_sz + 0xFFFULL) & ~0xFFFULL;
            uc_mem_write(uc, r9, &aligned, 8);
        }
        ret = 0; // STATUS_SUCCESS
    } else if (fn == "NtProtectVirtualMemory") {
        std::uint64_t old_p = 0x20;
        std::uint64_t out_ptr = arg5();
        if (out_ptr != 0) uc_mem_write(uc, out_ptr, &old_p, 4);
        ret = 0;
    } else if (fn == "NtFreeVirtualMemory") {
        ret = 0;
    } else if (fn == "NtQuerySystemInformation" || fn == "NtQueryVirtualMemory" || fn == "NtQueryInformationProcess") {
        ret = 0xC0000002ULL; // STATUS_NOT_IMPLEMENTED (safe fallback for queries unless needed)
    } else if (fn == "ExitProcess" || fn == "TerminateProcess" || fn == "NtTerminateProcess" || fn == "RaiseException") {
        std::cout << "[!] Stub " << fn << " called (code=0x" << std::hex << rcx << std::dec << "), stopping.\n";
        uc_emu_stop(uc);
        return;
    } else if (fn == "RtlCaptureContext") {
        std::cout << "[TRACE before RtlCaptureContext] last RVAs:";
        for (std::size_t i = 0; i < 32; ++i) {
            std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
        }
        std::cout << std::dec << "\n";
        ret = 0;
    } else if (fn == "RtlLookupFunctionEntry") {
        // rcx=ControlPc, rdx=*ImageBase, r8=HistoryTable
        std::uint64_t mod_base = 0;
        for (const auto& kv : st->mod_bases) {
            if (rcx >= kv.first && rcx < kv.first + 0x2000000ULL) {
                mod_base = kv.first;
                break;
            }
        }
        if (mod_base == 0 && rcx >= kDllBase && rcx < kDllBase + 0x2000000ULL) mod_base = kDllBase;
        if (mod_base == 0 && rcx >= kExeBase && rcx < kExeBase + 0xB000000ULL) mod_base = kExeBase;
        if (rdx != 0) uc_mem_write(uc, rdx, &mod_base, 8);
        if (mod_base != 0) {
            // Return a valid dummy RUNTIME_FUNCTION inside mod_base (.rdata / scratch)
            static thread_local std::unordered_map<std::uint64_t, std::uint64_t> rf_cache;
            std::uint64_t& rf_va = rf_cache[mod_base];
            if (rf_va == 0) {
                rf_va = emu_alloc(*st, 32, false);
                std::uint32_t rf[3] = {0x20000, 0x3F000, 0};
                std::uint32_t rva = static_cast<std::uint32_t>(rcx - mod_base);
                rf[0] = (rva > 0x100) ? (rva - 0x10) : rva;
                rf[1] = rva + 0x40;
                rf[2] = 0; // UnwindData RVA (or 0)
                uc_mem_write(uc, rf_va, rf, sizeof(rf));
            }
            ret = rf_va;
        } else {
            ret = 0;
        }
        auto vit = st->va_to_stub.find(rcx);
        std::string sym_nm = (vit != st->va_to_stub.end() && vit->second < st->stubs.size())
                                 ? (st->stubs[vit->second].dll + "!" + st->stubs[vit->second].name)
                                 : "?";
        std::cout << "[RtlLookupFunctionEntry] pc=0x" << std::hex << rcx << " (" << sym_nm << ") -> base=0x" << mod_base
                  << " rf=0x" << ret << std::dec << "\n";
    } else if (fn == "RtlGetExtendedContextLength") {
        std::uint32_t sz = 0x1000;
        if (rdx != 0) uc_mem_write(uc, rdx, &sz, 4);
        ret = 0;
    } else if (fn == "EnumDisplayDevicesW") {
        // rcx=lpDevice, rdx=iDevNum, r8=lpDisplayDevice, r9=dwFlags
        if (rdx == 0 && r8 != 0) {
            DISPLAY_DEVICEW dd{};
            std::uint32_t cb = 0;
            uc_mem_read(uc, r8, &cb, 4);
            dd.cb = cb ? cb : sizeof(DISPLAY_DEVICEW);
            wcscpy_s(dd.DeviceName, L"\\\\.\\DISPLAY1");
            wcscpy_s(dd.DeviceString, L"NVIDIA GeForce RTX 3060");
            dd.StateFlags = 0x5; // DISPLAY_DEVICE_ATTACHED_TO_DESKTOP | DISPLAY_DEVICE_PRIMARY_DEVICE
            wcscpy_s(dd.DeviceID, L"PCI\\VEN_10DE&DEV_2504&SUBSYS_00000000&REV_A1");
            const std::size_t wlen = std::min<std::size_t>(dd.cb, sizeof(DISPLAY_DEVICEW));
            uc_mem_write(uc, r8, &dd, wlen);
            ret = 1;
        } else {
            ret = 0;
        }
    } else if (fn == "LdrAddRefDll") {
        ret = 0;
    } else if (fn == "LdrResSearchResource") {
        // rcx=DllHandle, rdx=ResourcePath, r8=PathLen, r9=Flags, [rsp+0x28]=*Resource, [rsp+0x30]=*Size
        static std::uint64_t ntdll_ver_va = 0;
        static std::uint32_t ntdll_ver_sz = 0;
        if (ntdll_ver_va == 0) {
            HMODULE hNtdll = GetModuleHandleW(L"ntdll.dll");
            HRSRC hr = FindResourceW(hNtdll, MAKEINTRESOURCEW(1), MAKEINTRESOURCEW(16));
            if (hr) {
                HGLOBAL hg = LoadResource(hNtdll, hr);
                ntdll_ver_sz = SizeofResource(hNtdll, hr);
                void* ptr = LockResource(hg);
                if (ptr && ntdll_ver_sz > 0) {
                    ntdll_ver_va = emu_alloc(*st, ntdll_ver_sz, false);
                    uc_mem_write(uc, ntdll_ver_va, ptr, ntdll_ver_sz);
                }
            }
        }
        if (ntdll_ver_va != 0) {
            std::uint64_t out_res = arg5();
            if (out_res != 0) uc_mem_write(uc, out_res, &ntdll_ver_va, 8);
            std::uint64_t out_sz = 0;
            if (uc_mem_read(uc, rsp + 0x30, &out_sz, 8) == UC_ERR_OK && out_sz >= 0x10000) {
                std::uint64_t sz64 = ntdll_ver_sz;
                std::uint64_t tmp = 0;
                if (uc_mem_read(uc, out_sz, &tmp, 8) == UC_ERR_OK) {
                    uc_mem_write(uc, out_sz, &sz64, 8);
                }
            }
            ret = 0;
        } else {
            ret = 0xC000008AULL;
        }
    } else if (fn == "GetTempPathW") {
        const wchar_t tmp[] = L"C:\\Temp\\";
        if (rdx != 0 && rcx >= std::size(tmp)) {
            uc_mem_write(uc, rdx, tmp, sizeof(tmp));
        }
        ret = std::size(tmp) - 1;
    } else if (fn == "GetTempFileNameW") {
        const wchar_t tf[] = L"C:\\Temp\\rbx1234.tmp";
        if (r9 != 0) uc_mem_write(uc, r9, tf, sizeof(tf));
        ret = (r8 != 0) ? (r8 & 0xFFFFU) : 0x1234U;
    } else if (fn == "FormatMessageW") {
        ret = 0;
    } else if (fn == "RtlAddVectoredExceptionHandler") {
        st->veh_handler = rdx;
        ret = 0x123400ULL;
    } else if (fn == "RtlAddFunctionTable" || fn == "RtlDeleteFunctionTable") {
        ret = 1;
    } else if (fn == "LdrRegisterDllNotification") {
        if (r9 != 0) {
            std::uint64_t ck = 0x567800ULL;
            uc_mem_write(uc, r9, &ck, 8);
        }
        ret = 0;
    } else if (fn == "RtlDecompressBuffer") {
        using RtlDecompFn = NTSTATUS(NTAPI*)(USHORT, PUCHAR, ULONG, PUCHAR, ULONG, PULONG);
        static auto real_decomp = reinterpret_cast<RtlDecompFn>(
            GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlDecompressBuffer"));
        const std::uint32_t out_sz = static_cast<std::uint32_t>(r8);
        const std::uint32_t in_sz = static_cast<std::uint32_t>(arg5());
        std::uint64_t final_ptr = 0;
        uc_mem_read(uc, rsp + 0x30, &final_ptr, 8);
        if (real_decomp && rdx != 0 && r9 != 0 && out_sz <= 0x4000000U && in_sz <= 0x4000000U) {
            std::vector<std::uint8_t> in_buf(in_sz);
            std::vector<std::uint8_t> out_buf(out_sz);
            uc_mem_read(uc, r9, in_buf.data(), in_sz);
            ULONG final_sz = 0;
            const NTSTATUS st_d = real_decomp(static_cast<USHORT>(rcx & 0xFFFFU), out_buf.data(), out_sz,
                                              in_buf.data(), in_sz, &final_sz);
            if (st_d >= 0 && final_sz <= out_sz) {
                uc_mem_write(uc, rdx, out_buf.data(), final_sz);
                if (final_ptr != 0) uc_mem_write(uc, final_ptr, &final_sz, 4);
            }
            ret = static_cast<std::uint32_t>(st_d);
        } else {
            ret = 0xC000000DULL;
        }
    } else if (fn == "RtlMultiByteToUnicodeSize") {
        const std::uint32_t ubytes = static_cast<std::uint32_t>(r8) * 2U;
        if (rcx != 0) uc_mem_write(uc, rcx, &ubytes, 4);
        ret = 0;
    } else if (fn == "RtlMultiByteToUnicodeN") {
        const std::uint32_t max_u = static_cast<std::uint32_t>(rdx);
        const std::uint32_t mb_len = static_cast<std::uint32_t>(arg5());
        std::uint32_t nchars = std::min<std::uint32_t>(mb_len, max_u / 2U);
        if (rcx != 0 && r9 != 0 && nchars > 0 && nchars <= 0x100000U) {
            std::string mb(nchars, '\0');
            uc_mem_read(uc, r9, mb.data(), nchars);
            std::vector<wchar_t> wbuf(nchars);
            for (std::uint32_t i = 0; i < nchars; ++i) wbuf[i] = static_cast<unsigned char>(mb[i]);
            uc_mem_write(uc, rcx, wbuf.data(), nchars * 2U);
        }
        std::uint32_t wrote = nchars * 2U;
        if (r8 != 0) uc_mem_write(uc, r8, &wrote, 4);
        ret = 0;
    } else if (fn != "GetCurrentProcess" && fn != "GetCurrentProcessId" && fn != "GetCurrentThreadId" &&
               fn != "GetProcessHeap" && fn != "HeapAlloc" && fn != "RtlAllocateHeap" && fn != "HeapReAlloc" &&
               fn != "HeapFree" && fn != "RtlFreeHeap" && fn != "HeapSize" && fn != "VirtualAlloc" &&
               fn != "VirtualAllocEx" && fn != "VirtualProtect" && fn != "VirtualProtectEx" &&
               fn != "VirtualFree" && fn != "FreeLibrary" && fn != "CloseHandle" && fn != "FindClose" &&
               fn != "FlushFileBuffers" && fn != "FreeEnvironmentStringsW" && fn != "SetStdHandle" &&
               fn != "InitializeCriticalSectionEx" && fn != "DeleteCriticalSection" &&
               fn != "EnterCriticalSection" && fn != "LeaveCriticalSection" &&
               fn != "AcquireSRWLockExclusive" && fn != "ReleaseSRWLockExclusive" &&
               fn != "InitializeSListHead" && fn != "WakeConditionVariable" && fn != "WakeAllConditionVariable" &&
               fn != "TryAcquireSRWLockExclusive" && fn != "FlsAlloc" && fn != "FlsFree" &&
               fn != "FlsGetValue" && fn != "FlsGetValue2" && fn != "AreFileApisANSI" && fn != "FlsSetValue" &&
               fn != "GetLastError" && fn != "SetLastError" && fn != "EncodePointer" && fn != "DecodePointer" &&
               fn != "IsDebuggerPresent" && fn != "IsProcessorFeaturePresent" &&
               fn != "QueryPerformanceCounter" && fn != "QueryPerformanceFrequency" &&
               fn != "GetSystemTimeAsFileTime" && fn != "GetModuleHandleW" && fn != "LoadLibraryExW" &&
               fn != "LoadLibraryW" && fn != "GetModuleHandleA" && fn != "LoadLibraryExA" && fn != "LoadLibraryA" &&
               fn != "GetModuleHandleExW" && fn != "GetProcAddress" && fn != "GetModuleFileNameW" &&
               fn != "GetCommandLineA" && fn != "GetCommandLineW" && fn != "GetEnvironmentStringsW" &&
               fn != "GetStartupInfoW" && fn != "GetStdHandle" && fn != "GetFileType" &&
               fn != "GetACP" && fn != "GetOEMCP" && fn != "GetConsoleOutputCP" && fn != "IsValidCodePage" &&
               fn != "GetCPInfo" && fn != "MultiByteToWideChar" && fn != "WideCharToMultiByte" &&
               fn != "CreateFileW" && fn != "FindFirstFileExW" && fn != "RtlPcToFileHeader" &&
               fn != "memset" && fn != "memcpy" && fn != "memmove" &&
               fn != "NtAllocateVirtualMemory" && fn != "NtProtectVirtualMemory" && fn != "NtFreeVirtualMemory" &&
               fn != "NtQuerySystemInformation" && fn != "NtQueryVirtualMemory" && fn != "NtQueryInformationProcess" &&
               fn != "LdrAddRefDll" && fn != "LdrResSearchResource" && fn != "RtlCaptureContext" && fn != "LdrGetProcedureAddress" && fn != "LdrRegisterDllNotification" && fn != "RtlDecompressBuffer" && fn != "RtlMultiByteToUnicodeSize" && fn != "RtlMultiByteToUnicodeN" && fn != "RtlAddFunctionTable" && fn != "RtlDeleteFunctionTable" &&
               fn != "GetTempPathW" && fn != "FormatMessageW" && fn != "RtlGetExtendedContextLength" &&
               fn != "EnumDisplayDevicesW" && fn != "RtlLookupFunctionEntry") {
        std::cout << "[STUB] unhandled: " << st->stubs[idx].dll << "!" << fn
                  << " (rcx=0x" << std::hex << rcx << " rdx=0x" << rdx << std::dec << ")" << std::endl;
    }

    uc_reg_write(uc, UC_X86_REG_RAX, &ret);
    if (from_ntdll_stub) {
        std::uint64_t ret_addr = 0;
        uc_mem_read(uc, rsp, &ret_addr, 8);
        rsp += 8;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
        st->resume_rip = ret_addr;
        uc_emu_stop(uc);
    }
}

static bool hook_unmapped_cb(uc_engine* uc, uc_mem_type type, std::uint64_t addr, int, std::int64_t, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    if (st && st->quiet) return false;
    std::uint64_t rip = 0, rsp = 0, ret = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uc_mem_read(uc, rsp, &ret, 8);
    std::cout << "[UNMAPPED] type=" << type << " addr=0x" << std::hex << addr << " rip=0x" << rip << " rsp=0x" << rsp << " [rsp]=0x" << ret << std::dec << "\n";
    std::cout << "[UNMAPPED] stack:";
    for (int i = -6; i < 6; ++i) {
        std::uint64_t sv = 0;
        uc_mem_read(uc, rsp + static_cast<std::int64_t>(i) * 8, &sv, 8);
        std::cout << " [" << (i >= 0 ? "+" : "") << (i * 8) << "]=0x" << std::hex << sv;
    }
    std::cout << std::dec << "\n";
    std::cout << "[UNMAPPED] last blocks:";
    for (std::size_t i = 0; i < 32; ++i) {
        std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
    }
    std::uint8_t code[32]{};
    if (rip >= 16 && uc_mem_read(uc, rip - 16, code, 32) == UC_ERR_OK) {
        std::cout << "\n[UNMAPPED] bytes@rip-16:";
        for (int i = 0; i < 32; ++i) std::cout << " " << std::hex << static_cast<int>(code[i]);
    }
    std::cout << std::dec << "\n";
    return false;
}

static void hook_kued_write_cb(uc_engine* uc, uc_mem_type, std::uint64_t addr, int size, std::int64_t value, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    std::cout << "[KUED PATCH] addr=0x" << std::hex << addr << " size=" << std::dec << size
              << " val=0x" << std::hex << value << std::dec << "\n";
    // Check if jmp [rip+0] or mov rax, imm64; jmp rax was written at ntdll_kued_va
    std::uint8_t b[16]{};
    uc_mem_read(uc, st->ntdll_kued_va, b, 16);
    if (b[0] == 0xFF && b[1] == 0x25) {
        std::uint64_t tgt = 0;
        std::memcpy(&tgt, b + 6, 8);
        st->kued_target = tgt;
        std::cout << "[+] KuedHandler target = 0x" << std::hex << tgt << " (dll+0x" << (tgt - kDllBase) << std::dec << ")\n";
    }
}

static void hook_cpuid_cb(uc_engine* uc, void*) {
    std::uint64_t rax = 0, rcx = 0;
    uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    const std::uint32_t leaf = static_cast<std::uint32_t>(rax);
    const std::uint32_t subleaf = static_cast<std::uint32_t>(rcx);
    int cpu[4]{};
    if (leaf >= 0x40000000U && leaf <= 0x400000FFU) {
        cpu[0] = cpu[1] = cpu[2] = cpu[3] = 0;
    } else {
        __cpuidex(cpu, static_cast<int>(leaf), static_cast<int>(subleaf));
        if (leaf == 1) {
            cpu[2] &= ~(1 << 31); // Clear HypervisorPresent bit
        }
    }
    std::uint64_t r_eax = static_cast<std::uint32_t>(cpu[0]);
    std::uint64_t r_ebx = static_cast<std::uint32_t>(cpu[1]);
    std::uint64_t r_ecx = static_cast<std::uint32_t>(cpu[2]);
    std::uint64_t r_edx = static_cast<std::uint32_t>(cpu[3]);
    uc_reg_write(uc, UC_X86_REG_RAX, &r_eax);
    uc_reg_write(uc, UC_X86_REG_RBX, &r_ebx);
    uc_reg_write(uc, UC_X86_REG_RCX, &r_ecx);
    uc_reg_write(uc, UC_X86_REG_RDX, &r_edx);
    if (g_log_after_winsta) {
        std::uint64_t rip = 0;
        uc_reg_read(uc, UC_X86_REG_RIP, &rip);
        std::cout << "[CPUID] rip=dll+0x" << std::hex << (rip - kDllBase)
                  << " leaf=0x" << leaf << " sub=0x" << subleaf
                  << " -> (" << r_eax << "," << r_ebx << "," << r_ecx << "," << r_edx << ")" << std::dec << "\n";
    }
}

static void hook_rdtsc_cb(uc_engine* uc, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    st->tsc += 120;
    std::uint64_t rax = st->tsc & 0xFFFFFFFFULL;
    std::uint64_t rdx = (st->tsc >> 32) & 0xFFFFFFFFULL;
    uc_reg_write(uc, UC_X86_REG_RAX, &rax);
    uc_reg_write(uc, UC_X86_REG_RDX, &rdx);
}

static void hook_intr_cb(uc_engine* uc, std::uint32_t intno, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    std::uint64_t rip = 0, rdx = 0, rcx = 0, rsp = 0, r10 = 0;
    std::uint16_t cs = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_read(uc, UC_X86_REG_RCX, &rcx);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uc_reg_read(uc, UC_X86_REG_R10, &r10);
    uc_reg_read(uc, UC_X86_REG_CS, &cs);
    const std::uint64_t dll_end = kDllBase + (st->dll_image_size ? st->dll_image_size : 0x2000000ULL);
    if (intno == 13 && rip >= kDllBase && rip < dll_end && r10 >= kDllBase && r10 < dll_end) {
        std::uint8_t op3[3]{};
        if (uc_mem_read(uc, rip, op3, 3) == UC_ERR_OK && op3[0] == 0x67 && op3[1] == 0xFF && op3[2] == 0x2A) {
            std::uint64_t zero = 0;
            uc_reg_write(uc, UC_X86_REG_R12, &zero);
            st->resume_rip = r10;
            std::cout << "[HG-SEH] resume=0x" << std::hex << r10 << std::dec << "\n";
            uc_emu_stop(uc);
            return;
        }
    }
    if (intno == 8 && rip >= kDllBase && rip < dll_end) {
        std::uint8_t op4[4]{};
        if (uc_mem_read(uc, rip, op4, 4) == UC_ERR_OK && op4[0] == 0x8E && op4[2] == 0x0F && op4[3] == 0xA2) {
            std::uint64_t ef = 0;
            uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
            ef &= ~0x100ULL; // clear TF
            uc_reg_write(uc, UC_X86_REG_EFLAGS, &ef);
            hook_cpuid_cb(uc, nullptr);
            st->resume_rip = rip + 4ULL;
            std::cout << "[SS-CPUID] rip=0x" << std::hex << rip << " -> resume=0x" << st->resume_rip << std::dec << "\n";
            uc_emu_stop(uc);
            return;
        }
    }
    if ((intno == 3 || intno == 8) && rip > kDllBase && rip < dll_end) {
        std::uint8_t op4[4]{};
        if (uc_mem_read(uc, rip - 1ULL, op4, 4) == UC_ERR_OK) {
            if (intno == 3 && st->dll_int3_seh_dst != 0 &&
                op4[0] == 0xCC && op4[1] == 0x90 && op4[2] == 0x58 && op4[3] == 0xC3) {
                std::uint64_t new_rsp = rsp + 16;
                std::uint64_t ex_code = 0x80000003ULL; // EXCEPTION_BREAKPOINT
                uc_reg_write(uc, UC_X86_REG_RSP, &new_rsp);
                uc_reg_write(uc, UC_X86_REG_RAX, &ex_code);
                st->resume_rip = kDllBase + st->dll_int3_seh_dst;
                if (!st->lazy_iat_mode) {
                    std::cout << "[INT3-SEH] rip=0x" << std::hex << rip << " -> resume=0x" << st->resume_rip << std::dec << "\n";
                }
                uc_emu_stop(uc);
                return;
            }
            if (st->dll_ss_int3_dst != 0 && op4[1] == 0x8E && op4[2] == 0x15) {
                std::uint64_t new_rsp = rsp + 8;
                std::uint64_t ex_code = 0x80000003ULL; // EXCEPTION_BREAKPOINT
                uc_reg_write(uc, UC_X86_REG_RSP, &new_rsp);
                uc_reg_write(uc, UC_X86_REG_RAX, &ex_code);
                st->resume_rip = kDllBase + st->dll_ss_int3_dst;
                g_trace_blocks = true;
                std::cout << "[SS-INT3-SEH] rip=0x" << std::hex << rip << " -> resume=0x" << st->resume_rip << std::dec << "\n";
                uc_emu_stop(uc);
                return;
            }
        }
        std::uint64_t seh_resume = 0;
        const std::uint32_t ex_code = (intno == 3) ? 0x80000003U : 0x80000004U;
        if (dispatch_dll_seh(uc, *st, rip, ex_code, seh_resume)) {
            st->resume_rip = seh_resume;
            if (!st->lazy_iat_mode && !st->quiet) {
                std::cout << "[SEH] rip=0x" << std::hex << rip << " -> resume=0x" << seh_resume << std::dec << "\n";
            }
            uc_emu_stop(uc);
            return;
        }
    }
    if (st->dispatch_exe_int3 && intno == 3 && rip >= kExeBase && rip < kExeBase + st->exe_image_size && st->kued_rva != 0) {
        const std::uint64_t fault_va = rip - 1ULL;
        const std::uint64_t frame_base = (rsp - 0x800ULL) & ~0xFULL;
        std::vector<std::uint8_t> ctx(0x4D0, 0);
        *reinterpret_cast<std::uint32_t*>(ctx.data() + 0x30) = 0x10001FU;
        *reinterpret_cast<std::uint16_t*>(ctx.data() + 0x38) = 0x33;
        *reinterpret_cast<std::uint16_t*>(ctx.data() + 0x42) = 0x2B;
        std::uint64_t ef = 0;
        uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
        *reinterpret_cast<std::uint32_t*>(ctx.data() + 0x44) = static_cast<std::uint32_t>(ef);
        const int regs[16] = {
            UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
            UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
            UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
            UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
        };
        for (int i = 0; i < 16; ++i) {
            std::uint64_t v = 0;
            uc_reg_read(uc, regs[i], &v);
            *reinterpret_cast<std::uint64_t*>(ctx.data() + 0x78 + i * 8) = v;
        }
        *reinterpret_cast<std::uint64_t*>(ctx.data() + 0xF8) = fault_va;

        std::vector<std::uint8_t> ex(0x98, 0);
        *reinterpret_cast<std::uint32_t*>(ex.data() + 0x00) = 0x80000003U;
        *reinterpret_cast<std::uint64_t*>(ex.data() + 0x10) = fault_va;
        *reinterpret_cast<std::uint32_t*>(ex.data() + 0x18) = 1;

        uc_mem_write(uc, frame_base, ctx.data(), ctx.size());
        uc_mem_write(uc, frame_base + 0x4E0ULL, ex.data(), ex.size());
        const std::uint64_t ret_stop = kRetStop;
        uc_mem_write(uc, frame_base - 8ULL, &ret_stop, 8);
        const std::uint64_t rsp_k = frame_base - 8ULL;
        const std::uint64_t rcx_k = frame_base + 0x4E0ULL;
        const std::uint64_t rdx_k = frame_base;
        uc_reg_write(uc, UC_X86_REG_RSP, &rsp_k);
        uc_reg_write(uc, UC_X86_REG_RCX, &rcx_k);
        uc_reg_write(uc, UC_X86_REG_RDX, &rdx_k);
        st->resume_rip = kDllBase + st->kued_rva;
        uc_emu_stop(uc);
        return;
    }
    std::uint8_t b[16]{};
    if (rdx >= 0x10000) uc_mem_read(uc, rdx, b, 16);
    std::uint64_t ret_ip = 0;
    uc_mem_read(uc, rsp, &ret_ip, 8);
    std::cout << "[INTR] intno=" << std::dec << intno << " cs=0x" << std::hex << cs << " rip=0x" << rip
              << " ret=dll+0x" << (ret_ip - kDllBase)
              << " r10=0x" << r10 << " rdx=0x" << rdx << " rsp=0x" << rsp << "\n" << std::dec;
    if (intno == 41) {
        std::cout << "[!] __fastfail (int 0x29) at 0x" << std::hex << rip << std::dec << ", stopping.\n";
        uc_emu_stop(uc);
    }
}

static void hook_syscall_cb(uc_engine* uc, void* ud) {
    auto* st = reinterpret_cast<EmuState*>(ud);
    std::uint64_t rax = 0, r10 = 0, rdx = 0, r8 = 0, r9 = 0, rsp = 0, rip = 0;
    uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    uc_reg_read(uc, UC_X86_REG_R10, &r10);
    uc_reg_read(uc, UC_X86_REG_RDX, &rdx);
    uc_reg_read(uc, UC_X86_REG_R8, &r8);
    uc_reg_read(uc, UC_X86_REG_R9, &r9);
    uc_reg_read(uc, UC_X86_REG_RSP, &rsp);
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);

    const std::uint32_t ssn = static_cast<std::uint32_t>(rax & 0xFFFU);
    auto it = st->ssn_to_name.find(ssn);
    const std::string fn = (it != st->ssn_to_name.end()) ? it->second : "";
    if (!st->quiet && g_log_after_winsta && fn != "ZwQueryInformationProcess" && fn != "NtQueryInformationProcess" &&
        fn != "ZwQuerySystemInformation" && fn != "NtQuerySystemInformation" &&
        fn != "ZwQueryVirtualMemory" && fn != "NtQueryVirtualMemory" &&
        fn != "ZwSetInformationProcess" && fn != "NtSetInformationProcess") {
        std::cout << "[SYS] ssn=0x" << std::hex << ssn << " (" << (fn.empty() ? "?" : fn)
                  << ") r10=0x" << r10 << " rdx=0x" << rdx << " r8=0x" << r8 << " r9=0x" << r9
                  << " rip=0x" << rip << std::dec << "\n";
    }

    std::uint64_t ret = 0xC0000002ULL; // STATUS_NOT_IMPLEMENTED
    if (fn == "NtAllocateVirtualMemory" || fn == "ZwAllocateVirtualMemory") {
        std::uint64_t req_sz = 0;
        if (r9 != 0) uc_mem_read(uc, r9, &req_sz, 8);
        std::uint64_t base = emu_alloc(*st, req_sz ? req_sz : 0x1000, true);
        if (rdx != 0) uc_mem_write(uc, rdx, &base, 8);
        if (r9 != 0) {
            std::uint64_t aligned = (req_sz + 0xFFFULL) & ~0xFFFULL;
            uc_mem_write(uc, r9, &aligned, 8);
        }
        ret = 0;
    } else if (fn == "NtProtectVirtualMemory" || fn == "ZwProtectVirtualMemory") {
        std::uint64_t base_v = 0, sz_v = 0;
        if (rdx != 0) uc_mem_read(uc, rdx, &base_v, 8);
        if (r8 != 0) uc_mem_read(uc, r8, &sz_v, 8);
        if (st->secret_base != 0 && base_v >= kExeBase && base_v + 0x1000ULL <= kExeBase + st->exe_image_size &&
            sz_v == 0x1000ULL && (r9 == 0x20 || r9 == 0x40)) {
            std::uint8_t pg[0x1000];
            const std::uint64_t rva = base_v - kExeBase;
            if (uc_mem_read(uc, st->secret_base + rva, pg, sizeof(pg)) == UC_ERR_OK) {
                if (st->out_text && rva >= st->out_text_rva && rva + 0x1000ULL <= st->out_text_end) {
                    static std::mutex g_out_text_mtx;
                    std::lock_guard<std::mutex> lk(g_out_text_mtx);
                    std::memcpy(st->out_text->data() + (rva - st->out_text_rva), pg, sizeof(pg));
                } else {
                    uc_mem_write(uc, base_v, pg, sizeof(pg));
                }
            }
        }
        if (r9 == 0x80) {
            std::cout << "[VPROT] base=0x" << std::hex << base_v << " sz=0x" << sz_v
                      << " prot=0x" << r9 << " rip=0x" << rip << std::dec << "\n";
        }
        std::uint64_t out_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &out_ptr, 8);
        std::uint64_t old_p = 0x20;
        if (out_ptr != 0) uc_mem_write(uc, out_ptr, &old_p, 4);
        ret = 0;
    } else if (fn == "NtFreeVirtualMemory" || fn == "ZwFreeVirtualMemory" ||
               fn == "NtClose" || fn == "ZwClose" ||
               fn == "NtSetInformationProcess" || fn == "ZwSetInformationProcess") {
        ret = 0;
    } else if (fn == "NtSetInformationThread" || fn == "ZwSetInformationThread") {
        if (r10 == ~0ULL) {
            ret = 0xC0000024ULL; // STATUS_OBJECT_TYPE_MISMATCH
        } else if (rdx == 0x11 && (r8 != 0 || r9 != 0)) {
            ret = 0xC0000004ULL; // STATUS_INFO_LENGTH_MISMATCH
        } else {
            if (rdx == 0x11) st->thread_hidden = true;
            ret = 0;
        }
    } else if (fn == "NtGetContextThread" || fn == "ZwGetContextThread") {
        if (rdx != 0) {
            std::uint32_t flags = 0;
            uc_mem_read(uc, rdx + 0x30, &flags, 4);
            CONTEXT ctx{};
            ctx.ContextFlags = flags;
            uc_mem_write(uc, rdx, &ctx, sizeof(ctx));
        }
        ret = 0;
    } else if (fn == "NtSetContextThread" || fn == "ZwSetContextThread") {
        ret = 0;
    } else if (fn == "NtQueryInformationThread" || fn == "ZwQueryInformationThread") {
        std::uint64_t ret_len_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &ret_len_ptr, 8);
        if (rdx == 0x11) { // ThreadHideFromDebugger
            if (r9 < 1 || r8 == 0) {
                ret = 0xC0000004ULL;
            } else {
                std::uint8_t v = st->thread_hidden ? 1 : 0;
                uc_mem_write(uc, r8, &v, 1);
                std::uint32_t wrote = 1;
                if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
                ret = 0;
            }
        } else if (rdx == 9 && r8 != 0 && r9 >= 8) { // ThreadQuerySetWin32StartAddress
            std::uint64_t start_va = kExeBase + 0x1000;
            uc_mem_write(uc, r8, &start_va, 8);
            std::uint32_t wrote = 8;
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        } else if (rdx == 0 && r8 != 0 && r9 >= 48) { // ThreadBasicInformation
            std::uint64_t tbi[6]{};
            tbi[1] = kTebBase;
            tbi[2] = 0x1234;
            tbi[3] = 0x5678;
            uc_mem_write(uc, r8, tbi, sizeof(tbi));
            std::uint32_t wrote = 48;
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        } else {
            if (r8 != 0 && r9 > 0 && r9 <= 0x1000) {
                std::vector<std::uint8_t> z(static_cast<std::size_t>(r9), 0);
                uc_mem_write(uc, r8, z.data(), z.size());
            }
            std::uint32_t wrote = static_cast<std::uint32_t>(r9);
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        }
    } else if (fn == "NtDuplicateObject" || fn == "ZwDuplicateObject") {
        static std::uint64_t next_h = 0x300;
        std::uint64_t h = next_h++;
        if (r9 != 0) uc_mem_write(uc, r9, &h, 8);
        ret = 0;
    } else if (fn == "NtQuerySystemInformation" || fn == "ZwQuerySystemInformation") {
        if (r10 == 76 && rdx != 0 && r8 >= 0x10) {
            std::uint32_t hdr[4]{};
            uc_mem_read(uc, rdx, hdr, sizeof(hdr));
            if (hdr[0] == 0x41435049 && hdr[1] == 0) { // ACPI Enumerate -> only 1 table ('FACP') for speed
                const std::uint32_t need = 0x14;
                if (r8 < need) {
                    hdr[3] = 4;
                    uc_mem_write(uc, rdx, hdr, sizeof(hdr));
                    if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                    ret = 0xC0000023ULL;
                } else {
                    hdr[3] = 4;
                    uc_mem_write(uc, rdx, hdr, sizeof(hdr));
                    std::uint32_t tid = 0x50434146U; // 'FACP'
                    uc_mem_write(uc, rdx + 0x10, &tid, 4);
                    if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                    ret = 0;
                }
            } else {
                using NtQsiFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
                static auto real_ntqsi = reinterpret_cast<NtQsiFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
                std::vector<std::uint8_t> buf(static_cast<std::size_t>(r8), 0);
                uc_mem_read(uc, rdx, buf.data(), buf.size());
                ULONG ret_len = 0;
                LONG st_nt = real_ntqsi ? real_ntqsi(76, buf.data(), static_cast<ULONG>(buf.size()), &ret_len) : -1;
                uc_mem_write(uc, rdx, buf.data(), buf.size());
                if (r9 != 0) uc_mem_write(uc, r9, &ret_len, 4);
                ret = static_cast<std::uint32_t>(st_nt);
            }
        } else if (r10 == 35) { // SystemKernelDebuggerInformation
            const std::uint32_t need = 2;
            if (r8 < need || rdx == 0) {
                if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                ret = 0xC0000004ULL;
            } else {
                const std::uint8_t kd[2] = {0, 1}; // KernelDebuggerEnabled=0, KernelDebuggerNotPresent=1
                uc_mem_write(uc, rdx, kd, 2);
                if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                ret = 0;
            }
        } else if (r10 == 57) { // SystemExtendedProcessInformation
            const std::uint32_t need = 0x180;
            if (r8 < need || rdx == 0) {
                if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                ret = 0xC0000004ULL;
            } else {
                std::vector<std::uint8_t> spi(need, 0);
                std::uint32_t nthr = 1;
                std::memcpy(spi.data() + 0x04, &nthr, 4);
                std::uint64_t pid = 0x1234, tid = 0x5678;
                std::memcpy(spi.data() + 0x50, &pid, 8);
                // SYSTEM_EXTENDED_THREAD_INFORMATION at +0x100
                std::uint64_t start_va = kExeBase + 0x1000;
                std::uint64_t stk_top = kStackBase + 0x100000ULL, stk_lim = kStackBase, teb_va = kTebBase;
                std::memcpy(spi.data() + 0x130, &start_va, 8); // StartAddress
                std::memcpy(spi.data() + 0x138, &pid, 8);      // ClientId.UniqueProcess
                std::memcpy(spi.data() + 0x140, &tid, 8);      // ClientId.UniqueThread
                std::memcpy(spi.data() + 0x150, &stk_top, 8);  // StackBase
                std::memcpy(spi.data() + 0x158, &stk_lim, 8);  // StackLimit
                std::memcpy(spi.data() + 0x160, &start_va, 8); // Win32StartAddress
                std::memcpy(spi.data() + 0x168, &teb_va, 8);   // TebBase
                uc_mem_write(uc, rdx, spi.data(), spi.size());
                if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
                ret = 0;
            }
        } else if (r10 == 77) { // SystemModuleInformationEx
            using NtQsiFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
            static auto real_ntqsi = reinterpret_cast<NtQsiFn>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQuerySystemInformation"));
            std::vector<std::uint8_t> buf(static_cast<std::size_t>(std::max<std::uint64_t>(r8, 8)), 0);
            ULONG ret_len = 0;
            LONG st_nt = real_ntqsi ? real_ntqsi(77, r8 ? buf.data() : nullptr, static_cast<ULONG>(r8), &ret_len) : -1;
            if (rdx != 0 && r8 > 0) uc_mem_write(uc, rdx, buf.data(), static_cast<std::size_t>(r8));
            if (r9 != 0) uc_mem_write(uc, r9, &ret_len, 4);
            ret = static_cast<std::uint32_t>(st_nt);
        } else if (r10 == 103 && rdx != 0 && r8 >= 8) {
            std::uint32_t ci[2] = {8, 1}; // Length=8, CODEINTEGRITY_OPTION_ENABLED=1
            uc_mem_write(uc, rdx, ci, sizeof(ci));
            std::uint32_t wrote = 8;
            if (r9 != 0) uc_mem_write(uc, r9, &wrote, 4);
            ret = 0;
        } else if (r8 == 0 || rdx == 0) {
            std::uint32_t need = 0x40;
            if (r9 != 0) uc_mem_write(uc, r9, &need, 4);
            ret = 0xC0000004ULL; // STATUS_INFO_LENGTH_MISMATCH
        } else {
            const std::size_t zs = std::min<std::size_t>(static_cast<std::size_t>(r8), 0x10000);
            std::vector<std::uint8_t> z(zs, 0);
            uc_mem_write(uc, rdx, z.data(), zs);
            std::uint32_t wrote = static_cast<std::uint32_t>(std::min<std::size_t>(zs, 0x40));
            if (r9 != 0) uc_mem_write(uc, r9, &wrote, 4);
            ret = 0;
        }
        if (r10 != 76) {
            std::cout << "[SYSCALL] " << fn << "(cls=" << std::dec << r10 << ", buf=0x" << std::hex << rdx
                      << ", len=0x" << r8 << ") -> 0x" << ret << std::dec << "\n";
        }
    } else if (fn == "NtOpenProcessToken" || fn == "ZwOpenProcessToken") {
        std::cout << "[TRACE before ZwOpenProcessToken] last blocks:";
        for (std::size_t i = 0; i < 32; ++i) {
            std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
        }
        std::cout << std::dec << "\n";
        std::uint64_t tok = 0x200;
        if (r8 != 0) uc_mem_write(uc, r8, &tok, 8);
        ret = 0;
        std::cout << "[SYSCALL] " << fn << "(proc=0x" << std::hex << r10 << ", access=0x" << rdx << ") -> 0\n" << std::dec;
    } else if (fn == "NtQueryInformationToken" || fn == "ZwQueryInformationToken") {
        std::uint64_t ret_len_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &ret_len_ptr, 8);
        std::uint32_t need = (rdx == 1) ? 0x20U : 4U;
        if (r9 < need || r8 == 0) {
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &need, 4);
            ret = 0xC0000023ULL; // STATUS_BUFFER_TOO_SMALL
        } else {
            std::vector<std::uint8_t> z(std::min<std::size_t>(static_cast<std::size_t>(r9), 0x1000), 0);
            if (rdx == 1 && z.size() >= 0x20) { // TokenUser
                std::uint64_t sid_ptr = r8 + 0x10;
                std::memcpy(z.data(), &sid_ptr, 8);
                const std::uint8_t sid[12] = {0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00};
                std::memcpy(z.data() + 0x10, sid, sizeof(sid));
            }
            uc_mem_write(uc, r8, z.data(), z.size());
            std::uint32_t wrote = static_cast<std::uint32_t>(z.size());
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        }
        std::cout << "[SYSCALL] " << fn << "(tok=0x" << std::hex << r10 << ", cls=" << std::dec << rdx
                  << ", len=0x" << std::hex << r9 << ") -> 0x" << ret << std::dec << "\n";
    } else if (fn == "NtCreateSection" || fn == "ZwCreateSection") {
        static std::uint64_t next_sec = 0x400;
        std::uint64_t sz = 0;
        if (r9 != 0) uc_mem_read(uc, r9, &sz, 8);
        std::uint32_t alloc_attr = 0;
        std::uint64_t fh = 0;
        uc_mem_read(uc, rsp + 0x30, &alloc_attr, 4);
        uc_mem_read(uc, rsp + 0x38, &fh, 8);
        const std::vector<std::uint8_t>* fdata = nullptr;
        auto fit = st->file_data.find(fh);
        if (fit != st->file_data.end()) fdata = fit->second;
        if (sz == 0) sz = fdata ? fdata->size() : 0x10000ULL;
        if (sz > 0x20000000ULL) sz = 0x10000ULL;
        std::uint64_t h = next_sec++;
        st->sections[h] = sz;
        if (fdata) st->sec_data[h] = fdata;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        std::cout << "[SEC] create h=0x" << std::hex << h << " sz=0x" << sz << " fh=0x" << fh << " attr=0x" << alloc_attr << std::dec << "\n";
        ret = 0;
    } else if (fn == "NtMapViewOfSection" || fn == "ZwMapViewOfSection") {
        auto sit = st->sections.find(r10);
        std::uint64_t sz = (sit != st->sections.end()) ? sit->second : 0x10000;
        std::uint64_t off_ptr = 0, vs_ptr = 0, sec_off = 0, view_sz = 0;
        uc_mem_read(uc, rsp + 0x30, &off_ptr, 8);
        uc_mem_read(uc, rsp + 0x38, &vs_ptr, 8);
        if (off_ptr != 0) uc_mem_read(uc, off_ptr, &sec_off, 8);
        if (vs_ptr != 0) uc_mem_read(uc, vs_ptr, &view_sz, 8);
        std::uint64_t map_sz = (view_sz > 0 && view_sz <= sz) ? view_sz : sz;
        std::uint64_t req_base = 0;
        if (r8 != 0) uc_mem_read(uc, r8, &req_base, 8);
        std::uint64_t base = 0;
        if (req_base != 0) {
            base = req_base & ~0xFFFULL;
            const std::uint64_t aligned = (map_sz + 0xFFFULL) & ~0xFFFULL;
            uc_mem_map(uc, base, aligned, UC_PROT_ALL);
        } else {
            base = emu_alloc(*st, map_sz, true);
        }
        auto sdit = st->sec_data.find(r10);
        if (sdit != st->sec_data.end() && sdit->second && sec_off < sdit->second->size()) {
            const std::size_t avail = sdit->second->size() - static_cast<std::size_t>(sec_off);
            const std::size_t to_copy = std::min<std::size_t>(avail, static_cast<std::size_t>(map_sz));
            uc_mem_write(uc, base, sdit->second->data() + sec_off, to_copy);
        } else {
            auto smit = st->sec_first_map.find(r10);
            if (smit != st->sec_first_map.end() && smit->second != base) {
                if (base == kExeBase) {
                    st->secret_base = smit->second;
                    std::cout << "[+] Detected SecretBase alias = 0x" << std::hex << st->secret_base << std::dec << "\n";
                }
                std::vector<std::uint8_t> tmp(static_cast<std::size_t>(map_sz));
                if (uc_mem_read(uc, smit->second, tmp.data(), tmp.size()) == UC_ERR_OK) {
                    uc_mem_write(uc, base, tmp.data(), tmp.size());
                }
            }
        }
        if (st->sec_first_map.find(r10) == st->sec_first_map.end()) {
            st->sec_first_map[r10] = base;
        }
        if (r8 != 0) uc_mem_write(uc, r8, &base, 8);
        if (vs_ptr != 0) uc_mem_write(uc, vs_ptr, &map_sz, 8);
        std::cout << "[SEC] map h=0x" << std::hex << r10 << " -> base=0x" << base << " sz=0x" << map_sz << std::dec << "\n";
        ret = 0;
    } else if (fn == "NtUnmapViewOfSection" || fn == "ZwUnmapViewOfSection") {
        ret = 0;
    } else if (fn == "NtOpenMutant" || fn == "ZwOpenMutant") {
        ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
    } else if (fn == "NtCreateMutant" || fn == "ZwCreateMutant") {
        static std::uint64_t next_mut = 0x500;
        std::uint64_t h = next_mut++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtCreateThreadEx" || fn == "ZwCreateThreadEx") {
        static std::uint64_t next_thr = 0x300;
        std::uint64_t start_routine = 0, arg = 0;
        std::uint32_t flags = 0;
        uc_mem_read(uc, rsp + 0x28, &start_routine, 8);
        uc_mem_read(uc, rsp + 0x30, &arg, 8);
        uc_mem_read(uc, rsp + 0x38, &flags, 4);
        std::uint64_t h = next_thr++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        st->last_thread_start = start_routine;
        st->last_thread_arg = arg;
        ret = 0;
        std::cout << "[SYSCALL] " << fn << "(start=0x" << std::hex << start_routine
                  << ", arg=0x" << arg << ", flags=0x" << flags << ") -> h=0x" << h << std::dec << "\n";
    } else if (fn == "NtSystemDebugControl" || fn == "ZwSystemDebugControl") {
        ret = 0xC0000354ULL; // STATUS_DEBUGGER_INACTIVE
    } else if (fn == "NtOpenFile" || fn == "ZwOpenFile") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        std::cout << "[ZwOpenFile] path='" << path << "'\n";
        if (path.find("HarddiskVolume") != std::string::npos) {
            std::cout << "[TRACE before HarddiskVolume] last blocks:";
            for (std::size_t i = 0; i < 32; ++i) {
                std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
            }
            std::cout << std::dec << "\n";
        }
        if (path == "\\??\\") {
            static std::uint64_t next_file = 0x600;
            std::uint64_t h = next_file++;
            if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
            g_trace_blocks = true;
            ret = 0;
        } else {
            ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
        }
    } else if (fn == "NtCreateFile" || fn == "ZwCreateFile") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        std::cout << "[ZwCreateFile] path='" << path << "' access=0x" << std::hex << rdx << std::dec << "\n";
        static std::uint64_t next_cf = 0x650;
        std::uint64_t h = next_cf++;
        const std::string lp = to_lower(path);
        st->file_paths[h] = lp;
        if (lp.find("robloxplayerbeta.dll") != std::string::npos) {
            st->file_sizes[h] = st->dll_file_size;
            st->file_data[h] = st->dll_bytes;
        } else if (lp.find("robloxplayerbeta.exe") != std::string::npos) {
            st->file_sizes[h] = st->exe_file_size;
            st->file_data[h] = st->exe_bytes;
        } else if (st->temp_files.count(lp)) {
            auto& tf = st->temp_files[lp];
            st->file_sizes[h] = tf.size();
            st->file_data[h] = &tf;
        } else if (lp.rfind("\\??\\", 0) == 0 || lp.rfind("\\system32\\", 0) == 0 || lp.rfind("\\systemroot\\", 0) == 0) {
            std::string win_path;
            if (lp.rfind("\\??\\", 0) == 0) {
                win_path = path.substr(4);
            } else if (lp.rfind("\\system32\\", 0) == 0) {
                char sys_dir[MAX_PATH]{};
                GetSystemDirectoryA(sys_dir, MAX_PATH);
                win_path = std::string(sys_dir) + "\\" + path.substr(10);
            } else {
                win_path = std::string("C:\\Windows\\") + path.substr(12);
            }
            std::vector<std::uint8_t> raw;
            if (fs::exists(win_path)) raw = read_file(win_path);
            if (!raw.empty()) {
                st->file_sizes[h] = raw.size();
                st->owned_sec_bufs.push_back(std::move(raw));
                st->file_data[h] = &st->owned_sec_bufs.back();
            } else if (lp.rfind("\\system32\\", 0) == 0 || lp.rfind("\\systemroot\\", 0) == 0) {
                ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
            }
        }
        if (ret == 0xC0000034ULL) {
            if (r10 != 0) { std::uint64_t zero = 0; uc_mem_write(uc, r10, &zero, 8); }
        } else {
            if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
            if (r9 != 0) {
                std::uint64_t iosb[2] = {0, 1}; // STATUS_SUCCESS, FILE_OPENED
                uc_mem_write(uc, r9, iosb, sizeof(iosb));
            }
            ret = 0;
        }
    } else if (fn == "NtReadFile" || fn == "ZwReadFile") {
        std::uint64_t iosb_ptr = 0, buf_ptr = 0, boff_ptr = 0;
        std::uint32_t req_len = 0;
        uc_mem_read(uc, rsp + 0x28, &iosb_ptr, 8);
        uc_mem_read(uc, rsp + 0x30, &buf_ptr, 8);
        uc_mem_read(uc, rsp + 0x38, &req_len, 4);
        uc_mem_read(uc, rsp + 0x40, &boff_ptr, 8);
        std::int64_t off = static_cast<std::int64_t>(st->file_pos[r10]);
        if (boff_ptr != 0) {
            std::int64_t bo = -1;
            uc_mem_read(uc, boff_ptr, &bo, 8);
            if (bo >= 0) off = bo;
        }
        auto fit = st->file_data.find(r10);
        if (fit == st->file_data.end() || !fit->second) {
            ret = 0xC0000008ULL; // STATUS_INVALID_HANDLE
        } else if (static_cast<std::size_t>(off) >= fit->second->size()) {
            if (iosb_ptr != 0) {
                std::uint64_t iosb[2] = {0xC0000011ULL, 0};
                uc_mem_write(uc, iosb_ptr, iosb, sizeof(iosb));
            }
            ret = 0xC0000011ULL; // STATUS_END_OF_FILE
        } else {
            const std::size_t avail = fit->second->size() - static_cast<std::size_t>(off);
            const std::size_t to_read = std::min<std::size_t>(avail, req_len);
            if (buf_ptr != 0 && to_read > 0) {
                uc_mem_write(uc, buf_ptr, fit->second->data() + off, to_read);
            }
            st->file_pos[r10] = static_cast<std::uint64_t>(off) + to_read;
            if (iosb_ptr != 0) {
                std::uint64_t iosb[2] = {0, to_read};
                uc_mem_write(uc, iosb_ptr, iosb, sizeof(iosb));
            }
            ret = 0;
        }
    } else if (fn == "NtQueryObject" || fn == "ZwQueryObject") {
        std::uint64_t ret_len_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &ret_len_ptr, 8);
        if (rdx == 0 && r8 != 0 && r9 >= 56) { // ObjectBasicInformation
            std::uint32_t obi[14]{};
            obi[1] = 0x001F0001U; // GrantedAccess
            obi[2] = 1;           // HandleCount
            obi[3] = 2;           // PointerCount
            uc_mem_write(uc, r8, obi, sizeof(obi));
            std::uint32_t wrote = 56;
            if (ret_len_ptr != 0) uc_mem_write(uc, ret_len_ptr, &wrote, 4);
            ret = 0;
        } else {
            ret = 0;
        }
    } else if (fn == "NtWriteFile" || fn == "ZwWriteFile") {
        std::uint64_t iosb_ptr = 0, buf_ptr = 0;
        std::uint32_t req_len = 0;
        uc_mem_read(uc, rsp + 0x28, &iosb_ptr, 8);
        uc_mem_read(uc, rsp + 0x30, &buf_ptr, 8);
        uc_mem_read(uc, rsp + 0x38, &req_len, 4);
        if (buf_ptr != 0 && req_len > 0 && req_len <= 0x1000000U) {
            const std::string& p = st->file_paths[r10];
            auto& wbuf = st->temp_files[p];
            const std::size_t off = static_cast<std::size_t>(st->file_pos[r10]);
            if (off + req_len > wbuf.size()) wbuf.resize(off + req_len);
            uc_mem_read(uc, buf_ptr, wbuf.data() + off, req_len);
            st->file_pos[r10] = off + req_len;
            st->file_data[r10] = &wbuf;
            st->file_sizes[r10] = wbuf.size();
        }
        if (iosb_ptr != 0) {
            std::uint64_t iosb[2] = {0, req_len};
            uc_mem_write(uc, iosb_ptr, iosb, sizeof(iosb));
        }
        ret = 0;
    } else if (fn == "NtQueryInformationFile" || fn == "ZwQueryInformationFile") {
        std::uint32_t cls = 0;
        uc_mem_read(uc, rsp + 0x28, &cls, 4);
        std::uint64_t fsz = 0x1000;
        auto it_fs = st->file_sizes.find(r10);
        if (it_fs != st->file_sizes.end() && it_fs->second > 0) fsz = it_fs->second;
        std::cout << "[ZwQueryInformationFile] h=0x" << std::hex << r10 << " cls=" << std::dec << cls
                  << " len=" << r9 << " fsz=0x" << std::hex << fsz << std::dec << "\n";
        if (cls == 5 && r8 != 0 && r9 >= 24) { // FileStandardInformation
            struct Fsi {
                std::uint64_t AllocationSize;
                std::uint64_t EndOfFile;
                std::uint32_t NumberOfLinks;
                std::uint8_t DeletePending;
                std::uint8_t Directory;
                std::uint16_t Pad;
            } fsi{};
            fsi.AllocationSize = (fsz + 0xFFFULL) & ~0xFFFULL;
            fsi.EndOfFile = fsz;
            fsi.NumberOfLinks = 1;
            uc_mem_write(uc, r8, &fsi, sizeof(fsi));
            if (rdx != 0) { std::uint64_t iosb[2] = {0, sizeof(fsi)}; uc_mem_write(uc, rdx, iosb, sizeof(iosb)); }
            ret = 0;
        } else if (cls == 6 && r8 != 0 && r9 >= 8) { // FileInternalInformation
            std::uint64_t idx = 0x10000ULL + r10;
            uc_mem_write(uc, r8, &idx, 8);
            if (rdx != 0) { std::uint64_t iosb[2] = {0, 8}; uc_mem_write(uc, rdx, iosb, sizeof(iosb)); }
            ret = 0;
        } else if (cls == 14 && r8 != 0 && r9 >= 8) { // FilePositionInformation
            std::uint64_t pos = 0;
            uc_mem_write(uc, r8, &pos, 8);
            if (rdx != 0) { std::uint64_t iosb[2] = {0, 8}; uc_mem_write(uc, rdx, iosb, sizeof(iosb)); }
            ret = 0;
        } else {
            ret = 0xC0000002ULL;
        }
    } else if (fn == "NtFsControlFile" || fn == "ZwFsControlFile") {
        std::uint32_t ioctl = 0;
        uc_mem_read(uc, rsp + 0x30, &ioctl, 4);
        std::cout << "[ZwFsControlFile] h=0x" << std::hex << r10 << " ioctl=0x" << ioctl << std::dec << "\n";
        ret = 0xC0000010ULL; // STATUS_INVALID_DEVICE_REQUEST
    } else if (fn == "NtOpenSection" || fn == "ZwOpenSection") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        if (!st->quiet && !st->lazy_iat_mode) {
            std::cout << "[ZwOpenSection] path='" << path << "'\n";
        }
        const std::string lp = to_lower(path);
        if (lp.rfind("\\knowndlls\\", 0) == 0) {
            const std::string dll_nm = path.substr(11);
            char sysdir[MAX_PATH]{};
            GetSystemDirectoryA(sysdir, MAX_PATH);
            auto raw = read_file(fs::path(sysdir) / dll_nm);
            if (raw.size() >= sizeof(IMAGE_DOS_HEADER)) {
                auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
                std::vector<std::uint8_t> img(nt->OptionalHeader.SizeOfImage, 0);
                std::memcpy(img.data(), raw.data(), std::min<std::size_t>(nt->OptionalHeader.SizeOfHeaders, raw.size()));
                auto* sec = IMAGE_FIRST_SECTION(nt);
                for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                    if (sec[i].SizeOfRawData && sec[i].PointerToRawData + sec[i].SizeOfRawData <= raw.size() &&
                        sec[i].VirtualAddress + sec[i].SizeOfRawData <= img.size()) {
                        std::memcpy(img.data() + sec[i].VirtualAddress, raw.data() + sec[i].PointerToRawData, sec[i].SizeOfRawData);
                    }
                }
                static std::uint64_t next_ksec = 0x480;
                std::uint64_t h = next_ksec++;
                st->owned_sec_bufs.push_back(std::move(img));
                st->sec_data[h] = &st->owned_sec_bufs.back();
                st->sections[h] = st->owned_sec_bufs.back().size();
                if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
                ret = 0;
            } else {
                ret = 0xC0000034ULL;
            }
        } else {
            ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
        }
    } else if (fn == "NtQuerySection" || fn == "ZwQuerySection") {
        std::uint64_t rlen_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &rlen_ptr, 8);
        auto sit = st->sections.find(r10);
        const std::uint64_t sz = (sit != st->sections.end()) ? sit->second : 0x40000ULL;
        if (rdx == 0 && r8 != 0 && r9 >= 24) { // SectionBasicInformation
            std::uint64_t sbi[3] = {0, 0x1000000ULL, sz};
            uc_mem_write(uc, r8, sbi, sizeof(sbi));
            if (rlen_ptr != 0) { std::uint64_t w = 24; uc_mem_write(uc, rlen_ptr, &w, 8); }
            ret = 0;
        } else if (rdx == 1 && r8 != 0 && r9 >= 0x40) { // SectionImageInformation
            std::vector<std::uint8_t> sii(static_cast<std::size_t>(r9), 0);
            std::uint64_t xfer = kNtdllBase + 0x1000;
            std::uint32_t subsys = 3;
            std::uint16_t mach = 0x8664;
            std::uint32_t img_chars = 0x2022;
            std::uint32_t fsz = static_cast<std::uint32_t>(sz);
            auto sdit = st->sec_data.find(r10);
            if (sdit != st->sec_data.end() && sdit->second && sdit->second->size() >= sizeof(IMAGE_DOS_HEADER)) {
                auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(sdit->second->data());
                auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(sdit->second->data() + dos->e_lfanew);
                xfer = kNtdllBase + nt->OptionalHeader.AddressOfEntryPoint;
                subsys = nt->OptionalHeader.Subsystem;
                img_chars = nt->FileHeader.Characteristics;
                mach = nt->FileHeader.Machine;
            }
            std::memcpy(sii.data() + 0x00, &xfer, 8);
            std::memcpy(sii.data() + 0x20, &subsys, 4);
            std::memcpy(sii.data() + 0x2C, &img_chars, 4);
            std::memcpy(sii.data() + 0x32, &mach, 2);
            sii[0x34] = 1; // ImageContainsCode
            std::memcpy(sii.data() + 0x3C, &fsz, 4);
            uc_mem_write(uc, r8, sii.data(), sii.size());
            if (rlen_ptr != 0) { std::uint64_t w = r9; uc_mem_write(uc, rlen_ptr, &w, 8); }
            ret = 0;
        } else {
            ret = 0xC0000004ULL;
        }
    } else if (fn == "NtOpenDirectoryObject" || fn == "ZwOpenDirectoryObject") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        std::cout << "[ZwOpenDirectoryObject] path='" << path << "'\n";
        static std::uint64_t next_dir = 0x610;
        std::uint64_t h = next_dir++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtQueryDirectoryObject" || fn == "ZwQueryDirectoryObject") {
        std::uint64_t ctx_ptr = 0, retlen_ptr = 0;
        std::uint8_t restart = 0;
        uc_mem_read(uc, rsp + 0x28, &restart, 1);
        uc_mem_read(uc, rsp + 0x30, &ctx_ptr, 8);
        uc_mem_read(uc, rsp + 0x38, &retlen_ptr, 8);
        std::uint32_t ctx = 0;
        if (ctx_ptr != 0 && !restart) uc_mem_read(uc, ctx_ptr, &ctx, 4);
        if (ctx == 0 && rdx != 0 && r8 >= 0x60) {
            std::vector<std::uint8_t> buf(0x60, 0);
            const wchar_t wname[] = L"Null";
            const wchar_t wtype[] = L"Device";
            std::memcpy(buf.data() + 0x40, wname, sizeof(wname));
            std::memcpy(buf.data() + 0x4C, wtype, sizeof(wtype));
            const std::uint16_t nlen = 8, nmax = 10;
            const std::uint16_t tlen = 12, tmax = 14;
            const std::uint64_t nptr = rdx + 0x40, tptr = rdx + 0x4C;
            std::memcpy(buf.data() + 0x00, &nlen, 2); std::memcpy(buf.data() + 0x02, &nmax, 2); std::memcpy(buf.data() + 0x08, &nptr, 8);
            std::memcpy(buf.data() + 0x10, &tlen, 2); std::memcpy(buf.data() + 0x12, &tmax, 2); std::memcpy(buf.data() + 0x18, &tptr, 8);
            uc_mem_write(uc, rdx, buf.data(), buf.size());
            ctx = 1;
            if (ctx_ptr != 0) uc_mem_write(uc, ctx_ptr, &ctx, 4);
            std::uint32_t rlen = 0x60;
            if (retlen_ptr != 0) uc_mem_write(uc, retlen_ptr, &rlen, 4);
            ret = 0;
        } else {
            std::uint32_t rlen = 0;
            if (retlen_ptr != 0) uc_mem_write(uc, retlen_ptr, &rlen, 4);
            ret = 0x8000001AULL; // STATUS_NO_MORE_ENTRIES
        }
    } else if (fn == "NtOpenKey" || fn == "ZwOpenKey" || fn == "NtOpenKeyEx" || fn == "ZwOpenKeyEx") {
        std::uint64_t ustr = 0, buf = 0;
        std::uint16_t len = 0;
        if (r8 != 0) {
            uc_mem_read(uc, r8 + 0x10, &ustr, 8);
            if (ustr != 0) {
                uc_mem_read(uc, ustr, &len, 2);
                uc_mem_read(uc, ustr + 8, &buf, 8);
            }
        }
        std::string path = read_wstr_ascii(uc, buf, std::min<std::size_t>(len / 2, 260));
        std::cout << "[ZwOpenKey] path='" << path << "'\n";
        static std::uint64_t next_key = 0x620;
        std::uint64_t h = next_key++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtQueryValueKey" || fn == "ZwQueryValueKey") {
        std::uint16_t vlen = 0;
        std::uint64_t vbuf = 0;
        if (rdx != 0) {
            uc_mem_read(uc, rdx, &vlen, 2);
            uc_mem_read(uc, rdx + 8, &vbuf, 8);
        }
        std::string vname = read_wstr_ascii(uc, vbuf, std::min<std::size_t>(vlen / 2, 128));
        std::uint32_t len = 0;
        std::uint64_t rlen_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &len, 4);
        uc_mem_read(uc, rsp + 0x30, &rlen_ptr, 8);
        std::cout << "[ZwQueryValueKey] h=0x" << std::hex << r10 << " name='" << vname << "' cls=" << std::dec << r8 << " len=" << len << "\n";
        if (to_lower(vname) == "systemstartoptions" && r8 == 1) {
            const wchar_t val[] = L"NOEXECUTE=OPTIN";
            const std::uint32_t name_bytes = vlen;
            const std::uint32_t data_off = 20 + name_bytes;
            const std::uint32_t need = data_off + sizeof(val);
            if (rlen_ptr != 0) uc_mem_write(uc, rlen_ptr, &need, 4);
            if (r9 == 0 || len < need) {
                ret = 0xC0000023ULL; // STATUS_BUFFER_TOO_SMALL
            } else {
                std::vector<std::uint8_t> buf(need, 0);
                std::uint32_t type = 1; // REG_SZ
                std::uint32_t dlen = sizeof(val);
                std::memcpy(buf.data() + 4, &type, 4);
                std::memcpy(buf.data() + 8, &data_off, 4);
                std::memcpy(buf.data() + 12, &dlen, 4);
                std::memcpy(buf.data() + 16, &name_bytes, 4);
                if (name_bytes > 0 && vbuf != 0) uc_mem_read(uc, vbuf, buf.data() + 20, name_bytes);
                std::memcpy(buf.data() + data_off, val, sizeof(val));
                uc_mem_write(uc, r9, buf.data(), buf.size());
                ret = 0;
            }
        } else {
            ret = 0xC0000034ULL; // STATUS_OBJECT_NAME_NOT_FOUND
        }
    } else if (fn == "NtConvertBetweenAuxiliaryCounterAndPerformanceCounter" ||
               fn == "ZwConvertBetweenAuxiliaryCounterAndPerformanceCounter") {
        std::uint64_t in_val = 0;
        if (rdx != 0) uc_mem_read(uc, rdx, &in_val, 8);
        if (r8 != 0) uc_mem_write(uc, r8, &in_val, 8);
        if (r9 != 0) {
            std::uint64_t zero = 0;
            uc_mem_write(uc, r9, &zero, 8);
        }
        ret = 0;
    } else if (fn == "NtQueryVirtualMemory" || fn == "ZwQueryVirtualMemory") {
        std::uint64_t len = 0, retlen_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &len, 8);
        uc_mem_read(uc, rsp + 0x30, &retlen_ptr, 8);
        if (r8 == 0 && r9 != 0 && len >= 48) {
            struct Mbi {
                std::uint64_t BaseAddress;
                std::uint64_t AllocationBase;
                std::uint32_t AllocationProtect;
                std::uint16_t PartitionId;
                std::uint16_t Pad;
                std::uint64_t RegionSize;
                std::uint32_t State;
                std::uint32_t Protect;
                std::uint32_t Type;
                std::uint32_t Pad2;
            } mbi{};
            std::uint64_t base_pg = rdx & ~0xFFFULL;
            mbi.BaseAddress = base_pg;
            if (base_pg >= kExeBase && base_pg < kExeBase + st->exe_image_size) {
                mbi.AllocationBase = kExeBase;
                mbi.AllocationProtect = 0x40;
                mbi.RegionSize = (kExeBase + st->exe_image_size) - base_pg;
                mbi.State = 0x1000;
                mbi.Protect = 0x20;
                mbi.Type = 0x1000000;
            } else if (base_pg >= kDllBase && base_pg < kDllBase + st->dll_image_size) {
                mbi.AllocationBase = kDllBase;
                mbi.AllocationProtect = 0x40;
                mbi.RegionSize = (kDllBase + st->dll_image_size) - base_pg;
                mbi.State = 0x1000;
                mbi.Protect = 0x20;
                mbi.Type = 0x1000000;
            } else if (base_pg >= 0x40000000ULL && base_pg < st->virt_ptr) {
                mbi.AllocationBase = base_pg;
                mbi.AllocationProtect = 0x40;
                mbi.RegionSize = 0x1000;
                mbi.State = 0x1000;
                mbi.Protect = 0x04;
                mbi.Type = 0x20000;
            } else {
                bool found_mod = false;
                for (const auto& kv : st->mod_bases) {
                    const std::uint64_t msz = (kv.first == kNtdllBase) ? st->ntdll_image_size : 0x40000ULL;
                    if (base_pg >= kv.first && base_pg < kv.first + msz) {
                        mbi.AllocationBase = kv.first;
                        mbi.AllocationProtect = 0x40;
                        mbi.RegionSize = (kv.first + msz) - base_pg;
                        mbi.State = 0x1000;
                        mbi.Protect = 0x20;
                        mbi.Type = 0x1000000;
                        found_mod = true;
                        break;
                    }
                }
                if (!found_mod) {
                    mbi.AllocationBase = 0;
                    mbi.AllocationProtect = 0;
                    mbi.RegionSize = 0x10000000ULL;
                    mbi.State = 0x10000; // MEM_FREE
                    mbi.Protect = 0x01;  // PAGE_NOACCESS
                    mbi.Type = 0;
                }
            }
            uc_mem_write(uc, r9, &mbi, sizeof(mbi));
            if (retlen_ptr != 0) {
                std::uint64_t rl = sizeof(mbi);
                uc_mem_write(uc, retlen_ptr, &rl, 8);
            }
            ret = 0;
        } else if (r8 == 2) { // MemoryMappedFilenameInformation
            std::wstring dev_path;
            if (rdx >= kDllBase && rdx < kDllBase + st->dll_image_size) {
                dev_path = L"\\Device\\HarddiskVolume1\\Roblox\\RobloxPlayerBeta.dll";
            } else if (rdx >= kExeBase && rdx < kExeBase + st->exe_image_size) {
                dev_path = L"\\Device\\HarddiskVolume1\\Roblox\\RobloxPlayerBeta.exe";
            } else {
                for (const auto& kv : st->mod_bases) {
                    const std::uint64_t msz = (kv.first == kNtdllBase) ? st->ntdll_image_size : 0x40000ULL;
                    if (rdx >= kv.first && rdx < kv.first + msz) {
                        std::wstring wn(kv.second.begin(), kv.second.end());
                        dev_path = L"\\Device\\HarddiskVolume1\\Windows\\System32\\" + wn;
                        break;
                    }
                }
            }
            if (dev_path.empty()) {
                ret = 0xC0000141ULL; // STATUS_INVALID_ADDRESS
            } else {
                const std::uint16_t b_len = static_cast<std::uint16_t>(dev_path.size() * 2);
                const std::uint16_t b_max = b_len + 2;
                const std::uint64_t need = 0x10ULL + b_max;
                if (retlen_ptr != 0) uc_mem_write(uc, retlen_ptr, &need, 8);
                if (r9 == 0 || len < need) {
                    ret = 0xC0000004ULL; // STATUS_INFO_LENGTH_MISMATCH
                } else {
                    std::vector<std::uint8_t> buf(static_cast<std::size_t>(need), 0);
                    const std::uint64_t str_ptr = r9 + 0x10ULL;
                    std::memcpy(buf.data() + 0x00, &b_len, 2);
                    std::memcpy(buf.data() + 0x02, &b_max, 2);
                    std::memcpy(buf.data() + 0x08, &str_ptr, 8);
                    std::memcpy(buf.data() + 0x10, dev_path.data(), b_max);
                    uc_mem_write(uc, r9, buf.data(), buf.size());
                    ret = 0;
                }
            }
        } else if (r8 == 4 && r9 != 0 && len >= 16) {
            const std::size_t cnt = static_cast<std::size_t>(len / 16);
            for (std::size_t i = 0; i < cnt; ++i) {
                std::uint64_t va = 0;
                uc_mem_read(uc, r9 + i * 16, &va, 8);
                if (i == 0) {
                    std::cout << "[ZwQueryVirtualMemory] cls=4 cnt=" << cnt << " va[0]=0x" << std::hex << va << std::dec << "\n";
                }
                std::uint64_t attrs = 0; // Valid=0 (not faulted into working set)
                uc_mem_write(uc, r9 + i * 16 + 8, &attrs, 8);
            }
            if (retlen_ptr != 0) uc_mem_write(uc, retlen_ptr, &len, 8);
            ret = 0;
        } else if (r8 == 14 && r9 != 0 && len >= 24) { // MemoryImageInformation
            std::uint64_t img_base = 0, img_sz = 0;
            if (rdx >= kDllBase && rdx < kDllBase + st->dll_image_size) {
                img_base = kDllBase;
                img_sz = st->dll_image_size;
            } else if (rdx >= kExeBase && rdx < kExeBase + st->exe_image_size) {
                img_base = kExeBase;
                img_sz = st->exe_image_size;
            } else {
                for (const auto& kv : st->mod_bases) {
                    const std::uint64_t msz = (kv.first == kNtdllBase) ? st->ntdll_image_size : 0x40000ULL;
                    if (rdx >= kv.first && rdx < kv.first + msz) {
                        img_base = kv.first;
                        img_sz = msz;
                        break;
                    }
                }
            }
            if (img_base == 0) {
                ret = 0xC0000141ULL; // STATUS_INVALID_ADDRESS
            } else {
                std::uint64_t mii[3] = {img_base, img_sz, 0};
                uc_mem_write(uc, r9, mii, sizeof(mii));
                if (retlen_ptr != 0) {
                    std::uint64_t rl = 24;
                    uc_mem_write(uc, retlen_ptr, &rl, 8);
                }
                ret = 0;
            }
        } else {
            std::cout << "[ZwQueryVirtualMemory] unhandled cls=" << std::dec << r8
                      << " base=0x" << std::hex << rdx << " len=0x" << len
                      << " rip=0x" << rip << std::dec << "\n";
            ret = 0xC0000004ULL; // STATUS_INFO_LENGTH_MISMATCH
        }
    } else if (fn == "NtOpenProcess" || fn == "ZwOpenProcess") {
        std::uint64_t pid = 0;
        if (r9 != 0) uc_mem_read(uc, r9, &pid, 8);
        std::cout << "[ZwOpenProcess] pid=" << std::dec << pid << " access=0x" << std::hex << rdx << std::dec << "\n";
        static std::uint64_t next_proc = 0x630;
        std::uint64_t h = next_proc++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtOpenThread" || fn == "ZwOpenThread") {
        static std::uint64_t next_thr = 0x640;
        std::uint64_t h = next_thr++;
        if (r10 != 0) uc_mem_write(uc, r10, &h, 8);
        ret = 0;
    } else if (fn == "NtSuspendThread" || fn == "ZwSuspendThread" ||
               fn == "NtResumeThread" || fn == "ZwResumeThread") {
        std::uint32_t prev = 0;
        if (rdx != 0) uc_mem_write(uc, rdx, &prev, 4);
        ret = 0;
    } else if (fn == "NtQuerySecurityObject" || fn == "ZwQuerySecurityObject") {
        std::uint64_t need_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &need_ptr, 8);
        std::uint32_t need = 0x20;
        if (need_ptr != 0) uc_mem_write(uc, need_ptr, &need, 4);
        if (r8 == 0 || r9 < need) {
            ret = 0xC0000023ULL; // STATUS_BUFFER_TOO_SMALL
        } else {
            std::uint8_t sd[0x20]{};
            sd[0] = 1; // Revision
            sd[2] = 0x04; sd[3] = 0x80; // SE_DACL_PRESENT | SE_SELF_RELATIVE
            std::uint32_t dacl_off = 20;
            std::memcpy(sd + 16, &dacl_off, 4);
            sd[20] = 2; // AclRevision
            sd[22] = 8; // AclSize
            uc_mem_write(uc, r8, sd, sizeof(sd));
            ret = 0;
        }
    } else if (fn == "NtQueryInformationProcess" || fn == "ZwQueryInformationProcess") {
        std::uint64_t rlen_ptr = 0;
        uc_mem_read(uc, rsp + 0x28, &rlen_ptr, 8);
        if (g_trace_blocks && !st->quiet && !st->lazy_iat_mode) {
            std::cout << "[ZwQueryInformationProcess] cls=" << std::dec << rdx << " len=" << r9
                      << " rip=0x" << std::hex << rip << std::dec << "\n";
        }
        if (rdx == 0 && r8 != 0 && r9 >= 48) { // ProcessBasicInformation
            std::uint64_t pbi[6]{};
            pbi[1] = kPebBase;
            pbi[4] = 0x1234;
            pbi[5] = 0x100;
            uc_mem_write(uc, r8, pbi, sizeof(pbi));
            if (rlen_ptr != 0) { std::uint32_t w = 48; uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        } else if (rdx == 7 && r8 != 0 && r9 >= 8) { // ProcessDebugPort
            std::uint64_t z = 0;
            uc_mem_write(uc, r8, &z, 8);
            if (rlen_ptr != 0) { std::uint32_t w = 8; uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        } else if (rdx == 30) { // ProcessDebugObjectHandle
            ret = 0xC0000353ULL; // STATUS_PORT_NOT_SET
        } else if (rdx == 31 && r8 != 0 && r9 >= 4) { // ProcessDebugFlags
            std::uint32_t one = 1; // NoDebugInherit = TRUE
            uc_mem_write(uc, r8, &one, 4);
            if (rlen_ptr != 0) { std::uint32_t w = 4; uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        } else if (rdx == 36 && r8 != 0 && r9 >= 4) { // ProcessCookie
            std::uint32_t ck = 0x12345678;
            uc_mem_write(uc, r8, &ck, 4);
            if (rlen_ptr != 0) { std::uint32_t w = 4; uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        } else {
            if (r8 != 0 && r9 > 0 && r9 <= 0x1000) {
                std::vector<std::uint8_t> z(static_cast<std::size_t>(r9), 0);
                uc_mem_write(uc, r8, z.data(), z.size());
            }
            if (rlen_ptr != 0) { std::uint32_t w = static_cast<std::uint32_t>(r9); uc_mem_write(uc, rlen_ptr, &w, 4); }
            ret = 0;
        }
    } else if (fn == "NtContinue" || fn == "ZwContinue") {
        if (r10 != 0) {
            std::vector<std::uint8_t> ctx(0x100, 0);
            if (uc_mem_read(uc, r10, ctx.data(), ctx.size()) == UC_ERR_OK) {
                const std::uint64_t new_rip = *reinterpret_cast<const std::uint64_t*>(ctx.data() + 0xF8);
                if (new_rip != 0) {
                    if (st->lazy_iat_mode) {
                        st->last_ntcontinue_rip = new_rip;
                        uc_emu_stop(uc);
                        return;
                    }
                    const std::uint64_t new_ef = *reinterpret_cast<const std::uint32_t*>(ctx.data() + 0x44);
                    uc_reg_write(uc, UC_X86_REG_EFLAGS, &new_ef);
                    const int regs[16] = {
                        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
                        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
                        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
                        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15
                    };
                    for (int i = 0; i < 16; ++i) {
                        const std::uint64_t v = *reinterpret_cast<const std::uint64_t*>(ctx.data() + 0x78 + i * 8);
                        uc_reg_write(uc, regs[i], &v);
                    }
                    st->resume_rip = new_rip;
                    uc_emu_stop(uc);
                    return;
                }
            }
        }
        ret = 0;
    } else if (fn == "NtRaiseHardError" || fn == "ZwRaiseHardError") {
        if (st->lazy_iat_mode) {
            st->resume_rip = 0;
            uc_emu_stop(uc);
            return;
        }
        std::uint64_t rbp = 0;
        std::uint32_t mask = 0;
        uc_reg_read(uc, UC_X86_REG_RBP, &rbp);
        uc_mem_read(uc, rbp + 0x2070, &mask, 4);
        std::cout << "[TRACE before ZwRaiseHardError] mask([rbp+0x2070])=0x" << std::hex << mask << " | last blocks:";
        for (std::size_t i = 0; i < 32; ++i) {
            std::cout << " 0x" << std::hex << g_ring[(g_ring_pos - 32 + i) & 63];
        }
        std::cout << std::dec << "\n";
        ret = 0;
    } else {
        if (!st->quiet) {
            std::cout << "[SYSCALL] ssn=0x" << std::hex << ssn << " (" << (fn.empty() ? "?" : fn)
                      << ") raw_eax=0x" << rax << " r10=0x" << r10 << " rdx=0x" << rdx
                      << " r8=0x" << r8 << " r9=0x" << r9 << " rip=0x" << rip << std::dec << "\n";
        }
    }
    uc_reg_write(uc, UC_X86_REG_RAX, &ret);
}

static bool resolve_pe_imports(uc_engine* uc, EmuState& st, std::uint64_t base, std::vector<std::uint8_t>& img) {
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const auto& dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (dd.VirtualAddress == 0 || dd.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR)) return true;

    for (std::uint32_t off = 0; off + sizeof(IMAGE_IMPORT_DESCRIPTOR) <= dd.Size; off += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        IMAGE_IMPORT_DESCRIPTOR desc{};
        std::memcpy(&desc, img.data() + dd.VirtualAddress + off, sizeof(desc));
        if (desc.Name == 0 || desc.FirstThunk == 0) break;
        const std::string dll = reinterpret_cast<const char*>(img.data() + desc.Name);
        const std::uint32_t oft = desc.OriginalFirstThunk ? desc.OriginalFirstThunk : desc.FirstThunk;

        for (std::uint32_t i = 0;; ++i) {
            std::uint64_t thunk = 0;
            std::memcpy(&thunk, img.data() + oft + i * 8, 8);
            if (thunk == 0) break;
            std::string sym;
            if (thunk & (1ULL << 63)) {
                sym = "ord_" + std::to_string(thunk & 0xFFFFULL);
            } else {
                sym = reinterpret_cast<const char*>(img.data() + (thunk & 0xFFFFFFFFULL) + 2);
            }
            std::uint64_t target = 0;
            if (to_lower(dll) == "robloxplayerbeta.dll" && sym == "run") {
                target = st.dll_run_va;
            } else {
                target = alloc_stub(st, dll, sym);
            }
            uc_mem_write(uc, base + desc.FirstThunk + i * 8, &target, 8);
        }
    }
    return true;
}

struct Sys32Exports {
    std::uint32_t base = 1;
    std::uint32_t num_funcs = 0;
    std::vector<bool> valid_slot;
    std::vector<std::string> slot_name;
    std::vector<std::pair<std::string, std::uint16_t>> named;
};

static Sys32Exports read_sys32_exports(const char* dll_name, EmuState* st_for_ssn = nullptr, const std::string& raw_dir = {}) {
    Sys32Exports out;
    char sys_dir[MAX_PATH]{};
    GetSystemDirectoryA(sys_dir, MAX_PATH);
    fs::path p = fs::path(sys_dir) / dll_name;
    if (!fs::exists(p) && !raw_dir.empty() && fs::exists(fs::path(raw_dir) / dll_name)) {
        p = fs::path(raw_dir) / dll_name;
    }
    auto raw = read_file(p);
    if (raw.size() < sizeof(IMAGE_DOS_HEADER)) return out;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return out;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return out;
    const auto& exp_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dd.VirtualAddress == 0) return out;
    auto r2f = [&](std::uint32_t rva) -> std::uint32_t {
        const auto* sec = IMAGE_FIRST_SECTION(nt);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (rva >= sec[i].VirtualAddress && rva < sec[i].VirtualAddress + std::max(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData)) {
                return sec[i].PointerToRawData + (rva - sec[i].VirtualAddress);
            }
        }
        return 0;
    };
    const std::uint32_t exp_raw = r2f(exp_dd.VirtualAddress);
    if (exp_raw == 0) return out;
    const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(raw.data() + exp_raw);
    const std::uint32_t names_raw = r2f(exp->AddressOfNames);
    const std::uint32_t funcs_raw = r2f(exp->AddressOfFunctions);
    const std::uint32_t ords_raw = r2f(exp->AddressOfNameOrdinals);
    if (funcs_raw == 0 || exp->NumberOfFunctions == 0 || exp->NumberOfFunctions > 16384) return out;

    out.base = exp->Base;
    out.num_funcs = exp->NumberOfFunctions;
    out.valid_slot.assign(out.num_funcs, false);
    out.slot_name.resize(out.num_funcs);

    for (DWORD j = 0; j < exp->NumberOfFunctions; ++j) {
        if (funcs_raw + (j + 1) * 4 > raw.size()) break;
        std::uint32_t frva = 0;
        std::memcpy(&frva, raw.data() + funcs_raw + j * 4, 4);
        if (frva != 0) {
            out.valid_slot[j] = true;
            out.slot_name[j] = "ord_" + std::to_string(exp->Base + j);
        }
    }

    if (names_raw != 0 && ords_raw != 0) {
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            std::uint32_t nrva = 0;
            std::memcpy(&nrva, raw.data() + names_raw + i * 4, 4);
            const std::uint32_t nraw = r2f(nrva);
            if (nraw != 0 && nraw < raw.size()) {
                const char* s = reinterpret_cast<const char*>(raw.data() + nraw);
                std::string nm(s, strnlen(s, std::min<std::size_t>(256, raw.size() - nraw)));
                if (!nm.empty()) {
                    std::uint16_t ord = 0;
                    std::memcpy(&ord, raw.data() + ords_raw + i * 2, 2);
                    if (ord < exp->NumberOfFunctions) {
                        out.valid_slot[ord] = true;
                        if (out.slot_name[ord].rfind("ord_", 0) == 0 || out.slot_name[ord].empty()) {
                            out.slot_name[ord] = nm;
                        }
                        out.named.emplace_back(nm, ord);
                        if (st_for_ssn) {
                            std::uint32_t frva = 0;
                            std::memcpy(&frva, raw.data() + funcs_raw + ord * 4, 4);
                            const std::uint32_t fraw = r2f(frva);
                            if (fraw != 0 && fraw + 8 <= raw.size() &&
                                raw[fraw] == 0x4C && raw[fraw + 1] == 0x8B && raw[fraw + 2] == 0xD1 && raw[fraw + 3] == 0xB8) {
                                std::uint32_t ssn = 0;
                                std::memcpy(&ssn, raw.data() + fraw + 4, 4);
                                st_for_ssn->name_to_ssn[nm] = ssn;
                                if (nm.rfind("Nt", 0) == 0 || st_for_ssn->ssn_to_name.find(ssn) == st_for_ssn->ssn_to_name.end()) {
                                    st_for_ssn->ssn_to_name[ssn] = nm;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    std::sort(out.named.begin(), out.named.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
    out.named.erase(std::unique(out.named.begin(), out.named.end(), [](const auto& a, const auto& b) { return a.first == b.first; }), out.named.end());
    return out;
}

static void link_ldr_module(uc_engine* uc, EmuState& st, std::uint64_t base, std::uint32_t sz,
                            const std::wstring& full_w, const std::wstring& name_w) {
    const std::size_t idx = st.ldr_count++;
    const std::uint64_t e = kLdrBase + 0x100 + idx * 0x200;
    const std::uint64_t buf_f = e + 0x100, buf_n = e + 0x180;
    const std::uint16_t flen = static_cast<std::uint16_t>(std::min<std::size_t>(full_w.size(), 60) * 2);
    const std::uint16_t nlen = static_cast<std::uint16_t>(std::min<std::size_t>(name_w.size(), 60) * 2);
    uc_mem_write(uc, buf_f, full_w.c_str(), flen + 2);
    uc_mem_write(uc, buf_n, name_w.c_str(), nlen + 2);
    uc_mem_write(uc, e + 0x30, &base, 8);
    std::uint64_t sz64 = sz;
    uc_mem_write(uc, e + 0x40, &sz64, 4);
    uc_mem_write(uc, e + 0x48, &flen, 2); uc_mem_write(uc, e + 0x4A, &flen, 2); uc_mem_write(uc, e + 0x50, &buf_f, 8);
    uc_mem_write(uc, e + 0x58, &nlen, 2); uc_mem_write(uc, e + 0x5A, &nlen, 2); uc_mem_write(uc, e + 0x60, &buf_n, 8);

    const std::uint64_t heads[3] = {kLdrBase + 0x10, kLdrBase + 0x20, kLdrBase + 0x30};
    const std::uint64_t offs[3] = {0x00, 0x10, 0x20};
    for (int k = 0; k < 3; ++k) {
        const std::uint64_t head = heads[k];
        const std::uint64_t node = e + offs[k];
        if (idx == 0) {
            uc_mem_write(uc, head, &node, 8);
            uc_mem_write(uc, head + 8, &node, 8);
            uc_mem_write(uc, node, &head, 8);
            uc_mem_write(uc, node + 8, &head, 8);
        } else {
            std::uint64_t tail = 0;
            uc_mem_read(uc, head + 8, &tail, 8);
            uc_mem_write(uc, node, &head, 8);
            uc_mem_write(uc, node + 8, &tail, 8);
            uc_mem_write(uc, tail, &node, 8);
            uc_mem_write(uc, head + 8, &node, 8);
        }
    }
}

static void build_fake_sys_dll(uc_engine* uc, EmuState& st, std::uint64_t base, const char* dll_name) {
    const bool is_ntdll = (to_lower(dll_name) == "ntdll.dll");
    if (is_ntdll) {
        char sys_dir[MAX_PATH]{};
        GetSystemDirectoryA(sys_dir, MAX_PATH);
        auto raw = read_file(fs::path(sys_dir) / dll_name);
        if (raw.size() >= sizeof(IMAGE_DOS_HEADER)) {
            const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
            const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
            const std::uint32_t img_sz = (nt->OptionalHeader.SizeOfImage + 0xFFFU) & ~0xFFFU;
            st.ntdll_image_size = img_sz;
            uc_mem_map(uc, base, img_sz, UC_PROT_ALL);
            st.mod_bases[base] = dll_name;
            std::vector<std::uint8_t> img(img_sz, 0);
            const std::uint32_t hdr_sz = std::min<std::uint32_t>(nt->OptionalHeader.SizeOfHeaders, static_cast<std::uint32_t>(raw.size()));
            std::memcpy(img.data(), raw.data(), hdr_sz);
            const auto* sec = IMAGE_FIRST_SECTION(nt);
            for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
                if (sec[i].SizeOfRawData == 0 || sec[i].PointerToRawData >= raw.size()) continue;
                const std::uint32_t cp = std::min<std::uint32_t>(sec[i].SizeOfRawData, static_cast<std::uint32_t>(raw.size() - sec[i].PointerToRawData));
                if (sec[i].VirtualAddress + cp <= img_sz) {
                    std::memcpy(img.data() + sec[i].VirtualAddress, raw.data() + sec[i].PointerToRawData, cp);
                }
            }
            const auto& rel_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
            const std::int64_t delta = static_cast<std::int64_t>(base - nt->OptionalHeader.ImageBase);
            if (rel_dd.VirtualAddress != 0 && rel_dd.Size != 0 && delta != 0) {
                std::uint32_t off = rel_dd.VirtualAddress;
                const std::uint32_t end = std::min<std::uint32_t>(off + rel_dd.Size, img_sz);
                while (off + sizeof(IMAGE_BASE_RELOCATION) <= end) {
                    const auto* blk = reinterpret_cast<const IMAGE_BASE_RELOCATION*>(img.data() + off);
                    if (blk->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) break;
                    const std::uint32_t cnt = (blk->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / 2;
                    const auto* ent = reinterpret_cast<const std::uint16_t*>(img.data() + off + sizeof(IMAGE_BASE_RELOCATION));
                    for (std::uint32_t j = 0; j < cnt; ++j) {
                        const std::uint16_t type = ent[j] >> 12;
                        const std::uint32_t rva = blk->VirtualAddress + (ent[j] & 0xFFFU);
                        if (type == IMAGE_REL_BASED_DIR64 && rva + 8 <= img_sz) {
                            std::uint64_t v = 0;
                            std::memcpy(&v, img.data() + rva, 8);
                            v += static_cast<std::uint64_t>(delta);
                            std::memcpy(img.data() + rva, &v, 8);
                        }
                    }
                    off += blk->SizeOfBlock;
                }
            }
            const auto& exp_dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            if (exp_dd.VirtualAddress != 0 && exp_dd.VirtualAddress + sizeof(IMAGE_EXPORT_DIRECTORY) <= img_sz) {
                const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(img.data() + exp_dd.VirtualAddress);
                const auto* funcs = reinterpret_cast<const std::uint32_t*>(img.data() + exp->AddressOfFunctions);
                const auto* names = reinterpret_cast<const std::uint32_t*>(img.data() + exp->AddressOfNames);
                const auto* ords = reinterpret_cast<const std::uint16_t*>(img.data() + exp->AddressOfNameOrdinals);
                for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
                    const std::uint32_t nrva = names[i];
                    if (nrva >= img_sz) continue;
                    const char* s = reinterpret_cast<const char*>(img.data() + nrva);
                    std::string sym(s, strnlen(s, std::min<std::size_t>(256, img_sz - nrva)));
                    const std::uint16_t ord = ords[i];
                    if (sym.empty() || ord >= exp->NumberOfFunctions) continue;
                    const std::uint32_t fn_rva = funcs[ord];
                    if (fn_rva == 0 || fn_rva >= img_sz) continue;
                    if (fn_rva >= exp_dd.VirtualAddress && fn_rva < exp_dd.VirtualAddress + exp_dd.Size) continue;
                    if (sym == "KiUserExceptionDispatcher") {
                        st.ntdll_kued_va = base + fn_rva;
                    } else if ((sym.rfind("Nt", 0) == 0 || sym.rfind("Zw", 0) == 0) &&
                               fn_rva + 8 <= img_sz &&
                               img[fn_rva] == 0x4C && img[fn_rva + 1] == 0x8B && img[fn_rva + 2] == 0xD1 && img[fn_rva + 3] == 0xB8) {
                        std::uint32_t ssn = 0;
                        std::memcpy(&ssn, img.data() + fn_rva + 4, 4);
                        st.name_to_ssn[sym] = ssn;
                        st.va_to_export.emplace(base + fn_rva, std::make_pair(dll_name, sym));
                        if (sym.rfind("Nt", 0) == 0 || st.ssn_to_name.find(ssn) == st.ssn_to_name.end()) {
                            st.ssn_to_name[ssn] = sym;
                        }
                    } else {
                        const std::uint64_t stub_va = alloc_stub(st, dll_name, sym);
                        const std::size_t sidx = static_cast<std::size_t>((stub_va - kStubBase) / 16ULL);
                        st.va_to_stub[base + fn_rva] = sidx;
                        st.va_to_export.emplace(base + fn_rva, std::make_pair(dll_name, sym));
                    }
                }
            }
            uc_mem_write(uc, base, img.data(), img.size());
            return;
        }
    }

    constexpr std::uint32_t kImgSz = 0x80000;
    uc_mem_map(uc, base, kImgSz, UC_PROT_ALL);
    st.mod_bases[base] = dll_name;

    Sys32Exports exports = read_sys32_exports(dll_name, is_ntdll ? &st : nullptr, st.raw_dir);
    if (is_ntdll) {
        auto has_kued = std::any_of(exports.named.begin(), exports.named.end(),
                                    [](const auto& p) { return p.first == "KiUserExceptionDispatcher"; });
        if (!has_kued) {
            const std::uint16_t kued_ord = static_cast<std::uint16_t>(exports.num_funcs);
            exports.valid_slot.push_back(true);
            exports.slot_name.push_back("KiUserExceptionDispatcher");
            exports.named.emplace_back("KiUserExceptionDispatcher", kued_ord);
            exports.num_funcs++;
            std::sort(exports.named.begin(), exports.named.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        }
    }

    std::vector<std::uint8_t> pe(kImgSz, 0);
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.data());
    dos->e_magic = IMAGE_DOS_SIGNATURE;
    dos->e_lfanew = 0x80;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe.data() + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 2;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.SizeOfImage = kImgSz;
    nt->OptionalHeader.SizeOfHeaders = 0x400;
    {
        auto* sec = IMAGE_FIRST_SECTION(nt);
        std::memcpy(sec[0].Name, ".rdata", 6);
        sec[0].Misc.VirtualSize = 0x3F000;
        sec[0].VirtualAddress = 0x1000;
        sec[0].SizeOfRawData = 0x3F000;
        sec[0].PointerToRawData = 0x1000;
        sec[0].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
        std::memcpy(sec[1].Name, ".text", 5);
        sec[1].Misc.VirtualSize = kImgSz - 0x40000;
        sec[1].VirtualAddress = 0x40000;
        sec[1].SizeOfRawData = kImgSz - 0x40000;
        sec[1].PointerToRawData = 0x40000;
        sec[1].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    }

    const std::uint32_t nf = exports.num_funcs;
    const std::uint32_t nn = static_cast<std::uint32_t>(exports.named.size());
    const std::uint32_t exp_rva = 0x1000;
    const std::uint32_t funcs_off = 0x1040;
    const std::uint32_t names_off = funcs_off + nf * 4;
    const std::uint32_t ords_off = names_off + nn * 4;
    std::uint32_t str_off = ords_off + nn * 2;
    std::uint32_t code_off = 0x40000;

    auto* exp = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(pe.data() + exp_rva);
    exp->Base = exports.base;
    exp->NumberOfFunctions = nf;
    exp->NumberOfNames = nn;
    exp->AddressOfFunctions = funcs_off;
    exp->AddressOfNames = names_off;
    exp->AddressOfNameOrdinals = ords_off;

    std::uint32_t zw_idx = 0;
    for (std::uint32_t j = 0; j < nf && code_off + 16 <= kImgSz - 0x1000; ++j) {
        if (!exports.valid_slot[j]) continue;
        const std::string& sym = exports.slot_name[j];
        if (is_ntdll && sym.rfind("Zw", 0) == 0) {
            st.zw_to_name[zw_idx++] = sym;
        }
        std::uint32_t fn_rva = code_off;
        if (is_ntdll && sym == "KiUserExceptionDispatcher") {
            pe[code_off] = 0xC3;
            st.ntdll_kued_va = base + code_off;
        } else if (is_ntdll && st.name_to_ssn.count(sym)) {
            const std::uint32_t ssn = st.name_to_ssn[sym];
            // mov r10, rcx; mov eax, ssn; syscall; ret
            pe[code_off + 0] = 0x4C;
            pe[code_off + 1] = 0x8B;
            pe[code_off + 2] = 0xD1;
            pe[code_off + 3] = 0xB8;
            std::memcpy(pe.data() + code_off + 4, &ssn, 4);
            pe[code_off + 8] = 0x0F;
            pe[code_off + 9] = 0x05;
            pe[code_off + 10] = 0xC3;
        } else {
            const std::uint64_t stub_va = alloc_stub(st, dll_name, sym);
            const std::size_t sidx = static_cast<std::size_t>((stub_va - kStubBase) / 16ULL);
            st.va_to_stub[base + code_off] = sidx;
            st.va_to_export.emplace(base + code_off, std::make_pair(dll_name, sym));
            // Clean non-hook prologue: mov [rsp+8], rbx; ret (intercepted by hook_stub_cb at code_off)
            pe[code_off + 0] = 0x48;
            pe[code_off + 1] = 0x89;
            pe[code_off + 2] = 0x5C;
            pe[code_off + 3] = 0x24;
            pe[code_off + 4] = 0x08;
            pe[code_off + 5] = 0xC3;
        }
        code_off += 16;
        std::memcpy(pe.data() + funcs_off + j * 4, &fn_rva, 4);
    }

    std::uint32_t written_names = 0;
    for (std::uint32_t i = 0; i < nn && str_off + 256 < 0x40000; ++i) {
        const std::string& sym = exports.named[i].first;
        const std::uint16_t ord = exports.named[i].second;
        std::memcpy(pe.data() + names_off + i * 4, &str_off, 4);
        std::memcpy(pe.data() + ords_off + i * 2, &ord, 2);
        std::memcpy(pe.data() + str_off, sym.data(), sym.size() + 1);
        str_off += static_cast<std::uint32_t>(sym.size() + 1);
        ++written_names;
    }
    exp->NumberOfNames = written_names;

    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress = exp_rva;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size = str_off - exp_rva;
    uc_mem_write(uc, base, pe.data(), pe.size());
    if (base >= 0x7FF904000000ULL) {
        std::wstring wn(dll_name, dll_name + std::strlen(dll_name));
        link_ldr_module(uc, st, base, kImgSz, L"C:\\Windows\\System32\\" + wn, wn);
    }
}

static void build_fake_ntdll(uc_engine* uc, EmuState& st) {
    st.mod_bases[kDllBase] = "RobloxPlayerBeta.dll";
    st.mod_bases[kExeBase] = "RobloxPlayerBeta.exe";
    build_fake_sys_dll(uc, st, kK32Base, "kernel32.dll");
    build_fake_sys_dll(uc, st, kKbaseBase, "kernelbase.dll");
    build_fake_sys_dll(uc, st, kUser32Base, "user32.dll");
    build_fake_sys_dll(uc, st, st.next_sys_base, "gdi32.dll");
    st.next_sys_base += 0x100000ULL;
}

static bool call_emu(uc_engine* uc, EmuState& st, std::uint64_t target, std::uint64_t a1, std::uint64_t a2, std::uint64_t a3, std::size_t max_insns = 0) {
    const std::uint64_t rsp = kStackBase + 0x80000;
    const std::uint64_t ret = kRetStop;
    uc_mem_write(uc, rsp, &ret, 8);
    uc_reg_write(uc, UC_X86_REG_RSP, &rsp);
    uc_reg_write(uc, UC_X86_REG_RCX, &a1);
    uc_reg_write(uc, UC_X86_REG_RDX, &a2);
    uc_reg_write(uc, UC_X86_REG_R8, &a3);
    std::uint64_t cur = target;
    uc_err err = UC_ERR_OK;
    for (int iter = 0; iter < 100000; ++iter) {
        st.resume_rip = 0;
        err = uc_emu_start(uc, cur, kRetStop, 300000000ULL, max_insns);
        if (st.resume_rip != 0) {
            cur = st.resume_rip;
            continue;
        }
        if (err == UC_ERR_OK) {
            std::uint64_t cur_rip = 0;
            uc_reg_read(uc, UC_X86_REG_RIP, &cur_rip);
            if (cur_rip != kRetStop) {
                std::uint8_t op3[3]{};
                if (uc_mem_read(uc, cur_rip, op3, 3) == UC_ERR_OK && op3[0] == 0xF1) {
                    std::uint64_t ef = 0;
                    uc_reg_read(uc, UC_X86_REG_EFLAGS, &ef);
                    ef &= ~0x100ULL;
                    uc_reg_write(uc, UC_X86_REG_EFLAGS, &ef);
                    std::uint64_t seh_resume = 0;
                    if (st.dll_int1_src != 0 && st.dll_int1_dst != 0 && cur_rip == kDllBase + st.dll_int1_src) {
                        std::uint64_t rsp_v = 0, rbp_v = 0;
                        uc_reg_read(uc, UC_X86_REG_RSP, &rsp_v);
                        uc_reg_read(uc, UC_X86_REG_RBP, &rbp_v);
                        rsp_v += 16;
                        std::uint8_t one = 1;
                        uc_mem_write(uc, rbp_v - 1, &one, 1);
                        std::uint64_t ex = 0x80000004ULL;
                        uc_reg_write(uc, UC_X86_REG_RSP, &rsp_v);
                        uc_reg_write(uc, UC_X86_REG_RAX, &ex);
                        cur = kDllBase + st.dll_int1_dst;
                        std::cout << "[INT1-SEH] rip=0x" << std::hex << cur_rip << " -> resume=0x" << cur << std::dec << "\n";
                    } else if (cur_rip >= kDllBase && cur_rip < kDllBase + st.dll_image_size &&
                               dispatch_dll_seh(uc, st, cur_rip, 0x80000004U, seh_resume, true)) {
                        cur = seh_resume;
                        std::cout << "[INT1-SEH] rip=0x" << std::hex << cur_rip << " -> resume=0x" << cur << std::dec << "\n";
                    } else {
                        std::cout << "[INT1] rip=0x" << std::hex << cur_rip << std::dec << "\n";
                        cur = cur_rip + 1;
                    }
                    continue;
                }
                if (op3[0] == 0x0F && op3[1] == 0x01 && op3[2] == 0xC1) {
                    std::uint64_t r11_v = 0, rsp_v = 0, ret_v = 0;
                    uc_reg_read(uc, UC_X86_REG_R11, &r11_v);
                    uc_reg_read(uc, UC_X86_REG_RSP, &rsp_v);
                    uc_mem_read(uc, rsp_v + 0x38, &ret_v, 8);
                    std::cout << "[VMCALL] rip=0x" << std::hex << cur_rip << " r11=0x" << r11_v
                              << " caller_ret=dll+0x" << (ret_v - kDllBase) << std::dec << "\n";
                    cur = cur_rip + 3;
                    continue;
                }
                if (op3[0] == 0x0F && op3[1] == 0x01 && op3[2] == 0xEE) {
                    std::uint64_t zero = 0;
                    uc_reg_write(uc, UC_X86_REG_RAX, &zero);
                    uc_reg_write(uc, UC_X86_REG_RDX, &zero);
                    std::cout << "[RDPKRU] rip=0x" << std::hex << cur_rip << std::dec << "\n";
                    cur = cur_rip + 3;
                    continue;
                }
                if (op3[0] == 0x0F && op3[1] == 0x01 && op3[2] == 0xEF) {
                    std::cout << "[WRPKRU] rip=0x" << std::hex << cur_rip << std::dec << "\n";
                    cur = cur_rip + 3;
                    continue;
                }
            }
        }
        break;
    }
    std::uint64_t rip = 0, rax = 0;
    uc_reg_read(uc, UC_X86_REG_RIP, &rip);
    uc_reg_read(uc, UC_X86_REG_RAX, &rax);
    if (!st.quiet) {
        std::cout << "[CALL] target=0x" << std::hex << target << " err=" << std::dec << err
                  << " (" << uc_strerror(err) << ") end_rip=0x" << std::hex << rip << " rax=0x" << rax << std::dec << "\n";
    }
    return err == UC_ERR_OK && rip == kRetStop;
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

static std::uint32_t rebuild_idata_from_map(
    std::vector<std::uint8_t>& img,
    const std::unordered_map<std::uint64_t, std::pair<std::string, std::string>>& export_map,
    std::uint32_t text_end,
    std::uint32_t& out_dll_blocks) {
    out_dll_blocks = 0;
    if (export_map.empty() || img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;

    std::uint32_t iat_start = 0, iat_end = 0;
    const std::uint32_t scan_lo = (text_end + 7U) & ~7U;
    const std::uint32_t scan_hi = std::min<std::uint32_t>(static_cast<std::uint32_t>(img.size()), scan_lo + 0x20000U);
    for (std::uint32_t rva = scan_lo; rva + 8 <= scan_hi; rva += 8) {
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
    const std::size_t hdr_needed = static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) +
                                   static_cast<std::size_t>(nt->FileHeader.NumberOfSections + 1) * sizeof(IMAGE_SECTION_HEADER);
    if (hdr_needed > nt->OptionalHeader.SizeOfHeaders) return 0;

    const std::uint32_t idata_va = static_cast<std::uint32_t>((img.size() + 0xFFFULL) & ~0xFFFULL);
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
    auto* sec = IMAGE_FIRST_SECTION(nt);
    const WORD idata_idx = nt->FileHeader.NumberOfSections;
    std::memset(&sec[idata_idx], 0, sizeof(IMAGE_SECTION_HEADER));
    std::memcpy(sec[idata_idx].Name, ".idata", 6);
    sec[idata_idx].Misc.VirtualSize = raw_sz;
    sec[idata_idx].VirtualAddress = idata_va;
    sec[idata_idx].SizeOfRawData = raw_sz;
    sec[idata_idx].PointerToRawData = idata_va;
    sec[idata_idx].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    nt->FileHeader.NumberOfSections = idata_idx + 1;
    nt->OptionalHeader.SizeOfImage = idata_va + aligned_sz;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress = idata_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size =
        static_cast<DWORD>((blocks.size() + 1) * sizeof(IMAGE_IMPORT_DESCRIPTOR));

    out_dll_blocks = static_cast<std::uint32_t>(blocks.size());
    return total;
}

struct DirtyTracker {
    std::uint64_t exe_lo, exe_hi;
    std::unordered_map<std::uint64_t, std::vector<std::uint8_t>> orig_pages;
};

struct OfflineWorker {
    EmuState st{};
    uc_engine* uc = nullptr;
    uc_context* snap_ctx = nullptr;
    std::uint64_t snap_heap = 0;
    std::uint64_t snap_virt = 0;
    std::vector<std::uint8_t> snap_stack;
    DirtyTracker dt{0, 0, {}};
    uc_hook h_dirty = 0;
    uc_hook h_dirty_teb = 0;
    uc_hook h_stop_exe = 0;
    uc_hook h1 = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0, h6 = 0, h7 = 0, h8 = 0, h9 = 0, h10 = 0, h11 = 0, h12 = 0;
};

struct ClonedRegion {
    std::uint64_t begin = 0;
    std::uint64_t size = 0;
    std::uint32_t perms = 0;
    std::vector<std::uint8_t> data;
};

struct MainSnapshot {
    std::vector<ClonedRegion> regions;
    std::uint64_t regs[18]{}; // RAX..R15, RIP, EFLAGS
    std::uint16_t segs[4]{};  // CS, SS, DS, ES
    uc_x86_mmr gdtr{};
    std::uint64_t gs_base = 0;
};

static bool capture_main_snapshot(uc_engine* uc, MainSnapshot& out) {
    uc_mem_region* regs_arr = nullptr;
    std::uint32_t count = 0;
    if (uc_mem_regions(uc, &regs_arr, &count) != UC_ERR_OK) return false;
    out.regions.reserve(count);
    for (std::uint32_t i = 0; i < count; ++i) {
        ClonedRegion cr;
        cr.begin = regs_arr[i].begin;
        cr.size = regs_arr[i].end - regs_arr[i].begin + 1ULL;
        cr.perms = regs_arr[i].perms;
        cr.data.resize(static_cast<std::size_t>(cr.size));
        if (uc_mem_read(uc, cr.begin, cr.data.data(), cr.data.size()) == UC_ERR_OK) {
            out.regions.push_back(std::move(cr));
        }
    }
    uc_free(regs_arr);
    const int r_ids[18] = {
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_EFLAGS
    };
    for (int i = 0; i < 18; ++i) uc_reg_read(uc, r_ids[i], &out.regs[i]);
    const int s_ids[4] = {UC_X86_REG_CS, UC_X86_REG_SS, UC_X86_REG_DS, UC_X86_REG_ES};
    for (int i = 0; i < 4; ++i) uc_reg_read(uc, s_ids[i], &out.segs[i]);
    uc_reg_read(uc, UC_X86_REG_GDTR, &out.gdtr);
    uc_reg_read(uc, UC_X86_REG_GS_BASE, &out.gs_base);
    return true;
}

static bool clone_offline_worker(const EmuState& main_st,
                                 const MainSnapshot& snap,
                                 std::uint64_t snap_heap,
                                 std::uint64_t snap_virt,
                                 std::uint64_t exe_size,
                                 OfflineWorker& w) {
    w.st = main_st;
    w.st.quiet = true;
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &w.uc) != UC_ERR_OK) return false;
    uc_engine* uc = w.uc;
    w.st.uc = uc;
    for (const auto& cr : snap.regions) {
        if (uc_mem_map(uc, cr.begin, static_cast<std::size_t>(cr.size), cr.perms) != UC_ERR_OK) return false;
        uc_mem_write(uc, cr.begin, cr.data.data(), cr.data.size());
    }
    const int r_ids[18] = {
        UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
        UC_X86_REG_RSP, UC_X86_REG_RBP, UC_X86_REG_RSI, UC_X86_REG_RDI,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_EFLAGS
    };
    for (int i = 0; i < 18; ++i) uc_reg_write(uc, r_ids[i], &snap.regs[i]);
    const int s_ids[4] = {UC_X86_REG_CS, UC_X86_REG_SS, UC_X86_REG_DS, UC_X86_REG_ES};
    for (int i = 0; i < 4; ++i) uc_reg_write(uc, s_ids[i], &snap.segs[i]);
    uc_reg_write(uc, UC_X86_REG_GDTR, &snap.gdtr);
    uc_reg_write(uc, UC_X86_REG_GS_BASE, &snap.gs_base);

    auto b85_chk = +[](uc_engine* u, std::uint64_t addr, std::uint32_t, void* ud) {
        const auto* stp = reinterpret_cast<const EmuState*>(ud);
        if (stp->dll_b85_r11_rva != 0 && addr == kDllBase + stp->dll_b85_r11_rva) {
            std::uint64_t r11 = 0;
            uc_reg_read(u, UC_X86_REG_R11, &r11);
            if ((r11 & 0xFFULL) != 0) {
                std::uint64_t zero = 0;
                uc_reg_write(u, UC_X86_REG_R11, &zero);
            }
        } else if (stp->dll_b85_r10_rva != 0 && addr == kDllBase + stp->dll_b85_r10_rva) {
            std::uint64_t r10 = 0;
            uc_reg_read(u, UC_X86_REG_R10, &r10);
            if ((r10 & 0xFFULL) != 0) {
                std::uint64_t zero = 0;
                uc_reg_write(u, UC_X86_REG_R10, &zero);
            }
        }
    };
    if (w.st.dll_b85_r10_rva != 0) {
        uc_hook_add(uc, &w.h11, UC_HOOK_CODE, reinterpret_cast<void*>(b85_chk), &w.st,
                    kDllBase + w.st.dll_b85_r10_rva, kDllBase + w.st.dll_b85_r10_rva);
    }
    if (w.st.dll_b85_r11_rva != 0) {
        uc_hook_add(uc, &w.h12, UC_HOOK_CODE, reinterpret_cast<void*>(b85_chk), &w.st,
                    kDllBase + w.st.dll_b85_r11_rva, kDllBase + w.st.dll_b85_r11_rva);
    }
    uc_hook_add(uc, &w.h1, UC_HOOK_CODE, reinterpret_cast<void*>(hook_stub_cb), &w.st, kStubBase, kStubBase + 0x1FFFFF);
    uc_hook_add(uc, &w.h10, UC_HOOK_CODE, reinterpret_cast<void*>(hook_stub_cb), &w.st, kNtdllBase, 0x7FF910000000ULL);
    uc_hook_add(uc, &w.h6, UC_HOOK_INTR, reinterpret_cast<void*>(hook_intr_cb), &w.st, 1, 0);
    uc_hook_add(uc, &w.h2, UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
                reinterpret_cast<void*>(hook_unmapped_cb), &w.st, 1, 0);
    uc_hook_add(uc, &w.h4, UC_HOOK_INSN, reinterpret_cast<void*>(hook_syscall_cb), &w.st, 1, 0, UC_X86_INS_SYSCALL);
    uc_hook_add(uc, &w.h_stop_exe, UC_HOOK_CODE,
                reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) { uc_emu_stop(u); }),
                nullptr, kExeBase, kExeBase + exe_size - 1);

    uc_context_alloc(uc, &w.snap_ctx);
    uc_context_save(uc, w.snap_ctx);
    w.snap_heap = snap_heap;
    w.snap_virt = snap_virt;
    w.snap_stack.resize(0x18000, 0);
    uc_mem_read(uc, kStackBase + 0x7C000ULL, w.snap_stack.data(), w.snap_stack.size());
    w.dt = DirtyTracker{kExeBase, kExeBase + exe_size, {}};
    auto dirty_cb = +[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t, void* ud) {
        auto* d = reinterpret_cast<DirtyTracker*>(ud);
        const std::uint64_t pg0 = addr & ~0xFFFULL;
        const std::uint64_t pg1 = (addr + static_cast<std::uint64_t>(std::max(1, size)) - 1ULL) & ~0xFFFULL;
        for (std::uint64_t pg = pg0; pg <= pg1; pg += 0x1000ULL) {
            if (pg >= d->exe_lo && pg < d->exe_hi) continue;
            if (d->orig_pages.find(pg) == d->orig_pages.end()) {
                std::vector<std::uint8_t> buf(0x1000);
                if (uc_mem_read(u, pg, buf.data(), 0x1000) == UC_ERR_OK) {
                    d->orig_pages.emplace(pg, std::move(buf));
                }
            }
        }
    };
    uc_hook_add(uc, &w.h_dirty, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(dirty_cb),
                &w.dt, kDllBase, kDllBase + main_st.dll_image_size - 1);
    uc_hook_add(uc, &w.h_dirty_teb, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(dirty_cb),
                &w.dt, kTebBase, kTebBase + 0x2FFFULL);
    return true;
}

static void destroy_offline_worker(OfflineWorker& w) {
    if (w.h_dirty_teb) uc_hook_del(w.uc, w.h_dirty_teb);
    if (w.h_dirty) uc_hook_del(w.uc, w.h_dirty);
    if (w.h_stop_exe) uc_hook_del(w.uc, w.h_stop_exe);
    if (w.snap_ctx) uc_context_free(w.snap_ctx);
    if (w.uc) uc_close(w.uc);
    w.uc = nullptr;
}

static std::uint32_t recover_int3_branches(const EmuState& main_st,
                                           const MainSnapshot& main_snap,
                                           std::uint64_t snap_heap,
                                           std::uint64_t snap_virt,
                                           std::uint64_t exe_size,
                                           std::vector<std::uint8_t>& decrypted_text,
                                           std::uint32_t text_rva,
                                           std::uint32_t text_end,
                                           std::uint32_t kued_rva) {
    std::unordered_map<std::uint64_t, std::uint32_t> api_to_iat_slot;
    for (const auto& cr : main_snap.regions) {
        if (kExeBase + text_end >= cr.begin && kExeBase + text_end < cr.begin + cr.size) {
            const std::size_t off0 = static_cast<std::size_t>(kExeBase + text_end - cr.begin);
            const std::size_t off1 = std::min<std::size_t>(cr.data.size(), off0 + 0x20000U);
            for (std::size_t o = off0; o + 8 <= off1; o += 8) {
                std::uint64_t v = 0;
                std::memcpy(&v, cr.data.data() + o, 8);
                if (main_st.va_to_export.find(v) != main_st.va_to_export.end()) {
                    const std::uint32_t slot_rva = static_cast<std::uint32_t>((cr.begin + o) - kExeBase);
                    api_to_iat_slot.emplace(v, slot_rva);
                }
            }
            break;
        }
    }

    struct CcRun { std::uint32_t rva; std::uint8_t eff_len; };
    auto collect_runs = [&]() {
        std::vector<CcRun> out;
        for (std::uint32_t p = text_rva; p < text_end;) {
            if (decrypted_text[p - text_rva] == 0xCC) {
                std::uint32_t q = p;
                while (q < text_end && decrypted_text[q - text_rva] == 0xCC) ++q;
                const std::uint32_t len = q - p;
                if (len == 2) out.push_back({p, 2});
                else if (len == 3) {
                    out.push_back({p, 2});
                    out.push_back({p + 1U, 2});
                }
                else if (len == 6) out.push_back({p, 6});
                else if (len >= 5) {
                    if (len <= 64 || (p & 15U) == 0) {
                        out.push_back({p, 5});
                        if (len >= 7 && len <= 8) out.push_back({p, 6});
                    }
                    if (len >= 7 && len <= 10) {
                        out.push_back({p + 1U, 6});
                        out.push_back({p + 1U, 5});
                    }
                    const std::uint32_t aligned4 = (p + 3U) & ~3U;
                    const std::uint32_t aligned = (p + 15U) & ~15U;
                    if (len <= 64 && aligned4 > p && aligned4 < aligned) {
                        if (aligned4 + 2U <= q) out.push_back({aligned4, 2});
                        if (aligned4 + 5U <= q) out.push_back({aligned4, 5});
                    }
                    if (aligned > p && aligned + 5U <= q) out.push_back({aligned, 5});
                    if (len <= 32 && aligned + 4U + 5U <= q) out.push_back({aligned + 4U, 5});
                    if (len <= 64 && aligned + 16U + 5U <= q) out.push_back({aligned + 16U, 5});
                }
                p = q;
            } else {
                ++p;
            }
        }
        return out;
    };
    std::vector<CcRun> runs = collect_runs();
    if (runs.empty()) return 0;

    unsigned int n_threads = std::thread::hardware_concurrency();
    if (n_threads == 0) n_threads = 8;
    if (n_threads > 16) n_threads = 16;
    std::cout << "[*] Recovering " << runs.size() << " INT3 branch candidates using " << n_threads << " workers...\n";
    const auto t0 = std::chrono::steady_clock::now();

    std::atomic<std::size_t> next_idx{0};
    std::atomic<std::uint32_t> patched{0};
    std::atomic<std::size_t> done_cnt{0};
    std::mutex log_mtx;
    std::vector<std::uint8_t> run_patched(runs.size(), 0);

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

    auto run_pass = [&](const std::vector<std::size_t>& work_list, bool log_progress) {
        std::atomic<std::size_t> list_pos{0};
        std::atomic<std::size_t> pass_done{0};
        std::atomic<std::uint32_t> pass_patched{0};
        auto worker_fn = [&]() {
        OfflineWorker w;
        if (!clone_offline_worker(main_st, main_snap, snap_heap, snap_virt, exe_size, w)) {
            destroy_offline_worker(w);
            return;
        }
        w.dt.exe_lo = 0;
        w.dt.exe_hi = 0;
        uc_hook h_dirty_exe = 0, h_dirty_peb = 0;
        auto dirty_cb2 = +[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t, void* ud) {
            auto* d = reinterpret_cast<DirtyTracker*>(ud);
            const std::uint64_t pg0 = addr & ~0xFFFULL;
            const std::uint64_t pg1 = (addr + static_cast<std::uint64_t>(std::max(1, size)) - 1ULL) & ~0xFFFULL;
            for (std::uint64_t pg = pg0; pg <= pg1; pg += 0x1000ULL) {
                if (d->orig_pages.find(pg) == d->orig_pages.end()) {
                    std::vector<std::uint8_t> buf(0x1000);
                    if (uc_mem_read(u, pg, buf.data(), 0x1000) == UC_ERR_OK) {
                        d->orig_pages.emplace(pg, std::move(buf));
                    }
                }
            }
        };
        uc_hook_add(w.uc, &h_dirty_exe, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(dirty_cb2),
                    &w.dt, kExeBase, kExeBase + exe_size - 1);
        uc_hook_add(w.uc, &h_dirty_peb, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(dirty_cb2),
                    &w.dt, kPebBase, kPebBase + 0xFFFFULL);
        const std::uint64_t ravasp = kStackBase + 0x80000ULL;
        std::vector<std::uint8_t> a2(0x4D0, 0);
        *reinterpret_cast<std::uint32_t*>(a2.data() + 0x30) = 0x10001F;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x38) = 0x33;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x42) = 0x2B;
        *reinterpret_cast<std::uint64_t*>(a2.data() + 0x98) = kStackBase + 0x90000ULL;
        std::vector<std::uint8_t> a1(0x98, 0);
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0x80000003U;
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x18) = 1;

        auto probe = [&](std::uint32_t rva, std::uint32_t ef) -> std::pair<std::uint64_t, std::uint64_t> {
            if (!w.dt.orig_pages.empty()) {
                for (const auto& kv : w.dt.orig_pages) {
                    uc_mem_write(w.uc, kv.first, kv.second.data(), 0x1000);
                }
                w.dt.orig_pages.clear();
            }
            if (!w.snap_stack.empty()) {
                uc_mem_write(w.uc, kStackBase + 0x7C000ULL, w.snap_stack.data(), w.snap_stack.size());
            }
            uc_context_restore(w.uc, w.snap_ctx);
            const std::uint64_t teb_b = kTebBase;
            uc_reg_write(w.uc, UC_X86_REG_GS_BASE, &teb_b);
            w.st.heap_ptr = w.snap_heap;
            w.st.virt_ptr = w.snap_virt;
            w.st.last_error = main_st.last_error;
            w.st.next_fls = main_st.next_fls;
            w.st.fls_slots = main_st.fls_slots;
            w.st.alloc_sizes = main_st.alloc_sizes;
            const std::uint64_t fva = kExeBase + rva;
            *reinterpret_cast<std::uint32_t*>(a2.data() + 0x44) = ef;
            *reinterpret_cast<std::uint64_t*>(a2.data() + 0xF8) = fva;
            uc_mem_write(w.uc, ravasp, a2.data(), a2.size());
            uc_mem_write(w.uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x10) = fva;
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x28) = fva;
            uc_mem_write(w.uc, ravasp + 0x4F0, a1.data(), a1.size());
            const std::uint64_t frame[5] = {fva, 0x33, ef, kStackBase + 0x90000ULL, 0x2B};
            uc_mem_write(w.uc, ravasp + 0x4F0 + 0xA0, frame, sizeof(frame));
            uc_mem_write(w.uc, ravasp - 8, &kRetStop, 8);
            const std::uint64_t rsp_k = ravasp - 8, rcx_k = ravasp + 0x4F0, rdx_k = ravasp;
            uc_reg_write(w.uc, UC_X86_REG_RSP, &rsp_k);
            uc_reg_write(w.uc, UC_X86_REG_RCX, &rcx_k);
            uc_reg_write(w.uc, UC_X86_REG_RDX, &rdx_k);
            w.st.lazy_iat_mode = true;
            w.st.last_ntcontinue_rip = 0;
            std::uint64_t cur = kDllBase + kued_rva;
            for (int step = 0; step < 16; ++step) {
                w.st.resume_rip = 0;
                uc_emu_start(w.uc, cur, kRetStop, 0, 100000);
                if (w.st.resume_rip != 0) { cur = w.st.resume_rip; continue; }
                break;
            }
            w.st.lazy_iat_mode = false;
            std::uint64_t new_rip = 0, new_rsp = 0, reg_rip = 0;
            uc_mem_read(w.uc, ravasp + 0xF8, &new_rip, 8);
            uc_mem_read(w.uc, ravasp + 0x98, &new_rsp, 8);
            uc_reg_read(w.uc, UC_X86_REG_RIP, &reg_rip);
            if (new_rip == fva) {
                if (w.st.last_ntcontinue_rip != 0 && w.st.last_ntcontinue_rip != fva) {
                    new_rip = w.st.last_ntcontinue_rip;
                } else if (reg_rip >= kExeBase + text_rva && reg_rip < kExeBase + text_end && reg_rip != fva) {
                    new_rip = reg_rip;
                }
            }
            return {new_rip, new_rsp};
        };

        std::uint32_t local_patched = 0;
        while (true) {
            const std::size_t s = list_pos.fetch_add(64);
            if (s >= work_list.size()) break;
            const std::size_t e = std::min(s + 64, work_list.size());
            for (std::size_t k = s; k < e; ++k) {
                const std::size_t idx = work_list[k];
                const CcRun run = runs[idx];
                if (decrypted_text[run.rva - text_rva] != 0xCC) {
                    run_patched[idx] = 1;
                    continue;
                }
                const std::uint64_t fva = kExeBase + run.rva;
                const std::uint64_t fallthrough = fva + run.eff_len;
                auto [r0, sp0] = probe(run.rva, vecs[0]);
                if (run.eff_len == 6) {
                    auto iat_it = api_to_iat_slot.find(r0);
                    if (iat_it != api_to_iat_slot.end()) {
                        const std::int64_t rel = static_cast<std::int64_t>(iat_it->second) - static_cast<std::int64_t>(run.rva + 6U);
                        if (rel >= INT32_MIN && rel <= INT32_MAX) {
                            const std::int32_t disp = static_cast<std::int32_t>(rel);
                            decrypted_text[run.rva - text_rva] = 0xFF;
                            decrypted_text[run.rva - text_rva + 1] = (sp0 == kStackBase + 0x90000ULL - 8ULL) ? 0x15 : 0x25;
                            std::memcpy(decrypted_text.data() + (run.rva - text_rva) + 2, &disp, 4);
                            run_patched[idx] = 1;
                            ++local_patched;
                            continue;
                        }
                    }
                }
                if (r0 < kExeBase + text_rva || r0 >= kExeBase + text_end || r0 == fva) continue;

                if (run.eff_len == 5) {
                    if (r0 == fallthrough) continue;
                    const std::int64_t rel = static_cast<std::int64_t>(r0) - static_cast<std::int64_t>(fallthrough);
                    if (rel >= INT32_MIN && rel <= INT32_MAX) {
                        const std::uint8_t op = (sp0 == kStackBase + 0x90000ULL - 8ULL) ? 0xE8 : 0xE9;
                        const std::int32_t rel32 = static_cast<std::int32_t>(rel);
                        decrypted_text[run.rva - text_rva] = op;
                        std::memcpy(decrypted_text.data() + (run.rva - text_rva) + 1, &rel32, 4);
                        run_patched[idx] = 1;
                        ++local_patched;
                    }
                    continue;
                }

                // len == 2 or 6
                std::uint64_t target = (r0 != fallthrough) ? r0 : 0;
                bool all_fallthrough = (r0 == fallthrough);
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

                for (int vi = 1; vi < 6 && (__popcnt(cand_mask) > 1 || all_fallthrough); ++vi) {
                    if (!all_fallthrough) {
                        bool has0 = false, has1 = false;
                        for (int cc = 0; cc < 16; ++cc) {
                            if (cand_mask & (1U << cc)) {
                                if (eval_cc(cc, vecs[vi])) has1 = true; else has0 = true;
                            }
                        }
                        if (cand_mask & (1U << 16)) has1 = true;
                        if (!has0 || !has1) continue;
                    }
                    auto [rv, spv] = probe(run.rva, vecs[vi]);
                    (void)spv;
                    if (rv < kExeBase + text_rva || rv >= kExeBase + text_end || rv == fva) {
                        cand_mask = 0;
                        all_fallthrough = false;
                        break;
                    }
                    const int taken = (rv != fallthrough) ? 1 : 0;
                    if (taken) {
                        all_fallthrough = false;
                        if (target == 0) target = rv;
                    }
                    filter_mask(vi, taken);
                }

                if (all_fallthrough) {
                    if (run.eff_len == 2) {
                        decrypted_text[run.rva - text_rva] = 0x66;
                        decrypted_text[run.rva - text_rva + 1] = 0x90;
                        run_patched[idx] = 1;
                        ++local_patched;
                    } else if (run.eff_len == 6) {
                        static constexpr std::uint8_t kNop6[6] = {0x66, 0x0F, 0x1F, 0x44, 0x00, 0x00};
                        std::memcpy(decrypted_text.data() + (run.rva - text_rva), kNop6, 6);
                        run_patched[idx] = 1;
                        ++local_patched;
                    }
                } else if (__popcnt(cand_mask) == 1 && target != 0) {
                    const std::int64_t rel = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(fallthrough);
                    int winner = 0;
                    for (int b = 0; b <= 16; ++b) { if (cand_mask & (1U << b)) { winner = b; break; } }
                    if (run.eff_len == 2 && rel >= -128 && rel <= 127) {
                        decrypted_text[run.rva - text_rva] = (winner == 16) ? 0xEB : static_cast<std::uint8_t>(0x70 + winner);
                        decrypted_text[run.rva - text_rva + 1] = static_cast<std::uint8_t>(static_cast<std::int8_t>(rel));
                        run_patched[idx] = 1;
                        ++local_patched;
                    } else if (run.eff_len == 6 && winner < 16 && rel >= INT32_MIN && rel <= INT32_MAX) {
                        const std::int32_t rel32 = static_cast<std::int32_t>(rel);
                        decrypted_text[run.rva - text_rva] = 0x0F;
                        decrypted_text[run.rva - text_rva + 1] = static_cast<std::uint8_t>(0x80 + winner);
                        std::memcpy(decrypted_text.data() + (run.rva - text_rva) + 2, &rel32, 4);
                        run_patched[idx] = 1;
                        ++local_patched;
                    } else if (run.eff_len == 6 && winner == 16) {
                        const std::int64_t rel5 = static_cast<std::int64_t>(target) - static_cast<std::int64_t>(fva + 5ULL);
                        if (rel5 >= INT32_MIN && rel5 <= INT32_MAX) {
                            const std::int32_t rel32 = static_cast<std::int32_t>(rel5);
                            decrypted_text[run.rva - text_rva] = (sp0 == kStackBase + 0x90000ULL - 8ULL) ? 0xE8 : 0xE9;
                            std::memcpy(decrypted_text.data() + (run.rva - text_rva) + 1, &rel32, 4);
                            run_patched[idx] = 1;
                            ++local_patched;
                        }
                    }
                }
            }
            const std::size_t d = pass_done.fetch_add(e - s) + (e - s);
            if (log_progress && ((d / 8192) != ((d - (e - s)) / 8192) || d >= work_list.size())) {
                std::lock_guard<std::mutex> lk(log_mtx);
                const double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                std::cout << "  [INT3] " << d << "/" << work_list.size() << " (" << std::fixed << std::setprecision(1) << sec << "s)\n";
            }
        }
        pass_patched.fetch_add(local_patched);
        if (h_dirty_peb) uc_hook_del(w.uc, h_dirty_peb);
        if (h_dirty_exe) uc_hook_del(w.uc, h_dirty_exe);
        destroy_offline_worker(w);
    };
        std::vector<std::thread> threads;
        threads.reserve(n_threads);
        for (unsigned int i = 0; i < n_threads; ++i) threads.emplace_back(worker_fn);
        for (auto& t : threads) t.join();
        return pass_patched.load();
    };

    for (int pass = 1; pass <= 16; ++pass) {
        if (pass > 1) {
            runs = collect_runs();
        }
        std::vector<std::size_t> todo;
        todo.reserve(runs.size());
        for (std::size_t i = 0; i < runs.size(); ++i) {
            if (decrypted_text[runs[i].rva - text_rva] == 0xCC) {
                todo.push_back(i);
            }
        }
        if (todo.empty()) break;
        const std::uint32_t got = run_pass(todo, pass == 1);
        if (pass > 1 && got > 0) {
            std::cout << "  [INT3] Pass " << pass << " recovered +" << got << " missed/revealed traps.\n";
        }
        patched.fetch_add(got);
        if (got == 0) break;
    }
    (void)next_idx;
    (void)done_cnt;
    return patched.load();
}

} // namespace

int main(int argc, char* argv[]) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::cout << std::unitbuf;
    bool no_int3 = false;
    fs::path raw_dir = fs::path(argv[0]).parent_path() / "raw_cdn";
    for (int i = 1; i < argc; ++i) {
        if (std::string(argv[i]) == "--no-int3") no_int3 = true;
        else raw_dir = fs::path(argv[i]);
    }
    auto raw_exe = read_file(raw_dir / "RobloxPlayerBeta.exe");
    auto raw_dll = read_file(raw_dir / "RobloxPlayerBeta.dll");
    if (raw_exe.empty() || raw_dll.empty()) {
        std::cerr << "[!] Missing raw RobloxPlayerBeta.exe / RobloxPlayerBeta.dll in " << raw_dir.string() << "\n";
        return 1;
    }

    RawPe exe_pe, dll_pe;
    if (!load_raw_pe(raw_exe, kExeBase, exe_pe) || !load_raw_pe(raw_dll, kDllBase, dll_pe)) {
        std::cerr << "[!] Failed to parse/relocate raw PEs.\n";
        return 1;
    }

    EmuState st{};
    st.raw_dir = raw_dir.string();
    st.exe_file_size = raw_exe.size();
    st.dll_file_size = raw_dll.size();
    st.exe_image_size = exe_pe.size_of_image;
    st.dll_image_size = dll_pe.size_of_image;
    st.exe_bytes = &raw_exe;
    st.dll_bytes = &raw_dll;
    st.dll_mapped = &dll_pe.image;
    st.dll_int3_seh_dst = find_aob_rva(dll_pe.image, {0xC7, 0x45, 0x04, -1, -1, -1, -1, 0x44, 0x8B, 0x5D, 0x04, 0xC6, 0x45, 0x03, 0x00, 0xEB});
    st.dll_ss_int3_dst = find_aob_rva(dll_pe.image, {0xC7, 0x45, 0x04, -1, -1, -1, -1, 0x44, 0x8B, 0x55, 0x04, 0x45, 0x85, 0xD2, 0x78, 0x03});
    {
        const std::uint32_t hit = find_aob_rva(dll_pe.image, {0x8B, 0x54, 0x24, 0x04, 0xF6, 0xC2, 0x01, 0x0F, 0x85, -1, -1, -1, -1, 0xF1});
        if (hit != 0) st.dll_int1_src = hit + 13;
    }
    st.dll_int1_dst = find_aob_rva(dll_pe.image, {0xC7, 0x45, 0xF8, -1, -1, -1, -1, 0x44, 0x8B, 0x55, 0xF8, 0xE9});
    st.dll_b85_r10_rva = find_aob_rva(dll_pe.image, {0x45, 0x84, 0xD2, 0x74, -1, 0x9C, 0x48, 0x81, 0x24, 0x24, 0xFF, 0xFE, 0xFF, 0xFF, 0x9D});
    st.dll_b85_r11_rva = find_aob_rva(dll_pe.image, {0x45, 0x84, 0xDB, 0x66, 0x0F, 0x6F, 0x85});
    if (st.dll_b85_r11_rva == 0) {
        st.dll_b85_r11_rva = find_aob_rva(dll_pe.image, {
            0x45, 0x84, 0xDB, 0x74, -1, 0xC7, 0x85, -1, -1, -1, -1, -1, -1, -1, -1,
            0x8B, 0x8D, -1, -1, -1, -1, 0x66, 0x41, 0xB8});
    }
    std::cout << "[*] Hyperion AOBs: int3_dst=0x" << std::hex << st.dll_int3_seh_dst
              << " ss_dst=0x" << st.dll_ss_int3_dst
              << " int1=0x" << st.dll_int1_src << "->0x" << st.dll_int1_dst
              << " b85=(0x" << st.dll_b85_r10_rva << ",0x" << st.dll_b85_r11_rva << ")" << std::dec << "\n";
    if (uc_open(UC_ARCH_X86, UC_MODE_64, &st.uc) != UC_ERR_OK) return 1;
    uc_engine* uc = st.uc;

    uc_mem_map(uc, kExeBase, exe_pe.size_of_image, UC_PROT_ALL);
    uc_mem_write(uc, kExeBase, exe_pe.image.data(), exe_pe.size_of_image);
    uc_mem_map(uc, kDllBase, dll_pe.size_of_image, UC_PROT_ALL);
    uc_mem_write(uc, kDllBase, dll_pe.image.data(), dll_pe.size_of_image);
    uc_mem_map(uc, kStubBase, 0x200000, UC_PROT_ALL);
    uc_mem_map(uc, kStackBase, 0x100000, UC_PROT_ALL);
    uc_mem_map(uc, kHeapBase, 0x10000000, UC_PROT_ALL);
    uc_mem_map(uc, kTebBase, 0x30000, UC_PROT_ALL);
    uc_mem_map(uc, kKuserShared, 0x1000, UC_PROT_ALL);

    std::uint64_t val = kStackBase + 0x100000;
    uc_mem_write(uc, kTebBase + 0x08, &val, 8);
    val = kStackBase;
    uc_mem_write(uc, kTebBase + 0x10, &val, 8);
    val = kTebBase;
    uc_mem_write(uc, kTebBase + 0x30, &val, 8);
    val = 0x1234;
    uc_mem_write(uc, kTebBase + 0x40, &val, 8);
    val = 0x5678;
    uc_mem_write(uc, kTebBase + 0x48, &val, 8);
    // TEB+0x58 ThreadLocalStoragePointer -> array of per-module TLS blocks
    std::uint64_t tls_arr = kTebBase + 0x1000;
    std::uint64_t tls_blk = kTebBase + 0x2000;
    uc_mem_write(uc, kTebBase + 0x58, &tls_arr, 8);
    uc_mem_write(uc, tls_arr, &tls_blk, 8);
    uc_mem_write(uc, tls_arr + 8, &tls_blk, 8);
    val = kPebBase;
    uc_mem_write(uc, kTebBase + 0x60, &val, 8);
    val = kExeBase;
    uc_mem_write(uc, kPebBase + 0x10, &val, 8);
    val = kLdrBase;
    uc_mem_write(uc, kPebBase + 0x18, &val, 8);
    val = kHeapBase;
    uc_mem_write(uc, kPebBase + 0x30, &val, 8);
    {
        std::uint32_t heap_flags = 2; // HEAP_GROWABLE
        uc_mem_write(uc, kHeapBase + 0x70, &heap_flags, 4);
    }
    {
        const std::uint64_t pp = emu_alloc(st, 0x1000, true);
        std::uint32_t max_len = 0x1000, cur_len = 0x400, flags = 1;
        uc_mem_write(uc, pp + 0x00, &max_len, 4);
        uc_mem_write(uc, pp + 0x04, &cur_len, 4);
        uc_mem_write(uc, pp + 0x08, &flags, 4);
        const wchar_t img[] = L"C:\\Roblox\\RobloxPlayerBeta.exe";
        const std::uint64_t img_buf = pp + 0x500;
        uc_mem_write(uc, img_buf, img, sizeof(img));
        std::uint16_t ilen = sizeof(img) - 2, imax = sizeof(img);
        uc_mem_write(uc, pp + 0x60, &ilen, 2); uc_mem_write(uc, pp + 0x62, &imax, 2); uc_mem_write(uc, pp + 0x68, &img_buf, 8);
        uc_mem_write(uc, pp + 0x70, &ilen, 2); uc_mem_write(uc, pp + 0x72, &imax, 2); uc_mem_write(uc, pp + 0x78, &img_buf, 8);
        const std::uint64_t env_buf = pp + 0x700;
        uc_mem_write(uc, pp + 0x80, &env_buf, 8);
        uc_mem_write(uc, kPebBase + 0x20, &pp, 8);
    }
    uc_mem_map(uc, kRetStop - 0x10000ULL, 0x20000, UC_PROT_ALL);
    {
        const std::uint8_t ret_op = 0xC3;
        uc_mem_write(uc, kRetStop, &ret_op, 1);
    }
    build_fake_sys_dll(uc, st, kNtdllBase, "ntdll.dll");
    // Populate PEB_LDR_DATA + initial 6 LDR_DATA_TABLE_ENTRYs
    {
        struct ModDesc { std::uint64_t base; std::uint32_t sz; const wchar_t* full; const wchar_t* name; };
        const ModDesc mods[] = {
            {kExeBase, exe_pe.size_of_image, L"C:\\Roblox\\RobloxPlayerBeta.exe", L"RobloxPlayerBeta.exe"},
            {kNtdllBase, static_cast<std::uint32_t>(st.ntdll_image_size), L"C:\\Windows\\System32\\ntdll.dll", L"ntdll.dll"},
            {kK32Base, 0x40000, L"C:\\Windows\\System32\\kernel32.dll", L"kernel32.dll"},
            {kKbaseBase, 0x40000, L"C:\\Windows\\System32\\kernelbase.dll", L"kernelbase.dll"},
            {kUser32Base, 0x40000, L"C:\\Windows\\System32\\user32.dll", L"user32.dll"},
            {kDllBase, dll_pe.size_of_image, L"C:\\Roblox\\RobloxPlayerBeta.dll", L"RobloxPlayerBeta.dll"},
        };
        for (const auto& m : mods) {
            link_ldr_module(uc, st, m.base, m.sz, m.full, m.name);
        }
    }
    // Setup Windows x64 GDT so Heaven's Gate (jmp far 0x23:addr <-> 0x33:addr) works natively
    {
        const std::uint64_t gdt_base = kTebBase + 0x4000ULL;
        std::uint64_t gdt[8]{};
        gdt[4] = 0x00CFFA000000FFFFULL; // 0x23: 32-bit ring3 code
        gdt[5] = 0x00CFF2000000FFFFULL; // 0x2B: ring3 data
        gdt[6] = 0x00AFFA000000FFFFULL; // 0x33: 64-bit ring3 code
        uc_mem_write(uc, gdt_base, gdt, sizeof(gdt));
        uc_x86_mmr gdtr{};
        gdtr.base = gdt_base;
        gdtr.limit = sizeof(gdt) - 1;
        uc_reg_write(uc, UC_X86_REG_GDTR, &gdtr);
        std::uint16_t cs = 0x33, ds = 0x2B;
        uc_reg_write(uc, UC_X86_REG_CS, &cs);
        uc_reg_write(uc, UC_X86_REG_SS, &ds);
        uc_reg_write(uc, UC_X86_REG_DS, &ds);
        uc_reg_write(uc, UC_X86_REG_ES, &ds);
    }
    val = kTebBase;
    uc_reg_write(uc, UC_X86_REG_GS_BASE, &val);

    build_fake_ntdll(uc, st);

    // Find RobloxPlayerBeta.dll!run export
    auto* d_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(dll_pe.image.data());
    auto* d_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(dll_pe.image.data() + d_dos->e_lfanew);
    const auto& exp_dd = d_nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dd.VirtualAddress != 0) {
        const auto* exp = reinterpret_cast<const IMAGE_EXPORT_DIRECTORY*>(dll_pe.image.data() + exp_dd.VirtualAddress);
        const auto* funcs = reinterpret_cast<const std::uint32_t*>(dll_pe.image.data() + exp->AddressOfFunctions);
        const auto* names = reinterpret_cast<const std::uint32_t*>(dll_pe.image.data() + exp->AddressOfNames);
        const auto* ords = reinterpret_cast<const std::uint16_t*>(dll_pe.image.data() + exp->AddressOfNameOrdinals);
        for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
            const char* nm = reinterpret_cast<const char*>(dll_pe.image.data() + names[i]);
            if (std::strcmp(nm, "run") == 0) {
                st.dll_run_va = kDllBase + funcs[ords[i]];
                break;
            }
        }
    }

    resolve_pe_imports(uc, st, kDllBase, dll_pe.image);
    resolve_pe_imports(uc, st, kExeBase, exe_pe.image);
    {
        // Dynamically neutralize all `sub rsp, imm8/imm32; jmp short` anti-tamper traps before `pushfq; and [rsp], ~0x100; popfq`
        static constexpr std::uint8_t kTfAnchor[10] = {0x9C, 0x48, 0x81, 0x24, 0x24, 0xFF, 0xFE, 0xFF, 0xFF, 0x9D};
        static constexpr std::uint8_t kNops[7] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90};
        std::uint32_t patched_traps = 0;
        const auto& img = dll_pe.image;
        for (std::size_t p = 9; p + sizeof(kTfAnchor) <= img.size(); ++p) {
            if (std::memcmp(img.data() + p, kTfAnchor, sizeof(kTfAnchor)) != 0) continue;
            if (img[p - 6] == 0x48 && img[p - 5] == 0x83 && img[p - 4] == 0xEC && img[p - 2] == 0xEB) {
                uc_mem_write(uc, kDllBase + p - 6, kNops, 4);
                ++patched_traps;
            } else if (img[p - 9] == 0x48 && img[p - 8] == 0x81 && img[p - 7] == 0xEC && img[p - 2] == 0xEB) {
                uc_mem_write(uc, kDllBase + p - 9, kNops, 7);
                ++patched_traps;
            }
        }
        if (patched_traps > 0) {
            std::cout << "[+] Patched " << patched_traps << " dynamic RSP anti-tamper trap(s).\n";
        }
    }

    uc_hook h1 = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0, h6 = 0, h7 = 0, h8 = 0, h10 = 0, h11 = 0, h12 = 0;
    auto b85_chk = +[](uc_engine* u, std::uint64_t addr, std::uint32_t, void* ud) {
        const auto* stp = reinterpret_cast<const EmuState*>(ud);
        if (stp->dll_b85_r11_rva != 0 && addr == kDllBase + stp->dll_b85_r11_rva) {
            std::uint64_t r11 = 0;
            uc_reg_read(u, UC_X86_REG_R11, &r11);
            if ((r11 & 0xFFULL) != 0) {
                std::uint64_t zero = 0;
                uc_reg_write(u, UC_X86_REG_R11, &zero);
            }
        } else if (stp->dll_b85_r10_rva != 0 && addr == kDllBase + stp->dll_b85_r10_rva) {
            std::uint64_t r10 = 0;
            uc_reg_read(u, UC_X86_REG_R10, &r10);
            if ((r10 & 0xFFULL) != 0) {
                std::uint64_t zero = 0;
                uc_reg_write(u, UC_X86_REG_R10, &zero);
            }
        }
    };
    if (st.dll_b85_r10_rva != 0) {
        uc_hook_add(uc, &h11, UC_HOOK_CODE, reinterpret_cast<void*>(b85_chk), &st,
                    kDllBase + st.dll_b85_r10_rva, kDllBase + st.dll_b85_r10_rva);
    }
    if (st.dll_b85_r11_rva != 0) {
        uc_hook_add(uc, &h12, UC_HOOK_CODE, reinterpret_cast<void*>(b85_chk), &st,
                    kDllBase + st.dll_b85_r11_rva, kDllBase + st.dll_b85_r11_rva);
    }
    uc_hook_add(uc, &h1, UC_HOOK_CODE, reinterpret_cast<void*>(hook_stub_cb), &st, kStubBase, kStubBase + 0x1FFFFF);
    uc_hook_add(uc, &h10, UC_HOOK_CODE, reinterpret_cast<void*>(hook_stub_cb), &st, kNtdllBase, 0x7FF910000000ULL);
    uc_hook_add(uc, &h5, UC_HOOK_BLOCK, reinterpret_cast<void*>(hook_trace_cb), &st, kDllBase, kDllBase + dll_pe.size_of_image);
    uc_hook_add(uc, &h6, UC_HOOK_INTR, reinterpret_cast<void*>(hook_intr_cb), &st, 1, 0);
    uc_hook_add(uc, &h7, UC_HOOK_INSN, reinterpret_cast<void*>(hook_rdtsc_cb), &st, 1, 0, UC_X86_INS_RDTSC);
    uc_hook_add(uc, &h8, UC_HOOK_INSN, reinterpret_cast<void*>(hook_cpuid_cb), &st, 1, 0, UC_X86_INS_CPUID);
    uc_hook_add(uc, &h2, UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED,
                reinterpret_cast<void*>(hook_unmapped_cb), &st, 1, 0);
    uc_hook_add(uc, &h3, UC_HOOK_MEM_WRITE, reinterpret_cast<void*>(hook_kued_write_cb), &st, st.ntdll_kued_va, st.ntdll_kued_va + 15);
    std::cout << "[*] ntdll_kued_va=0x" << std::hex << st.ntdll_kued_va << " ntdll_sz=0x" << st.ntdll_image_size << std::dec << "\n";
    uc_hook_add(uc, &h4, UC_HOOK_INSN, reinterpret_cast<void*>(hook_syscall_cb), &st, 1, 0, UC_X86_INS_SYSCALL);

    std::cout << "[*] Running Hyperion TLS callbacks (" << dll_pe.tls_callbacks_rva.size() << ")...\n";
    for (std::uint32_t rva : dll_pe.tls_callbacks_rva) {
        call_emu(uc, st, kDllBase + rva, kDllBase, DLL_PROCESS_ATTACH, 0);
    }

    std::cout << "[*] Running Hyperion DllMain (EP=0x" << std::hex << dll_pe.ep_rva << std::dec << ")...\n";
    call_emu(uc, st, kDllBase + dll_pe.ep_rva, kDllBase, DLL_PROCESS_ATTACH, 0, 0);

    std::cout << "[*] Running Hyperion dll!run (0x" << std::hex << st.dll_run_va << std::dec << ")...\n";
    if (st.dll_run_va != 0) {
        call_emu(uc, st, st.dll_run_va, 0, 0, 0, 0);
    }

    std::cout << "[*] Running Client EP (0x" << std::hex << (kExeBase + exe_pe.ep_rva) << std::dec << ")...\n";
    call_emu(uc, st, kExeBase + exe_pe.ep_rva, kExeBase, 0, 0, 0);

    auto calc_entropy = [](const std::uint8_t* p, std::size_t n) -> double {
        std::size_t counts[256]{};
        for (std::size_t i = 0; i < n; ++i) ++counts[p[i]];
        double ent = 0.0;
        const double inv = 1.0 / static_cast<double>(n);
        for (std::size_t c : counts) {
            if (c == 0) continue;
            const double prob = static_cast<double>(c) * inv;
            ent -= prob * std::log2(prob);
        }
        return ent;
    };

    if (st.secret_base != 0) {
        st.quiet = true;
        // Silence noisy hooks during batch decryption
        uc_hook_del(uc, h5);
        uc_hook_del(uc, h7);
        uc_hook_del(uc, h8);

        uc_hook h_stop_exe = 0;
        uc_hook_add(uc, &h_stop_exe, UC_HOOK_CODE,
                    reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                        uc_emu_stop(u);
                    }),
                    nullptr, kExeBase, kExeBase + exe_pe.size_of_image - 1);

        const std::uint64_t ravasp = kStackBase + 0x80000ULL;
        std::vector<std::uint8_t> a2(0x4D0, 0);
        *reinterpret_cast<std::uint32_t*>(a2.data() + 0x30) = 0x10001F;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x38) = 0x33;
        *reinterpret_cast<std::uint16_t*>(a2.data() + 0x42) = 0x2B;
        *reinterpret_cast<std::uint32_t*>(a2.data() + 0x44) = 0x10202;
        *reinterpret_cast<std::uint64_t*>(a2.data() + 0x98) = kStackBase + 0x90000ULL;
        const std::uint32_t stk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};
        std::vector<std::uint8_t> a1(0x98, 0);
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x00) = 0xC0000005U;
        *reinterpret_cast<std::uint32_t*>(a1.data() + 0x18) = 2;
        *reinterpret_cast<std::uint64_t*>(a1.data() + 0x20) = 8;

        uc_context* snap_ctx = nullptr;
        uc_context_alloc(uc, &snap_ctx);
        uc_context_save(uc, snap_ctx);
        const std::uint64_t snap_heap = st.heap_ptr;
        const std::uint64_t snap_virt = st.virt_ptr;

        struct DirtyTracker {
            std::uint64_t exe_lo, exe_hi;
            std::unordered_map<std::uint64_t, std::vector<std::uint8_t>> orig_pages;
        } dt{kExeBase, kExeBase + exe_pe.size_of_image, {}};

        uc_hook h_dirty = 0;
        uc_hook_add(uc, &h_dirty, UC_HOOK_MEM_WRITE,
                    reinterpret_cast<void*>(+[](uc_engine* u, uc_mem_type, std::uint64_t addr, int size, std::int64_t, void* ud) {
                        auto* d = reinterpret_cast<DirtyTracker*>(ud);
                        const std::uint64_t pg0 = addr & ~0xFFFULL;
                        const std::uint64_t pg1 = (addr + static_cast<std::uint64_t>(std::max(1, size)) - 1ULL) & ~0xFFFULL;
                        for (std::uint64_t pg = pg0; pg <= pg1; pg += 0x1000ULL) {
                            if (pg >= d->exe_lo && pg < d->exe_hi) continue;
                            if (d->orig_pages.find(pg) == d->orig_pages.end()) {
                                std::vector<std::uint8_t> buf(0x1000);
                                if (uc_mem_read(u, pg, buf.data(), 0x1000) == UC_ERR_OK) {
                                    d->orig_pages.emplace(pg, std::move(buf));
                                }
                            }
                        }
                    }),
                    &dt, 1, 0);

        auto run_kued_va = [&](std::uint32_t kued_rva, std::uint64_t fault_va, std::uint64_t ret_site,
                               std::uint64_t ex_info0 = 8ULL, std::uint64_t ex_info1 = 0ULL) {
            if (!dt.orig_pages.empty()) {
                for (const auto& kv : dt.orig_pages) {
                    uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                }
                dt.orig_pages.clear();
            }
            uc_context_restore(uc, snap_ctx);
            {
                const std::uint64_t teb_base = kTebBase;
                uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_base);
            }
            st.heap_ptr = snap_heap;
            st.virt_ptr = snap_virt;
            *reinterpret_cast<std::uint64_t*>(a2.data() + 0xF8) = fault_va;
            uc_mem_write(uc, ravasp, a2.data(), a2.size());
            uc_mem_write(uc, ravasp + 0x4D0, stk_hdr, sizeof(stk_hdr));
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x10) = fault_va;
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x20) = ex_info0;
            *reinterpret_cast<std::uint64_t*>(a1.data() + 0x28) = (ex_info1 == ~0ULL - 1ULL) ? fault_va : ex_info1;
            uc_mem_write(uc, ravasp + 0x4F0, a1.data(), a1.size());
            const std::uint64_t frame[5] = {fault_va, 0x33, 0x10202, kStackBase + 0x90000ULL, 0x2B};
            uc_mem_write(uc, ravasp + 0x4F0 + 0xA0, frame, sizeof(frame));
            if (ret_site != 0) uc_mem_write(uc, kStackBase + 0x90000ULL, &ret_site, 8);
            uc_mem_write(uc, ravasp - 8, &kRetStop, 8);
            const std::uint64_t eflags = 0x202;
            uc_reg_write(uc, UC_X86_REG_EFLAGS, &eflags);
            const std::uint64_t rsp_k = ravasp - 8;
            const std::uint64_t rcx_k = ravasp + 0x4F0;
            const std::uint64_t rdx_k = ravasp;
            uc_reg_write(uc, UC_X86_REG_RSP, &rsp_k);
            uc_reg_write(uc, UC_X86_REG_RCX, &rcx_k);
            uc_reg_write(uc, UC_X86_REG_RDX, &rdx_k);
            std::uint64_t cur = kDllBase + kued_rva;
            for (int step = 0; step < 64; ++step) {
                st.resume_rip = 0;
                uc_err err = uc_emu_start(uc, cur, kRetStop, 300000000ULL, 2000000);
                if (st.resume_rip != 0) {
                    cur = st.resume_rip;
                    continue;
                }
                (void)err;
                break;
            }
        };
        auto run_kued = [&](std::uint32_t kued_rva, std::uint32_t rva) {
            run_kued_va(kued_rva, kExeBase + rva, 0, 8ULL, ~0ULL - 1ULL);
        };

        // Locate .text section in RobloxPlayerBeta.exe
        auto* e_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(raw_exe.data());
        auto* e_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(raw_exe.data() + e_dos->e_lfanew);
        auto* e_sec = IMAGE_FIRST_SECTION(e_nt);
        std::uint32_t text_rva = 0, text_end = 0, text_raw = 0, text_raw_sz = 0;
        WORD text_idx = 0;
        for (WORD i = 0; i < e_nt->FileHeader.NumberOfSections; ++i) {
            if (std::strncmp(reinterpret_cast<const char*>(e_sec[i].Name), ".text", 5) == 0) {
                text_rva = e_sec[i].VirtualAddress;
                text_end = text_rva + ((e_sec[i].Misc.VirtualSize + 0xFFFU) & ~0xFFFU);
                text_raw = e_sec[i].PointerToRawData;
                text_raw_sz = e_sec[i].SizeOfRawData;
                text_idx = i;
                break;
            }
        }

        // Auto-resolve KuedHandler RVA from .byfron __chkstk prologues
        std::vector<std::uint32_t> kued_cands;
        if (st.kued_target >= kDllBase && st.kued_target < kDllBase + dll_pe.size_of_image) {
            kued_cands.push_back(static_cast<std::uint32_t>(st.kued_target - kDllBase));
        }
        std::uint32_t byf_va = 0, byf_end = 0;
        for (WORD i = 0; i < d_nt->FileHeader.NumberOfSections; ++i) {
            auto* ds = IMAGE_FIRST_SECTION(d_nt);
            if (std::strncmp(reinterpret_cast<const char*>(ds[i].Name), ".byfron", 7) == 0) {
                byf_va = ds[i].VirtualAddress;
                byf_end = byf_va + ds[i].Misc.VirtualSize;
                break;
            }
        }
        if (byf_va != 0) {
            for (std::uint32_t pos = byf_va + 10; pos + 3 <= byf_end; ++pos) {
                if (dll_pe.image[pos] == 0x48 && dll_pe.image[pos + 1] == 0x29 && dll_pe.image[pos + 2] == 0xC4 &&
                    dll_pe.image[pos - 10] == 0xB8 && dll_pe.image[pos - 5] == 0xE8) {
                    std::uint32_t fn = pos - 10;
                    while (fn > byf_va) {
                        if (fn >= byf_va + 2 && dll_pe.image[fn - 2] == 0x41 &&
                            dll_pe.image[fn - 1] >= 0x50 && dll_pe.image[fn - 1] <= 0x57) {
                            fn -= 2;
                        } else if (dll_pe.image[fn - 1] >= 0x50 && dll_pe.image[fn - 1] <= 0x57) {
                            fn -= 1;
                        } else {
                            break;
                        }
                    }
                    kued_cands.push_back(fn);
                }
            }
        }

        std::vector<std::uint8_t> decrypted_text(text_end - text_rva, 0);
        uc_mem_read(uc, kExeBase + text_rva, decrypted_text.data(), decrypted_text.size());
        st.out_text = &decrypted_text;
        st.out_text_rva = text_rva;
        st.out_text_end = text_end;

        std::vector<std::uint32_t> probe_rvas;
        std::size_t before_enc = 0, total_pages = 0;
        for (std::uint32_t rva = text_rva; rva + 0x1000U <= text_end; rva += 0x1000U) {
            ++total_pages;
            if (calc_entropy(decrypted_text.data() + (rva - text_rva), 0x1000) > 7.2) {
                ++before_enc;
                if (probe_rvas.size() < 4) probe_rvas.push_back(rva);
            }
        }

        std::uint32_t kued_rva = 0;
        for (std::uint32_t probe_rva : probe_rvas) {
            std::uint8_t orig_probe[0x1000]{};
            std::memcpy(orig_probe, decrypted_text.data() + (probe_rva - text_rva), sizeof(orig_probe));
            for (std::uint32_t cand : kued_cands) {
                run_kued(cand, probe_rva);
                if (std::memcmp(orig_probe, decrypted_text.data() + (probe_rva - text_rva), sizeof(orig_probe)) != 0) {
                    kued_rva = cand;
                    break;
                }
            }
            if (kued_rva != 0) break;
        }

        if (kued_rva == 0) {
            std::cerr << "[!] Failed to auto-resolve KuedHandler offline.\n";
        } else {
            st.kued_rva = kued_rva;
            std::cout << "[+] Auto-resolved KuedHandler=0x" << std::hex << kued_rva
                      << " SecretBase=0x" << st.secret_base << std::dec
                      << " | Encrypted pages (>7.2): " << before_enc << "/" << total_pages << "\n";

            // Extract original .pdata decrypted by Hyperion DllMain in heap/virt
            std::uint32_t pd_rva = 0, pd_sz = 0;
            for (WORD i = 0; i < e_nt->FileHeader.NumberOfSections; ++i) {
                if (e_sec[i].Name[0] == '\0' && e_sec[i].Misc.VirtualSize > 0x10000) {
                    pd_rva = e_sec[i].VirtualAddress;
                    pd_sz = e_sec[i].Misc.VirtualSize;
                    break;
                }
            }
            std::vector<std::uint8_t> recovered_pdata;
            if (pd_rva != 0 && pd_sz >= 24) {
                auto scan_pdata = [&](std::uint64_t base, std::uint64_t sz) {
                    if (!recovered_pdata.empty()) return;
                    const std::uint64_t chunk = 16ULL * 1024 * 1024;
                    for (std::uint64_t off = 0; off < sz; off += chunk) {
                        const std::uint64_t cur_sz = std::min<std::uint64_t>(chunk, sz - off);
                        std::vector<std::uint8_t> mem(cur_sz);
                        if (uc_mem_read(uc, base + off, mem.data(), cur_sz) != UC_ERR_OK) continue;
                        for (std::size_t i = 0; i + 24 <= cur_sz; i += 4) {
                            std::uint32_t b0, e0, u0, b1;
                            std::memcpy(&b0, mem.data() + i, 4);
                            std::memcpy(&e0, mem.data() + i + 4, 4);
                            std::memcpy(&u0, mem.data() + i + 8, 4);
                            std::memcpy(&b1, mem.data() + i + 12, 4);
                            if (b0 == text_rva && e0 > text_rva && e0 < text_rva + 0x2000U &&
                                u0 >= text_end && u0 < pd_rva && b1 >= e0 && b1 < text_rva + 0x3000U) {
                                std::vector<std::uint8_t> cand(pd_sz);
                                if (uc_mem_read(uc, base + off + i, cand.data(), pd_sz) == UC_ERR_OK) {
                                    const std::size_t last_off = (static_cast<std::size_t>(pd_sz) / 12U - 1U) * 12U;
                                    std::uint32_t lb = 0, le = 0;
                                    std::memcpy(&lb, cand.data() + last_off, 4);
                                    std::memcpy(&le, cand.data() + last_off + 4, 4);
                                    if (lb >= text_rva && lb < le && le <= text_end) {
                                        recovered_pdata = std::move(cand);
                                        std::cout << "[+] Extracted original .pdata from Hyperion memory: 0x"
                                                  << std::hex << (base + off + i) << std::dec
                                                  << " (" << (pd_sz / 12U) << " entries)\n";
                                        return;
                                    }
                                }
                            }
                        }
                    }
                };
                scan_pdata(kHeapBase, st.heap_ptr - kHeapBase);
                scan_pdata(0x40000000ULL, st.virt_ptr - 0x40000000ULL);
            }
            const auto t0 = std::chrono::steady_clock::now();

            // Pass 1: 32KB (8-page) cluster decryption
            std::vector<std::uint32_t> clusters;
            for (std::uint32_t c = text_rva; c < text_end; c += 0x8000U) {
                bool need = false;
                for (std::uint32_t p = c; p < c + 0x8000U && p + 0x1000U <= text_end; p += 0x1000U) {
                    if (calc_entropy(decrypted_text.data() + (p - text_rva), 0x1000) > 7.2) {
                        need = true;
                        break;
                    }
                }
                if (need) clusters.push_back(c);
            }

            std::cout << "[*] Pass 1: decrypting " << clusters.size() << " clusters (16 workers)...\n";
            if (!dt.orig_pages.empty()) {
                for (const auto& kv : dt.orig_pages) uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                dt.orig_pages.clear();
            }
            uc_context_restore(uc, snap_ctx);
            { const std::uint64_t teb_b = kTebBase; uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_b); }
            st.heap_ptr = snap_heap;
            st.virt_ptr = snap_virt;
            MainSnapshot p1_snap;
            if (!clusters.empty() && capture_main_snapshot(uc, p1_snap)) {
                unsigned int n_p1 = std::thread::hardware_concurrency();
                if (n_p1 == 0) n_p1 = 8;
                if (n_p1 > 16) n_p1 = 16;
                std::atomic<std::size_t> next_c{0};
                std::vector<std::thread> p1_threads;
                for (unsigned int wi = 0; wi < n_p1; ++wi) {
                    p1_threads.emplace_back([&]() {
                        OfflineWorker w;
                        if (!clone_offline_worker(st, p1_snap, snap_heap, snap_virt, exe_pe.size_of_image, w)) {
                            destroy_offline_worker(w);
                            return;
                        }
                        w.st.out_text = &decrypted_text;
                        w.st.out_text_rva = text_rva;
                        w.st.out_text_end = text_end;
                        w.st.quiet = true;
                        std::vector<std::uint8_t> la2(0x4D0, 0);
                        *reinterpret_cast<std::uint32_t*>(la2.data() + 0x30) = 0x10001F;
                        *reinterpret_cast<std::uint16_t*>(la2.data() + 0x38) = 0x33;
                        *reinterpret_cast<std::uint16_t*>(la2.data() + 0x42) = 0x2B;
                        *reinterpret_cast<std::uint32_t*>(la2.data() + 0x44) = 0x10202;
                        *reinterpret_cast<std::uint64_t*>(la2.data() + 0x98) = kStackBase + 0x90000ULL;
                        std::vector<std::uint8_t> la1(0x98, 0);
                        *reinterpret_cast<std::uint32_t*>(la1.data() + 0x00) = 0xC0000005U;
                        *reinterpret_cast<std::uint32_t*>(la1.data() + 0x18) = 2;
                        *reinterpret_cast<std::uint64_t*>(la1.data() + 0x20) = 8;
                        const std::uint64_t ravasp_w = kStackBase + 0x80000ULL;
                        const std::uint32_t lstk_hdr[4] = {0xFFFFFB30U, 0x4D0U, 0xFFFFFB30U, 0x4D0U};
                        while (true) {
                            const std::size_t idx = next_c.fetch_add(1);
                            if (idx >= clusters.size()) break;
                            const std::uint64_t fva = kExeBase + clusters[idx];
                            if (!w.dt.orig_pages.empty()) {
                                for (const auto& kv : w.dt.orig_pages) uc_mem_write(w.uc, kv.first, kv.second.data(), 0x1000);
                                w.dt.orig_pages.clear();
                            }
                            if (!w.snap_stack.empty()) {
                                uc_mem_write(w.uc, kStackBase + 0x7C000ULL, w.snap_stack.data(), w.snap_stack.size());
                            }
                            uc_context_restore(w.uc, w.snap_ctx);
                            const std::uint64_t teb_b = kTebBase;
                            uc_reg_write(w.uc, UC_X86_REG_GS_BASE, &teb_b);
                            w.st.heap_ptr = w.snap_heap;
                            w.st.virt_ptr = w.snap_virt;
                            *reinterpret_cast<std::uint64_t*>(la2.data() + 0xF8) = fva;
                            uc_mem_write(w.uc, ravasp_w, la2.data(), la2.size());
                            uc_mem_write(w.uc, ravasp_w + 0x4D0, lstk_hdr, sizeof(lstk_hdr));
                            *reinterpret_cast<std::uint64_t*>(la1.data() + 0x10) = fva;
                            *reinterpret_cast<std::uint64_t*>(la1.data() + 0x28) = fva;
                            uc_mem_write(w.uc, ravasp_w + 0x4F0, la1.data(), la1.size());
                            const std::uint64_t frame[5] = {fva, 0x33, 0x10202, kStackBase + 0x90000ULL, 0x2B};
                            uc_mem_write(w.uc, ravasp_w + 0x4F0 + 0xA0, frame, sizeof(frame));
                            uc_mem_write(w.uc, ravasp_w - 8, &kRetStop, 8);
                            const std::uint64_t eflags = 0x202;
                            uc_reg_write(w.uc, UC_X86_REG_EFLAGS, &eflags);
                            const std::uint64_t rsp_k = ravasp_w - 8, rcx_k = ravasp_w + 0x4F0, rdx_k = ravasp_w;
                            uc_reg_write(w.uc, UC_X86_REG_RSP, &rsp_k);
                            uc_reg_write(w.uc, UC_X86_REG_RCX, &rcx_k);
                            uc_reg_write(w.uc, UC_X86_REG_RDX, &rdx_k);
                            std::uint64_t cur = kDllBase + kued_rva;
                            for (int step = 0; step < 64; ++step) {
                                w.st.resume_rip = 0;
                                uc_emu_start(w.uc, cur, kRetStop, 300000000ULL, 2000000);
                                if (w.st.resume_rip != 0) { cur = w.st.resume_rip; continue; }
                                break;
                            }
                        }
                        destroy_offline_worker(w);
                    });
                }
                for (auto& t : p1_threads) t.join();
                const double sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
                std::cout << "  [" << clusters.size() << "/" << clusters.size() << "] "
                          << std::fixed << std::setprecision(1) << sec << "s\n";
            } else {
                for (std::size_t i = 0; i < clusters.size(); ++i) {
                    run_kued(kued_rva, clusters[i]);
                }
            }

            // Pass 2: isolated retry on any remaining high-entropy pages
            std::vector<std::uint32_t> missed;
            for (std::uint32_t rva = text_rva; rva + 0x1000U <= text_end; rva += 0x1000U) {
                if (calc_entropy(decrypted_text.data() + (rva - text_rva), 0x1000) > 7.2) missed.push_back(rva);
            }
            if (!missed.empty()) {
                std::cout << "[*] Pass 2: retrying " << missed.size() << " remaining pages...\n";
                for (std::uint32_t rva : missed) run_kued(kued_rva, rva);
            }

            // Pass 3: sub-page offset retry for any still-encrypted pages
            for (std::uint32_t rva = text_rva; rva + 0x1000U <= text_end; rva += 0x1000U) {
                if (calc_entropy(decrypted_text.data() + (rva - text_rva), 0x1000) > 7.2) {
                    run_kued(kued_rva, rva + 0x100U);
                }
                if (calc_entropy(decrypted_text.data() + (rva - text_rva), 0x1000) > 7.2) {
                    run_kued(kued_rva, rva + 0x800U);
                }
            }

            // Pass 4: multi-threaded INT3 branch trap recovery (clone main UC state)
            if (!dt.orig_pages.empty()) {
                for (const auto& kv : dt.orig_pages) uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                dt.orig_pages.clear();
            }
            uc_context_restore(uc, snap_ctx);
            { const std::uint64_t teb_b = kTebBase; uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_b); }
            st.heap_ptr = snap_heap;
            st.virt_ptr = snap_virt;
            uc_mem_write(uc, kExeBase + text_rva, decrypted_text.data(), decrypted_text.size());
            MainSnapshot main_snap;
            if (!no_int3 && capture_main_snapshot(uc, main_snap)) {
                const std::uint32_t int3_patched = recover_int3_branches(
                    st, main_snap, snap_heap, snap_virt, exe_pe.size_of_image,
                    decrypted_text, text_rva, text_end, kued_rva);
                std::cout << "[+] Recovered INT3 branch traps: " << int3_patched << "\n";
            }

            std::size_t after_enc = 0;
            for (std::uint32_t rva = text_rva; rva + 0x1000U <= text_end; rva += 0x1000U) {
                if (calc_entropy(decrypted_text.data() + (rva - text_rva), 0x1000) > 7.2) ++after_enc;
            }

            // Sync non-.text pages (e.g. .rdata/.data/IAT) from SecretBase view into out_bytes & kExeBase
            if (h_dirty) { uc_hook_del(uc, h_dirty); h_dirty = 0; }
            if (h_stop_exe) { uc_hook_del(uc, h_stop_exe); h_stop_exe = 0; }
            if (!dt.orig_pages.empty()) {
                for (const auto& kv : dt.orig_pages) {
                    uc_mem_write(uc, kv.first, kv.second.data(), 0x1000);
                }
                dt.orig_pages.clear();
            }
            uc_context_restore(uc, snap_ctx);
            {
                const std::uint64_t teb_base = kTebBase;
                uc_reg_write(uc, UC_X86_REG_GS_BASE, &teb_base);
            }
            st.heap_ptr = snap_heap;
            st.virt_ptr = snap_virt;

            // Build flat-mapped PE image from Unicorn memory + decrypted .text + SecretBase non-.text
            std::vector<std::uint8_t> out_bytes(exe_pe.size_of_image, 0);
            uc_mem_read(uc, kExeBase, out_bytes.data(), out_bytes.size());
            if (text_rva + decrypted_text.size() <= out_bytes.size()) {
                std::memcpy(out_bytes.data() + text_rva, decrypted_text.data(), decrypted_text.size());
            }
            for (std::uint32_t rva = text_end; rva + 0x1000U <= out_bytes.size(); rva += 0x1000U) {
                std::uint8_t pg[0x1000];
                if (uc_mem_read(uc, st.secret_base + rva, pg, sizeof(pg)) == UC_ERR_OK) {
                    std::memcpy(out_bytes.data() + rva, pg, sizeof(pg));
                    uc_mem_write(uc, kExeBase + rva, pg, sizeof(pg));
                }
            }
            auto* out_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out_bytes.data());
            auto* out_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out_bytes.data() + out_dos->e_lfanew);
            auto* out_sec = IMAGE_FIRST_SECTION(out_nt);
            for (WORD i = 0; i < out_nt->FileHeader.NumberOfSections; ++i) {
                out_sec[i].PointerToRawData = out_sec[i].VirtualAddress;
                out_sec[i].SizeOfRawData = out_sec[i].Misc.VirtualSize;
                if (i == text_idx) {
                    out_sec[i].Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
                }
            }

            // Resolve lazy IAT tokens in .rdata via KuedHandler
            std::uint32_t rdata_rva = text_end;
            for (WORD i = 0; i < out_nt->FileHeader.NumberOfSections; ++i) {
                if (std::strncmp(reinterpret_cast<const char*>(out_sec[i].Name), ".rdata", 6) == 0) {
                    rdata_rva = out_sec[i].VirtualAddress;
                    break;
                }
            }
            std::uint32_t iat_start = 0, iat_end = 0;
            const std::uint32_t scan_hi = std::min<std::uint32_t>(static_cast<std::uint32_t>(out_bytes.size()), rdata_rva + 0x20000U);
            for (std::uint32_t rva = rdata_rva; rva + 8 <= scan_hi; rva += 8) {
                std::uint64_t v = 0;
                std::memcpy(&v, out_bytes.data() + rva, 8);
                if (st.va_to_export.find(v) != st.va_to_export.end()) {
                    if (iat_start == 0) iat_start = rva;
                    iat_end = rva + 8;
                } else if (iat_start != 0 && rva - iat_end > 0x2000U) {
                    break;
                }
            }
            {
                const std::uint32_t t_limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(out_bytes.size()));
                for (std::uint32_t p = text_rva; p + 6 <= t_limit; ++p) {
                    if (out_bytes[p] == 0xFF && (out_bytes[p + 1] == 0x15 || out_bytes[p + 1] == 0x25)) {
                        std::int32_t disp = 0;
                        std::memcpy(&disp, out_bytes.data() + p + 2, 4);
                        const std::int64_t target = static_cast<std::int64_t>(p) + 6 + disp;
                        if (target >= static_cast<std::int64_t>(rdata_rva) &&
                            target < static_cast<std::int64_t>(rdata_rva + 0x8000U) &&
                            (target & 7) == 0) {
                            const std::uint32_t srva = static_cast<std::uint32_t>(target);
                            if (iat_start == 0 || srva < iat_start) iat_start = srva;
                            if (srva + 8 > iat_end) iat_end = srva + 8;
                        }
                    }
                }
            }
            if (iat_start != 0 && iat_end > iat_start) {
                std::vector<std::uint32_t> lazy_slots;
                for (std::uint32_t rva = iat_start; rva + 8 <= iat_end; rva += 8) {
                    std::uint64_t v = 0;
                    std::memcpy(&v, out_bytes.data() + rva, 8);
                    if (v != 0 &&
                        st.va_to_export.find(v) == st.va_to_export.end() &&
                        !(v >= kDllBase && v < kDllBase + dll_pe.size_of_image)) {
                        lazy_slots.push_back(rva);
                    }
                }
                if (!lazy_slots.empty()) {
                    std::unordered_map<std::uint32_t, std::uint32_t> call_sites;
                    const std::uint32_t t_limit = std::min<std::uint32_t>(text_end, static_cast<std::uint32_t>(out_bytes.size()));
                    for (std::uint32_t p = text_rva; p + 7 <= t_limit; ++p) {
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

                    // Write decrypted .text to kExeBase so KuedHandler can inspect callsites, and stop if it jumps to kExeBase
                    uc_mem_write(uc, kExeBase + text_rva, decrypted_text.data(), decrypted_text.size());
                    uc_hook h_stop_lazy_exe = 0;
                    uc_hook_add(uc, &h_stop_lazy_exe, UC_HOOK_CODE,
                                reinterpret_cast<void*>(+[](uc_engine* u, std::uint64_t, std::uint32_t, void*) {
                                    uc_emu_stop(u);
                                }),
                                nullptr, kExeBase, kExeBase + exe_pe.size_of_image - 1);
                    st.lazy_iat_mode = true;

                    auto is_valid_api = [&](std::uint64_t v) {
                        return st.va_to_export.find(v) != st.va_to_export.end();
                    };

                    // Snapshot kStackBase, kTebBase, kPebBase, and writable sections of RobloxPlayerBeta.dll
                    std::vector<std::uint8_t> snap_stack(0x100000, 0);
                    std::vector<std::uint8_t> snap_teb(0x30000, 0);
                    std::vector<std::uint8_t> snap_peb(0x10000, 0);
                    uc_mem_read(uc, kStackBase, snap_stack.data(), snap_stack.size());
                    uc_mem_read(uc, kTebBase, snap_teb.data(), snap_teb.size());
                    uc_mem_read(uc, kPebBase, snap_peb.data(), snap_peb.size());
                    struct DllRwSec { std::uint64_t va; std::vector<std::uint8_t> data; };
                    std::vector<DllRwSec> snap_dll_rw;
                    auto* d_sec_ptr = IMAGE_FIRST_SECTION(d_nt);
                    for (WORD i = 0; i < d_nt->FileHeader.NumberOfSections; ++i) {
                        if ((d_sec_ptr[i].Characteristics & IMAGE_SCN_MEM_WRITE) != 0 && d_sec_ptr[i].Misc.VirtualSize > 0) {
                            DllRwSec rw;
                            rw.va = kDllBase + d_sec_ptr[i].VirtualAddress;
                            rw.data.resize(d_sec_ptr[i].Misc.VirtualSize, 0);
                            if (uc_mem_read(uc, rw.va, rw.data.data(), rw.data.size()) == UC_ERR_OK) {
                                snap_dll_rw.push_back(std::move(rw));
                            }
                        }
                    }

                    std::uint32_t lazy_ok = 0;
                    for (std::size_t li = 0; li < lazy_slots.size(); ++li) {
                        const std::uint32_t slot_rva = lazy_slots[li];
                        std::uint64_t token = 0;
                        std::memcpy(&token, out_bytes.data() + slot_rva, 8);
                        auto cs_it = call_sites.find(slot_rva);
                        const std::uint64_t ret_site = (cs_it != call_sites.end()) ? (kExeBase + cs_it->second + 6) : (kExeBase + text_rva);
                        std::uint64_t api_va = 0;
                        for (int attempt = 0; attempt < 3 && api_va == 0; ++attempt) {
                            st.last_ntcontinue_rip = 0;
                            if (attempt == 0) {
                                uc_mem_write(uc, kStackBase + 0x7C000ULL, snap_stack.data() + 0x7C000, 0x18000);
                            } else {
                                uc_mem_write(uc, kStackBase, snap_stack.data(), snap_stack.size());
                                uc_mem_write(uc, kTebBase, snap_teb.data(), snap_teb.size());
                                uc_mem_write(uc, kPebBase, snap_peb.data(), snap_peb.size());
                                for (const auto& rw : snap_dll_rw) {
                                    uc_mem_write(uc, rw.va, rw.data.data(), rw.data.size());
                                }
                            }
                            const bool is_gp_iat = (token >= 0x100000ULL && cs_it != call_sites.end());
                            const std::uint64_t fault_arg = is_gp_iat ? (kExeBase + cs_it->second) : token;
                            run_kued_va(kued_rva, fault_arg, ret_site,
                                        is_gp_iat ? 0ULL : 8ULL,
                                        is_gp_iat ? 0xFFFFFFFFFFFFFFFFULL : token);
                            std::uint64_t new_slot = 0, new_rip = 0, reg_rip = 0;
                            uc_mem_read(uc, kExeBase + slot_rva, &new_slot, 8);
                            uc_mem_read(uc, ravasp + 0xF8, &new_rip, 8);
                            uc_reg_read(uc, UC_X86_REG_RIP, &reg_rip);
                            api_va = is_valid_api(new_slot) ? new_slot
                                   : is_valid_api(new_rip)  ? new_rip
                                   : is_valid_api(st.last_ntcontinue_rip) ? st.last_ntcontinue_rip
                                   : is_valid_api(reg_rip)  ? reg_rip
                                                            : 0;
                        }
                        if (api_va != 0) {
                            std::memcpy(out_bytes.data() + slot_rva, &api_va, 8);
                            ++lazy_ok;
                        }
                    }
                    st.lazy_iat_mode = false;
                    uc_hook_del(uc, h_stop_lazy_exe);
                    std::cout << "[+] Lazy IAT slots resolved: " << lazy_ok << "/" << lazy_slots.size() << "\n";
                }
            }

            std::uint32_t idata_blocks = 0;
            const std::uint32_t idata_imports = rebuild_idata_from_map(out_bytes, st.va_to_export, text_end, idata_blocks);
            if (idata_imports > 0) {
                std::cout << "[+] Rebuilt .idata (IMPORT): " << idata_imports << " imports across "
                          << idata_blocks << " DLL blocks.\n";
            }

            const std::uint32_t real_ep = resolve_msvc_entrypoint(out_bytes, text_rva, text_end);
            if (real_ep != 0) {
                out_dos = reinterpret_cast<IMAGE_DOS_HEADER*>(out_bytes.data());
                out_nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(out_bytes.data() + out_dos->e_lfanew);
                out_nt->OptionalHeader.AddressOfEntryPoint = real_ep;
                std::cout << "[+] Resolved MSVC EntryPoint: 0x" << std::hex << real_ep << std::dec << "\n";
            }

            if (!recovered_pdata.empty() && pd_rva != 0 && pd_rva + pd_sz <= out_bytes.size()) {
                std::memcpy(out_bytes.data() + pd_rva, recovered_pdata.data(), pd_sz);
                const std::uint32_t pdata_cnt = apply_real_pdata(out_bytes, pd_rva, pd_sz);
                std::cout << "[+] Restored original .pdata (EXCEPTION): " << pdata_cnt << " RUNTIME_FUNCTION entries.\n";
            } else {
                const std::uint32_t pdata_cnt = rebuild_pdata(out_bytes, text_rva, text_end);
                if (pdata_cnt > 0) {
                    std::cout << "[+] Rebuilt .pdata (EXCEPTION): " << pdata_cnt << " RUNTIME_FUNCTION entries.\n";
                }
            }

            const fs::path out_pe = (argc > 2) ? fs::path(argv[2]) : (raw_dir.parent_path() / "RobloxPlayerBeta.exe.offline_decrypted.exe");
            {
                std::ofstream ofs(out_pe, std::ios::binary);
                ofs.write(reinterpret_cast<const char*>(out_bytes.data()), static_cast<std::streamsize>(out_bytes.size()));
            }
            const double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
            std::cout << "[+] Finished in " << std::fixed << std::setprecision(1) << elapsed
                      << "s | Encrypted > 7.2: before=" << before_enc << "/" << total_pages
                      << ", after=" << after_enc << "/" << total_pages
                      << "\n[+] Written: " << out_pe.string() << "\n";
        }

        if (h_dirty) uc_hook_del(uc, h_dirty);
        if (h_stop_exe) uc_hook_del(uc, h_stop_exe);
        uc_context_free(snap_ctx);
    }

    std::cout << "[*] Stub calls: " << st.stub_calls << " | KuedTarget: 0x" << std::hex << st.kued_target << std::dec << "\n";
    uc_close(uc);
    return 0;
}
