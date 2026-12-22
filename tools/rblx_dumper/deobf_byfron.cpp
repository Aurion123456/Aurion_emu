// tools/rblx_dumper/deobf_byfron.cpp
// Native C++20 recursive-descent CFG tracer and dead-byte cleaner for .byfron.

#define NOMINMAX
#include <windows.h>
#include <capstone/capstone.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <string>
#include <unordered_set>
#include <vector>

namespace fs = std::filesystem;

namespace {

struct PeSectionInfo {
    std::string name;
    std::uint32_t va = 0;
    std::uint32_t vsz = 0;
    std::uint32_t ra = 0;
    std::uint32_t rsz = 0;
};

struct CapstoneApi {
    HMODULE mod = nullptr;
    cs_err(CAPSTONE_API* open)(cs_arch, cs_mode, csh*) = nullptr;
    cs_err(CAPSTONE_API* close)(csh*) = nullptr;
    cs_err(CAPSTONE_API* option)(csh, cs_opt_type, size_t) = nullptr;
    size_t(CAPSTONE_API* disasm)(csh, const uint8_t*, size_t, uint64_t, size_t, cs_insn**) = nullptr;
    void(CAPSTONE_API* free)(cs_insn*, size_t) = nullptr;
    bool(CAPSTONE_API* insn_group)(csh, const cs_insn*, unsigned int) = nullptr;

    bool load() {
        mod = LoadLibraryA("capstone.dll");
        if (!mod) return false;
        open = reinterpret_cast<decltype(open)>(GetProcAddress(mod, "cs_open"));
        close = reinterpret_cast<decltype(close)>(GetProcAddress(mod, "cs_close"));
        option = reinterpret_cast<decltype(option)>(GetProcAddress(mod, "cs_option"));
        disasm = reinterpret_cast<decltype(disasm)>(GetProcAddress(mod, "cs_disasm"));
        free = reinterpret_cast<decltype(free)>(GetProcAddress(mod, "cs_free"));
        insn_group = reinterpret_cast<decltype(insn_group)>(GetProcAddress(mod, "cs_insn_group"));
        return open && close && option && disasm && free && insn_group;
    }

    ~CapstoneApi() {
        if (mod) FreeLibrary(mod);
    }
};

bool is_junk_mnemonic(const char* mnem) {
    static const char* kJunk[] = {"out", "in", "outsd", "insd", "hlt", "icebp", "int1"};
    for (const char* j : kJunk) {
        if (std::strcmp(mnem, j) == 0) return true;
    }
    return false;
}

bool is_ret_mnemonic(const char* mnem) {
    return std::strcmp(mnem, "iretq") == 0 || std::strcmp(mnem, "sysret") == 0;
}

bool parse_pe64(const std::vector<std::uint8_t>& data,
                std::uint32_t& ep,
                std::uint64_t& img_base,
                std::uint32_t& ts,
                std::vector<PeSectionInfo>& secs) {
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > data.size()) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    ep = nt->OptionalHeader.AddressOfEntryPoint;
    img_base = nt->OptionalHeader.ImageBase;
    ts = nt->FileHeader.TimeDateStamp;

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    secs.clear();
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char nm[9]{};
        std::memcpy(nm, sec[i].Name, 8);
        secs.push_back({nm, sec[i].VirtualAddress, sec[i].Misc.VirtualSize, sec[i].PointerToRawData, sec[i].SizeOfRawData});
    }
    return true;
}

std::vector<std::uint32_t> find_seeds(const std::vector<std::uint8_t>& data,
                                      std::uint64_t img_base,
                                      const std::vector<PeSectionInfo>& secs,
                                      std::uint32_t byf_va,
                                      std::uint32_t byf_end,
                                      std::uint32_t ep) {
    std::unordered_set<std::uint32_t> seeds;
    if (ep >= byf_va && ep < byf_end) {
        seeds.insert(ep);
    }

    const std::uint32_t scan_end = std::min<std::uint32_t>(byf_end, static_cast<std::uint32_t>(data.size()));
    for (std::uint32_t pos = byf_va; pos + 5 <= scan_end; ++pos) {
        if (data[pos] == 0xE8) {
            std::int32_t rel = 0;
            std::memcpy(&rel, data.data() + pos + 1, sizeof(rel));
            const std::int64_t tgt = static_cast<std::int64_t>(pos) + 5 + rel;
            if (tgt >= byf_va && tgt < byf_end) {
                seeds.insert(static_cast<std::uint32_t>(tgt));
            }
        }
    }

    for (const auto& s : secs) {
        if (s.name == ".rdata" || s.name == ".fptable" || s.name == ".data") {
            const std::size_t max_off = (s.ra + s.vsz <= data.size()) ? s.vsz : (data.size() > s.ra ? data.size() - s.ra : 0);
            for (std::size_t off = 0; off + 8 <= max_off; off += 8) {
                std::uint64_t ptr = 0;
                std::memcpy(&ptr, data.data() + s.ra + off, sizeof(ptr));
                if (ptr >= img_base + byf_va && ptr < img_base + byf_end) {
                    seeds.insert(static_cast<std::uint32_t>(ptr - img_base));
                }
            }
        }
    }

    std::vector<std::uint32_t> sorted_seeds(seeds.begin(), seeds.end());
    std::sort(sorted_seeds.begin(), sorted_seeds.end());
    return sorted_seeds;
}

std::uint32_t rebase_dll_pe64(std::vector<std::uint8_t>& img,
                              const std::vector<PeSectionInfo>& secs,
                              std::uint64_t new_base) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const std::uint64_t old_base = nt->OptionalHeader.ImageBase;
    if (old_base == new_base) return 0;

    const std::uint64_t delta = new_base - old_base;
    const std::uint64_t img_end = old_base + nt->OptionalHeader.SizeOfImage;
    std::unordered_set<std::uint32_t> patched_rvas;
    std::uint32_t applied = 0;

    const auto& rel_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (rel_dir.VirtualAddress != 0 && rel_dir.Size != 0) {
        std::uint32_t cur = rel_dir.VirtualAddress;
        const std::uint32_t end = std::min<std::uint32_t>(cur + rel_dir.Size, static_cast<std::uint32_t>(img.size()));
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
                    if (rva + 8 <= img.size() && patched_rvas.insert(rva).second) {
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
    }

    for (const auto& s : secs) {
        if (s.name == ".rdata" || s.name == ".fptable" || s.name == ".data") {
            const std::size_t max_off = (s.ra + s.vsz <= img.size()) ? s.vsz : (img.size() > s.ra ? img.size() - s.ra : 0);
            for (std::size_t off = 0; off + 8 <= max_off; off += 8) {
                const std::uint32_t rva = static_cast<std::uint32_t>(s.ra + off);
                if (patched_rvas.count(rva)) continue;
                std::uint64_t ptr = 0;
                std::memcpy(&ptr, img.data() + rva, sizeof(ptr));
                if (ptr >= old_base && ptr < img_end) {
                    ptr += delta;
                    std::memcpy(img.data() + rva, &ptr, sizeof(ptr));
                    patched_rvas.insert(rva);
                    ++applied;
                }
            }
        }
    }

    nt->OptionalHeader.ImageBase = new_base;
    return applied;
}

std::uint32_t rebuild_byfron_pdata(std::vector<std::uint8_t>& img,
                                   std::uint32_t byf_va,
                                   std::uint32_t byf_vsz,
                                   const std::vector<std::uint8_t>& visited,
                                   const std::vector<std::uint32_t>& func_seeds) {
    if (img.size() < sizeof(IMAGE_DOS_HEADER)) return 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(img.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(img.data() + dos->e_lfanew);
    const std::size_t hdr_needed = static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) +
                                   static_cast<std::size_t>(nt->FileHeader.NumberOfSections + 1) * sizeof(IMAGE_SECTION_HEADER);
    if (hdr_needed > nt->OptionalHeader.SizeOfHeaders) return 0;

    std::unordered_set<std::uint32_t> start_set;
    const auto& exc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc_dir.VirtualAddress != 0 && exc_dir.Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
        const std::uint32_t cnt = exc_dir.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        for (std::uint32_t i = 0; i < cnt; ++i) {
            const std::size_t off = exc_dir.VirtualAddress + i * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
            if (off + sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) > img.size()) break;
            IMAGE_RUNTIME_FUNCTION_ENTRY rf{};
            std::memcpy(&rf, img.data() + off, sizeof(rf));
            if (rf.BeginAddress >= byf_va && rf.BeginAddress < byf_va + byf_vsz) {
                start_set.insert(rf.BeginAddress);
            }
        }
    }
    for (std::uint32_t s : func_seeds) {
        if (s >= byf_va && s < byf_va + byf_vsz && visited[s - byf_va] != 0) {
            start_set.insert(s);
        }
    }
    if (start_set.size() < 2) return 0;

    std::vector<std::uint32_t> starts(start_set.begin(), start_set.end());
    std::sort(starts.begin(), starts.end());

    const std::uint32_t limit = std::min<std::uint32_t>(byf_va + byf_vsz, static_cast<std::uint32_t>(img.size()));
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
    sec[idx].SizeOfRawData = pdata_aligned;
    sec[idx].PointerToRawData = pdata_va;
    sec[idx].Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;

    nt->FileHeader.NumberOfSections = idx + 1;
    nt->OptionalHeader.SizeOfImage = pdata_va + pdata_aligned;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress = pdata_va;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size = rt_bytes;
    return static_cast<std::uint32_t>(starts.size());
}

} // namespace

int main(int argc, char** argv) {
    const fs::path in_path = (argc > 1) ? fs::path(argv[1]) : fs::path("dump_out/RobloxPlayerBeta.dll.dump.exe");
    const fs::path out_path = (argc > 2) ? fs::path(argv[2]) : fs::path("dump_out/RobloxPlayerBeta.dll.cfg_clean.exe");
    fs::path rep_path = out_path;
    rep_path.replace_extension("");
    rep_path = fs::path(rep_path.string() + "_trace.txt");

    CapstoneApi cs;
    if (!cs.load()) {
        std::cerr << "[!] Failed to load capstone.dll (place capstone.dll next to deobf_byfron.exe)\n";
        return 1;
    }

    std::ifstream ifs(in_path, std::ios::binary);
    if (!ifs) {
        std::cerr << "[!] Failed to open input: " << in_path.string() << "\n";
        return 1;
    }
    std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    std::uint32_t ep = 0, ts = 0;
    std::uint64_t img_base = 0;
    std::vector<PeSectionInfo> secs;
    if (!parse_pe64(data, ep, img_base, ts, secs)) {
        std::cerr << "[!] Invalid PE64 input\n";
        return 1;
    }

    const PeSectionInfo* byf = nullptr;
    for (const auto& s : secs) {
        if (s.name == ".byfron") {
            byf = &s;
            break;
        }
    }
    if (!byf) {
        std::cerr << "[!] .byfron section not found\n";
        return 1;
    }

    const std::uint32_t byf_va = byf->va;
    const std::uint32_t byf_vsz = byf->vsz;
    const std::uint32_t byf_ra = byf->ra;
    const std::uint32_t byf_end = byf_va + byf_vsz;
    std::cout << "[*] Tracing .byfron CFG: VA=0x" << std::hex << byf_va
              << ", VSize=0x" << byf_vsz << ", EP=0x" << ep << std::dec << "\n";

    csh handle = 0;
    if (cs.open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        std::cerr << "[!] cs_open failed\n";
        return 1;
    }
    cs.option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    const auto seeds = find_seeds(data, img_base, secs, byf_va, byf_end, ep);
    std::vector<std::uint8_t> visited(byf_vsz, 0);
    std::deque<std::uint32_t> work(seeds.begin(), seeds.end());
    std::unordered_set<std::uint32_t> seen_starts(seeds.begin(), seeds.end());

    std::vector<std::uint64_t> syscalls;
    std::vector<std::uint64_t> veh_cmps;
    std::size_t block_count = 0;
    std::size_t insn_count = 0;

    while (!work.empty()) {
        const std::uint32_t cur = work.front();
        work.pop_front();
        if (cur < byf_va || cur >= byf_end) continue;
        if (visited[cur - byf_va] != 0) continue;

        ++block_count;
        visited[cur - byf_va] = 2;

        std::uint32_t pc = cur;
        while (pc >= byf_va && pc < byf_end) {
            if (pc != cur && visited[pc - byf_va] != 0) break;
            if (pc >= data.size()) break;

            const std::size_t avail = std::min<std::size_t>(15, std::min<std::size_t>(byf_end - pc, data.size() - pc));
            cs_insn* insns = nullptr;
            const size_t cnt = cs.disasm(handle, data.data() + pc, avail, pc, 1, &insns);
            if (cnt == 0 || !insns) break;

            const cs_insn& ins = insns[0];
            if (is_junk_mnemonic(ins.mnemonic)) {
                cs.free(insns, cnt);
                break;
            }

            for (std::uint16_t k = 0; k < ins.size; ++k) {
                if (pc + k < byf_end) {
                    visited[pc + k - byf_va] = std::max<std::uint8_t>(visited[pc + k - byf_va], 1);
                }
            }
            ++insn_count;

            if (std::strcmp(ins.mnemonic, "lea") == 0 && ins.detail && ins.detail->x86.op_count == 2) {
                const auto& op1 = ins.detail->x86.operands[1];
                if (op1.type == X86_OP_MEM && op1.mem.base == X86_REG_RIP) {
                    const std::int64_t tgt = static_cast<std::int64_t>(pc) + ins.size + op1.mem.disp;
                    if (tgt >= byf_va && tgt < byf_end) {
                        const auto u_tgt = static_cast<std::uint32_t>(tgt);
                        if (seen_starts.insert(u_tgt).second) work.push_back(u_tgt);
                    }
                }
            }

            if (std::strcmp(ins.mnemonic, "syscall") == 0) {
                syscalls.push_back(ins.address);
            } else if ((std::strcmp(ins.mnemonic, "cmp") == 0 || std::strcmp(ins.mnemonic, "sub") == 0) &&
                       std::strstr(ins.op_str, "0xc0000005") != nullptr) {
                veh_cmps.push_back(ins.address);
            }

            const bool is_jmp = cs.insn_group(handle, &ins, CS_GRP_JUMP);
            const bool is_call = cs.insn_group(handle, &ins, CS_GRP_CALL);
            const bool is_ret = cs.insn_group(handle, &ins, CS_GRP_RET) || is_ret_mnemonic(ins.mnemonic);

            if (is_call && ins.detail && ins.detail->x86.op_count > 0 && ins.detail->x86.operands[0].type == X86_OP_IMM) {
                const std::int64_t tgt = ins.detail->x86.operands[0].imm;
                if (tgt >= byf_va && tgt < byf_end) {
                    const auto u_tgt = static_cast<std::uint32_t>(tgt);
                    if (seen_starts.insert(u_tgt).second) work.push_back(u_tgt);
                }
                pc += ins.size;
                cs.free(insns, cnt);
                continue;
            }

            if (is_jmp) {
                if (ins.detail && ins.detail->x86.op_count > 0 && ins.detail->x86.operands[0].type == X86_OP_IMM) {
                    const std::int64_t tgt = ins.detail->x86.operands[0].imm;
                    if (tgt >= byf_va && tgt < byf_end) {
                        const auto u_tgt = static_cast<std::uint32_t>(tgt);
                        if (seen_starts.insert(u_tgt).second) work.push_back(u_tgt);
                    }
                }
                const bool uncond = (std::strcmp(ins.mnemonic, "jmp") == 0);
                const std::uint16_t sz = ins.size;
                cs.free(insns, cnt);
                if (uncond) break;
                pc += sz;
                continue;
            }

            const std::uint16_t sz = ins.size;
            cs.free(insns, cnt);
            if (is_ret) break;
            pc += sz;
        }
    }

    cs.close(&handle);

    std::size_t reachable_bytes = 0;
    std::vector<std::uint32_t> func_seeds = seeds;
    for (std::uint32_t i = 0; i < byf_vsz; ++i) {
        if (visited[i] != 0) {
            ++reachable_bytes;
        } else if (byf_ra + i < data.size()) {
            data[byf_ra + i] = 0xCC;
        }
    }
    const std::size_t junk_bytes = byf_vsz - reachable_bytes;

    const std::uint32_t relocs = rebase_dll_pe64(data, secs, 0x180000000ULL);
    if (relocs > 0) {
        std::cout << "[+] Rebased DLL to 0x180000000 (" << relocs << " pointer/reloc fixes).\n";
    }
    const std::uint32_t pdata_cnt = rebuild_byfron_pdata(data, byf_va, byf_vsz, visited, func_seeds);
    if (pdata_cnt > 0) {
        std::cout << "[+] Rebuilt .pdata (EXCEPTION): " << pdata_cnt << " RUNTIME_FUNCTION entries.\n";
    }

    std::ofstream ofs(out_path, std::ios::binary);
    if (!ofs) {
        std::cerr << "[!] Failed to write output: " << out_path.string() << "\n";
        return 1;
    }
    ofs.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));

    std::ofstream rfs(rep_path);
    if (rfs) {
        rfs << "Byfron Recursive-Descent CFG Trace Report\n";
        rfs << "Input: " << in_path.string() << " (TS=0x" << std::hex << ts << std::dec << ")\n";
        rfs << "Blocks: " << block_count << " | Instructions: " << insn_count << "\n";
        rfs << "Reachable bytes: 0x" << std::hex << reachable_bytes << " / 0x" << byf_vsz
            << std::dec << " (" << std::fixed << std::setprecision(2) << (100.0 * reachable_bytes / byf_vsz) << "%)\n";
        rfs << "Cleaned junk bytes: 0x" << std::hex << junk_bytes << std::dec << "\n\n";
        rfs << "=== Reachable cmp/sub 0xC0000005 (" << veh_cmps.size() << ") ===\n";
        for (std::size_t i = 0; i < std::min<std::size_t>(veh_cmps.size(), 64); ++i) {
            rfs << "  0x" << std::hex << veh_cmps[i] << std::dec << "\n";
        }
        rfs << "\n=== Reachable syscalls (" << syscalls.size() << ") ===\n";
        for (std::size_t i = 0; i < std::min<std::size_t>(syscalls.size(), 128); ++i) {
            rfs << "  0x" << std::hex << syscalls[i] << std::dec << "\n";
        }
    }

    std::cout << "[+] Blocks=" << block_count << ", Insns=" << insn_count
              << ", Reachable=" << std::fixed << std::setprecision(2) << (100.0 * reachable_bytes / byf_vsz) << "%\n";
    std::cout << "[+] Reachable cmp/sub 0xC0000005: " << veh_cmps.size()
              << " | Reachable syscalls: " << syscalls.size() << "\n";
    std::cout << "[+] Cleaned DLL: " << out_path.string() << "\n";
    std::cout << "[+] Trace report: " << rep_path.string() << "\n";
    return 0;
}
