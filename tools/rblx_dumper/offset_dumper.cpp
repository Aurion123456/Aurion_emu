// tools/rblx_dumper/offset_dumper.cpp
// Update-proof C++20 offset, RTTI vtable, and anchor dumper for decrypted RobloxPlayerBeta.exe.

#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <capstone/capstone.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <unordered_map>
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

    bool load() {
        mod = LoadLibraryA("capstone.dll");
        if (!mod) return false;
        open = reinterpret_cast<decltype(open)>(GetProcAddress(mod, "cs_open"));
        close = reinterpret_cast<decltype(close)>(GetProcAddress(mod, "cs_close"));
        option = reinterpret_cast<decltype(option)>(GetProcAddress(mod, "cs_option"));
        disasm = reinterpret_cast<decltype(disasm)>(GetProcAddress(mod, "cs_disasm"));
        free = reinterpret_cast<decltype(free)>(GetProcAddress(mod, "cs_free"));
        return open && close && option && disasm && free;
    }

    ~CapstoneApi() {
        if (mod) FreeLibrary(mod);
    }
};

struct RttiVtable {
    std::string demangled;
    std::uint32_t vtable_rva = 0;
    std::uint32_t col_rva = 0;
};

struct AnchorMatch {
    std::string name;
    std::uint32_t str_rva = 0;
    std::uint32_t xref_rva = 0;
    std::uint32_t func_rva = 0;
    std::vector<std::uint32_t> data_ptrs;
    std::vector<std::uint32_t> field_disps;
};

struct FFlagEntry {
    std::string name;
    std::uint32_t value_rva = 0;
};

bool is_valid_fflag_name(const char* s, std::size_t len) {
    if (len < 3 || len > 128) return false;
    if (!((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z') || s[0] == '_')) return false;
    for (std::size_t i = 1; i < len; ++i) {
        const char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
            return false;
        }
    }
    return true;
}

std::vector<FFlagEntry> discover_fflags(const std::vector<std::uint8_t>& data,
                                        std::uint64_t img_base,
                                        const PeSectionInfo& rdata,
                                        const PeSectionInfo& data_sec) {
    std::map<std::string, std::uint32_t> found;
    const std::uint32_t r_start = rdata.va;
    const std::uint32_t r_end = std::min<std::uint32_t>(rdata.va + rdata.vsz, static_cast<std::uint32_t>(data.size()));
    const std::uint32_t d_start = data_sec.va;
    const std::uint32_t d_end = std::min<std::uint32_t>(data_sec.va + data_sec.vsz, static_cast<std::uint32_t>(data.size()));

    for (std::uint32_t pos = d_start + 8; pos + 16 <= d_end; pos += 8) {
        std::uint64_t ptr = 0, len = 0;
        std::memcpy(&ptr, data.data() + pos, 8);
        std::memcpy(&len, data.data() + pos + 8, 8);
        if (len < 3 || len > 128) continue;
        if (ptr < img_base + r_start || ptr >= img_base + r_end) continue;
        const std::uint32_t str_rva = static_cast<std::uint32_t>(ptr - img_base);
        if (str_rva + len + 1 > r_end) continue;
        const char* s = reinterpret_cast<const char*>(data.data() + str_rva);
        if (s[len] != '\0') continue;
        if (!is_valid_fflag_name(s, static_cast<std::size_t>(len))) continue;
        found.try_emplace(std::string(s, static_cast<std::size_t>(len)), pos - 8);
    }

    std::vector<FFlagEntry> out;
    out.reserve(found.size());
    for (auto& [nm, rva] : found) {
        out.push_back({nm, rva});
    }
    return out;
}

std::string demangle_msvc_rtti(const std::string& raw) {
    // raw is inside ".?AV<name>@@" -> e.g. "DataModel@RBX"
    std::vector<std::string> parts;
    std::size_t start = 0;
    while (start <= raw.size()) {
        std::size_t at = raw.find('@', start);
        if (at == std::string::npos) {
            if (start < raw.size()) parts.push_back(raw.substr(start));
            break;
        }
        if (at > start) parts.push_back(raw.substr(start, at - start));
        start = at + 1;
    }
    if (parts.empty()) return raw;
    std::reverse(parts.begin(), parts.end());
    std::string out;
    for (std::size_t i = 0; i < parts.size(); ++i) {
        if (i > 0) out += "::";
        out += parts[i];
    }
    return out;
}

std::string sanitize_ident(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
            out.push_back(c);
        } else {
            out.push_back('_');
        }
    }
    return out;
}

bool parse_pe64(const std::vector<std::uint8_t>& data,
                std::uint64_t& img_base,
                std::uint32_t& ep,
                std::vector<PeSectionInfo>& secs,
                std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY>& funcs) {
    if (data.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(data.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (static_cast<std::size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > data.size()) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(data.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    img_base = nt->OptionalHeader.ImageBase;
    ep = nt->OptionalHeader.AddressOfEntryPoint;

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    secs.clear();
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char nm[9]{};
        std::memcpy(nm, sec[i].Name, 8);
        secs.push_back({nm, sec[i].VirtualAddress, sec[i].Misc.VirtualSize, sec[i].PointerToRawData, sec[i].SizeOfRawData});
    }

    funcs.clear();
    const auto& exc = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc.VirtualAddress != 0 && exc.Size >= sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY)) {
        const std::uint32_t cnt = exc.Size / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
        for (std::uint32_t i = 0; i < cnt; ++i) {
            const std::size_t off = exc.VirtualAddress + i * sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
            if (off + sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY) > data.size()) break;
            IMAGE_RUNTIME_FUNCTION_ENTRY rf{};
            std::memcpy(&rf, data.data() + off, sizeof(rf));
            funcs.push_back(rf);
        }
        std::sort(funcs.begin(), funcs.end(), [](const auto& a, const auto& b) {
            return a.BeginAddress < b.BeginAddress;
        });
    }
    return true;
}

std::uint32_t find_enclosing_func(const std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY>& funcs, std::uint32_t rva) {
    if (funcs.empty()) return 0;
    auto it = std::upper_bound(funcs.begin(), funcs.end(), rva, [](std::uint32_t v, const auto& rf) {
        return v < rf.BeginAddress;
    });
    if (it == funcs.begin()) return 0;
    --it;
    if (rva >= it->BeginAddress && rva < it->EndAddress) return it->BeginAddress;
    return 0;
}

std::vector<RttiVtable> discover_rtti_vtables(const std::vector<std::uint8_t>& data,
                                              std::uint64_t img_base,
                                              const PeSectionInfo& rdata,
                                              const PeSectionInfo& data_sec) {
    // Map TypeDescriptor RVA -> demangled name
    std::unordered_map<std::uint32_t, std::string> td_names;
    const std::uint32_t d_end = std::min<std::uint32_t>(data_sec.va + data_sec.vsz, static_cast<std::uint32_t>(data.size()));
    for (std::uint32_t pos = data_sec.va + 16; pos + 8 < d_end; ++pos) {
        if (data[pos] == '.' && data[pos + 1] == '?' && data[pos + 2] == 'A' &&
            (data[pos + 3] == 'V' || data[pos + 3] == 'U')) {
            const std::uint32_t td_rva = pos - 16;
            std::size_t len = 0;
            while (pos + 4 + len < d_end && len < 200) {
                if (data[pos + 4 + len] == '@' && pos + 5 + len < d_end && data[pos + 5 + len] == '@') {
                    break;
                }
                ++len;
            }
            if (len > 0 && len < 200) {
                std::string raw(reinterpret_cast<const char*>(data.data() + pos + 4), len);
                td_names.emplace(td_rva, demangle_msvc_rtti(raw));
            }
        }
    }

    // Scan .rdata for COLs (signature == 1, offset-based x64 RTTICompleteObjectLocator)
    // struct RTTICompleteObjectLocator { DWORD signature; DWORD offset; DWORD cdOffset; DWORD pTypeDescriptor; DWORD pClassDescriptor; DWORD pSelf; };
    std::unordered_map<std::uint64_t, std::pair<std::uint32_t, std::string>> col_va_to_name;
    const std::uint32_t r_end = std::min<std::uint32_t>(rdata.va + rdata.vsz, static_cast<std::uint32_t>(data.size()));
    for (std::uint32_t rva = rdata.va; rva + 24 <= r_end; rva += 4) {
        std::uint32_t sig = 0, td_rva = 0, p_self = 0;
        std::memcpy(&sig, data.data() + rva, 4);
        if (sig != 1) continue;
        std::memcpy(&td_rva, data.data() + rva + 12, 4);
        std::memcpy(&p_self, data.data() + rva + 20, 4);
        if (p_self != rva) continue;
        auto it = td_names.find(td_rva);
        if (it != td_names.end()) {
            col_va_to_name.emplace(img_base + rva, std::make_pair(rva, it->second));
        }
    }

    // Scan .rdata for vtable[-1] == col_va
    std::vector<RttiVtable> out;
    for (std::uint32_t rva = rdata.va; rva + 16 <= r_end; rva += 8) {
        std::uint64_t ptr = 0;
        std::memcpy(&ptr, data.data() + rva, 8);
        auto it = col_va_to_name.find(ptr);
        if (it != col_va_to_name.end()) {
            out.push_back({it->second.second, rva + 8, it->second.first});
        }
    }
    return out;
}

bool find_roblox_live(DWORD& out_pid, std::uint64_t& out_base) {
    out_pid = 0;
    out_base = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"RobloxPlayerBeta.exe") == 0) {
                out_pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    if (!out_pid) return false;

    HANDLE msnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, out_pid);
    if (msnap == INVALID_HANDLE_VALUE) return false;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(msnap, &me)) {
        do {
            if (_wcsicmp(me.szModule, L"RobloxPlayerBeta.exe") == 0) {
                out_base = reinterpret_cast<std::uint64_t>(me.modBaseAddr);
                break;
            }
        } while (Module32NextW(msnap, &me));
    }
    CloseHandle(msnap);
    return out_base != 0;
}

std::string read_live_cstr(HANDLE proc, std::uint64_t addr) {
    if (addr < 0x10000ULL || addr > 0x7FFFFFFFFFFFULL) return {};
    char buf[128]{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(addr), buf, sizeof(buf) - 1, &got) || got == 0) return {};
    buf[got] = '\0';
    std::size_t len = std::strlen(buf);
    if (len < 1 || len > 100) return {};
    for (std::size_t i = 0; i < len; ++i) {
        if (static_cast<unsigned char>(buf[i]) < 0x20 || static_cast<unsigned char>(buf[i]) >= 0x7F) return {};
    }
    return std::string(buf, len);
}

std::uint64_t read_live_u64(HANDLE proc, std::uint64_t addr) {
    std::uint64_t v = 0;
    SIZE_T got = 0;
    if (!ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(addr), &v, sizeof(v), &got) || got != sizeof(v)) return 0;
    return v;
}

std::map<std::string, std::map<std::string, std::uint32_t>> discover_property_offsets(
    const std::vector<std::uint8_t>& data,
    std::uint64_t img_base,
    const PeSectionInfo& text_sec,
    const PeSectionInfo& rdata_sec,
    const PeSectionInfo& data_sec,
    CapstoneApi& cs,
    csh cs_handle) {
    std::map<std::string, std::map<std::string, std::uint32_t>> result;

    DWORD pid = 0;
    std::uint64_t live_base = 0;
    if (!find_roblox_live(pid, live_base)) return result;

    HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc) return result;

    // 1. Find all TypedPropertyDescriptor vtable RVAs in .rdata (vt[1] starts with 48 8B 89 B8 00 00 00)
    std::unordered_set<std::uint64_t> prop_vt_vas;
    const std::uint32_t r_end = std::min<std::uint32_t>(rdata_sec.va + rdata_sec.vsz, static_cast<std::uint32_t>(data.size()));
    const std::uint32_t t_end = std::min<std::uint32_t>(text_sec.va + text_sec.vsz, static_cast<std::uint32_t>(data.size()));
    for (std::uint32_t rva = rdata_sec.va; rva + 24 <= r_end; rva += 8) {
        std::uint64_t vt1 = 0;
        std::memcpy(&vt1, data.data() + rva + 8, 8);
        if (vt1 < img_base + text_sec.va || vt1 >= img_base + t_end) continue;
        const std::uint32_t fn_rva = static_cast<std::uint32_t>(vt1 - img_base);
        if (fn_rva + 7 <= t_end &&
            data[fn_rva] == 0x48 && data[fn_rva + 1] == 0x8B && data[fn_rva + 2] == 0x89 &&
            data[fn_rva + 3] == 0xB8 && data[fn_rva + 4] == 0x00 && data[fn_rva + 5] == 0x00 && data[fn_rva + 6] == 0x00) {
            prop_vt_vas.insert(live_base + rva);
        }
    }

    // 2. Read live .data section
    std::vector<std::uint8_t> live_data(data_sec.vsz, 0);
    for (std::uint32_t off = 0; off < data_sec.vsz; off += 0x1000) {
        const std::uint32_t sz = std::min<std::uint32_t>(0x1000, data_sec.vsz - off);
        SIZE_T got = 0;
        ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(live_base + data_sec.va + off), live_data.data() + off, sz, &got);
    }

    // 3. Walk every PropertyDescriptor in live .data
    const std::uint32_t live_size_est = rdata_sec.va + rdata_sec.vsz + 0x2000000;
    for (std::uint32_t off = 0; off + 0xC0 <= data_sec.vsz; off += 8) {
        std::uint64_t vt = 0;
        std::memcpy(&vt, live_data.data() + off, 8);
        if (!prop_vt_vas.count(vt)) continue;

        std::uint64_t prop_name_ptr = 0, cls_desc_ptr = 0, gs_ptr = 0;
        std::memcpy(&prop_name_ptr, live_data.data() + off + 0x08, 8);
        std::memcpy(&cls_desc_ptr, live_data.data() + off + 0x30, 8);
        std::memcpy(&gs_ptr, live_data.data() + off + 0xB8, 8);
        if (!prop_name_ptr || !cls_desc_ptr || !gs_ptr) continue;

        const std::string prop_name = read_live_cstr(proc, prop_name_ptr);
        if (prop_name.empty()) continue;
        const std::uint64_t cls_name_ptr = read_live_u64(proc, cls_desc_ptr + 0x08);
        const std::string cls_name = read_live_cstr(proc, cls_name_ptr);
        if (cls_name.empty()) continue;

        const std::uint64_t gs_vt = read_live_u64(proc, gs_ptr);
        const std::uint64_t wrapper_va = read_live_u64(proc, gs_vt + 0x18); // gs_vt[3]
        const std::uint64_t getter_va = read_live_u64(proc, gs_ptr + 0x08); // GetSet+8
        if (getter_va < live_base + text_sec.va || getter_va >= live_base + t_end) continue;

        std::uint32_t sub_off = 0;
        if (wrapper_va >= live_base + text_sec.va && wrapper_va < live_base + t_end) {
            const std::uint32_t wr_rva = static_cast<std::uint32_t>(wrapper_va - live_base);
            cs_insn* insns = nullptr;
            const size_t cnt = cs.disasm(cs_handle, data.data() + wr_rva, std::min<std::size_t>(48, t_end - wr_rva), wr_rva, 0, &insns);
            if (cnt > 0 && insns) {
                for (size_t i = 0; i < cnt; ++i) {
                    const cs_insn& ins = insns[i];
                    if (std::strcmp(ins.mnemonic, "lea") == 0 && ins.detail && ins.detail->x86.op_count == 2) {
                        const auto& op0 = ins.detail->x86.operands[0];
                        const auto& op1 = ins.detail->x86.operands[1];
                        if (op0.type == X86_OP_REG && op0.reg == X86_REG_RCX && op1.type == X86_OP_MEM &&
                            (op1.mem.base == X86_REG_RDX || op1.mem.base == X86_REG_RCX) &&
                            op1.mem.disp > 0 && op1.mem.disp < 0x2000) {
                            sub_off = static_cast<std::uint32_t>(op1.mem.disp);
                            break;
                        }
                    }
                    if (std::strcmp(ins.mnemonic, "jmp") == 0 || std::strcmp(ins.mnemonic, "ret") == 0) break;
                }
                cs.free(insns, cnt);
            }
        }

        const std::uint32_t gt_rva = static_cast<std::uint32_t>(getter_va - live_base);
        std::uint32_t field_off = 0;
        bool found_field = false;
        cs_insn* insns = nullptr;
        const size_t cnt = cs.disasm(cs_handle, data.data() + gt_rva, std::min<std::size_t>(64, t_end - gt_rva), gt_rva, 0, &insns);
        if (cnt > 0 && insns) {
            for (size_t i = 0; i < cnt; ++i) {
                const cs_insn& ins = insns[i];
                if (ins.detail) {
                    for (std::uint8_t op_i = 0; op_i < ins.detail->x86.op_count; ++op_i) {
                        const auto& op = ins.detail->x86.operands[op_i];
                        if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RCX &&
                            op.mem.disp >= 0x8 && op.mem.disp < 0x2000) {
                            field_off = static_cast<std::uint32_t>(op.mem.disp);
                            found_field = true;
                            break;
                        }
                    }
                }
                if (found_field || std::strcmp(ins.mnemonic, "ret") == 0) break;
            }
            cs.free(insns, cnt);
        }

        if (found_field) {
            result[cls_name].try_emplace(prop_name, sub_off + field_off);
        }
    }
    (void)live_size_est;
    CloseHandle(proc);
    return result;
}

struct LiveGlobalInfo {
    std::string name;
    std::uint32_t data_rva = 0;
    std::uint64_t live_obj = 0;
};

struct LuauLibTable {
    std::string lib_name;
    std::uint32_t table_rva = 0;
    std::vector<std::pair<std::string, std::uint32_t>> funcs;
};

std::string classify_luau_table(const std::vector<std::pair<std::string, std::uint32_t>>& ents) {
    auto has = [&](const char* k) {
        for (const auto& [nm, _] : ents) {
            if (nm == k) return true;
        }
        return false;
    };
    if (has("getfenv") && has("rawget")) return "Base";
    if (has("isfrozen") && has("concat")) return "Table";
    if (has("gmatch") && has("gsub")) return "String";
    if (has("isyieldable") && has("yield")) return "Coroutine";
    if (has("band") && has("bxor")) return "Bit32";
    if (has("readu8") && has("fromstring")) return "Buffer";
    if (has("atan2") && has("ldexp")) return "Math";
    if (has("codepoint") && has("graphemes")) return "Utf8";
    if (has("traceback") && has("getinfo")) return "Debug";
    if (has("difftime") && has("clock")) return "Os";
    if (has("cross") && has("magnitude")) return "Vector";
    if (has("defer") && has("spawn")) return "Task";
    return {};
}

std::vector<LuauLibTable> discover_luau_tables(const std::vector<std::uint8_t>& data,
                                               std::uint64_t img_base,
                                               const PeSectionInfo& text_sec,
                                               const PeSectionInfo& rdata_sec) {
    std::vector<LuauLibTable> out;
    const std::uint32_t r_start = rdata_sec.va;
    const std::uint32_t r_end = std::min<std::uint32_t>(rdata_sec.va + rdata_sec.vsz, static_cast<std::uint32_t>(data.size()));
    const std::uint32_t t_start = text_sec.va;
    const std::uint32_t t_end = std::min<std::uint32_t>(text_sec.va + text_sec.vsz, static_cast<std::uint32_t>(data.size()));

    auto read_ident = [&](std::uint64_t va) -> std::string {
        if (va < img_base + r_start || va >= img_base + r_end) return {};
        const std::uint32_t rva = static_cast<std::uint32_t>(va - img_base);
        std::size_t len = 0;
        while (rva + len < r_end && len < 32) {
            const char c = static_cast<char>(data[rva + len]);
            if (c == '\0') break;
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) return {};
            ++len;
        }
        if (len < 2 || len >= 32 || rva + len >= r_end || data[rva + len] != '\0') return {};
        return std::string(reinterpret_cast<const char*>(data.data() + rva), len);
    };

    std::uint32_t pos = r_start;
    while (pos + 16 * 4 <= r_end) {
        std::vector<std::pair<std::string, std::uint32_t>> ents;
        std::uint32_t cur = pos;
        while (cur + 16 <= r_end) {
            std::uint64_t sp = 0, fp = 0;
            std::memcpy(&sp, data.data() + cur, 8);
            std::memcpy(&fp, data.data() + cur + 8, 8);
            std::string nm = read_ident(sp);
            if (!nm.empty() && fp >= img_base + t_start && fp < img_base + t_end) {
                ents.emplace_back(std::move(nm), static_cast<std::uint32_t>(fp - img_base));
                cur += 16;
            } else {
                break;
            }
        }
        if (ents.size() >= 4 && cur + 16 <= r_end) {
            std::uint64_t n1 = 0, n2 = 0;
            std::memcpy(&n1, data.data() + cur, 8);
            std::memcpy(&n2, data.data() + cur + 8, 8);
            if (n1 == 0 && n2 == 0) {
                std::string lib = classify_luau_table(ents);
                if (!lib.empty()) {
                    out.push_back({std::move(lib), pos, std::move(ents)});
                }
                pos = cur + 16;
                continue;
            }
        }
        pos += 8;
    }
    return out;
}

std::vector<LiveGlobalInfo> discover_live_globals(
    const PeSectionInfo& data_sec,
    const std::map<std::string, std::uint32_t>& key_vtables,
    std::uint32_t& out_view_matrix_off) {
    std::vector<LiveGlobalInfo> out;
    out_view_matrix_off = 0;

    DWORD pid = 0;
    std::uint64_t live_base = 0;
    if (!find_roblox_live(pid, live_base)) return out;
    HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!proc) return out;

    std::unordered_map<std::uint64_t, std::string> target_vts;
    for (const auto& [cls, vt_rva] : key_vtables) {
        target_vts.emplace(live_base + vt_rva, cls);
    }

    std::vector<std::uint8_t> live_data(data_sec.vsz, 0);
    for (std::uint32_t off = 0; off < data_sec.vsz; off += 0x1000) {
        const std::uint32_t sz = std::min<std::uint32_t>(0x1000, data_sec.vsz - off);
        SIZE_T got = 0;
        ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(live_base + data_sec.va + off), live_data.data() + off, sz, &got);
    }

    std::unordered_set<std::string> seen;
    for (std::uint32_t off = 0; off + 8 <= data_sec.vsz; off += 8) {
        std::uint64_t ptr = 0;
        std::memcpy(&ptr, live_data.data() + off, 8);
        if (ptr < 0x10000ULL || ptr > 0x7FFFFFFFFFFFULL) continue;
        const std::uint64_t vt = read_live_u64(proc, ptr);
        auto it = target_vts.find(vt);
        if (it != target_vts.end() && seen.insert(it->second).second) {
            out.push_back({it->second, data_sec.va + off, ptr});
            if (it->second == "RBX::Graphics::VisualEngine") {
                std::vector<std::uint8_t> ve_buf(0x800, 0);
                SIZE_T got = 0;
                if (ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(ptr), ve_buf.data(), ve_buf.size(), &got) && got >= 0x200) {
                    for (std::uint32_t vo = 0x100; vo + 64 <= got; vo += 4) {
                        float m[16]{};
                        std::memcpy(m, ve_buf.data() + vo, 64);
                        int nonzero = 0;
                        bool sane = true;
                        for (int k = 0; k < 16; ++k) {
                            if (!(m[k] > -10000.0f && m[k] < 10000.0f)) { sane = false; break; }
                            if (m[k] > 0.001f || m[k] < -0.001f) ++nonzero;
                        }
                        if (sane && nonzero >= 6 && (m[15] > 0.99f && m[15] < 1.01f)) {
                            out_view_matrix_off = vo;
                            break;
                        }
                    }
                }
            }
        }
    }

    CloseHandle(proc);
    return out;
}

} // namespace

int main(int argc, char** argv) {
    const fs::path in_path = (argc > 1) ? fs::path(argv[1]) : fs::path("dump_out/RobloxPlayerBeta.exe.decrypted.exe");
    const fs::path out_dir = in_path.parent_path();
    const fs::path hpp_path = out_dir / "offsets.hpp";
    const fs::path json_path = out_dir / "offsets.json";

    CapstoneApi cs;
    if (!cs.load()) {
        std::cerr << "[!] Failed to load capstone.dll\n";
        return 1;
    }

    std::ifstream ifs(in_path, std::ios::binary);
    if (!ifs) {
        std::cerr << "[!] Failed to open: " << in_path.string() << "\n";
        return 1;
    }
    std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    std::uint64_t img_base = 0;
    std::uint32_t ep = 0;
    std::vector<PeSectionInfo> secs;
    std::vector<IMAGE_RUNTIME_FUNCTION_ENTRY> funcs;
    if (!parse_pe64(data, img_base, ep, secs, funcs)) {
        std::cerr << "[!] Invalid PE64\n";
        return 1;
    }

    const PeSectionInfo* text_sec = nullptr;
    const PeSectionInfo* rdata_sec = nullptr;
    const PeSectionInfo* data_sec = nullptr;
    for (const auto& s : secs) {
        if (s.name == ".text") text_sec = &s;
        else if (s.name == ".rdata") rdata_sec = &s;
        else if (s.name == ".data") data_sec = &s;
    }
    if (!text_sec || !rdata_sec || !data_sec) {
        std::cerr << "[!] Missing required PE sections (.text/.rdata/.data)\n";
        return 1;
    }

    std::cout << "[*] Loaded " << in_path.filename().string()
              << " | ImageBase=0x" << std::hex << img_base
              << " | EP=0x" << ep
              << " | .pdata=" << std::dec << funcs.size() << " funcs\n";

    // 1. Discover RTTI VTables & FFlags
    auto vtables = discover_rtti_vtables(data, img_base, *rdata_sec, *data_sec);
    std::cout << "[+] Discovered " << vtables.size() << " MSVC RTTI VTables.\n";
    auto fflags = discover_fflags(data, img_base, *rdata_sec, *data_sec);
    std::cout << "[+] Discovered " << fflags.size() << " FFlags.\n";

    // 2. Find exact anchor strings in .rdata
    const std::vector<std::string> anchor_names = {
        "VisualEngine", "RenderJob", "TaskScheduler", "DataModel", "Workspace",
        "LocalPlayer", "WalkSpeed", "JumpPower", "MaxHealth", "Health",
        "CFrame", "Primitive", "ScriptContext", "PlaceId", "GameId",
        "DisplayName", "CurrentCamera", "Team", "UserId", "RenderView",
        "ClassName", "Parent", "Name", "GraphicsMode", "VideoMemory"
    };

    std::unordered_map<std::uint32_t, std::string> target_str_rvas;
    const std::uint32_t r_end = std::min<std::uint32_t>(rdata_sec->va + rdata_sec->vsz, static_cast<std::uint32_t>(data.size()));
    for (const auto& s : anchor_names) {
        const std::size_t slen = s.size() + 1;
        for (std::uint32_t pos = rdata_sec->va; pos + slen <= r_end; ++pos) {
            if (std::memcmp(data.data() + pos, s.c_str(), slen) == 0 &&
                (pos == rdata_sec->va || data[pos - 1] == 0)) {
                target_str_rvas.emplace(pos, s);
            }
        }
    }

    // 3. Scan .text for RIP-relative LEA/MOV pointing to target_str_rvas
    csh handle = 0;
    if (cs.open(CS_ARCH_X86, CS_MODE_64, &handle) != CS_ERR_OK) {
        std::cerr << "[!] cs_open failed\n";
        return 1;
    }
    cs.option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    std::map<std::string, std::vector<AnchorMatch>> anchor_results;
    const std::uint32_t t_end = std::min<std::uint32_t>(text_sec->va + text_sec->vsz, static_cast<std::uint32_t>(data.size()));
    const std::uint32_t d_start = data_sec->va;
    const std::uint32_t d_end = data_sec->va + data_sec->vsz;

    for (std::uint32_t pos = text_sec->va; pos + 7 <= t_end; ++pos) {
        // Fast filter: REX.W/REX.WR + LEA (8D) + ModRM rip-relative (mod==00, rm==101 -> (b & 0xC7) == 0x05)
        if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
            std::int32_t disp = 0;
            std::memcpy(&disp, data.data() + pos + 3, 4);
            const std::int64_t tgt = static_cast<std::int64_t>(pos) + 7 + disp;
            if (tgt >= rdata_sec->va && tgt < r_end) {
                auto it = target_str_rvas.find(static_cast<std::uint32_t>(tgt));
                if (it != target_str_rvas.end()) {
                    auto& vec = anchor_results[it->second];
                    if (vec.size() >= 8) continue;

                    AnchorMatch am;
                    am.name = it->second;
                    am.str_rva = it->first;
                    am.xref_rva = pos;
                    am.func_rva = find_enclosing_func(funcs, pos);

                    // Disassemble window around xref to extract .data globals & struct field offsets
                    const std::uint32_t win_start = (pos > text_sec->va + 0x40) ? (pos - 0x40) : text_sec->va;
                    const std::uint32_t win_end = std::min<std::uint32_t>(pos + 0x80, t_end);
                    cs_insn* insns = nullptr;
                    const size_t cnt = cs.disasm(handle, data.data() + win_start, win_end - win_start, win_start, 0, &insns);
                    if (cnt > 0 && insns) {
                        for (size_t i = 0; i < cnt; ++i) {
                            const cs_insn& ins = insns[i];
                            if (!ins.detail) continue;
                            for (std::uint8_t op_i = 0; op_i < ins.detail->x86.op_count; ++op_i) {
                                const auto& op = ins.detail->x86.operands[op_i];
                                if (op.type == X86_OP_MEM) {
                                    if (op.mem.base == X86_REG_RIP) {
                                        const std::int64_t m_tgt = static_cast<std::int64_t>(ins.address) + ins.size + op.mem.disp;
                                        if (m_tgt >= d_start && m_tgt < d_end) {
                                            am.data_ptrs.push_back(static_cast<std::uint32_t>(m_tgt));
                                        }
                                    } else if (op.mem.base != X86_REG_RSP && op.mem.base != X86_REG_RBP &&
                                               op.mem.disp >= 0x10 && op.mem.disp <= 0x1000) {
                                        am.field_disps.push_back(static_cast<std::uint32_t>(op.mem.disp));
                                    }
                                }
                            }
                        }
                        cs.free(insns, cnt);
                    }
                    vec.push_back(std::move(am));
                }
            }
        }
    }
    // 4. Discover live PropertyDescriptor offsets (rbxoffsets.hpp)
    auto prop_offsets = discover_property_offsets(data, img_base, *text_sec, *rdata_sec, *data_sec, cs, handle);
    cs.close(&handle);

    // Select key VTables (RBX + RakNet)
    const std::vector<std::string> key_classes = {
        "RBX::DataModel", "RBX::Workspace", "RBX::Instance", "RBX::PVInstance",
        "RBX::Players", "RBX::Player", "RBX::Humanoid", "RBX::PartInstance",
        "RBX::Camera", "RBX::ScriptContext", "RBX::TaskScheduler",
        "RBX::Graphics::VisualEngine", "RBX::Lighting", "RBX::ReplicatedStorage",
        "RBX::RunService", "RBX::UserInputService", "RBX::GuiObject", "RBX::Mouse",
        "RakNet::RakPeer", "RBX::NetworkBase::RbxTransportConnection", "RBX::Network::Client"
    };
    std::map<std::string, std::uint32_t> key_vtables;
    std::vector<std::uint32_t> client_vtables;
    std::uint32_t sig_wait_vt = 0, sig_fn_vt = 0, sig_fn_alt_vt = 0;
    std::uint32_t f_vt_int = 0, f_vt_dyn_int = 0, f_vt_str = 0, f_vt_bool = 0, f_vt_dyn_bool = 0, f_vt_chan = 0;
    for (const auto& vt : vtables) {
        if (vt.demangled == "RBX::Lua::WaitScriptSlot" && !sig_wait_vt) sig_wait_vt = vt.vtable_rva;
        else if (vt.demangled.find("FunctionScriptSlotImpl@$00") != std::string::npos && !sig_fn_alt_vt) sig_fn_alt_vt = vt.vtable_rva;
        else if (vt.demangled.find("FunctionScriptSlotImpl@$0A") != std::string::npos && !sig_fn_vt) sig_fn_vt = vt.vtable_rva;
        else if (vt.demangled == "FLog::?$ValueGetSet@H" && !f_vt_int) f_vt_int = vt.vtable_rva;
        else if (vt.demangled == "FInt::?$ValueGetSet@VValue" && !f_vt_dyn_int) f_vt_dyn_int = vt.vtable_rva;
        else if (vt.demangled.find("ValueGetSet@V?$basic_string") != std::string::npos && !f_vt_str) f_vt_str = vt.vtable_rva;
        else if (vt.demangled == "FLog::?$ValueGetSet@_N" && !f_vt_bool) f_vt_bool = vt.vtable_rva;
        else if (vt.demangled == "FFlag::?$ValueGetSet@VValue" && !f_vt_dyn_bool) f_vt_dyn_bool = vt.vtable_rva;
        else if (vt.demangled == "FLog::?$ValueGetSet@UChannel" && !f_vt_chan) f_vt_chan = vt.vtable_rva;
        else if (vt.demangled == "RBX::Network::Client") {
            client_vtables.push_back(vt.vtable_rva);
        }
        for (const auto& kc : key_classes) {
            if (vt.demangled == kc && !key_vtables.count(kc)) {
                key_vtables[kc] = vt.vtable_rva;
            }
        }
    }

    // Lookup specific FFlags for Offsets::Flags
    std::unordered_map<std::string, std::uint32_t> fflag_map;
    for (const auto& ff : fflags) fflag_map.emplace(ff.name, ff.value_rva);

    auto read_vt_slot = [&](std::uint32_t vt_rva, std::uint32_t slot) -> std::uint32_t {
        const std::size_t off = static_cast<std::size_t>(vt_rva) + static_cast<std::size_t>(slot) * 8;
        if (off + 8 > data.size()) return 0;
        std::uint64_t val = 0;
        std::memcpy(&val, data.data() + off, 8);
        if (val >= img_base + text_sec->va && val < img_base + t_end) {
            return static_cast<std::uint32_t>(val - img_base);
        }
        return 0;
    };

    auto find_func_by_substr = [&](const char* needle) -> std::uint32_t {
        const std::size_t nlen = std::strlen(needle);
        std::unordered_set<std::uint32_t> str_rvas;
        for (std::uint32_t pos = rdata_sec->va; pos + nlen <= r_end; ++pos) {
            if (std::memcmp(data.data() + pos, needle, nlen) == 0) {
                str_rvas.insert(pos);
                if (str_rvas.size() >= 8) break;
            }
        }
        if (str_rvas.empty()) return 0;
        for (std::uint32_t pos = text_sec->va; pos + 7 <= t_end; ++pos) {
            if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
                std::int32_t disp = 0;
                std::memcpy(&disp, data.data() + pos + 3, 4);
                const std::int64_t tgt = static_cast<std::int64_t>(pos) + 7 + disp;
                if (tgt >= rdata_sec->va && tgt < r_end && str_rvas.count(static_cast<std::uint32_t>(tgt))) {
                    const std::uint32_t fn = find_enclosing_func(funcs, pos);
                    if (fn != 0) return fn;
                }
            }
        }
        return 0;
    };

    auto find_all_funcs_by_substr = [&](const char* needle) -> std::vector<std::uint32_t> {
        std::vector<std::uint32_t> out;
        const std::size_t nlen = std::strlen(needle);
        std::unordered_set<std::uint32_t> str_rvas;
        for (std::uint32_t pos = rdata_sec->va; pos + nlen <= r_end; ++pos) {
            if (std::memcmp(data.data() + pos, needle, nlen) == 0) {
                str_rvas.insert(pos);
                if (str_rvas.size() >= 8) break;
            }
        }
        if (str_rvas.empty()) return out;
        for (std::uint32_t pos = text_sec->va; pos + 7 <= t_end; ++pos) {
            if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
                std::int32_t disp = 0;
                std::memcpy(&disp, data.data() + pos + 3, 4);
                const std::int64_t tgt = static_cast<std::int64_t>(pos) + 7 + disp;
                if (tgt >= rdata_sec->va && tgt < r_end && str_rvas.count(static_cast<std::uint32_t>(tgt))) {
                    const std::uint32_t fn = find_enclosing_func(funcs, pos);
                    if (fn != 0) out.push_back(fn);
                }
            }
        }
        return out;
    };

    const std::uint32_t fn_sc_resume = find_func_by_substr("Script execution cancelled");
    const std::uint32_t fn_conn_disc = find_func_by_substr("Function Connection.Disconnect is not safe to ca");
    const std::uint32_t fn_task_defer = find_func_by_substr("too small.");

    // Task::Spawn, Delay, Wait, Cancel follow TaskDefer in .pdata
    std::uint32_t fn_task_spawn = 0, fn_task_delay = 0, fn_task_wait = 0, fn_task_cancel = 0;
    if (fn_task_defer != 0) {
        for (std::size_t i = 0; i + 4 < funcs.size(); ++i) {
            if (funcs[i].BeginAddress == fn_task_defer) {
                fn_task_spawn = funcs[i + 1].BeginAddress;
                fn_task_delay = funcs[i + 2].BeginAddress;
                fn_task_wait = funcs[i + 3].BeginAddress;
                fn_task_cancel = funcs[i + 4].BeginAddress;
                break;
            }
        }
    }

    // GetScriptVMState: "serializationCounterOver10KBVer5" inside function containing `mov eax, [rcx+disp32]`, `cmp eax, 3`, `add rcx, imm32`, `add rax, imm32`
    std::uint32_t fn_get_vm_state = 0;
    std::uint32_t luau_global_states_off = 0, luau_enc_state_off = 0;
    for (std::uint32_t fn : find_all_funcs_by_substr("serializationCounterOver10KBVer5")) {
        bool has_mov_rcx = false, has_cmp3 = false;
        std::uint32_t gs_off = 0, es_off = 0;
        for (std::uint32_t pos = fn; pos + 7 <= std::min(fn + 0x40, t_end); ++pos) {
            if (data[pos] == 0x8B && data[pos + 1] == 0x81) has_mov_rcx = true;
            if (data[pos] == 0x83 && data[pos + 1] == 0xF8 && data[pos + 2] == 0x03) has_cmp3 = true;
            if (data[pos] == 0x48 && data[pos + 1] == 0x81 && data[pos + 2] == 0xC1 && gs_off == 0) {
                std::memcpy(&gs_off, data.data() + pos + 3, 4);
            }
            if (data[pos] == 0x48 && data[pos + 1] == 0x05 && es_off == 0) {
                std::memcpy(&es_off, data.data() + pos + 2, 4);
            }
        }
        if (has_mov_rcx && has_cmp3 && gs_off != 0 && es_off != 0) {
            fn_get_vm_state = fn;
            luau_global_states_off = gs_off;
            luau_enc_state_off = es_off;
            break;
        }
    }

    // LuaVMLoad: called in the same caller function shortly after GetScriptVMState
    std::uint32_t fn_lua_vm_load = 0;
    if (fn_get_vm_state != 0) {
        for (std::uint32_t pos = text_sec->va; pos + 5 <= t_end; ++pos) {
            if (data[pos] == 0xE8) {
                std::int32_t rel = 0;
                std::memcpy(&rel, data.data() + pos + 1, 4);
                if (static_cast<std::int64_t>(pos) + 5 + rel == fn_get_vm_state) {
                    const std::uint32_t caller_fn = find_enclosing_func(funcs, pos);
                    if (caller_fn != 0) {
                        for (std::uint32_t c = pos + 5; c + 5 <= std::min(pos + 0x250, t_end); ++c) {
                            if (data[c] == 0xE8) {
                                std::int32_t r2 = 0;
                                std::memcpy(&r2, data.data() + c + 1, 4);
                                const std::int64_t tgt = static_cast<std::int64_t>(c) + 5 + r2;
                                if (tgt >= text_sec->va && tgt < t_end && tgt != fn_get_vm_state) {
                                    // Heuristic: LuaVMLoad is near GetScriptVMState in 0x2000000..0x2100000
                                    if (tgt >= 0x1F00000 && tgt <= 0x2200000 && std::abs(static_cast<std::int64_t>(tgt) - fn_get_vm_state) < 0x20000) {
                                        fn_lua_vm_load = static_cast<std::uint32_t>(tgt);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if (fn_lua_vm_load) break;
                }
            }
        }
    }

    // InstanceBridge::Push + lua_checkstack + luaO_pushfstring via "stack overflow"
    std::uint32_t fn_ib_push = 0, fn_checkstack = 0, fn_pushfstring = 0;
    {
        const char* so_str = "stack overflow";
        const std::size_t so_len = std::strlen(so_str) + 1;
        std::unordered_set<std::uint32_t> so_rvas;
        for (std::uint32_t pos = rdata_sec->va; pos + so_len <= r_end; ++pos) {
            if (std::memcmp(data.data() + pos, so_str, so_len) == 0 && (pos == rdata_sec->va || data[pos - 1] == 0)) {
                so_rvas.insert(pos);
            }
        }
        for (std::uint32_t pos = 0x1800000; pos + 7 <= std::min<std::uint32_t>(0x2800000, t_end); ++pos) {
            if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
                std::int32_t disp = 0;
                std::memcpy(&disp, data.data() + pos + 3, 4);
                const std::int64_t tgt = static_cast<std::int64_t>(pos) + 7 + disp;
                if (tgt >= rdata_sec->va && tgt < r_end && so_rvas.count(static_cast<std::uint32_t>(tgt))) {
                    const std::uint32_t fn = find_enclosing_func(funcs, pos);
                    if (fn == 0) continue;
                    bool has_add10 = false;
                    for (std::uint32_t k = fn; k + 4 <= std::min(pos, t_end); ++k) {
                        if (data[k] == 0x48 && data[k + 1] == 0x83 && data[k + 2] == 0xC0 && data[k + 3] == 0x10) {
                            has_add10 = true;
                            break;
                        }
                    }
                    if (!has_add10) continue;
                    std::uint32_t cs_call = 0, pf_call = 0;
                    for (std::uint32_t k = fn; k + 5 <= pos; ++k) {
                        if (data[k] == 0xE8) {
                            std::int32_t rel = 0;
                            std::memcpy(&rel, data.data() + k + 1, 4);
                            cs_call = static_cast<std::uint32_t>(static_cast<std::int64_t>(k) + 5 + rel);
                        }
                    }
                    for (std::uint32_t k = pos + 7; k + 5 <= std::min(pos + 0x20, t_end); ++k) {
                        if (data[k] == 0xE8) {
                            std::int32_t rel = 0;
                            std::memcpy(&rel, data.data() + k + 1, 4);
                            pf_call = static_cast<std::uint32_t>(static_cast<std::int64_t>(k) + 5 + rel);
                            break;
                        }
                    }
                    if (cs_call && pf_call && cs_call != pf_call && pf_call >= 0x2560000 && pf_call <= 0x2570000) {
                        fn_ib_push = fn;
                        fn_checkstack = cs_call;
                        fn_pushfstring = pf_call;
                        break;
                    }
                }
            }
        }
    }

    auto find_all_funcs_by_exact_str = [&](const char* exact) -> std::vector<std::uint32_t> {
        std::vector<std::uint32_t> out;
        const std::size_t nlen = std::strlen(exact) + 1;
        std::unordered_set<std::uint32_t> str_rvas;
        for (std::uint32_t pos = rdata_sec->va; pos + nlen <= r_end; ++pos) {
            if (std::memcmp(data.data() + pos, exact, nlen) == 0 && (pos == rdata_sec->va || data[pos - 1] == 0)) {
                str_rvas.insert(pos);
            }
        }
        if (str_rvas.empty()) return out;
        for (std::uint32_t pos = text_sec->va; pos + 7 <= t_end; ++pos) {
            if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
                std::int32_t disp = 0;
                std::memcpy(&disp, data.data() + pos + 3, 4);
                const std::int64_t tgt = static_cast<std::int64_t>(pos) + 7 + disp;
                if (tgt >= rdata_sec->va && tgt < r_end && str_rvas.count(static_cast<std::uint32_t>(tgt))) {
                    const std::uint32_t fn = find_enclosing_func(funcs, pos);
                    if (fn != 0) out.push_back(fn);
                }
            }
        }
        return out;
    };

    // RobloxThread::GetCapabilities & IdentityPtr
    std::uint32_t fn_get_caps = 0, rbx_identity_ptr = 0;
    for (std::uint32_t pos = 0x1D00000; pos + 16 <= std::min<std::uint32_t>(0x1F00000, t_end); ++pos) {
        if (data[pos] == 0x48 && data[pos + 1] == 0x63 && data[pos + 2] == 0x01 &&
            data[pos + 3] == 0x83 && data[pos + 4] == 0xF8) {
            for (std::uint32_t k = pos + 5; k + 10 <= std::min(pos + 0x40, t_end); ++k) {
                if (data[k] == 0x48 && data[k + 1] == 0xB8 &&
                    data[k + 8] == 0x00 && data[k + 9] == 0x10) {
                    fn_get_caps = pos;
                    for (std::uint32_t d = fn_get_caps; d + 7 <= std::min(fn_get_caps + 0x400, t_end); ++d) {
                        if ((data[d] == 0x48 || data[d] == 0x4C) && (data[d + 1] == 0x8B || data[d + 1] == 0x8D) && (data[d + 2] & 0xC7) == 0x05) {
                            std::int32_t disp = 0;
                            std::memcpy(&disp, data.data() + d + 3, 4);
                            const std::int64_t tgt = static_cast<std::int64_t>(d) + 7 + disp;
                            if (tgt >= d_start && tgt < d_end) {
                                rbx_identity_ptr = static_cast<std::uint32_t>(tgt);
                                break;
                            }
                        }
                    }
                    break;
                }
            }
            if (fn_get_caps) break;
        }
    }

    // luaD_rawrunprotected, LuaD_throw, luaG_runerrorL
    std::uint32_t fn_rawrunprotected = 0, fn_lua_throw = 0, fn_runerrorL = 0;
    for (std::uint32_t pos = 0x24C0000; pos + 16 <= std::min<std::uint32_t>(0x24E0000, t_end); ++pos) {
        if (data[pos] == 0x48 && data[pos + 1] == 0x89 && data[pos + 2] == 0x4C && data[pos + 3] == 0x24 &&
            data[pos + 4] == 0x08 && data[pos + 5] == 0x48 && data[pos + 6] == 0x83 && data[pos + 7] == 0xEC &&
            data[pos + 8] == 0x38 && data[pos + 9] == 0x48 && data[pos + 10] == 0x8B && data[pos + 11] == 0xC2 &&
            data[pos + 12] == 0x49 && data[pos + 13] == 0x8B && data[pos + 14] == 0xD0) {
            fn_rawrunprotected = pos;
            for (std::uint32_t k = pos + 0x18; k + 4 <= std::min(pos + 0x60, t_end); ++k) {
                if (data[k] == 0x48 && data[k + 1] == 0x83 && data[k + 2] == 0xEC && data[k + 3] == 0x58) {
                    fn_lua_throw = k;
                    for (std::uint32_t c = k; c + 5 <= std::min(k + 0x120, t_end); ++c) {
                        if (data[c] == 0xE8) {
                            std::int32_t rel = 0;
                            std::memcpy(&rel, data.data() + c + 1, 4);
                            const std::int64_t tgt = static_cast<std::int64_t>(c) + 5 + rel;
                            if (tgt >= 0x24E2000 && tgt <= 0x24E5000) {
                                fn_runerrorL = static_cast<std::uint32_t>(tgt);
                                break;
                            }
                        }
                    }
                    break;
                }
            }
            break;
        }
    }
    std::uint32_t fn_fire_prox = 0;
    {
        auto trig_fns = find_all_funcs_by_exact_str("triggered");
        auto act_fns = find_all_funcs_by_exact_str("action");
        std::unordered_set<std::uint32_t> act_set(act_fns.begin(), act_fns.end());
        for (std::uint32_t fn : trig_fns) {
            if (fn >= 0x3000000 && fn <= 0x4800000 && act_set.count(fn)) {
                fn_fire_prox = fn;
                break;
            }
        }
    }

    // Luau_Execute, ExecuteSingleStep & OpcodeLookupTable: largest function in 0x24C0000..0x2570000 referencing .rdata RVA jump table
    std::uint32_t fn_exec_step = 0, fn_luau_exec = 0, opcode_lookup_tbl = 0;
    {
        std::uint32_t best_sz = 0;
        for (const auto& rf : funcs) {
            if (rf.BeginAddress >= 0x24C0000 && rf.BeginAddress <= 0x2570000) {
                const std::uint32_t sz = rf.EndAddress - rf.BeginAddress;
                if (sz > best_sz) {
                    best_sz = sz;
                    fn_exec_step = rf.BeginAddress;
                }
            }
        }
        if (fn_exec_step != 0) {
            const std::uint32_t fn_end = std::min(fn_exec_step + best_sz, t_end);
            // OpcodeLookupTable: `mov edx, 0x4d; lea rcx, [rip + disp32]` inside ExecuteSingleStep
            for (std::uint32_t pos = fn_exec_step; pos + 12 <= fn_end; ++pos) {
                if (data[pos] == 0xBA && data[pos + 1] == 0x4D && data[pos + 2] == 0x00 && data[pos + 3] == 0x00 && data[pos + 4] == 0x00 &&
                    data[pos + 5] == 0x48 && data[pos + 6] == 0x8D && data[pos + 7] == 0x0D) {
                    std::int32_t disp = 0;
                    std::memcpy(&disp, data.data() + pos + 8, 4);
                    const std::int64_t tgt = static_cast<std::int64_t>(pos) + 12 + disp;
                    if (tgt >= rdata_sec->va && tgt < r_end) {
                        opcode_lookup_tbl = static_cast<std::uint32_t>(tgt);
                        break;
                    }
                }
            }
            // Luau_Execute: closest function before ExecuteSingleStep with size >= 0x200
            for (const auto& rf : funcs) {
                if (rf.BeginAddress + 0x1000 >= fn_exec_step && rf.BeginAddress < fn_exec_step) {
                    if (rf.EndAddress - rf.BeginAddress >= 0x200) {
                        fn_luau_exec = rf.BeginAddress;
                    }
                }
            }
        }
    }

    // Resolve RawScheduler from "AppInitializer" function's .data BSS pointer
    std::uint32_t raw_scheduler_rva = 0;
    {
        const std::uint32_t fn_app_init = find_func_by_substr("AppInitializer");
        if (fn_app_init != 0) {
            for (std::uint32_t pos = fn_app_init; pos + 7 <= std::min(fn_app_init + 0x300, t_end); ++pos) {
                if ((data[pos] == 0x48 || data[pos] == 0x4C) &&
                    (data[pos + 1] == 0x8B || data[pos + 1] == 0x8D) &&
                    (data[pos + 2] & 0xC7) == 0x05) {
                    std::int32_t disp = 0;
                    std::memcpy(&disp, data.data() + pos + 3, 4);
                    const std::int64_t tgt = static_cast<std::int64_t>(pos) + 7 + disp;
                    if (tgt >= d_start + 0x1000000 && tgt < d_end) {
                        raw_scheduler_rva = static_cast<std::uint32_t>(tgt);
                        break;
                    }
                }
            }
        }
    }

    // Resolve Print from "Invalid BrowserService Command %s" xref -> first E8 call target
    std::uint32_t fn_print = 0;
    {
        const char* needle = "Invalid BrowserService Command %s";
        const std::size_t nlen = std::strlen(needle);
        std::uint32_t str_rva = 0;
        for (std::uint32_t pos = rdata_sec->va; pos + nlen <= r_end; ++pos) {
            if (std::memcmp(data.data() + pos, needle, nlen) == 0) {
                str_rva = pos;
                break;
            }
        }
        if (str_rva != 0) {
            for (std::uint32_t pos = text_sec->va; pos + 7 <= t_end; ++pos) {
                if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
                    std::int32_t disp = 0;
                    std::memcpy(&disp, data.data() + pos + 3, 4);
                    if (static_cast<std::int64_t>(pos) + 7 + disp == str_rva) {
                        for (std::uint32_t c = pos + 7; c + 5 <= std::min(pos + 0x40, t_end); ++c) {
                            if (data[c] == 0xE8) {
                                std::int32_t rel = 0;
                                std::memcpy(&rel, data.data() + c + 1, 4);
                                const std::int64_t tgt = static_cast<std::int64_t>(c) + 5 + rel;
                                if (tgt >= text_sec->va && tgt < t_end) {
                                    fn_print = static_cast<std::uint32_t>(tgt);
                                    break;
                                }
                            }
                        }
                        if (fn_print) break;
                    }
                }
            }
        }
    }

    const std::uint32_t raknet_peer_vt = key_vtables.count("RakNet::RakPeer") ? key_vtables["RakNet::RakPeer"] : 0;
    const std::uint32_t rbx_conn_vt = key_vtables.count("RBX::NetworkBase::RbxTransportConnection") ? key_vtables["RBX::NetworkBase::RbxTransportConnection"] : 0;
    const std::uint32_t rbx_send = rbx_conn_vt ? read_vt_slot(rbx_conn_vt, 7) : 0;
    const std::uint32_t rbx_send_raw = rbx_conn_vt ? read_vt_slot(rbx_conn_vt, 6) : 0;
    std::uint32_t client_main_vt = 0, client_iface_vt = 0, client_on_recv = 0;
    if (client_vtables.size() >= 3) {
        client_iface_vt = client_vtables[1];
        client_main_vt = client_vtables[2];
        client_on_recv = read_vt_slot(client_iface_vt, 2);
    } else if (client_vtables.size() == 2) {
        client_iface_vt = client_vtables[0];
        client_main_vt = client_vtables[1];
        client_on_recv = read_vt_slot(client_iface_vt, 2);
    } else if (client_vtables.size() == 1) {
        client_main_vt = client_vtables[0];
    }

    // 5. Discover live global pointers in .data (VisualEnginePointer, TaskSchedulerPointer, etc.)
    std::uint32_t ve_vm_off = 0;
    auto live_globals = discover_live_globals(*data_sec, key_vtables, ve_vm_off);
    if (!live_globals.empty()) {
        std::cout << "[+] Discovered " << live_globals.size() << " live global pointers in .data.\n";
    }

    // 6. Discover Luau luaL_Reg library function tables & luaopen_* functions
    auto luau_tables = discover_luau_tables(data, img_base, *text_sec, *rdata_sec);
    std::size_t total_luau_fns = 0;
    std::map<std::string, std::uint32_t> luaopen_funcs;
    std::uint32_t lua_dummy_node = 0, lua_nil_obj = 0, fn_luac_step = 0, fn_gc_step = 0, fn_lua_clock = 0;
    for (const auto& lt : luau_tables) {
        total_luau_fns += lt.funcs.size();
        if (lt.lib_name == "Base" && fn_luac_step == 0) {
            std::uint32_t print_rva = 0, err_rva = 0;
            for (const auto& [nm, rva] : lt.funcs) {
                if (nm == "print") print_rva = rva;
                else if (nm == "error") err_rva = rva;
            }
            if (print_rva) {
                for (std::uint32_t pos = print_rva; pos + 5 <= std::min(print_rva + 0x300, t_end); ++pos) {
                    if (data[pos] == 0xE8) {
                        std::int32_t rel = 0;
                        std::memcpy(&rel, data.data() + pos + 1, 4);
                        const std::int64_t tgt = static_cast<std::int64_t>(pos) + 5 + rel;
                        if (tgt >= 0x24E0000 && tgt <= 0x24E5000 && fn_luac_step == 0) {
                            fn_luac_step = static_cast<std::uint32_t>(tgt);
                            for (std::uint32_t k = fn_luac_step; k + 5 <= std::min(fn_luac_step + 0x100, t_end); ++k) {
                                if (data[k] == 0xE8) {
                                    std::int32_t r2 = 0;
                                    std::memcpy(&r2, data.data() + k + 1, 4);
                                    const std::int64_t t2 = static_cast<std::int64_t>(k) + 5 + r2;
                                    if (t2 >= 0x2540000 && t2 <= 0x2550000 && fn_lua_clock == 0) fn_lua_clock = static_cast<std::uint32_t>(t2);
                                    if (t2 >= 0x24E0000 && t2 < fn_luac_step && fn_gc_step == 0) fn_gc_step = static_cast<std::uint32_t>(t2);
                                }
                            }
                        }
                    }
                }
            }
            if (print_rva && err_rva) {
                std::unordered_set<std::uint32_t> err_calls;
                for (std::uint32_t pos = err_rva; pos + 5 <= std::min(err_rva + 0x100, t_end); ++pos) {
                    if (data[pos] == 0xE8) {
                        std::int32_t rel = 0;
                        std::memcpy(&rel, data.data() + pos + 1, 4);
                        const std::int64_t tgt = static_cast<std::int64_t>(pos) + 5 + rel;
                        if (tgt >= 0x24C0000 && tgt <= 0x24C2000) err_calls.insert(static_cast<std::uint32_t>(tgt));
                    }
                }
                for (std::uint32_t pos = print_rva; pos + 5 <= std::min(print_rva + 0x300, t_end); ++pos) {
                    if (data[pos] == 0xE8) {
                        std::int32_t rel = 0;
                        std::memcpy(&rel, data.data() + pos + 1, 4);
                        const std::uint32_t tgt = static_cast<std::uint32_t>(static_cast<std::int64_t>(pos) + 5 + rel);
                        if (err_calls.count(tgt)) {
                            fn_checkstack = tgt;
                            break;
                        }
                    }
                }
            }
        }
        if (lt.lib_name == "Bit32") {
            lua_dummy_node = lt.table_rva + static_cast<std::uint32_t>((lt.funcs.size() + 1) * 16);
            std::unordered_set<std::uint32_t> zero_cands;
            for (std::uint32_t z = lua_dummy_node + 0x20; z + 16 <= std::min(lua_dummy_node + 0x240, r_end); z += 8) {
                bool all_zero = true;
                for (int b = 0; b < 16; ++b) {
                    if (data[z + b] != 0) { all_zero = false; break; }
                }
                if (all_zero) zero_cands.insert(z);
            }
            for (std::uint32_t pos = text_sec->va; pos + 7 <= t_end; ++pos) {
                if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
                    std::int32_t disp = 0;
                    std::memcpy(&disp, data.data() + pos + 3, 4);
                    const std::int64_t tgt = static_cast<std::int64_t>(pos) + 7 + disp;
                    if (tgt >= lua_dummy_node + 0x20 && tgt < lua_dummy_node + 0x240 &&
                        zero_cands.count(static_cast<std::uint32_t>(tgt))) {
                        lua_nil_obj = static_cast<std::uint32_t>(tgt);
                        break;
                    }
                }
            }
        }
        for (std::uint32_t pos = text_sec->va; pos + 7 <= t_end; ++pos) {
            if ((data[pos] == 0x48 || data[pos] == 0x4C) && data[pos + 1] == 0x8D && (data[pos + 2] & 0xC7) == 0x05) {
                std::int32_t disp = 0;
                std::memcpy(&disp, data.data() + pos + 3, 4);
                if (static_cast<std::int64_t>(pos) + 7 + disp == lt.table_rva) {
                    const std::uint32_t fn = find_enclosing_func(funcs, pos);
                    if (fn != 0) {
                        luaopen_funcs[lt.lib_name] = fn;
                        break;
                    }
                }
            }
        }
    }
    if (total_luau_fns > 0) {
        std::cout << "[+] Discovered " << total_luau_fns << " Luau library functions across "
                  << luau_tables.size() << " luaL_Reg tables.\n";
    }

    // Write offsets.hpp (REBASE + Offsets.h style)
    {
        std::ofstream hpp(hpp_path);
        hpp << "#pragma once\n#include <cstddef>\n#include <cstdint>\n#include <Windows.h>\n\n";
        hpp << "// Auto-generated by offset_dumper.exe from " << in_path.filename().string() << "\n\n";
        hpp << "#ifndef REBASE\n";
        hpp << "#define REBASE(Address) ((Address) == 0 ? uintptr_t{0} : ((Address) + reinterpret_cast<uintptr_t>(GetModuleHandleA(nullptr))))\n";
        hpp << "#endif\n\n";
        hpp << "namespace Offsets {\n";
        hpp << "    constexpr std::uint64_t ImageBase = 0x" << std::hex << img_base << ";\n";
        hpp << "    constexpr std::uint32_t EntryPoint = 0x" << ep << ";\n";
        if (fn_print) hpp << "    inline const uintptr_t Print = REBASE(0x" << fn_print << ");\n";
        if (opcode_lookup_tbl) hpp << "    inline const uintptr_t OpcodeLookupTable = REBASE(0x" << opcode_lookup_tbl << ");\n";
        if (raw_scheduler_rva) hpp << "    inline const uintptr_t RawScheduler = REBASE(0x" << raw_scheduler_rva << ");\n";
        if (fn_lua_vm_load) hpp << "    inline const uintptr_t LuaVMLoad = REBASE(0x" << fn_lua_vm_load << ");\n";
        if (fn_task_defer) hpp << "    inline const uintptr_t TaskDefer = REBASE(0x" << fn_task_defer << ");\n";
        if (fn_task_spawn) hpp << "    inline const uintptr_t TaskSpawn = REBASE(0x" << fn_task_spawn << ");\n";
        if (fn_task_delay) hpp << "    inline const uintptr_t TaskDelay = REBASE(0x" << fn_task_delay << ");\n";
        if (fn_task_wait) hpp << "    inline const uintptr_t TaskWait = REBASE(0x" << fn_task_wait << ");\n";
        if (fn_task_cancel) hpp << "    inline const uintptr_t TaskCancel = REBASE(0x" << fn_task_cancel << ");\n";
        if (fn_sc_resume) hpp << "    inline const uintptr_t ScriptContextResume = REBASE(0x" << fn_sc_resume << ");\n";
        if (fn_get_vm_state) hpp << "    inline const uintptr_t GetScriptVMState = REBASE(0x" << fn_get_vm_state << ");\n";
        if (fn_conn_disc) hpp << "    inline const uintptr_t ConnectionDisconnect = REBASE(0x" << fn_conn_disc << ");\n";
        if (fn_fire_prox) hpp << "    inline const uintptr_t FireProximityPrompt = REBASE(0x" << fn_fire_prox << ");\n";
        if (fn_lua_throw) hpp << "    inline const uintptr_t LuaD_throw = REBASE(0x" << fn_lua_throw << ");\n";
        if (fn_rawrunprotected) hpp << "    inline const uintptr_t luaD_rawrunprotected = REBASE(0x" << fn_rawrunprotected << ");\n";
        if (fn_runerrorL) hpp << "    inline const uintptr_t luaG_runerrorL = REBASE(0x" << fn_runerrorL << ");\n";
        if (fn_lua_clock) hpp << "    inline const uintptr_t lua_clock = REBASE(0x" << fn_lua_clock << ");\n";
        hpp << "\n";

        if (fn_get_caps || rbx_identity_ptr) {
            hpp << "    namespace RobloxThread {\n";
            if (rbx_identity_ptr) hpp << "        inline const uintptr_t IdentityPtr = REBASE(0x" << rbx_identity_ptr << ");\n";
            if (fn_get_caps) hpp << "        inline const uintptr_t GetCapabilities = REBASE(0x" << fn_get_caps << ");\n";
            hpp << "    } // namespace RobloxThread\n\n";
        }

        if (luau_global_states_off || luau_enc_state_off || fn_luau_exec || fn_exec_step || fn_luac_step || fn_gc_step || lua_dummy_node || lua_nil_obj || fn_checkstack || fn_pushfstring) {
            hpp << "    namespace Luau {\n";
            if (luau_global_states_off) hpp << "        inline constexpr uintptr_t GlobalStates = 0x" << luau_global_states_off << ";\n";
            if (luau_enc_state_off) hpp << "        inline constexpr uintptr_t EncryptedState = 0x" << luau_enc_state_off << ";\n";
            if (fn_luau_exec) hpp << "        inline const uintptr_t Luau_Execute = REBASE(0x" << fn_luau_exec << ");\n";
            if (fn_exec_step) hpp << "        inline const uintptr_t ExecuteSingleStep = REBASE(0x" << fn_exec_step << ");\n";
            if (fn_luac_step) hpp << "        inline const uintptr_t LuaC_Step = REBASE(0x" << fn_luac_step << ");\n";
            if (fn_gc_step) hpp << "        inline const uintptr_t GcStep = REBASE(0x" << fn_gc_step << ");\n";
            if (lua_nil_obj) hpp << "        inline const uintptr_t LuaO_NilObject = REBASE(0x" << lua_nil_obj << ");\n";
            if (lua_dummy_node) hpp << "        inline const uintptr_t LuaH_DummyNode = REBASE(0x" << lua_dummy_node << ");\n";
            if (fn_checkstack) hpp << "        inline const uintptr_t lua_checkstack = REBASE(0x" << fn_checkstack << ");\n";
            if (fn_pushfstring) hpp << "        inline const uintptr_t luaO_pushfstring = REBASE(0x" << fn_pushfstring << ");\n";
            hpp << "    } // namespace Luau\n\n";
        }

        if (sig_wait_vt || sig_fn_vt || sig_fn_alt_vt) {
            hpp << "    namespace Signal {\n";
            if (sig_fn_vt) hpp << "        inline const uintptr_t FunctionSlotVftable = REBASE(0x" << sig_fn_vt << ");\n";
            if (sig_fn_alt_vt) hpp << "        inline const uintptr_t FunctionSlotAlternateVftable = REBASE(0x" << sig_fn_alt_vt << ");\n";
            if (sig_wait_vt) hpp << "        inline const uintptr_t WaitSlotVftable = REBASE(0x" << sig_wait_vt << ");\n";
            hpp << "    } // namespace Signal\n\n";
        }

        {
            const char* key_fflags[] = {
                "LockViolationInstanceCrash", "LockViolationScriptCrash",
                "TaskSchedulerTargetFps", "UseRbxTransportClient", "RakNetFallbackToRbxTransport"
            };
            bool any_ff = false;
            for (const char* kf : key_fflags) if (fflag_map.count(kf)) any_ff = true;
            if (any_ff || f_vt_int || f_vt_dyn_int || f_vt_str || f_vt_bool || f_vt_dyn_bool || f_vt_chan) {
                hpp << "    namespace Flags {\n";
                if (f_vt_int) hpp << "        inline const uintptr_t ValueGetSetIntVftable = REBASE(0x" << f_vt_int << ");\n";
                if (f_vt_dyn_int) hpp << "        inline const uintptr_t ValueGetSetDynamicIntVftable = REBASE(0x" << f_vt_dyn_int << ");\n";
                if (f_vt_str) hpp << "        inline const uintptr_t ValueGetSetStringVftable = REBASE(0x" << f_vt_str << ");\n";
                if (f_vt_bool) hpp << "        inline const uintptr_t ValueGetSetBoolVftable = REBASE(0x" << f_vt_bool << ");\n";
                if (f_vt_dyn_bool) hpp << "        inline const uintptr_t ValueGetSetDynamicBoolVftable = REBASE(0x" << f_vt_dyn_bool << ");\n";
                if (f_vt_chan) hpp << "        inline const uintptr_t ValueGetSetChannelVftable = REBASE(0x" << f_vt_chan << ");\n";
                for (const char* kf : key_fflags) {
                    if (fflag_map.count(kf)) {
                        hpp << "        inline const uintptr_t " << kf << " = REBASE(0x" << fflag_map[kf] << ");\n";
                    }
                }
                hpp << "    } // namespace Flags\n\n";
            }
        }

        if (fn_ib_push) {
            hpp << "    namespace InstanceBridge {\n";
            hpp << "        inline const uintptr_t Push = REBASE(0x" << fn_ib_push << ");\n";
            hpp << "    } // namespace InstanceBridge\n\n";
        }

        if (!luaopen_funcs.empty()) {
            hpp << "    namespace LuauOpen {\n";
            for (const auto& [lib, rva] : luaopen_funcs) {
                hpp << "        inline const uintptr_t luaopen_" << lib << " = REBASE(0x" << rva << ");\n";
            }
            hpp << "    } // namespace LuauOpen\n\n";
        }

        if (anchor_results.count("Parent") && !anchor_results["Parent"].empty() && !anchor_results["Parent"][0].data_ptrs.empty()) {
            hpp << "    namespace RobloxProperty {\n";
            hpp << "        inline const uintptr_t NameManagerPtr = REBASE(0x" << anchor_results["Parent"][0].data_ptrs[0] << ");\n";
            hpp << "    } // namespace RobloxProperty\n\n";
        }

        if (raknet_peer_vt) {
            hpp << "    namespace RakNet {\n";
            hpp << "        inline const uintptr_t PeerVTable = REBASE(0x" << raknet_peer_vt << ");\n";
            hpp << "    } // namespace RakNet\n\n";
        }

        if (rbx_conn_vt) {
            hpp << "    namespace RbxTransport {\n";
            hpp << "        inline const uintptr_t ConnVTable = REBASE(0x" << rbx_conn_vt << ");\n";
            if (rbx_send) hpp << "        inline const uintptr_t Send = REBASE(0x" << rbx_send << ");\n";
            if (rbx_send_raw) hpp << "        inline const uintptr_t SendRaw = REBASE(0x" << rbx_send_raw << ");\n";
            if (client_main_vt) {
                hpp << "        namespace Client {\n";
                hpp << "            inline const uintptr_t MainVTable = REBASE(0x" << client_main_vt << ");\n";
                if (client_iface_vt) hpp << "            inline const uintptr_t InterfaceVTable = REBASE(0x" << client_iface_vt << ");\n";
                if (client_on_recv) hpp << "            inline const uintptr_t OnReceive = REBASE(0x" << client_on_recv << ");\n";
                hpp << "        } // namespace Client\n";
            }
            hpp << "    } // namespace RbxTransport\n\n";
        }

        if (!live_globals.empty()) {
            hpp << "    namespace LiveGlobals {\n";
            for (const auto& lg : live_globals) {
                hpp << "        inline const uintptr_t " << sanitize_ident(lg.name) << "_Ptr = REBASE(0x" << lg.data_rva << ");\n";
            }
            if (ve_vm_off != 0) {
                hpp << "        inline constexpr uintptr_t VisualEngine_ViewMatrix = 0x" << ve_vm_off << ";\n";
            }
            hpp << "    } // namespace LiveGlobals\n";
        }
        hpp << "} // namespace Offsets\n";
    }

    // Write offsets.json (includes all key VTables + all anchor xrefs/data_ptrs/field_disps)
    {
        std::ofstream js(json_path);
        js << "{\n";
        js << "  \"image_base\": \"0x" << std::hex << img_base << "\",\n";
        js << "  \"entry_point\": \"0x" << ep << "\",\n";
        js << "  \"total_rtti_vtables\": " << std::dec << vtables.size() << ",\n";
        js << "  \"vtables\": {\n";
        std::size_t vi = 0;
        for (const auto& [cls, rva] : key_vtables) {
            js << "    \"" << cls << "\": \"0x" << std::hex << rva << "\""
               << (++vi < key_vtables.size() ? "," : "") << "\n";
        }
        js << "  },\n  \"anchors\": {\n";
        std::size_t ai = 0;
        for (const auto& [name, matches] : anchor_results) {
            js << "    \"" << name << "\": [\n";
            for (std::size_t mi = 0; mi < matches.size(); ++mi) {
                const auto& m = matches[mi];
                js << "      {\"str_rva\": \"0x" << std::hex << m.str_rva
                   << "\", \"xref_rva\": \"0x" << m.xref_rva
                   << "\", \"func_rva\": \"0x" << m.func_rva << "\", \"data_ptrs\": [";
                for (std::size_t di = 0; di < m.data_ptrs.size(); ++di) {
                    js << "\"0x" << m.data_ptrs[di] << "\"" << (di + 1 < m.data_ptrs.size() ? ", " : "");
                }
                js << "], \"field_disps\": [";
                for (std::size_t fi = 0; fi < m.field_disps.size(); ++fi) {
                    js << "\"0x" << m.field_disps[fi] << "\"" << (fi + 1 < m.field_disps.size() ? ", " : "");
                }
                js << "]}" << (mi + 1 < matches.size() ? "," : "") << "\n";
            }
            js << "    ]" << (++ai < anchor_results.size() ? "," : "") << "\n";
        }
        js << "  }\n}\n";
    }

    std::cout << "[+] Key RBX VTables matched: " << std::dec << key_vtables.size() << "\n";
    std::cout << "[+] String anchors with .text xrefs: " << anchor_results.size() << "\n";

    // Write fflags.hpp
    {
        const fs::path fflags_path = out_dir / "fflags.hpp";
        std::ofstream ffs(fflags_path);
        ffs << "#pragma once\n#include <cstdint>\n\n";
        ffs << "// Auto-generated by offset_dumper.exe (" << fflags.size() << " FFlags)\n\n";
        ffs << "namespace Offsets {\n    namespace FFlags {\n";
        for (const auto& ff : fflags) {
            ffs << "        inline constexpr std::uint32_t " << sanitize_ident(ff.name)
                << " = 0x" << std::hex << ff.value_rva << ";\n";
        }
        ffs << "    } // namespace FFlags\n} // namespace Offsets\n";
        std::cout << "[+] Wrote: " << fflags_path.string() << " (" << std::dec << fflags.size() << " FFlags)\n";
    }

    // Write all RBX:: VTables to vtables.hpp
    {
        const fs::path vt_path = out_dir / "vtables.hpp";
        std::map<std::string, std::uint32_t> rbx_vts;
        for (const auto& vt : vtables) {
            if (vt.demangled.rfind("RBX::", 0) == 0) {
                rbx_vts.try_emplace(vt.demangled, vt.vtable_rva);
            }
        }
        std::ofstream vfs(vt_path);
        vfs << "#pragma once\n#include <cstdint>\n\n";
        vfs << "// Auto-generated by offset_dumper.exe (" << rbx_vts.size() << " RBX:: VTables)\n\n";
        vfs << "namespace Offsets {\n    namespace AllRbxVTables {\n";
        for (const auto& [cls, rva] : rbx_vts) {
            vfs << "        inline constexpr std::uint32_t " << sanitize_ident(cls)
                << " = 0x" << std::hex << rva << ";\n";
        }
        vfs << "    } // namespace AllRbxVTables\n} // namespace Offsets\n";
        std::cout << "[+] Wrote: " << vt_path.string() << " (" << std::dec << rbx_vts.size() << " RBX VTables)\n";
    }

    // Write derived class property offsets to rbxoffsets.hpp
    if (!prop_offsets.empty()) {
        const fs::path rbx_path = out_dir / "rbxoffsets.hpp";
        std::size_t total_props = 0;
        for (const auto& [cls, props] : prop_offsets) total_props += props.size();
        std::ofstream rfs(rbx_path);
        rfs << "#pragma once\n#include <cstdint>\n\n";
        rfs << "// Auto-generated by offset_dumper.exe (" << total_props << " derived property offsets across "
            << prop_offsets.size() << " classes)\n\n";
        rfs << "namespace Offsets {\n";
        for (const auto& [cls, props] : prop_offsets) {
            rfs << "    namespace " << sanitize_ident(cls) << " {\n";
            for (const auto& [pname, poff] : props) {
                rfs << "        inline constexpr std::uint32_t " << sanitize_ident(pname)
                    << " = 0x" << std::hex << poff << ";\n";
            }
            rfs << "    } // namespace " << sanitize_ident(cls) << "\n";
        }
        rfs << "} // namespace Offsets\n";
        std::cout << "[+] Wrote: " << rbx_path.string() << " (" << std::dec << total_props
                  << " offsets across " << prop_offsets.size() << " classes)\n";
    }

    if (!luau_tables.empty()) {
        const fs::path luau_path = out_dir / "luau_offsets.hpp";
        std::ofstream lfs(luau_path);
        lfs << "#pragma once\n#include <cstdint>\n\n";
        lfs << "// Auto-generated by offset_dumper.exe (" << total_luau_fns << " Luau C functions)\n\n";
        lfs << "namespace Offsets {\n    namespace Luau {\n";
        for (const auto& lt : luau_tables) {
            lfs << "        namespace " << lt.lib_name << " {\n";
            lfs << "            inline constexpr std::uint32_t RegTable = 0x" << std::hex << lt.table_rva << ";\n";
            for (const auto& [fn_name, fn_rva] : lt.funcs) {
                lfs << "            inline constexpr std::uint32_t " << sanitize_ident(fn_name)
                    << " = 0x" << fn_rva << ";\n";
            }
            lfs << "        } // namespace " << lt.lib_name << "\n";
        }
        lfs << "    } // namespace Luau\n} // namespace Offsets\n";
        std::cout << "[+] Wrote: " << luau_path.string() << " (" << std::dec << total_luau_fns << " Luau functions)\n";
    }

    std::cout << "[+] Wrote: " << hpp_path.string() << "\n";
    std::cout << "[+] Wrote: " << json_path.string() << "\n";
    return 0;
}
