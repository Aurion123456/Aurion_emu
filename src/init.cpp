#include "init.hpp"
#include "config.hpp"
#include "detlog.hpp"
#include "emu_control.hpp"
#include "hooks.hpp"
#include "hwid.hpp"
#include "module_trust.hpp"
#include "image.hpp"
#include "probes.hpp"
#include "profile.hpp"
#include "services.hpp"
#include "state.hpp"
#include "util.hpp"
#include "violation.hpp"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <string>

namespace init {

namespace {

using TlsCallback = void(WINAPI*)(PVOID, DWORD, PVOID);
using ClientEntry = DWORD(WINAPI*)();

std::atomic<int> g_prep_once{0};
std::atomic<int> g_crash_seen{0};

uint8_t* peb() {
    return reinterpret_cast<uint8_t*>(__readgsqword(0x60));
}

void unlink_entry(LIST_ENTRY* entry) {
    if (!entry || !entry->Flink || !entry->Blink) return;
    entry->Blink->Flink = entry->Flink;
    entry->Flink->Blink = entry->Blink;
    entry->Flink = entry;
    entry->Blink = entry;
}

void scrub_peb() {
    uint8_t* p = peb();
    if (!p) return;
    p[0x02] = 0; // BeingDebugged
    auto* nt_global_flag = reinterpret_cast<uint32_t*>(p + 0xBC);
    *nt_global_flag &= ~0x70u;
}

bool list_has_base(LIST_ENTRY* head, uintptr_t base) {
    LIST_ENTRY* cur = head->Flink;
    while (cur && cur != head) {
        uintptr_t entry_base = *reinterpret_cast<const uintptr_t*>(reinterpret_cast<const uint8_t*>(cur) + 0x30);
        if (entry_base == base) return true;
        cur = cur->Flink;
    }
    return false;
}

bool peb_has_module(uintptr_t base) {
    uint8_t* p = peb();
    if (!p) return false;
    uint8_t* ldr = *reinterpret_cast<uint8_t* const*>(p + 0x18);
    if (!ldr) return false;
    return list_has_base(reinterpret_cast<LIST_ENTRY*>(ldr + 0x10), base);
}

// Offsets inside LDR_DATA_TABLE_ENTRY as x64 ntdll lays it out.
constexpr uintptr_t LDR_ENTRY_DLL_BASE = 0x30;
constexpr uintptr_t LDR_ENTRY_ENTRY_POINT = 0x38;
constexpr uintptr_t LDR_ENTRY_SIZE_OF_IMAGE = 0x40;
constexpr uintptr_t LDR_DATA_IN_LOAD_ORDER = 0x10;

using LdrpModuleEntryFn = uintptr_t(WINAPI*)(uintptr_t ldr, PVOID dll_name, PVOID file_name, PVOID flags);
using LdrGetHandleFn = NTSTATUS(WINAPI*)(PWSTR name, PULONG flags, PVOID path, PHANDLE out);

bool module_file_present(const wchar_t* path, DWORD& err_out) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) {
        err_out = GetLastError();
        return false;
    }
    CloseHandle(h);
    return true;
}

bool is_abs_path(const wchar_t* p, size_t len) {
    if (!p || len < 2) return false;
    if (p[1] == L':') return true;
    return p[0] == L'\\' && p[1] == L'\\';
}

bool has_path_ci(const std::vector<std::wstring>& list, const std::wstring& p) {
    for (const auto& item : list) {
        if (_wcsicmp(item.c_str(), p.c_str()) == 0) return true;
    }
    return false;
}

void collect_module_paths(std::vector<std::wstring>& out, bool& has_dir_mods) {
    size_t dlen = 0;
    const wchar_t* d = state::dir(dlen);
    has_dir_mods = false;

    if (d && dlen > 0) {
        auto mod_dir = util::path(d, dlen, L"modules", 7);
        if (!mod_dir.empty()) {
            size_t mdlen = wcslen(mod_dir.data());
            auto pat = util::path(mod_dir.data(), mdlen, L"*.dll", 5);
            if (!pat.empty() && pat.size() < MAX_PATH) {
                WIN32_FIND_DATAW fd{};
                HANDLE hf = FindFirstFileW(pat.data(), &fd);
                if (hf != INVALID_HANDLE_VALUE) {
                    do {
                        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) continue;
                        auto fpath = util::path(mod_dir.data(), mdlen, fd.cFileName, wcslen(fd.cFileName));
                        if (!fpath.empty() && fpath.size() < MAX_PATH) {
                            std::wstring full_s(fpath.data());
                            if (!has_path_ci(out, full_s)) {
                                out.push_back(full_s);
                                has_dir_mods = true;
                            }
                        }
                    } while (FindNextFileW(hf, &fd));
                    FindClose(hf);
                }
            }
        }
    }

    const wchar_t* spec = config::module_dll();
    bool is_default_single = (_wcsicmp(spec, config::MODULE_DLL) == 0);
    std::vector<std::wstring> cfg_paths;
    for (const auto& entry : config::parse_module_list(spec)) {
        std::wstring full_s;
        if (is_abs_path(entry.c_str(), entry.size())) {
            full_s = entry;
        } else {
            auto joined = util::path(d, dlen, entry.c_str(), entry.size());
            if (!joined.empty()) full_s.assign(joined.data());
        }
        if (!full_s.empty() && full_s.size() < MAX_PATH && !has_path_ci(out, full_s)) {
            DWORD tmp_err = 0;
            if (is_default_single && has_dir_mods && !module_file_present(full_s.c_str(), tmp_err)) {
                continue;
            }
            cfg_paths.push_back(full_s);
        }
    }
    out.insert(out.begin(), cfg_paths.begin(), cfg_paths.end());
}

DWORD WINAPI lod(LPVOID) {
    state::add_hidden_tid(GetCurrentThreadId());
    std::vector<std::wstring> paths;
    bool has_dir_mods = false;
    collect_module_paths(paths, has_dir_mods);
    if (paths.empty()) {
        detlog::fatal("LODR FAIL no module path");
        detlog::set_module_status("bad_path", ERROR_BAD_PATHNAME);
        detlog::write_status("OK", 0, "module path invalid");
        return 0;
    }

    std::vector<std::wstring> existing;
    DWORD last_err = 0;
    for (const auto& p : paths) {
        DWORD err = 0;
        if (module_file_present(p.c_str(), err)) {
            state::add_hidden_name(p.c_str());
            existing.push_back(p);
        } else {
            last_err = err;
            detlog::fatal_fmt("LODR FAIL module missing err=%lu", err);
        }
    }

    if (existing.empty()) {
        detlog::set_module_status("missing", last_err);
        detlog::write_status("OK", 0, "module dll missing");
        return 0;
    }

    if (!module_trust::try_claim(static_cast<uint32_t>(existing.size()))) {
        detlog::fatal("LODR FAIL slot cap");
        detlog::set_module_status("slot_full", ERROR_TOO_MANY_MODULES);
        detlog::write_status("OK", 0, "module slot cap reached");
        return 0;
    }
    for (const auto& p : existing) {
        if (!module_trust::allowed(p.c_str())) {
            detlog::fatal_fmt("LODR FAIL pin rejected %ls", p.c_str());
            detlog::set_module_status("rejected", ERROR_ACCESS_DENIED);
            detlog::write_status("FAILED", ERROR_ACCESS_DENIED, "module pin rejected");
            return 0;
        }
    }

    Sleep(5000);

    size_t loaded_cnt = 0;
    for (const auto& p : existing) {
        HMODULE mod = LoadLibraryW(p.c_str());
        if (!mod) {
            last_err = GetLastError();
            detlog::fatal_fmt("LODR FAIL LoadLibraryW err=%lu", last_err);
            continue;
        }
        detlog::trace_fmt("lod: module=%p", mod);
        module_trust::watch(mod, p.c_str());
        if (!emu_control::attach(mod)) {
            detlog::trace_fmt("lod: module=%p has no %s export", mod, aurion::emu_api::ATTACH_EXPORT);
        }
        if (config::stealth()) {
            hide_module(mod);
            uintptr_t hbase = 0;
            size_t hsize = 0;
            state::hidden_module(hbase, hsize);
            // hide_module covers the header of what the loader mapped. A module
            // that builds its own view leaves more of itself mapped than that,
            // and so does every other helper we load beside it. Sweep them all:
            // one module left visible spoils the chain the rest of them built.
            size_t swept = 0;
            for (const auto& other : existing) {
                if (state::register_image(other.c_str())) ++swept;
            }
            bool in_peb = peb_has_module(reinterpret_cast<uintptr_t>(mod));
            if (hbase != reinterpret_cast<uintptr_t>(mod) || hsize == 0 || in_peb) {
                detlog::fatal_fmt("LODR FAIL hide module=%p base=0x%llX size=0x%zX peb=%d swept=%zu", mod,
                                  static_cast<unsigned long long>(hbase), hsize, in_peb ? 1 : 0, swept);
                continue;
            }
            detlog::trace_fmt("lod: hidden base=0x%llX size=0x%zX", static_cast<unsigned long long>(hbase), hsize);
        }
        ++loaded_cnt;
    }

    if (loaded_cnt == 0) {
        detlog::set_module_status("load_failed", last_err);
        detlog::write_status("OK", 0, "module load failed");
    } else if (paths.size() == 1 && loaded_cnt == 1) {
        detlog::set_module_status("loaded", 0);
        detlog::write_status("OK", 0, "module loaded");
    } else {
        char st[32]{};
        std::snprintf(st, sizeof(st), "%s (%zu/%zu)",
                      (loaded_cnt == paths.size()) ? "loaded" : "partial", loaded_cnt, paths.size());
        detlog::set_module_status(st, last_err);
        detlog::write_status("OK", 0, "modules processed");
    }
    return 0;
}

} // namespace

bool shim_module_list() {
    uint8_t* p = peb();
    if (!p) return false;
    uint8_t* ldr = *reinterpret_cast<uint8_t* const*>(p + 0x18);
    if (!ldr) return false;

    uintptr_t self = reinterpret_cast<uintptr_t>(state::this_module());
    uintptr_t hidden_base = 0;
    size_t hidden_size = 0;
    state::hidden_module(hidden_base, hidden_size);
    if (hidden_size == 0) return false;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto ldrp_load = reinterpret_cast<LdrpModuleEntryFn>(GetProcAddress(ntdll, "LdrpLoadDll"));
    auto get_handle = reinterpret_cast<LdrGetHandleFn>(GetProcAddress(ntdll, "LdrGetDllHandle"));
    if (!ldrp_load || !get_handle) return false;

    wchar_t self_path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(reinterpret_cast<HMODULE>(self), self_path, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;

    // Anchor on our own file, loaded through the path the client used. Its entry
    // is still linked, so ntdll can find the list without scanning for us.
    HANDLE anchor = nullptr;
    ULONG flags = 0;
    if (get_handle(nullptr, &flags, self_path, &anchor) != 0 || !anchor) return false;

    // Loads through ntdll's own path so the new entry lands in the list we just
    // unlinked ourselves from: the loader still holds its head, not our links.
    uintptr_t added = ldrp_load(reinterpret_cast<uintptr_t>(ldr), self_path, self_path, nullptr);
    if (added == 0) return false;

    // The fresh entry inherits the name buffer of the module it replaced, so a
    // lookup by name resolves to it and only its base gives us away. Rewrite the
    // addresses; drop the unwind and export metadata that would point at us.
    auto* entry = reinterpret_cast<uint8_t*>(added);
    *reinterpret_cast<uintptr_t*>(entry + LDR_ENTRY_DLL_BASE) = hidden_base;
    *reinterpret_cast<uintptr_t*>(entry + LDR_ENTRY_ENTRY_POINT) = 0;

    // ntdll unloads from these entries later on. Keep them out of any later
    // write: the allocation ntdll handed us belongs to us now.
    state::add_hidden_region(reinterpret_cast<uintptr_t>(entry), LDR_ENTRY_SIZE_OF_IMAGE + 0x10);
    return true;
}

namespace {

// A crash must not pop the stock "program stopped working" box: it holds the
// process open and the dialog is the first thing a user is told to close.
void suppress_crash_dialog() {
    if (config::win_crash_dialog()) return;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
}

bool set_dir_from_module() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(static_cast<HMODULE>(state::this_module()), buf, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    size_t cut = n;
    for (size_t i = n; i > 0; --i) {
        if (buf[i - 1] == L'\\') {
            cut = i - 1;
            break;
        }
    }
    state::set_dir(buf, cut);
    return true;
}

bool fail(const char* msg, uint32_t code) {
    detlog::trace(msg);
    state::set_fail(code);
    detlog::write_status("FAILED", code, msg);
    return false;
}

LONG WINAPI crash_filter(EXCEPTION_POINTERS* pointers) {
    if (!pointers || g_crash_seen.exchange(1, std::memory_order_acq_rel) != 0) {
        return EXCEPTION_EXECUTE_HANDLER;
    }
    if (!pointers->ExceptionRecord || !pointers->ContextRecord) {
        detlog::fatal("crash: missing records");
        return EXCEPTION_EXECUTE_HANDLER;
    }
    const auto* rec = pointers->ExceptionRecord;
    const auto* cx = pointers->ContextRecord;
    uint64_t base = reinterpret_cast<uintptr_t>(state::base());
    uint64_t rip = cx->Rip;
    uint64_t rva = rip - base;

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<LPCVOID>(rip), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        detlog::fatal_fmt("crash code=0x%08lX rip=0x%016llx rva=0x%llx region=%p protect=0x%lx state=0x%lx",
                          rec->ExceptionCode, static_cast<unsigned long long>(rip),
                          static_cast<unsigned long long>(rva), mbi.BaseAddress, mbi.Protect, mbi.State);
    } else {
        detlog::fatal_fmt("crash code=0x%08lX rip=0x%016llx rva=0x%llx region=unknown", rec->ExceptionCode,
                          static_cast<unsigned long long>(rip), static_cast<unsigned long long>(rva));
    }
    detlog::write_status("CRASH", rec->ExceptionCode, "unhandled exception");
    return EXCEPTION_EXECUTE_HANDLER;
}

DWORD WINAPI svc_report(LPVOID) {
    Sleep(8000);
    uint32_t probe = 0, fails = 0;
    // No live self-test: firing deliberate service faults through the VEH at
    // runtime is itself detectable. services::self_test stays exercised by
    // the offline unit tests instead.
    services::coverage_log("boot");

    uintptr_t handle = 0;
    uint64_t bytes = 0;
    uint32_t fail_cnt = 0, err = 0;
    detlog::det_log_state(handle, bytes, fail_cnt, err);
    detlog::trace_fmt("boot: det heat=%u events=%u rate_drop=%u log=0x%llx bytes=%llu fail=%u err=%u",
                      detlog::det_heat(), detlog::det_events(), detlog::det_rate_drop(),
                      static_cast<unsigned long long>(handle), static_cast<unsigned long long>(bytes), fail_cnt, err);

    (void)probe;
    (void)fails;

    if (detlog::enabled()) {
        DWORD wait = 15000;
        for (;;) {
            Sleep(wait);
            uint64_t seconds = detlog::boot_ms() / 1000;
            char tag[32]{};
            snprintf(tag, sizeof(tag), "svc t=%llu", static_cast<unsigned long long>(seconds));
            services::coverage_log(tag);
            wait = (wait * 2 > 120000) ? 120000 : wait * 2;
        }
    }
    return 0;
}

void spawn_svc_report() {
    if (!detlog::enabled()) return;
    HANDLE t = CreateThread(nullptr, 0, svc_report, nullptr, 0, nullptr);
    if (t) CloseHandle(t);
}

bool ep_with_base(uint8_t* base) {
    uint8_t* old_addr = base + profile::ORIGINAL_ENTRY;
    uint8_t* site = old_addr - 4;
    uint8_t* target = base + profile::RESTORED_ENTRY;

    if (!util::jmp_rel(site, target, PAGE_EXECUTE_READ)) {
        detlog::trace_fmt("ep: jmp_rel fail site=%p target=%p err=%lu", site, target, GetLastError());
        return false;
    }
    detlog::trace("ep: jmp_rel ok");
    if (!util::cfg(site)) {
        detlog::trace_fmt("ep: cfg fail site=%p err=%lu", site, GetLastError());
        return false;
    }
    detlog::trace("ep: cfg ok");
    bool hit = stack(old_addr, site);
    detlog::trace(hit ? "ep: stack hit" : "ep: stack miss");
    return true;
}

} // namespace

void hide_module(HMODULE module) {
    if (!module) return;
    uintptr_t base = reinterpret_cast<uintptr_t>(module);
    uint32_t hdr_size = 0;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0) {
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE) {
            state::set_hidden_module(base, nt->OptionalHeader.SizeOfImage);
            hdr_size = nt->OptionalHeader.SizeOfHeaders;
        }
    }

    uint8_t* p = peb();
    if (p) {
        uint8_t* ldr = *reinterpret_cast<uint8_t* const*>(p + 0x18);
        if (ldr) {
            auto* head = reinterpret_cast<LIST_ENTRY*>(ldr + 0x10);
            LIST_ENTRY* cur = head->Flink;
            while (cur && cur != head) {
                auto* entry_bytes = reinterpret_cast<uint8_t*>(cur);
                if (*reinterpret_cast<const uintptr_t*>(entry_bytes + 0x30) == base) {
                    unlink_entry(reinterpret_cast<LIST_ENTRY*>(entry_bytes));
                    unlink_entry(reinterpret_cast<LIST_ENTRY*>(entry_bytes + 0x10));
                    unlink_entry(reinterpret_cast<LIST_ENTRY*>(entry_bytes + 0x20));
                    break;
                }
                cur = cur->Flink;
            }
        }
    }

    if (config::stealth() && hdr_size > 0) {
        size_t wipe = std::min<size_t>(hdr_size, 0x1000);
        util::wr_zero(reinterpret_cast<uint8_t*>(base), wipe, PAGE_READONLY);
    }
}

bool ep_a(const void* target) {
    uint8_t* base = state::base();
    if (!base || !target) return false;
    uint8_t* at = base + profile::ORIGINAL_ENTRY;
    auto jmp = util::jmp_abs(target);
    return util::wr(at, jmp.data(), jmp.size(), PAGE_EXECUTE_READ) && util::cfg(at);
}

uint32_t scan(uint64_t cur, uint64_t top, uint64_t old_val, uint64_t new_val) {
    uint32_t hits = 0;
    while (cur + 8 <= top) {
        auto* slot = reinterpret_cast<uint64_t*>(cur);
        if (*slot == old_val) {
            *slot = new_val;
            ++hits;
        }
        cur += 8;
    }
    return hits;
}

bool stack(void* old_addr, void* new_addr) {
    uint64_t a = reinterpret_cast<uintptr_t>(old_addr);
    uint64_t b = reinterpret_cast<uintptr_t>(new_addr);
    uint64_t cur = reinterpret_cast<uintptr_t>(_AddressOfReturnAddress());
    uint64_t top = __readgsqword(0x08);

    cur = (cur + 7) & ~7ULL;
    if (a == 0 || b == 0 || top == 0 || cur >= top || (top - cur) > 0x10000000ULL) {
        return false;
    }
    uint32_t hits = scan(cur, top, a, b);
    MemoryBarrier();
    return hits != 0;
}

bool init() {
    if (!set_dir_from_module()) {
        detlog::fatal("FAIL dir resolve");
        return fail("FAIL dir", 0xE001);
    }
    detlog::trace("attach");
    auto* base = reinterpret_cast<uint8_t*>(GetModuleHandleW(nullptr));
    if (!base) return false;
    state::set_base(base);

    LARGE_INTEGER t0{};
    QueryPerformanceCounter(&t0);
    state::set_t0(t0.QuadPart);
    detlog::det_init();

    if (!image::img(base)) return fail("FAIL img", 0xE002);
    detlog::trace("ok img");
    if (!hwid::seed()) return fail("FAIL seed", 0xE003);
    detlog::trace("ok seed");

    std::vector<uint8_t> payload_buf;
    if (!image::payload(payload_buf)) return fail("FAIL payload", 0xE004);
    detlog::trace("ok payload");
    if (!image::restore(base, payload_buf.data(), payload_buf.size())) {
        return fail("FAIL restore", 0xE005);
    }
    detlog::trace("ok restore");
    payload_buf.clear();
    payload_buf.shrink_to_fit();

    if (!image::sec(base)) return fail("FAIL sec", 0xE006);
    detlog::trace("ok sec");
    if (!image::imp(base)) return fail("FAIL imp", 0xE007);
    detlog::trace("ok imp");
    if (!image::proxy(base)) return fail("FAIL proxy", 0xE008);
    if (!image::png(base)) return fail("FAIL png", 0xE009);
    if (!image::lua(base)) return fail("FAIL lua", 0xE00A);
    detlog::trace("ok lua");

    LARGE_INTEGER t1{};
    QueryPerformanceCounter(&t1);
    state::set_t1(t1.QuadPart);

    BCRYPT_ALG_HANDLE alg = nullptr;
    NTSTATUS st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    uint32_t obj_len = 0;
    ULONG got = 0;
    if (st >= 0) {
        st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &got, 0);
    }
    if (st < 0 || got != sizeof(obj_len) || obj_len == 0 || obj_len > 1024) {
        return fail("FAIL bcrypt", 0xE00B);
    }
    state::set_hash(alg, obj_len);

    uint64_t tok = 0;
    if (!image::token(tok)) return fail("FAIL token", 0xE00C);
    if constexpr (profile::MUX_RVA != 0) {
        if (config::mux_write()) {
            if (!util::poke(base + profile::MUX_RVA, reinterpret_cast<const uint8_t*>(&tok), sizeof(tok))) {
                return fail("FAIL mux", 0xE011);
            }
            detlog::trace("ok mux");
        }
    }

    auto* table = reinterpret_cast<PRUNTIME_FUNCTION>(base + profile::UNWIND_RVA);
    if (!RtlAddFunctionTable(table, profile::UNWIND_COUNT, reinterpret_cast<DWORD64>(base))) {
        return fail("FAIL unwind", 0xE00D);
    }
    if (!ep_a(reinterpret_cast<const void*>(&entry))) {
        return fail("FAIL ep_a", 0xE00E);
    }
    detlog::det_snapshot();
    detlog::write_status("OK", 0, "initialized");
    return true;
}

bool prep() {
    int expected = 0;
    if (!g_prep_once.compare_exchange_strong(expected, 1, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return true;
    }

    probes::prepare_dr_watch();
    if (config::stealth()) scrub_peb();

    uint8_t* base = state::base();
    if (config::tls_enable()) {
        for (uint32_t rva : profile::TLS_RVAS) {
            if (rva == 0) continue;
            auto cb = reinterpret_cast<TlsCallback>(base + rva);
            cb(base, DLL_THREAD_ATTACH, nullptr);
        }
    }

    if (!image::png(base) || !image::lua(base) || !hooks::hook_in(base)) {
        g_prep_once.store(0, std::memory_order_release);
        return false;
    }

    if (!services::install()) {
        hooks::hook_out();
        g_prep_once.store(0, std::memory_order_release);
        return false;
    }

    detlog::trace(probes::install_nt_inline() ? "nt inline ok" : "nt inline skip");
    const size_t raw_stubs = probes::install_raw_syscall_guard(base);
    if (raw_stubs != 0) detlog::trace_fmt("raw syscall stubs=%llu", static_cast<unsigned long long>(raw_stubs));
    detlog::trace(probes::nt_selftest(base) ? "nt ok" : "nt fail");
    detlog::trace(hwid::selftest(base) ? "hwid ioctl ok" : "hwid ioctl fail");

    if (config::stealth()) {
        hide_module(static_cast<HMODULE>(state::this_module()));
        // Without this the list ends at the entry before us and everything that
        // walks it stops there: the client would see fewer modules than it loads.
        shim_module_list();
    }

    suppress_crash_dialog();
    SetUnhandledExceptionFilter(crash_filter);
    spawn_svc_report();
    detlog::start_debug_console();
    violation::spawn();
    probes::start_dr_arming();

    if (config::load_module()) {
        detlog::set_module_status("pending", 0);
        HANDLE t = CreateThread(nullptr, 0, lod, nullptr, 0, nullptr);
        if (t) CloseHandle(t);
    } else {
        detlog::set_module_status("disabled", 0);
    }
    detlog::write_status("OK", 0, "prepared");
    return true;
}

bool ep() {
    uint8_t* base = state::base();
    if (!base) {
        detlog::trace("ep: no base");
        return false;
    }
    return ep_with_base(base);
}

DWORD WINAPI entry(LPVOID) {
    detlog::trace("entry");
    if (!prep()) {
        detlog::trace("FAIL prep");
        state::set_fail(0xE00F);
        return state::fail();
    }
    detlog::trace("ok prep");
    if (!ep()) {
        detlog::trace("FAIL ep");
        state::set_fail(0xE010);
        return state::fail();
    }
    detlog::trace("ok ep");
    uint8_t* base = state::base();
    auto func = reinterpret_cast<ClientEntry>(base + profile::RESTORED_ENTRY);
    DWORD code = 0;
    __try {
        code = func();
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        code = GetExceptionCode();
        detlog::fatal_fmt("entry seh caught 0x%08lX", code);
    }
    detlog::trace_fmt("client returned %lu", code);
    return code;
}

} // namespace init
