#include "config.hpp"
#include "detlog.hpp"
#include "hooks.hpp"
#include "image.hpp"
#include "init.hpp"
#include "module_trust.hpp"
#include "services.hpp"
#include "state.hpp"
#include "win.hpp"

extern "C" {

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    switch (reason) {
    case DLL_PROCESS_ATTACH: {
        state::set_self(instance);
        config::init();
        DisableThreadLibraryCalls(instance);
        auto* base = reinterpret_cast<uint8_t*>(GetModuleHandleW(nullptr));
        if (!base) {
            state::set_fail(0xE0000001u);
            detlog::fatal("FAIL no exe base");
            detlog::write_status("FAILED", 0xE0000001u, "no exe base");
            return FALSE;
        }
        state::set_base(base);
        const char* why = nullptr;
        if (!image::img_why(base, why)) {
            state::set_fail(0xE0000002u);
            detlog::fatal_fmt("FAIL img guard: %s", why ? why : "unknown");
            detlog::write_status("FAILED", 0xE0000002u, why ? why : "img guard");
            return FALSE;
        }
        if (!init::init()) {
            detlog::fatal_fmt("FAIL init 0x%08X", state::fail());
            return FALSE;
        }
        detlog::trace("attach ok");
        break;
    }
    case DLL_PROCESS_DETACH:
        module_trust::stop();
        hooks::hook_out();
        detlog::det_close();
        services::remove();
        break;
    }
    return TRUE;
}

__declspec(dllexport) int run() {
    return 1;
}

} // extern "C"
