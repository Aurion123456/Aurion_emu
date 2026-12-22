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

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
    switch (reason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(instance);
        if (!init::start(instance)) return FALSE;
        break;
    case DLL_PROCESS_DETACH:
        if (reserved) break;
        // Stop and join every worker before unpatching hooks or tearing down
        // services/logging; worker loops still touch module data until joined.
        init::stop();
        hooks::hook_out();
        services::remove();
        detlog::det_close();
        break;
    }
    return TRUE;
}

__declspec(dllexport) int run() {
    return 1;
}

} // extern "C"
