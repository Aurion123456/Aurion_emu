#pragma once

#include "emu_api.hpp"

namespace emu_control {

// The table handed to the module. Built on first use so no dynamic initialiser
// ordering can hand a half-built table to the module's loader thread.
const aurion::emu_api::Api* api();

// Resolves Aurion_emu_attach in a freshly loaded module and passes the table.
// Returns false when the module does not export it, which means it is not an
// Aurion module and will simply have no emu library.
bool attach(void* module);

} // namespace emu_control
