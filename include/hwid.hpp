#pragma once

#include <cstddef>
#include <cstdint>

namespace hwid {

bool seed();
bool selftest(uint8_t* base);
uintptr_t wrap_import(const char* symbol, uintptr_t real);
bool is_guid_key_a(const char* name);
bool is_guid_key_w(const wchar_t* name);
// Persist the active profile seed under HKCU\Software\Emu4080\ProfileSeed so
// every spoofed surface derives from one seed across launches.
bool store_profile_seed(uint32_t value);
// Human-readable source of the active seed: explicit, rotate, persisted,
// stable, fallback or off.
const char* seed_mode();

// Exposed for unit tests
uint32_t derive_seed(const uint8_t* tag, size_t tag_len, const uint8_t* material, size_t mat_len);
// One generated machine name shared by GetComputerNameW/A and GetComputerNameEx*.
void machine_name(uint32_t seed_val, wchar_t* out, size_t cap);
// Deterministic volume serial; normalises C:\, c:\ and \\?\C:\... to one key.
uint32_t volume_serial_for(uint32_t seed_val, const wchar_t* root);
// Locally-administered MAC derived per adapter index, shared by
// GetAdaptersAddresses and GetAdaptersInfo.
void adapter_mac(uint32_t seed_val, uint32_t if_index, uint8_t* out, size_t len);
// Registry GUID salt: MachineGuid and HwProfileGuid get distinct values.
uint32_t guid_salt_w(const wchar_t* name);
// Rewrites SMBIOS type 1 UUID plus type 1/2/3 serial strings in place.
void spoof_smbios(uint8_t* buf, size_t len, uint32_t seed_val);
// Builds a coherent 128-byte base EDID block (plus cleared extension blocks)
// matching the seeded monitor profile.
void spoof_edid(uint8_t* buf, size_t len, uint32_t seed_val, uint32_t idx);

} // namespace hwid
