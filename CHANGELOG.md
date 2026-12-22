Changelog

All notable changes for **2026-12-22** are documented here.

[Unreleased] — 2026-12-22

Baseline client: `0.751.0.7511602` (`version-c1f9d027352b4852`).

Added

- **Automated Roblox update pipeline**: `.github/workflows/check-roblox-update.yml`
  now detects new live/future WindowsPlayer builds, opens an English update
  issue, and runs the Windows `auto-update` job. The job fetches artifacts from
  the Credoxy API and Roblox's RDD/CDN setup bucket, regenerates the profile and
  payload, builds, tests, validates, commits to `main`, dispatches
  `build.yml` via `workflow_dispatch`, and closes the matching issue. If
  Credoxy or the CDN does not have the build yet, it exits cleanly and retries
  on the next scheduled run.
- **Credoxy/CDN update helper**: `tools/credoxy_update.py` authenticates with
  `CREDOXY_API_KEY` via `Authorization: Bearer`, matches
  `version-<hash>` entries from `/api/versions`, downloads `hyperion.hpp` and
  `payload.7z`, verifies `payload.bin` against the header SHA-256, probes the
  RDD-style `rbxPkgManifest.txt`, downloads `RobloxApp.zip` with CDN mirror
  fallback and MD5 verification, and extracts the packed
  `RobloxPlayerBeta.exe`.
- **Payload-aware profile generation**: `tools/gen_profile_cpp.py` accepts
  `--payload`, validates the raw payload SHA-256, resolves the restored entry
  from the packed watermark thunk, and derives `IMAGE_TIMESTAMP`, `TEXT_HEAD`,
  and `TEXT_VSIZE` from the downloaded live EXE. Generated profile refreshed
  to `901` imports and `18` rules for the current Credoxy header.
- **Violation reader and console UI**: updated violation logic adapted from
  TrulyyGold's Violation Reader by `@trulyy.gold` (c1f9 offsets:
  `ScriptContext` lua_State slots `+0x438/+0x758`, global `+0x20`, flags
  `+0x630`, guard bits 28..30). Snapshots now include `ScriptContext`, both raw
  Luau flag words, combined guard mask, `state_mode`, session GUID, place ID,
  and Heartbeat job diagnostics (job pointer, sequence, interval, last tick).
  Added the colorized `Orion // Runtime Monitor` console dashboard with live
  Luau guard indicators, module/status rows, `R` refresh, and `S` save-status
  controls.
- **Credits**: README now credits Nil (`nildadev`), angek (`angek0870`),
  TrulyyGold (`@trulyy.gold`) for violation reader logic and c1f9 offsets, and
  credosde_v for Credoxy (`hyperion.hpp`, `payload.7z`, and offsets).

Anti-Detection Hardening (2026-12-22)

- **Coherent fingerprint profile**: one persistent `ProfileSeed`
  (`HKCU\Software\Emu4080\ProfileSeed`) now drives every HWID and session
  surface. `rotate_hwid` defaults to off; enabling it produces a fresh coherent
  profile per launch, and `seed_set` pins a seed on demand.
- **Expanded HWID spoofing**: `GetComputerNameW/A` and
  `GetComputerNameExW/A`, volume serials by path and handle, adapter MAC
  addresses through `GetAdaptersAddresses`, `GetAdaptersInfo`,
  `GetIfEntry`, `GetIfTable`, `GetIfEntry2`, and `GetIfTable2` (per interface
  index, locally administered, including `PermanentPhysicalAddress`), HwProfile
  GUID, `RegGetValueA/W`, SMBIOS system UUID plus system/baseboard/chassis serial
  strings, and suffix-based identity keys (`*BTID`, `*TrackerId`, `*UserId`).
- **GPU and monitor coherence**: `EnumDisplayDevicesW/A` adapter and monitor
  identifiers derive from the profile seed. `CreateDXGIFactory`, `1`, and `2`
  patch factory and adapter vtables so `EnumAdapters`, `EnumAdapters1`,
  `EnumAdapterByLuid`, `EnumAdapterByGpuPreference`, and `GetDesc(1/2/3)`
  report the same GPU name, PCI IDs, VRAM sizes, and adapter LUID.
- **Display configuration and EDID**: `DisplayConfigGetDeviceInfo` rewrites
  `GET_TARGET_NAME` (EDID manufacturer/product ID, friendly name, monitor
  device path) and `GET_ADAPTER_NAME` (PCI device path). `EDID` values read
  through `RegQueryValueExA/W` and `RegGetValueA/W` return a coherent 128-byte
  base EDID block with matching manufacturer, product code, serial, monitor
  name, and checksum, with stale extension blocks cleared.
- **Window stealth (multi-instance)**: windows owned by other
  `RobloxPlayerBeta.exe` processes are filtered from `EnumWindows`,
  `EnumChildWindows`, `EnumThreadWindows`, `EnumDesktopWindows`, Z-order walks,
  `GetTopWindow`, `GetForegroundWindow`, and `GetShellWindow`. Their titles and
  class names are blanked through `GetWindowText(A/W)`,
  `GetWindowTextLength(A/W)`, `InternalGetWindowText`, `GetClassName(A/W)`,
  and `RealGetWindowClass(A/W)`.
- **Registry stealth**: `HKCU\Software\Emu4080` is hidden from external code via
  `RegOpenKeyExA/W` and `RegGetValueA/W` (`ERROR_FILE_NOT_FOUND`),
  `RegCreateKeyExA/W` (`ERROR_ACCESS_DENIED`), `RegEnumKeyExA/W` filtering, and
  `RegQueryInfoKeyA/W` subkey-count adjustment.
- **File stealth**: hidden module names are skipped by `FindFirstFile(A/W)`,
  `FindFirstFileEx(A/W)`, and `FindNextFile(A/W)`, hidden from
  `GetFileAttributes(A/W)` and `GetFileAttributesEx(A/W)`, and refused by
  `CreateFile(A/W)` and `CreateFile2` with `ERROR_FILE_NOT_FOUND`.
- **Native directory query filtering**: `NtQueryDirectoryFile`,
  `ZwQueryDirectoryFile`, `NtQueryDirectoryFileEx`, and
  `ZwQueryDirectoryFileEx` rewrite returned buffers in place for
  `FileDirectoryInformation`, `FileFullDirectoryInformation`,
  `FileBothDirectoryInformation`, `FileNamesInformation`,
  `FileIdBothDirectoryInformation`, `FileIdFullDirectoryInformation`,
  `FileIdExtdDirectoryInformation`, `FileIdExtdBothDirectoryInformation`,
  `FileId64ExtdDirectoryInformation`, `FileId64ExtdBothDirectoryInformation`,
  `FileIdAllExtdDirectoryInformation`, and
  `FileIdAllExtdBothDirectoryInformation`. Hidden entries are unlinked, and
  `STATUS_NO_MORE_FILES` is returned when nothing visible remains.
- **Ntdll inline syscall hooks**: wrapped `Nt*`/`Zw*` exports are patched in
  `ntdll.dll` with a RIP-relative absolute jump to the existing wrappers, backed
  by private trampolines containing the original prologue and a jump back.
  `Nt*`/`Zw*` aliases share trampolines by address. Calls resolved through PEB
  or export walking, `LdrGetProcedureAddress`, or direct ntdll exports reach the
  same wrappers even when they bypass the host IAT and `GetProcAddress`.
- **Canonical direct-syscall stub guard**: the main module's executable sections
  are scanned for canonical 11-byte stubs
  (`4C 8B D1 B8 <SSN> 0F 05 C3`). Stubs whose SSN matches a wrapped ntdll target
  are rewritten to `E9 rel32` plus NOPs and tail-jump through a nearby relay
  page into the matching wrapper, preserving arguments and stack alignment.
- **Native introspection hardening**: hidden modules and helper threads are
  hidden from `EnumProcessModules(Ex)`, `Module32First/Next`,
  `Thread32First/Next`, `NtGetNextThread`, `OpenThread`,
  `GetThreadDescription`, `GetModuleFileNameExA/W`, `GetModuleBaseNameA/W`,
  `K32GetMappedFileNameW`, `GetModuleInformation`, `LdrGetDllHandle`,
  `LdrGetProcedureAddress`, `SymGetModuleBase(64)`, `SymFromAddr`,
  `SymGetLineFromAddr`, `SymGetSymFromAddr`, and `StackWalk64`. Hidden module
  names cannot be reloaded through `LoadLibrary(Ex)A/W` or `LdrLoadDll`.
- **Native handle and memory guards**: dynamically resolved
  `NtOpenThread`/`ZwOpenThread`, `NtSuspendThread`, `NtResumeThread`,
  `NtSetContextThread`, `NtReadVirtualMemory`, `NtWriteVirtualMemory`,
  `NtFreeVirtualMemory`, and `NtDuplicateObject` refuse hidden threads and
  hidden memory regions. `NtOpenProcess` hides other `RobloxPlayerBeta.exe`
  processes in multi-instance mode.
- **Luau guard watchdog**: every live `ScriptContext` found in the
  TaskScheduler job list is patched for guard bits 28..30 on both lua_State
  slots, with `state_mode` repaired at `+0x1738`, non-guard flag bits preserved,
  and 50 Hz polling while a context is live (4 Hz idle).
- **Test coverage**: unit tests expanded to cover the new wrappers, raw syscall
  stub detection and patching, directory information classes, EDID generation,
  violation session formatting, and wrapper coverage (`14 passed, 0 failed`).

Changed

- **Zero-trace defaults**: stealth mode keeps diagnostics memory-only. Status,
  boot, and detlog files are suppressed; the detlog ring uses an anonymous
  mapping; the `Local\RobloxObserve` observer event is not probed; and `EMU_*`
  environment variables are wiped from the process environment after config
  load.
- **Device ID coherence**: `SetupDiGetDeviceInstanceIdW/A` and
  `CM_Get_Device_IDA/W` share one suffix transform.
- **Timing coherence**: `GetTickCount(64)`, `QueryPerformanceCounter`,
  `QueryUnbiasedInterruptTime`, `GetSystemTimeAsFileTime`,
  `GetSystemTimePreciseAsFileTime`, `GetSystemTime`, and `GetLocalTime` share
  jump-clamped virtual timelines. `GetThreadTimes` refuses hidden thread
  handles.
- **DXGI vtable clone**: clones copy only the probed interface slot count
  (adapter 10-19, factory 12-32), install hooks on the real slots (adapters
  8/10/11/18, factory 7/12/26/29), and dispatch original methods through each
  object's own table.
- **README**: added the Automated Updates section, local pipeline behavior,
  `CREDOXY_API_KEY` secret requirement, and contributor credits.

Fixed

- **Detlog lock stall**: replaced the blocking detlog critical section with a
  try-enter path plus an owner-thread recursion guard, and removed
  `thread_local` state from the hook logging path to prevent startup freezes.
- **DR arming mutual suspension**: the two data-breakpoint arming loops now skip
  each other and themselves instead of suspending one another.
- **Service and memory guards**: VEH service handlers validate pointer and stack
  ranges before use and run under SEH; `zstd` decoding caps output at 512 MiB
  and rejects four-stream literals below the zstd precondition; hidden-region
  registration covers the full PE image span.
- **Lifecycle**: initialization runs on a worker thread outside the loader lock;
  module trust, violation, DR arming, and diagnostic workers stop on a signal
  and are joined on detach; the BCrypt hash provider closes on teardown.
- **HWID profiles**: GPU palette selection is deterministic per seed and adapter
  index, LUID-enumerated adapters derive a distinct profile index from the LUID,
  and `GetIfTable2` clamps rows to the readable extent of the returned table.

Known Limitations

- Raw `syscall` instructions assembled or generated at runtime, non-canonical
  direct-syscall stubs, and raw syscalls issued outside the main module image
  cannot be intercepted from user mode.
- Kernel-mode inspection and hardware-based telemetry are outside the scope of
  user-mode interception.
