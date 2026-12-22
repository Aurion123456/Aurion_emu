Aurion_emu

![look at my devs bro](@ezanism.gif)

pro emu yes or no

credit to Nil(nildadev) my boy :3 and angek(angek0870)

violation reader logic & c1f9 offsets adapted from the TrulyyGold awesome Violation Reader by @trulyy.gold

offsets, `hyperion.hpp`, and `payload.7z` sourced from Credoxy by credosde_v (https://offsets.credosdev.lol)

Requirements

- Windows x64 + Visual Studio (C++ desktop tools: `cl`, `ml64`, `rc`, `link`, `nmake`)
- Python 3 + `zstandard` (`pip install zstandard`) for `retarget.ps1` and `tools/`

Build & Retarget

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
powershell -ExecutionPolicy Bypass -File build.ps1 -Test
powershell -ExecutionPolicy Bypass -File build.ps1 -Clean
powershell -ExecutionPolicy Bypass -File retarget.ps1 <decrypted exe|bin>
```

Output: `build\RobloxPlayerBeta.dll` (embeds `assets\payload.zst` as `RCDATA 101`, exports `run`).

Automated Updates

`.github/workflows/check-roblox-update.yml` runs every 2 hours and checks Roblox's live and future WindowsPlayer deployments. When a build newer than `include/profile.hpp` appears, it opens an English update issue and runs the Windows update job:

1. `tools/credoxy_update.py` downloads `hyperion.hpp` and `payload.7z` from the Credoxy API, verifies `payload.bin` against the header SHA-256, and downloads the matching `RobloxApp.zip` from Roblox's CDN (the same setup buckets RDD uses).
2. `tools/make_payload.py` compresses `payload.bin` to `assets/payload.zst`; `tools/gen_profile_cpp.py` regenerates `include/profile.hpp`, `src/profile.cpp`, and `res/version.rc`.
3. The job builds, runs unit tests and `tools/validate.py`, commits the updated artifacts to `main`, and explicitly dispatches the **Build & Release** workflow (`build.yml`) with `workflow_dispatch` (pushes made with the workflow `GITHUB_TOKEN` do not trigger `push` workflows).
4. `build.yml` builds and validates the new `main` commit, publishes the GitHub release, and the update job closes the matching issue.

Required repository secret: `CREDOXY_API_KEY` with a key for `https://offsets.credosdev.lol`. If Credoxy or the Roblox CDN does not have the matching build yet, the job exits cleanly and retries on the next scheduled run. The manual **Retarget & Build** workflow (`retarget.yml`) remains available as a fallback.

Config & Diagnostics

- **`emu.ini`** (next to DLL): runtime toggles (`debug_console`, `debug_log`, `status_file`, `stealth`, `rotate_hwid`, `hwid_seed`, `module_dll`, `load_module`, `tls_enable`, `violation_enable`, `multi_instance`, `iat_clean`, `win_crash_dialog`). Precedence: defaults `<` Registry `<` `emu.ini` `<` `EMU_*` env vars.
- **Zero-trace defaults**: `stealth` keeps diagnostics memory-only. `emu_status.txt`, `boot.log`, `detlog.jsonl` and `%TEMP%\emu_boot.log` are suppressed, the detlog ring is an anonymous mapping (no `Local\RobloxDetLog_*` section, and the `Local\RobloxObserve` observer event is not probed), and every `EMU_*` environment variable is wiped from the process environment after config load.
- **Fingerprint coherence**: HWID/session spoofing derives from one persistent `ProfileSeed` (`HKCU\Software\Emu4080\ProfileSeed`). `rotate_hwid` defaults to `false`; set it to `true` for a fresh random coherent profile each launch, or call `seed_set` to pin one on demand. One seed drives every surface: MachineGuid (`GetCurrentHwProfileW/A` and registry share the distinct HwProfileGuid salt), `GetComputerNameW/A` + `GetComputerNameExW/A` (one `DESKTOP-XXXXXXX` name), volume serial for `GetVolumeInformationW/A`/`ByHandleW` (normalised root key), adapter MAC for `GetAdaptersAddresses`/`GetAdaptersInfo`/`GetIfEntry`/`GetIfTable`/`GetIfEntry2`/`GetIfTable2` (per `IfIndex`/`InterfaceIndex`, locally administered, including `PermanentPhysicalAddress`), disk serial, SMBIOS system UUID + system/baseboard/chassis serial strings, device instance IDs (`SetupDiGetDeviceInstanceIdW/A` and `CM_Get_Device_IDA/W` share one suffix transform), and session IDs. Identity hooks cover any `*BTID` / `*TrackerId` / `*UserId` key in addition to the explicit client keys.
- **GPU / monitor coherence**: `EnumDisplayDevicesW/A` spoofs adapter `DeviceString`/`DeviceID`/`DeviceKey` and monitor `DeviceID`/`DeviceKey` from the profile seed. `CreateDXGIFactory`/`1`/`2` patch the returned factory and adapter vtables so `IDXGIFactory::EnumAdapters(1)` + `IDXGIAdapter::GetDesc(1/2/3)` report the same GPU name, PCI IDs, VRAM sizes and adapter LUID as `EnumDisplayDevices` for each adapter index. `DisplayConfigGetDeviceInfo` rewrites `GET_TARGET_NAME` (EDID manufacturer/product ID, friendly name, monitor device path) and `GET_ADAPTER_NAME` (PCI device path) from the same seeded monitor/GPU profile, and `RegQueryValueEx*`/`RegGetValue*` reads of an `EDID` value return a coherent 128-byte base EDID block (matching model, serial, manufacturer/product ID and checksum) while clearing stale extension blocks.
- **Timing coherence**: `GetTickCount(64)`, `QueryPerformanceCounter`, `QueryUnbiasedInterruptTime`, `GetSystemTimeAsFileTime`, `GetSystemTimePreciseAsFileTime`, `GetSystemTime`, and `GetLocalTime` all share jump-clamped virtual clocks in stealth; `GetThreadTimes` refuses hidden thread handles.
- **Introspection surface**: hidden modules and helper threads stay invisible to `EnumProcessModules(Ex)`, `Module32First/Next`, `Thread32First/Next`, `NtGetNextThread`, `OpenThread`, `GetThreadDescription`, `GetModuleFileNameExA/W`, `GetModuleBaseNameA/W`, `K32GetMappedFileNameW`, `GetModuleInformation`, `LdrGetDllHandle`, `LdrGetProcedureAddress`, `SymGetModuleBase(64)`, `SymFromAddr`, `SymGetLineFromAddr`, `SymGetSymFromAddr`, and `StackWalk64`; hidden module names cannot be reloaded through `LoadLibrary(Ex)A/W` or `LdrLoadDll`.
- **Window stealth**: in `multi_instance` mode, windows owned by other `RobloxPlayerBeta.exe` processes are filtered out of `EnumWindows`, `EnumChildWindows`, `EnumThreadWindows`, `EnumDesktopWindows`, `GetWindow` (`GW_HWNDNEXT`/`GW_HWNDPREV`), `GetTopWindow`, `GetForegroundWindow`, and `GetShellWindow`; their titles and class names are blanked through `GetWindowText(A/W)`, `GetWindowTextLength(A/W)`, `InternalGetWindowText`, `GetClassName(A/W)`, and `RealGetWindowClass(A/W)`.
- **Registry stealth**: while `stealth` is on, `HKCU\Software\Emu4080` is hidden from external code: `RegOpenKeyExA/W` and `RegGetValueA/W` return `ERROR_FILE_NOT_FOUND`, `RegCreateKeyExA/W` returns `ERROR_ACCESS_DENIED`, `RegEnumKeyExA/W` skips the key when enumerating `HKCU\Software`, and `RegQueryInfoKeyA/W` subtracts it from the subkey count. Internal seed reads/writes use the module's own untouched imports.
- **File stealth**: hidden module file names (`module_dll`, `self_dll_name`) are skipped by `FindFirstFile(A/W)`, `FindFirstFileEx(A/W)`, and `FindNextFile(A/W)`, hidden from `GetFileAttributes(A/W)` / `GetFileAttributesEx(A/W)`, and refused by `CreateFile(A/W)` / `CreateFile2` with `ERROR_FILE_NOT_FOUND`. Native directory queries (`NtQueryDirectoryFile`/`ZwQueryDirectoryFile` and `NtQueryDirectoryFileEx`/`ZwQueryDirectoryFileEx`) rewrite returned buffers in place for all directory information classes (`FileDirectoryInformation`, `FileFullDirectoryInformation`, `FileBothDirectoryInformation`, `FileNamesInformation`, `FileIdBothDirectoryInformation`, `FileIdFullDirectoryInformation`, `FileIdExtdDirectoryInformation`, `FileIdExtdBothDirectoryInformation`, `FileId64ExtdDirectoryInformation`, `FileId64ExtdBothDirectoryInformation`, `FileIdAllExtdDirectoryInformation`, `FileIdAllExtdBothDirectoryInformation`), unlinking hidden entries and returning `STATUS_NO_MORE_FILES` when nothing remains.
- **Ntdll inline stubs + direct-syscall stubs**: the wrapped `Nt*` exports are patched in `ntdll.dll` itself (16-byte prologue replaced with an absolute jump to the wrapper, original prologue + jump-back kept in a private trampoline). Calls resolved by PEB/export walking, `LdrGetProcedureAddress`, or direct ntdll exports hit the same wrappers even when they bypass the host IAT and `GetProcAddress`. Canonical direct-syscall stubs (`mov r10, rcx; mov eax, SSN; syscall; ret`) found in the host executable's code sections are rewritten in place to tail-jump through a relay page into the wrapper matching that SSN. `syscall` instructions assembled or generated at runtime, non-canonical stubs, and raw syscalls issued outside the host image remain outside user-mode interception reach.
- **Native introspection surface**: dynamically resolved `NtOpenThread`/`ZwOpenThread` refuse hidden TIDs, `NtSuspendThread`/`NtResumeThread`/`NtSetContextThread` refuse hidden thread handles, `NtReadVirtualMemory`/`NtWriteVirtualMemory` refuse ranges inside hidden regions, `NtFreeVirtualMemory` cannot release hidden regions, `NtDuplicateObject` refuses hidden thread handles, and `NtOpenProcess` hides other `RobloxPlayerBeta.exe` processes in multi-instance mode.
- **Luau guard watchdog**: patches every live `ScriptContext` found in the TaskScheduler job list (both `+0x438` and `+0x758` lua_State slots, guard bits 28..30) and repairs `state_mode` at `+0x1738`. Polls at 50 Hz while a context is live (with a short grace window across place changes) and 4 Hz while idle; non-guard flag bits are preserved.
- **Violation monitor**: mirrors the standalone TrulyyGold awesome Violation Reader by `@trulyy.gold` (c1f9 offsets: `ScriptContext` lua_State slots `+0x438/+0x758`, global `+0x20`, flags `+0x630`, guard bits 28..30). Reports Luau guard bits plus session GUID, place ID, and Heartbeat job diagnostics in the debug console and in-memory status text.
