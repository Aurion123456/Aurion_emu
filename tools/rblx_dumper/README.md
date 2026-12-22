another ai slop 

Build

Run from the `rblx_dumper` root directory:

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

All compiled binaries are placed in `out\`.

Offline Usage (`decrypt_offline.exe`)

1. Place the target Roblox version files in `out\raw_cdn\`:
   - `RobloxPlayerBeta.exe`
   - `RobloxPlayerBeta.dll`
   - `WebView2Loader.dll`
2. Run full decryption (`.text` + `INT3` branch traps + IAT + `.pdata`):

```powershell
.\out\decrypt_offline.exe
```

Or fast mode (skip `INT3` branch trap recovery):

```powershell
.\out\decrypt_offline.exe --no-int3
```

3. The decrypted PE is written to `out\RobloxPlayerBeta.exe.offline_decrypted.exe`.

Live Usage (`rblx_dumper.exe` + `decrypt_rbx.exe`)

While Roblox is running (requires `rblx_kdrv.sys` when using `--kdrv`):

```powershell
.\out\rblx_dumper.exe --kdrv
.\out\rblx_dumper.exe --kdrv --module RobloxPlayerBeta.dll
.\out\decrypt_rbx.exe
```
