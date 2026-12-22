[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string]$Exe = "",
    [string]$Payload = "",
    [string]$Profile = "",
    [string]$Live = "",
    [string]$Deploy = "",
    [int]$Level = 19,
    [switch]$SkipBuild,
    [switch]$NoTest
)

$ErrorActionPreference = "Stop"

$root = $PSScriptRoot
$toolsDir = Join-Path $PSScriptRoot "tools"

if ([string]::IsNullOrWhiteSpace($Exe)) {
    $Exe = (Read-Host "Path to dump folder, decrypted Roblox EXE, or payload.bin").Trim().Trim('"')
} else {
    $Exe = $Exe.Trim().Trim('"')
}

if ([string]::IsNullOrWhiteSpace($Exe) -or -not (Test-Path $Exe)) {
    throw "Path not found: $Exe"
}

$resolved = (Resolve-Path $Exe).Path
$exePath = ""
$binPath = ""

if (Test-Path $resolved -PathType Container) {
    $exeCandidates = Get-ChildItem $resolved -Filter "*decrypted*.exe" | Sort-Object LastWriteTime -Descending
    if ($exeCandidates.Count -eq 0) {
        $exeCandidates = Get-ChildItem $resolved -Filter "*.exe" | Sort-Object LastWriteTime -Descending
    }
    $binCandidates = Get-ChildItem $resolved -Filter "payload.bin" | Sort-Object LastWriteTime -Descending
    if ($binCandidates.Count -eq 0) {
        $binCandidates = Get-ChildItem $resolved -Filter "*.bin" | Sort-Object LastWriteTime -Descending
    }
    if ($exeCandidates.Count -gt 0) { $exePath = $exeCandidates[0].FullName }
    if ($binCandidates.Count -gt 0) { $binPath = $binCandidates[0].FullName }
    if ([string]::IsNullOrWhiteSpace($exePath) -and [string]::IsNullOrWhiteSpace($binPath)) {
        throw "No .exe or .bin files found in folder: $resolved"
    }
} else {
    $ext = [System.IO.Path]::GetExtension($resolved)
    if ($ext.Equals(".bin", [System.StringComparison]::OrdinalIgnoreCase)) {
        $binPath = $resolved
    } else {
        $exePath = $resolved
    }
}

if (-not [string]::IsNullOrWhiteSpace($Payload)) {
    $p = $Payload.Trim().Trim('"')
    if (-not (Test-Path $p)) { throw "Payload path not found: $p" }
    $binPath = (Resolve-Path $p).Path
}

$payloadInput = if (-not [string]::IsNullOrWhiteSpace($binPath)) { $binPath } else { $exePath }
Write-Host "info   payload source : $payloadInput" -ForegroundColor DarkCyan
if (-not [string]::IsNullOrWhiteSpace($exePath)) {
    Write-Host "info   profile source : $exePath" -ForegroundColor DarkCyan
}

Write-Host "==> [1/4] make_payload.py" -ForegroundColor Cyan
$makeOut = python (Join-Path $toolsDir "make_payload.py") $payloadInput --level $Level
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$makeOut | ForEach-Object { Write-Host $_ }

$payloadSha = ""
foreach ($line in $makeOut) {
    if ($line -match "sha256=([0-9a-fA-F]{64})") {
        $payloadSha = $Matches[1].ToLowerInvariant()
    }
}

Write-Host "==> [2/4] gen_profile_cpp.py" -ForegroundColor Cyan
if ([string]::IsNullOrWhiteSpace($exePath) -and [string]::IsNullOrWhiteSpace($Profile)) {
    Write-Host "info   skipping gen_profile_cpp.py (raw .bin only; keeping existing profile.hpp)" -ForegroundColor DarkCyan
} else {
    $genArgs = @()
    if (-not [string]::IsNullOrWhiteSpace($Profile)) {
        $genArgs += (Resolve-Path $Profile.Trim().Trim('"')).Path
        if (-not [string]::IsNullOrWhiteSpace($exePath)) {
            $genArgs += "--exe"
            $genArgs += $exePath
        }
    } else {
        $genArgs += $exePath
    }
    if (-not [string]::IsNullOrWhiteSpace($Live)) {
        $liveResolved = (Resolve-Path $Live.Trim().Trim('"')).Path
        if (Test-Path $liveResolved -PathType Container) {
            $liveResolved = Join-Path $liveResolved "RobloxPlayerBeta.exe"
        }
        $genArgs += "--live"
        $genArgs += $liveResolved
    }
    python (Join-Path $toolsDir "gen_profile_cpp.py") @genArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

if (-not [string]::IsNullOrWhiteSpace($payloadSha)) {
    $profileHpp = Join-Path $root "include\profile.hpp"
    $hppText = Get-Content $profileHpp -Raw
    $updated = [regex]::Replace(
        $hppText,
        'PAYLOAD_RESTORE_SHA256\s*=\s*"[0-9a-fA-F]{64}"',
        "PAYLOAD_RESTORE_SHA256 = `"$payloadSha`""
    )
    if ($updated -ne $hppText) {
        Set-Content -Path $profileHpp -Value $updated -NoNewline -Encoding UTF8
        Write-Host "info   synced PAYLOAD_RESTORE_SHA256 = $payloadSha" -ForegroundColor DarkCyan
    }
}

Write-Host "==> [3/4] validate.py (pre-build)" -ForegroundColor Cyan
python (Join-Path $toolsDir "validate.py")
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

if (-not $SkipBuild) {
    Write-Host "==> [4/4] build.ps1" -ForegroundColor Cyan
    $buildScript = Join-Path $root "build.ps1"
    & $buildScript -Clean
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    if ($NoTest) {
        & $buildScript
    } else {
        & $buildScript -Test
    }
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "==> validate.py (post-build)" -ForegroundColor Cyan
    python (Join-Path $toolsDir "validate.py")
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (-not [string]::IsNullOrWhiteSpace($Deploy)) {
        $deployDir = $Deploy.Trim().Trim('"')
        if (-not (Test-Path $deployDir -PathType Container)) {
            throw "Deploy folder not found: $deployDir"
        }
        Copy-Item -Force (Join-Path $root "build\RobloxPlayerBeta.dll") (Join-Path $deployDir "RobloxPlayerBeta.dll")
        $dstIni = Join-Path $deployDir "emu.ini"
        if (-not (Test-Path $dstIni)) {
            Copy-Item (Join-Path $root "emu.ini") $dstIni
        }
        Write-Host "ok     deployed to $deployDir" -ForegroundColor Green
    }
}

Write-Host "ok     retarget complete" -ForegroundColor Green
