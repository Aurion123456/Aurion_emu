$ErrorActionPreference = "Stop"

$localWdk = Join-Path $PSScriptRoot "wdk\c\Include\*\km\ntddk.h"
$sysWdk = "${env:ProgramFiles(x86)}\Windows Kits\10\Include\*\km\ntddk.h"
$wdkKmInc = Get-ChildItem $localWdk, $sysWdk -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1
if (-not $wdkKmInc) {
    Write-Host "[!] Windows Driver Kit (WDK) not found (missing km\ntddk.h)." -ForegroundColor Red
    Write-Host "    Install WDK first via:" -ForegroundColor Yellow
    Write-Host "      winget install Microsoft.WindowsWDK.10.0.26100"
    exit 1
}

$kmDir = Split-Path $wdkKmInc.FullName -Parent
$verDirPath = Split-Path $kmDir -Parent
$verDir = Split-Path $verDirPath -Leaf
$kitsRoot = Split-Path (Split-Path $verDirPath -Parent) -Parent
$kmInc = Join-Path $kitsRoot "Include\$verDir\km"
$sharedInc = Join-Path $kitsRoot "Include\$verDir\shared"
$kmLib = Join-Path $kitsRoot "Lib\$verDir\km\x64"

if (-not (Test-Path (Join-Path $kmLib "ntoskrnl.lib"))) {
    throw "ntoskrnl.lib not found at $kmLib"
}

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -property installationPath
if (-not $vsPath) { throw "Visual Studio not found" }
$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"

Push-Location $PSScriptRoot
try {
    $outDir = Join-Path (Split-Path $PSScriptRoot -Parent) "out"
    New-Item -ItemType Directory -Force -Path $outDir | Out-Null

    $cmd = "`"$vcvars`" >nul && " +
           "cl /nologo /std:c++20 /kernel /GS- /GR- /EHs-c- /O2 /W4 /D_AMD64_ " +
           "/I`"$kmInc`" /I`"$sharedInc`" /Fo`"$outDir\rblx_kdrv.obj`" /c rblx_kdrv.cpp && " +
           "link /nologo /DRIVER /NODEFAULTLIB /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /MERGE:.rdata=.text " +
           "/OPT:REF /OPT:ICF /OUT:`"$outDir\rblx_kdrv.sys`" `"$outDir\rblx_kdrv.obj`" `"$kmLib\ntoskrnl.lib`""
    cmd.exe /c $cmd
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    Write-Host "[+] Built kdmapper-ready driver: $outDir\rblx_kdrv.sys" -ForegroundColor Green
} finally {
    Pop-Location
}
