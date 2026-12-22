param(
    [switch]$Test,
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -property installationPath
if (-not $vsPath) { throw "Visual Studio not found" }

$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }

Push-Location $PSScriptRoot
try {
    $target = if ($Clean) { "clean" } elseif ($Test) { "all test" } else { "all" }
    cmd.exe /c "`"$vcvars`" >nul && nmake /nologo $target"
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
