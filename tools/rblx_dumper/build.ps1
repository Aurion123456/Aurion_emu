$ErrorActionPreference = "Stop"
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = & $vswhere -latest -property installationPath
if (-not $vsPath) { throw "Visual Studio not found" }

$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }

Push-Location $PSScriptRoot
try {
    New-Item -ItemType Directory -Force -Path out | Out-Null
    $cmd = "`"$vcvars`" >nul && " +
           "cl /nologo /std:c++20 /O1 /GS- /GR- /EHs-c- /W4 /Foout\ /LD rblx_pic_stub.cpp /link /NODEFAULTLIB /ENTRY:StubEntry /NOIMPLIB /MERGE:.stub=.text /MERGE:.rdata=.text /SECTION:.text,ERW /OPT:REF /OPT:ICF /OUT:out\rblx_pic_stub.dll && " +
           "cl /nologo /std:c++20 /O2 /W4 /EHsc /Foout\ /LD rblx_fault_agent.cpp /link /OUT:out\rblx_fault_agent.dll && " +
           "cl /nologo /std:c++20 /O2 /W4 /EHsc /Foout\ rblx_dumper.cpp /link /OUT:out\rblx_dumper.exe"
    cmd.exe /c $cmd
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $ucDir = python -c "import unicorn, os; print(os.path.dirname(unicorn.__file__))" 2>$null
    if ($ucDir -and (Test-Path (Join-Path $ucDir "lib\unicorn.lib"))) {
        $ucInc = Join-Path $ucDir "include"
        $ucLib = Join-Path $ucDir "lib\unicorn.lib"
        $ucDll = Join-Path $ucDir "lib\unicorn.dll"
        $cmd2 = "`"$vcvars`" >nul && " +
                "cl /nologo /std:c++20 /MD /O2 /W4 /EHsc /I`"$ucInc`" /Foout\ decrypt_rbx.cpp /link `"$ucLib`" /OUT:out\decrypt_rbx.exe && " +
                "cl /nologo /std:c++20 /MD /O2 /W4 /EHsc /I`"$ucInc`" /Foout\ decrypt_offline.cpp /link `"$ucLib`" /OUT:out\decrypt_offline.exe"
        cmd.exe /c $cmd2
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Copy-Item -Force $ucDll (Join-Path $PSScriptRoot "out\unicorn.dll")
    }
    $csDir = python -c "import capstone, os; print(os.path.dirname(capstone.__file__))" 2>$null
    if ($csDir -and (Test-Path (Join-Path $csDir "include\capstone\capstone.h"))) {
        $csInc = Join-Path $csDir "include"
        $csDll = Join-Path $csDir "lib\capstone.dll"
        $cmd3 = "`"$vcvars`" >nul && " +
                "cl /nologo /std:c++20 /MD /O2 /W4 /EHsc /I`"$csInc`" /Foout\ deobf_byfron.cpp /link /OUT:out\deobf_byfron.exe && " +
                "cl /nologo /std:c++20 /MD /O2 /W4 /EHsc /I`"$csInc`" /Foout\ offset_dumper.cpp /link /OUT:out\offset_dumper.exe"
        cmd.exe /c $cmd3
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Copy-Item -Force $csDll (Join-Path $PSScriptRoot "out\capstone.dll")
    }
} finally {
    Pop-Location
}
