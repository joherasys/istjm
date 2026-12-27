# Builds ISTJM. Usage:  .\build.ps1 [-Test] [-Installer] [-Toolchain <llvm-mingw folder>]
param([switch]$Test, [switch]$Installer, [string]$Toolchain = $env:LLVM_MINGW)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-Location $PSScriptRoot
if (-not $Toolchain) {
    $Toolchain = Get-ChildItem "$HOME\c-tools" -Directory -Filter 'llvm-mingw-*' -ErrorAction SilentlyContinue |
        Select-Object -Last 1 -ExpandProperty FullName
}
if (-not $Toolchain) { throw 'llvm-mingw not found. Pass -Toolchain or set LLVM_MINGW.' }
$bin = Join-Path $Toolchain 'bin'
$cc = Join-Path $bin 'x86_64-w64-mingw32-clang.exe'
$env:PATH = "$bin;$env:PATH"
New-Item -ItemType Directory -Force build | Out-Null

$flags = '-std=c17', '-O2', '-Wall', '-Wextra', '-Werror', '-municode', '-DUNICODE', '-D_UNICODE', '-D_WIN32_WINNT=0x0A00', '-DWINVER=0x0A00', '-DNTDDI_VERSION=0x0A000008'
$libs = '-lwinhttp', '-lws2_32', '-liphlpapi', '-lnormaliz', '-lcrypt32'
$engine = 'src/engine.c', 'src/judge.c', 'src/json.c'

& (Join-Path $bin 'x86_64-w64-mingw32-windres.exe') -I src src/app.rc -o build/app.o
& $cc @flags -mwindows -s src/main.c @engine build/app.o -o build/istjm.exe @libs -lcomctl32 -lshell32 -ladvapi32 -lgdi32 -luser32
Write-Host 'Built build\istjm.exe'

if ($Test) {
    $testFlags = $flags | Where-Object { $_ -ne '-municode' }
    & $cc @testFlags -g '-fsanitize=address,undefined' tests/test_core.c @engine -o build/test_core.exe @libs
    & $cc @flags tests/cli.c @engine -o build/cli.exe @libs
    & build/test_core.exe
}
if ($Installer) {
    $iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" |
        Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $iscc) { throw 'Inno Setup 6 not found.' }
    $version = [regex]::Match((Get-Content src/version.h -Raw), 'APP_VERSION "([^"]+)"').Groups[1].Value
    & $iscc /Q "/DAppVersion=$version" installer/istjm.iss
    Write-Host "Built build\ISTJM-Setup-$version.exe"
}
