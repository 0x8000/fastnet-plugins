param(
    [switch]$RequireNasm
)

$ErrorActionPreference = "Stop"

function Test-Tool([string]$Name) {
    return [bool](Get-Command $Name -ErrorAction SilentlyContinue)
}

function Refresh-Path {
    $current = @($env:Path -split ';' | Where-Object { $_ })
    $machine = @([Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ })
    $user = @([Environment]::GetEnvironmentVariable("Path", "User") -split ';' | Where-Object { $_ })
    $merged = New-Object System.Collections.Generic.List[string]
    foreach ($dir in ($current + $machine + $user)) {
        if (-not $merged.Contains($dir)) {
            $merged.Add($dir)
        }
    }
    $env:Path = $merged -join ';'
}

function Add-Front([string]$Dir) {
    if (-not (Test-Path $Dir)) {
        return
    }
    $parts = @($Dir) + @($env:Path -split ';' | Where-Object { $_ -and ($_ -ne $Dir) })
    $env:Path = $parts -join ';'
    Add-Content -Path $env:GITHUB_PATH -Value $Dir
}

function Set-GithubEnv([string]$Name, [string]$Value) {
    Add-Content -Path $env:GITHUB_ENV -Value "$Name=$Value"
    [Environment]::SetEnvironmentVariable($Name, $Value, "Process")
}

function Get-PeMachine([string]$Path) {
    $stream = [System.IO.File]::Open(
        $Path,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite
    )
    try {
        $reader = New-Object System.IO.BinaryReader($stream)
        $stream.Position = 0x3C
        $peOffset = $reader.ReadInt32()
        $stream.Position = $peOffset + 4
        return $reader.ReadUInt16()
    } finally {
        $stream.Dispose()
    }
}

function Test-MatchingDll([string]$Dir, [uint16]$Machine) {
    $dll = Join-Path $Dir "libclang.dll"
    if (-not (Test-Path $dll)) {
        return $false
    }
    $actual = Get-PeMachine $dll
    if ($actual -ne $Machine) {
        Write-Host "skip ${dll}: PE machine 0x$($actual.ToString('X4'))"
        return $false
    }
    return $true
}

$isArm = $env:PROCESSOR_ARCHITECTURE -eq "ARM64"
if ($isArm) {
    $machine = [uint16]0xAA64
    $targetTriple = "aarch64-pc-windows-msvc"
    $llvmArch = "aarch64"
} else {
    $machine = [uint16]0x8664
    $targetTriple = "x86_64-pc-windows-msvc"
    $llvmArch = "x86_64"
}

$packages = @()
if (-not (Test-Tool "perl")) { $packages += "strawberryperl" }
if ($RequireNasm -and -not (Test-Tool "nasm")) { $packages += "nasm" }
if ($packages.Count -gt 0) {
    Write-Host "Installing $($packages -join ', ')"
    choco install -y --no-progress @packages
    if ($LASTEXITCODE -ne 0 -and $LASTEXITCODE -ne 3010) {
        throw "choco install failed with exit code $LASTEXITCODE"
    }
    Refresh-Path
}

foreach ($dir in @(
    "C:\Program Files (x86)\NASM",
    "C:\Program Files\NASM",
    "C:\Strawberry\perl\bin"
)) {
    Add-Front $dir
}

function Find-LibclangDir([uint16]$Machine) {
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($name in @("llvm-config", "clang")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) {
            $candidates.Add((Split-Path $cmd.Source -Parent))
        }
    }
    foreach ($dir in @(
        "$env:ProgramFiles\LLVM\bin",
        "C:\Program Files\LLVM\bin"
    )) {
        $candidates.Add($dir)
    }
    foreach ($dir in ($candidates | Select-Object -Unique)) {
        if (Test-MatchingDll $dir $Machine) {
            return $dir
        }
    }
    return $null
}

$libclang = Find-LibclangDir $machine
if (-not $libclang) {
    $version = "20.1.8"
    $asset = "clang+llvm-$version-$llvmArch-pc-windows-msvc.tar.xz"
    $url = "https://github.com/llvm/llvm-project/releases/download/llvmorg-$version/$asset"
    $root = Join-Path $env:RUNNER_TEMP "fastnet-llvm"
    New-Item -ItemType Directory -Force -Path $root | Out-Null
    $archive = Join-Path $root $asset
    Write-Host "Downloading native LLVM $version for $targetTriple"
    & curl.exe -fL --retry 5 -o $archive $url
    if ($LASTEXITCODE -ne 0) {
        throw "failed to download $url"
    }
    & tar.exe -xf $archive -C $root
    if ($LASTEXITCODE -ne 0) {
        throw "failed to extract $archive"
    }
    $dll = Get-ChildItem -Path $root -Filter libclang.dll -Recurse -File | Select-Object -First 1
    if (-not $dll) {
        throw "libclang.dll missing from $asset"
    }
    $libclang = $dll.DirectoryName
    if (-not (Test-MatchingDll $libclang $machine)) {
        throw "downloaded libclang.dll is not $targetTriple"
    }
}

Set-GithubEnv "LIBCLANG_PATH" $libclang
Write-Host "LIBCLANG_PATH=$libclang"
$clangExe = Join-Path $libclang "clang.exe"
if (Test-Path $clangExe) {
    & $clangExe --version
}

if ($isArm) {
    $clangCl = Join-Path $libclang "clang-cl.exe"
    if (-not (Test-Path $clangCl)) {
        throw "clang-cl.exe missing beside $libclang"
    }
    $clangMachine = Get-PeMachine $clangCl
    if ($clangMachine -ne $machine) {
        throw "clang-cl.exe PE machine 0x$($clangMachine.ToString('X4')) is not ARM64"
    }
    Add-Front $libclang
    Set-GithubEnv "CC" $clangCl
    Set-GithubEnv "CXX" $clangCl
    Set-GithubEnv "CMAKE_C_COMPILER" $clangCl
    Set-GithubEnv "CMAKE_CXX_COMPILER" $clangCl
    Set-GithubEnv "CMAKE_GENERATOR" "Ninja"
    Write-Host "using clang-cl $clangCl"
    & $clangCl --version
    if ($LASTEXITCODE -ne 0) {
        throw "clang-cl --version failed"
    }
}

foreach ($tool in @("cmake", "ninja", "perl")) {
    $cmd = Get-Command $tool -ErrorAction Stop
    Write-Host "found $tool at $($cmd.Source)"
}
& cmake --version
if ($LASTEXITCODE -ne 0) { throw "cmake --version failed" }
& ninja --version
if ($LASTEXITCODE -ne 0) { throw "ninja --version failed" }
& perl -v
if ($LASTEXITCODE -ne 0) { throw "perl -v failed" }
if ($RequireNasm) {
    $nasm = Get-Command nasm -ErrorAction Stop
    Write-Host "found nasm at $($nasm.Source)"
    & nasm -v
    if ($LASTEXITCODE -ne 0) { throw "nasm -v failed" }
}
