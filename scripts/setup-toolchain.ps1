param(
    [string]$FridaVersion = "17.32.3",
    [string]$NdkVersion = "r27c",
    [string]$LlvmMingwTag = "20261215",
    [switch]$IncludeX86_64Android
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$CacheDir = Join-Path $RepoRoot ".cache\toolchain"
$DlDir = Join-Path $CacheDir "downloads"
New-Item -ItemType Directory -Force -Path $CacheDir, $DlDir | Out-Null

function Fetch-File([string]$Url, [string]$OutPath) {
    if ((Test-Path $OutPath) -and ((Get-Item $OutPath).Length -gt 0)) {
        Write-Host "[skip] Already downloaded: $OutPath"
        return
    }
    Write-Host "[download] $Url -> $OutPath"
    & curl.exe -fL --retry 3 --retry-delay 2 --progress-bar -o "$OutPath.part" "$Url"
    if ($LASTEXITCODE -ne 0) {
        throw "curl failed ($LASTEXITCODE) for $Url"
    }
    Move-Item -Force "$OutPath.part" $OutPath
}

function Extract-Zip([string]$ZipPath, [string]$DestDir) {
    Write-Host "[extract-zip] $ZipPath -> $DestDir"
    # Python zipfile is fast and handles long paths cleanly on Windows
    & python -c "import zipfile, sys; z=zipfile.ZipFile(sys.argv[1]); z.extractall(sys.argv[2])" $ZipPath $DestDir
    if ($LASTEXITCODE -ne 0) {
        throw "zip extract failed for $ZipPath"
    }
}

function Extract-TarXz([string]$ArchivePath, [string]$DestDir) {
    New-Item -ItemType Directory -Force -Path $DestDir | Out-Null
    Write-Host "[extract-tar-xz] $ArchivePath -> $DestDir"
    & python -c "import tarfile, sys; t=tarfile.open(sys.argv[1], 'r:xz'); t.extractall(sys.argv[2])" $ArchivePath $DestDir
    if ($LASTEXITCODE -ne 0) {
        throw "tar.xz extract failed for $ArchivePath"
    }
}

# 1. Portable w64devkit GNU binutils (isolated dlltool.exe + as.exe for Rust x86_64-pc-windows-gnu raw-dylib)
$W64Dir = Join-Path $CacheDir "w64devkit"
$HostGnuBin = Join-Path $RepoRoot ".cache\host-gnu-bin"
if (-not (Test-Path (Join-Path $W64Dir "bin\dlltool.exe"))) {
    $W64Exe = Join-Path $DlDir "w64devkit-x64-2.12.1.7z.exe"
    Fetch-File "https://github.com/skeeto/w64devkit/releases/download/v2.12.1/w64devkit-x64-2.12.1.7z.exe" $W64Exe
    Write-Host "[extract] w64devkit -> $CacheDir"
    & $W64Exe -y "-o$CacheDir" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "w64devkit extract failed" }
} else {
    Write-Host "[skip] w64devkit already extracted: $W64Dir"
}
New-Item -ItemType Directory -Force -Path $HostGnuBin | Out-Null
Copy-Item -Force (Join-Path $W64Dir "bin\dlltool.exe") (Join-Path $HostGnuBin "dlltool.exe")
Copy-Item -Force (Join-Path $W64Dir "bin\as.exe") (Join-Path $HostGnuBin "as.exe")
Get-ChildItem (Join-Path $W64Dir "bin") -Filter "*.dll" -ErrorAction SilentlyContinue | ForEach-Object { Copy-Item -Force $_.FullName $HostGnuBin }

# 2. Rustup (default host: x86_64-pc-windows-gnu; no VS Build Tools required)
$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
$RustupExe = Join-Path $CargoBin "rustup.exe"
$CargoExe = Join-Path $CargoBin "cargo.exe"
if (-not (Test-Path $RustupExe)) {
    $Installer = Join-Path $DlDir "rustup-init.exe"
    Fetch-File "https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-gnu/rustup-init.exe" $Installer
    Write-Host "[install] Installing rustup (stable-x86_64-pc-windows-gnu)..."
    & $Installer -y --no-modify-path --default-host x86_64-pc-windows-gnu --default-toolchain stable-x86_64-pc-windows-gnu --profile minimal
    if ($LASTEXITCODE -ne 0) {
        throw "rustup-init failed ($LASTEXITCODE)"
    }
} else {
    Write-Host "[skip] rustup already installed: $RustupExe"
}

$env:PATH = "$CargoBin;$HostGnuBin;$env:PATH"
Write-Host "[rustup] Ensuring stable-x86_64-pc-windows-gnu + Android targets..."
& $RustupExe toolchain install stable-x86_64-pc-windows-gnu --profile minimal
& $RustupExe default stable-x86_64-pc-windows-gnu
& $RustupExe target add aarch64-linux-android
if ($IncludeX86_64Android) {
    & $RustupExe target add x86_64-linux-android
}

# 3. Portable Android NDK (r27c)
$NdkDir = Join-Path $CacheDir "android-ndk-$NdkVersion"
$NdkBin = Join-Path $NdkDir "toolchains\llvm\prebuilt\windows-x86_64\bin"
if (-not (Test-Path (Join-Path $NdkBin "aarch64-linux-android24-clang.cmd"))) {
    $NdkZip = Join-Path $DlDir "android-ndk-$NdkVersion-windows.zip"
    Fetch-File "https://dl.google.com/android/repository/android-ndk-$NdkVersion-windows.zip" $NdkZip
    Extract-Zip $NdkZip $CacheDir
} else {
    Write-Host "[skip] Android NDK already extracted: $NdkDir"
}

# 4. Official frida-core-devkit (android-arm64)
$FridaArm64Dir = Join-Path $CacheDir "frida-devkit\arm64"
if (-not (Test-Path (Join-Path $FridaArm64Dir "libfrida-core.a"))) {
    $FridaArm64Arc = Join-Path $DlDir "frida-core-devkit-$FridaVersion-android-arm64.tar.xz"
    Fetch-File "https://github.com/frida/frida/releases/download/$FridaVersion/frida-core-devkit-$FridaVersion-android-arm64.tar.xz" $FridaArm64Arc
    Extract-TarXz $FridaArm64Arc $FridaArm64Dir
} else {
    Write-Host "[skip] frida-core-devkit arm64 already extracted: $FridaArm64Dir"
}

if ($IncludeX86_64Android) {
    $FridaX64Dir = Join-Path $CacheDir "frida-devkit\x86_64"
    if (-not (Test-Path (Join-Path $FridaX64Dir "libfrida-core.a"))) {
        $FridaX64Arc = Join-Path $DlDir "frida-core-devkit-$FridaVersion-android-x86_64.tar.xz"
        Fetch-File "https://github.com/frida/frida/releases/download/$FridaVersion/frida-core-devkit-$FridaVersion-android-x86_64.tar.xz" $FridaX64Arc
        Extract-TarXz $FridaX64Arc $FridaX64Dir
    }
}

# 5. Generate local toolchain environment JSON for build/package scripts
$Meta = @{
    frida_version = $FridaVersion
    ndk_version = $NdkVersion
    ndk_dir = $NdkDir
    ndk_bin = $NdkBin
    host_gnu_bin = $HostGnuBin
    cargo_bin = $CargoBin
    frida_devkit_arm64 = $FridaArm64Dir
    frida_devkit_x86_64 = (Join-Path $CacheDir "frida-devkit\x86_64")
}
$MetaPath = Join-Path $CacheDir "toolchain.json"
$Meta | ConvertTo-Json -Depth 3 | Set-Content -Encoding UTF8 $MetaPath

# 6. Write .cargo/config.toml with absolute forward-slash paths
$CargoConfigDir = Join-Path $RepoRoot ".cargo"
New-Item -ItemType Directory -Force -Path $CargoConfigDir | Out-Null
$NdkBinSlash = $NdkBin -replace "\\", "/"
$FridaArm64Slash = $FridaArm64Dir -replace "\\", "/"
$FridaX64Slash = (Join-Path $CacheDir "frida-devkit\x86_64") -replace "\\", "/"

$ConfigToml = @"
# Auto-generated by scripts/setup-toolchain.ps1 (machine-local paths)
# Note: x86_64-pc-windows-gnu uses rustup's self-contained linker + libgcc cleanly.

[target.aarch64-linux-android]
linker = "$NdkBinSlash/aarch64-linux-android24-clang.cmd"
ar = "$NdkBinSlash/llvm-ar.exe"

[target.x86_64-linux-android]
linker = "$NdkBinSlash/x86_64-linux-android24-clang.cmd"
ar = "$NdkBinSlash/llvm-ar.exe"

[env]
FRIDA_DEVKIT_ARM64 = "$FridaArm64Slash"
FRIDA_DEVKIT_X86_64 = "$FridaX64Slash"
ANDROID_NDK_HOME = "$($NdkDir -replace '\\', '/')"
"@

Set-Content -Encoding UTF8 -Path (Join-Path $CargoConfigDir "config.toml") -Value $ConfigToml

Write-Host "`n=== Toolchain ready ==="
& (Join-Path $CargoBin "rustc.exe") --version
& $CargoExe --version
Write-Host "Metadata written to: $MetaPath"
Write-Host "Cargo config written to: $CargoConfigDir\config.toml"
