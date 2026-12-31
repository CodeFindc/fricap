param(
    [string]$Arch = "arm64",
    [string]$Version = "v0.1.0",
    [switch]$SkipWebUi,
    [switch]$SkipRust,
    [switch]$IncludeFrida
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$CargoBin = Join-Path $env:USERPROFILE ".cargo\bin"
# Use rustup's self-contained GNU linker on Windows host (do NOT add llvm-mingw to PATH).
$env:PATH = "$CargoBin;$env:SystemRoot\System32;$env:SystemRoot;$env:PATH"

$TargetTriple = if ($Arch -eq "x86_64") { "x86_64-linux-android" } else { "aarch64-linux-android" }
$DistDir = Join-Path $RepoRoot "dist"
$StageDir = Join-Path $RepoRoot ".cache\pkg-stage-$Arch"
$ModuleSrc = Join-Path $RepoRoot "module"
$AssetsSrc = Join-Path $RepoRoot "assets\fritap"

if (-not $SkipWebUi) {
    Write-Host "[1/4] Building mobile WebUI -> module/webroot ..."
    Push-Location (Join-Path $RepoRoot "webui")
    try {
        if (Get-Command pnpm -ErrorAction SilentlyContinue) {
            & pnpm run build
        } elseif (Get-Command npm.cmd -ErrorAction SilentlyContinue) {
            & npm.cmd run build
        } else {
            & npm run build
        }
        if ($LASTEXITCODE -ne 0) { throw "WebUI build failed" }
    } finally {
        Pop-Location
    }
}

if (-not $SkipRust) {
    $CargoArgs = @("build", "--release", "--target", $TargetTriple, "-p", "fricap")
    if ($IncludeFrida) {
        $CargoArgs += @("--features", "frida-devkit")
        Write-Host "[2/4] Cross-compiling Rust binary ($TargetTriple, --features frida-devkit) ..."
    } else {
        Write-Host "[2/4] Cross-compiling Rust binary ($TargetTriple, pure eBPF / zero Frida) ..."
    }
    Push-Location $RepoRoot
    try {
        & (Join-Path $CargoBin "cargo.exe") @CargoArgs
        if ($LASTEXITCODE -ne 0) { throw "cargo Android build failed" }
    } finally {
        Pop-Location
    }
}

Write-Host "[3/4] Staging KernelSU module directory ..."
if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
New-Item -ItemType Directory -Force -Path $StageDir, (Join-Path $StageDir "bin"), (Join-Path $StageDir "share\fritap"), $DistDir | Out-Null

# Copy module template files and normalize line endings of .sh / module.prop to LF!
foreach ($f in @("module.prop", "customize.sh", "service.sh", "action.sh", "uninstall.sh")) {
    $src = Join-Path $ModuleSrc $f
    $dst = Join-Path $StageDir $f
    $content = [System.IO.File]::ReadAllText($src) -replace "`r`n", "`n" -replace "`r", "`n"
    [System.IO.File]::WriteAllText($dst, $content, (New-Object System.Text.UTF8Encoding($false)))
}

# Copy compiled Rust binary
$BinOut = Join-Path $RepoRoot "target\$TargetTriple\release\fricap"
if (-not (Test-Path $BinOut)) {
    throw "Compiled binary missing: $BinOut"
}
Copy-Item $BinOut (Join-Path $StageDir "bin\fricap")

# Copy tcpdump binary if synced
$TcpdumpName = if ($Arch -eq "x86_64") { "tcpdump_x86_64_android" } else { "tcpdump_arm64_android" }
$TcpdumpSrc = Join-Path $AssetsSrc $TcpdumpName
if (Test-Path $TcpdumpSrc) {
    Copy-Item $TcpdumpSrc (Join-Path $StageDir "bin\tcpdump")
}

# Copy eCapture (eBPF uprobe backend) binary if present in local cache
$EcapArchPattern = if ($Arch -eq "x86_64") { "*android-amd64*" } else { "*android-arm64*" }
$EcapCandidate = Get-ChildItem (Join-Path $RepoRoot ".cache\toolchain\ecapture") -Directory -Filter $EcapArchPattern -ErrorAction SilentlyContinue | Select-Object -First 1
if ($EcapCandidate) {
    $EcapBin = Join-Path $EcapCandidate.FullName "ecapture"
    if (Test-Path $EcapBin) {
        Copy-Item $EcapBin (Join-Path $StageDir "bin\ecapture")
    }
}

# Copy attribution databases (and optional Frida agent bundles only when -IncludeFrida)
$AssetFiles = @(
    "default_patterns.json",
    "default_mtproto.json",
    "sdk_signatures.json",
    "trackers.json",
    "public_suffix_list.dat",
    "manifest.json"
)
if ($IncludeFrida) {
    $AssetFiles += @("fritap_agent.js", "fritap_memscan.js")
}
foreach ($a in $AssetFiles) {
    $p = Join-Path $AssetsSrc $a
    if (Test-Path $p) {
        Copy-Item $p (Join-Path $StageDir "share\fritap\$a")
    }
}

# Copy WebUI offline bundle
$WebrootSrc = Join-Path $ModuleSrc "webroot"
if (-not (Test-Path (Join-Path $WebrootSrc "index.html"))) {
    throw "WebUI index.html missing at $WebrootSrc"
}
Copy-Item -Recurse $WebrootSrc (Join-Path $StageDir "webroot")

Write-Host "[4/4] Creating flashable ZIP archive ..."
$ZipPath = Join-Path $DistDir "friCap-$Version-$Arch.zip"
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }

# Use Python zipfile to preserve forward-slash POSIX entry paths and executable Unix mode bits (0755)
& python -c @"
import os, sys, zipfile
stage = sys.argv[1]
out_zip = sys.argv[2]
exec_names = {'fricap', 'tcpdump', 'ecapture', 'customize.sh', 'service.sh', 'action.sh', 'uninstall.sh'}
with zipfile.ZipFile(out_zip, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
    for root, dirs, files in os.walk(stage):
        for fn in sorted(files):
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, stage).replace(os.sep, '/')
            info = zipfile.ZipInfo(rel)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 3  # Unix
            mode = 0o755 if fn in exec_names else 0o644
            info.external_attr = (mode << 16)
            with open(full, 'rb') as fp:
                zf.writestr(info, fp.read())
print(f'Packed {out_zip}: {os.path.getsize(out_zip):,} bytes')
"@ $StageDir $ZipPath

if ($LASTEXITCODE -ne 0) { throw "ZIP packaging failed" }

# Verify ELF header & LF line endings
& python -c @"
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
names = z.namelist()
for req in ['module.prop', 'customize.sh', 'service.sh', 'action.sh', 'bin/fricap', 'bin/ecapture', 'share/fritap/sdk_signatures.json', 'webroot/index.html']:
    assert req in names, f'missing {req}'
for sh in ['module.prop', 'customize.sh', 'service.sh', 'action.sh', 'uninstall.sh']:
    data = z.read(sh)
    assert b'\r' not in data, f'CRLF detected in {sh}'
elf = z.read('bin/fricap')[:20]
assert elf[:4] == b'\x7fELF', 'bin/fricap is not ELF'
e_machine = int.from_bytes(elf[18:20], 'little')
expected = 183 if sys.argv[2] == 'arm64' else 62
assert e_machine == expected, f'unexpected e_machine={e_machine}, expected {expected}'
print(f'Verified OK: {len(names)} entries, ELF e_machine={e_machine}, all scripts LF!')
"@ $ZipPath $Arch

if ($LASTEXITCODE -ne 0) { throw "ZIP verification failed" }
Write-Host "`nREADY: $ZipPath"
