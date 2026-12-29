param(
    [string]$Listen = "127.0.0.1:8899"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
$GnuBin = Join-Path $RepoRoot ".cache\host-gnu-bin"
$env:PATH = "$env:USERPROFILE\.cargo\bin;$GnuBin;$env:SystemRoot\System32;$env:SystemRoot;$env:PATH"

Push-Location (Join-Path $RepoRoot "webui")
try {
    & pnpm run build
    if ($LASTEXITCODE -ne 0) { throw "WebUI build failed" }
} finally {
    Pop-Location
}

Write-Host "Starting friCap dev-server at http://$Listen ..."
Push-Location $RepoRoot
try {
    & cargo run -p fricap -- dev-server --listen $Listen
} finally {
    Pop-Location
}
