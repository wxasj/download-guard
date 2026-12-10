$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Dist = Join-Path $Root "dist"
$Cli = Join-Path $Dist "DlGuard.Cli.exe"
if (-not (Test-Path -LiteralPath $Cli)) { throw "Run .\build.ps1 first." }

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
$env:PYTHONIOENCODING = "utf-8"
$env:DLGUARD_DATA_DIR = Join-Path $Root "tests\run-data"
$failures = 0

function Check-Level([string]$Name, [string]$Level, [string[]]$Arguments) {
    $json = & $Cli analyze @Arguments --json
    $obj = $json | ConvertFrom-Json
    if ($obj.level -eq $Level) {
        Write-Host "PASS  $Name -> $($obj.level) ($($obj.score))"
    } else {
        Write-Host "FAIL  $Name -> expected $Level, got $($obj.level) ($($obj.score))"
        $script:failures++
    }
}

Check-Level "high-risk behavior" "high" @((Join-Path $Root "tests\fixtures\high-risk-demo.cmd"))
Check-Level "known PUP hash" "known_pup" @((Join-Path $Root "tests\fixtures\known-pup-demo.cmd"))
Check-Level "unsigned benign script" "suspicious" @((Join-Path $Root "tests\fixtures\benign-demo.cmd"))
Check-Level "URL campaign hard rule" "high" @((Join-Path $Root "tests\fixtures\benign-demo.cmd"), "--url", "https://down-load-soft.example/setup.exe")

$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
if (Test-Path -LiteralPath $edge) {
    Check-Level "signed Edge binary" "safe" @($edge)
}

$msi = Get-ChildItem "C:\ProgramData\Package Cache" -Filter *.msi -Recurse -ErrorAction SilentlyContinue |
    Select-Object -First 1
if ($msi) {
    $json = & $Cli analyze $msi.FullName --json
    $obj = $json | ConvertFrom-Json
    if ($obj.level -in @("safe", "suspicious")) {
        Write-Host "PASS  MSI parser -> $($obj.level) ($($obj.score))"
    } else {
        Write-Host "FAIL  MSI parser -> $($obj.level)"
        $failures++
    }
}

$python = "D:\dsh-home\dsh-runtimes\dsh-primary-runtime\dependencies\python\python.exe"
if (-not (Test-Path -LiteralPath $python)) { $python = "python" }
try {
    & $python (Join-Path $Root "tests\ipc_smoke.py")
    if ($LASTEXITCODE -ne 0) { $failures++ }
} catch {
    Write-Warning "IPC smoke test skipped: $($_.Exception.Message)"
}

try {
    & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Root "tests\delete_smoke.ps1")
    if ($LASTEXITCODE -ne 0) { $failures++ }
} catch {
    Write-Warning "Delete safety test skipped: $($_.Exception.Message)"
}

if ($failures -gt 0) {
    Write-Error "$failures test(s) failed"
    exit 1
}
Write-Host ""
Write-Host "All available checks passed."
