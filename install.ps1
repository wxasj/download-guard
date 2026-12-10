param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "DownloadGuard"),
    [switch]$Autostart,
    [switch]$NoStart,
    [switch]$NoRegistry
)

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$Dist = Join-Path $Root "dist"
if (-not (Test-Path -LiteralPath (Join-Path $Dist "DlGuard.Agent.exe"))) {
    throw "dist not found. Run .\build.ps1 first."
}

$AppDir = Join-Path $InstallDir "app"
$HostDir = Join-Path $InstallDir "native-host"
New-Item -ItemType Directory -Force -Path $AppDir, $HostDir | Out-Null

# Copy the application payload. Copy-Item -Recurse merges into existing folders.
Copy-Item -Path (Join-Path $Dist "*") -Destination $AppDir -Recurse -Force
$HostExe = Join-Path $AppDir "DlGuard.NativeHost.exe"
$AgentExe = Join-Path $AppDir "DlGuard.Agent.exe"
$ExtensionId = (Get-Content -Raw -LiteralPath (Join-Path $AppDir "extension-id.txt")).Trim()

function Write-JsonFile([string]$Path, $Object) {
    $json = $Object | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
}

$chromiumManifest = Join-Path $HostDir "com.downloadguard.host.chromium.json"
$firefoxManifest = Join-Path $HostDir "com.downloadguard.host.firefox.json"

Write-JsonFile $chromiumManifest ([ordered]@{
    name = "com.downloadguard.host"
    description = "Download Guard native bridge"
    path = $HostExe
    type = "stdio"
    allowed_origins = @("chrome-extension://$ExtensionId/")
})

Write-JsonFile $firefoxManifest ([ordered]@{
    name = "com.downloadguard.host"
    description = "Download Guard native bridge"
    path = $HostExe
    type = "stdio"
    allowed_extensions = @("download-guard@local.example")
})

$keys = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.downloadguard.host",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.downloadguard.host"
)
if (-not $NoRegistry) {
    foreach ($key in $keys) {
        New-Item -Path $key -Force | Out-Null
        Set-Item -Path $key -Value $chromiumManifest
    }
    $firefoxKey = "HKCU:\Software\Mozilla\NativeMessagingHosts\com.downloadguard.host"
    New-Item -Path $firefoxKey -Force | Out-Null
    Set-Item -Path $firefoxKey -Value $firefoxManifest
} else {
    Write-Warning "Registry registration skipped (-NoRegistry). Browser native messaging will not work until registered."
}

if ($Autostart) {
    $runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
    New-Item -Path $runKey -Force | Out-Null
    Set-ItemProperty -Path $runKey -Name "DownloadGuardAgent" -Value ('"' + $AgentExe + '" --background')
}

if (-not $NoStart) {
    try {
        Start-Process -FilePath $AgentExe -ArgumentList "--background" -WorkingDirectory $AppDir
    } catch {
        Write-Warning "Could not start Agent: $($_.Exception.Message)"
    }
}

Write-Host ""
Write-Host "Download Guard installed (unsigned development build)."
Write-Host "  App:       $AppDir"
Write-Host "  NativeHost:$HostExe"
Write-Host "  Extension ID: $ExtensionId"
Write-Host ""
Write-Host "Load the extension manually:"
Write-Host "  Chrome/Edge: chrome://extensions -> Developer mode -> Load unpacked"
Write-Host "               $AppDir\extension\chromium"
Write-Host "  Firefox:     about:debugging#/runtime/this-firefox -> Load Temporary Add-on"
Write-Host "               $AppDir\extension\firefox\manifest.json"
Write-Host ""
Write-Host "If Chrome shows a different extension ID, the native host will reject it."
Write-Host "The manifest key in extension/chromium/manifest.json fixes the ID."
