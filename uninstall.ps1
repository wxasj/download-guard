param(
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "DownloadGuard"),
    [switch]$RemoveData
)

$ErrorActionPreference = "SilentlyContinue"
$keys = @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.downloadguard.host",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\com.downloadguard.host",
    "HKCU:\Software\Mozilla\NativeMessagingHosts\com.downloadguard.host"
)
foreach ($key in $keys) { Remove-Item -Path $key -Recurse -Force }

$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
Remove-ItemProperty -Path $runKey -Name "DownloadGuardAgent" -Force

Get-Process -Name "DlGuard.Agent" -ErrorAction SilentlyContinue | Stop-Process -Force
Get-Process -Name "DlGuard.NativeHost" -ErrorAction SilentlyContinue | Stop-Process -Force

foreach ($sub in @("app", "native-host")) {
    $target = Join-Path $InstallDir $sub
    if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
}

if ($RemoveData) {
    $data = Join-Path $env:LOCALAPPDATA "DownloadGuard"
    if (Test-Path -LiteralPath $data) { Remove-Item -LiteralPath $data -Recurse -Force }
}

Write-Host "Download Guard native components removed. The browser extension must be removed manually."
