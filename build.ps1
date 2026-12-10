# Build Download Guard without requiring a .NET SDK.
# The in-box .NET Framework 4.8 C# compiler is enough for this prototype.

$ErrorActionPreference = "Stop"
$Root = $PSScriptRoot
$Csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path -LiteralPath $Csc)) { throw "C# compiler not found: $Csc" }

$Dist = Join-Path $Root "dist"
$Core = @(
  "src\Core\Common.cs",
  "src\Core\Rules.cs",
  "src\Core\Signature.cs",
  "src\Core\Inspectors.cs",
  "src\Core\Analyzer.cs"
)
$Refs = @(
  "/r:System.dll",
  "/r:System.Core.dll",
  "/r:System.Drawing.dll",
  "/r:System.Windows.Forms.dll",
  "/r:System.Web.Extensions.dll",
  "/r:System.Security.dll"
)
$Common = @("/nologo", "/optimize+", "/platform:anycpu", "/nowarn:1591", "/warn:4")

New-Item -ItemType Directory -Force -Path $Dist | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Dist "config") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Dist "assets") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Dist "native-host") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Dist "extension\chromium") | Out-Null
New-Item -ItemType Directory -Force -Path (Join-Path $Dist "extension\firefox") | Out-Null

function Invoke-Csc([string[]] $Arguments) {
  $output = & $Csc @Arguments 2>&1
  $code = $LASTEXITCODE
  if ($output) { $output | ForEach-Object { Write-Host $_ } }
  if ($code -ne 0) { throw "csc failed with exit code $code" }
}

Write-Host "Compiling DlGuard.Agent.exe ..."
Invoke-Csc ($Common + @(
  "/target:winexe",
  "/out:$Dist\DlGuard.Agent.exe",
  "/win32icon:$Root\assets\dlguard.ico",
  "/win32manifest:$Root\src\Agent\app.manifest"
) + $Refs + ($Core + @(
  "src\Agent\AgentInfrastructure.cs",
  "src\Agent\DownloadManager.cs",
  "src\Agent\Ui.cs",
  "src\Agent\Program.cs"
) | ForEach-Object { Join-Path $Root $_ }))

Write-Host "Compiling DlGuard.NativeHost.exe ..."
Invoke-Csc ($Common + @(
  "/target:exe",
  "/out:$Dist\DlGuard.NativeHost.exe",
  "/win32icon:$Root\assets\dlguard.ico"
) + @("/r:System.dll", "/r:System.Core.dll", "/r:System.Web.Extensions.dll") + (
  @("src\Core\Common.cs", "src\NativeHost\Program.cs") | ForEach-Object { Join-Path $Root $_ }
))

Write-Host "Compiling DlGuard.Cli.exe ..."
Invoke-Csc ($Common + @(
  "/target:exe",
  "/out:$Dist\DlGuard.Cli.exe"
) + @("/r:System.dll", "/r:System.Core.dll", "/r:System.Web.Extensions.dll") + (
  ($Core + @("src\Cli\Program.cs")) | ForEach-Object { Join-Path $Root $_ }
))

Copy-Item -Path (Join-Path $Root "config\*") -Destination (Join-Path $Dist "config") -Force
Copy-Item -LiteralPath (Join-Path $Root "assets\dlguard.ico") -Destination (Join-Path $Dist "assets\dlguard.ico") -Force
Copy-Item -LiteralPath (Join-Path $Root "assets\logo.png") -Destination (Join-Path $Dist "assets\logo.png") -Force
Copy-Item -Path (Join-Path $Root "extension\chromium\*") -Destination (Join-Path $Dist "extension\chromium") -Recurse -Force
Copy-Item -Path (Join-Path $Root "extension\firefox\*") -Destination (Join-Path $Dist "extension\firefox") -Recurse -Force
Copy-Item -Path (Join-Path $Root "native-host\*") -Destination (Join-Path $Dist "native-host") -Force

$extensionId = (Get-Content -Raw -LiteralPath (Join-Path $Root "extension\chromium\extension-id.txt")).Trim()
Set-Content -LiteralPath (Join-Path $Dist "extension-id.txt") -Value $extensionId -Encoding ASCII

Write-Host ""
Write-Host "Build OK -> $Dist"
Write-Host "Chromium extension ID: $extensionId"
Write-Host "Next: .\install.ps1"
