$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if (-not (Test-Path -LiteralPath $Csc)) {
    Write-Warning "C# compiler not found; delete safety test skipped."
    exit 0
}
$Out = Join-Path $PSScriptRoot "delete_smoke.exe"
$Sources = @(
    "src\Core\Common.cs",
    "src\Core\Rules.cs",
    "src\Core\Signature.cs",
    "src\Core\Inspectors.cs",
    "src\Core\Analyzer.cs",
    "src\Agent\AgentInfrastructure.cs",
    "src\Agent\DownloadManager.cs",
    "tests\delete_smoke.cs"
) | ForEach-Object { Join-Path $Root $_ }
& $Csc /nologo /target:exe /out:$Out /r:System.dll /r:System.Core.dll /r:System.Web.Extensions.dll /r:System.Security.dll $Sources
if ($LASTEXITCODE -ne 0) { throw "delete smoke compilation failed" }
& $Out
$code = $LASTEXITCODE
Remove-Item -LiteralPath $Out -Force -ErrorAction SilentlyContinue
exit $code
