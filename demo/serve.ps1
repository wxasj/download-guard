param([int]$Port = 8765)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Fixtures = Join-Path $Root "tests\fixtures"
$Page = Join-Path $Root "demo\index.html"

$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, $Port)
$listener.Start()
Write-Host "Demo server: http://127.0.0.1:$Port/"
Write-Host "Press Ctrl+C to stop."

function Send-Response($stream, [int]$status, [string]$reason, [string]$contentType, [byte[]]$body, [string]$disposition) {
    $header = "HTTP/1.1 $status $reason`r`n" +
              "Content-Type: $contentType`r`n" +
              "Content-Length: $($body.Length)`r`n" +
              "Connection: close`r`n"
    if ($disposition) { $header += "Content-Disposition: $disposition`r`n" }
    $header += "`r`n"
    $headerBytes = [System.Text.Encoding]::ASCII.GetBytes($header)
    $stream.Write($headerBytes, 0, $headerBytes.Length)
    $stream.Write($body, 0, $body.Length)
    $stream.Flush()
}

try {
    while ($true) {
        $client = $listener.AcceptTcpClient()
        try {
            $stream = $client.GetStream()
            $stream.ReadTimeout = 3000
            $buffer = New-Object byte[] 4096
            $read = $stream.Read($buffer, 0, $buffer.Length)
            if ($read -le 0) { continue }
            $request = [System.Text.Encoding]::ASCII.GetString($buffer, 0, $read)
            $first = ($request -split "`r`n")[0]
            $parts = $first -split ' '
            $path = if ($parts.Length -ge 2) { [Uri]::UnescapeDataString($parts[1]) } else { "/" }
            if ($path.Contains("?")) { $path = $path.Substring(0, $path.IndexOf("?")) }

            switch ($path) {
                "/" {
                    Send-Response $stream 200 "OK" "text/html; charset=utf-8" ([IO.File]::ReadAllBytes($Page)) $null
                }
                "/high-risk-demo.cmd" {
                    Send-Response $stream 200 "OK" "application/octet-stream" ([IO.File]::ReadAllBytes((Join-Path $Fixtures "high-risk-demo.cmd"))) "attachment; filename=high-risk-demo.cmd"
                }
                "/high-risk-demo.exe" {
                    Send-Response $stream 200 "OK" "application/octet-stream" ([IO.File]::ReadAllBytes((Join-Path $Fixtures "high-risk-demo.exe"))) "attachment; filename=high-risk-demo.exe"
                }
                "/known-pup-demo.cmd" {
                    Send-Response $stream 200 "OK" "application/octet-stream" ([IO.File]::ReadAllBytes((Join-Path $Fixtures "known-pup-demo.cmd"))) "attachment; filename=known-pup-demo.cmd"
                }
                "/benign-demo.cmd" {
                    Send-Response $stream 200 "OK" "application/octet-stream" ([IO.File]::ReadAllBytes((Join-Path $Fixtures "benign-demo.cmd"))) "attachment; filename=benign-demo.cmd"
                }
                "/sample.txt" {
                    $body = [System.Text.Encoding]::UTF8.GetBytes("Download Guard browser event test.`r`n")
                    Send-Response $stream 200 "OK" "text/plain; charset=utf-8" $body "attachment; filename=download-guard-test.txt"
                }
                "/download-guard-test.zip" {
                    Send-Response $stream 200 "OK" "application/zip" ([IO.File]::ReadAllBytes((Join-Path $Fixtures "download-guard-test.zip"))) "attachment; filename=download-guard-test.zip"
                }
                default {
                    Send-Response $stream 404 "Not Found" "text/plain; charset=utf-8" ([System.Text.Encoding]::UTF8.GetBytes("not found")) $null
                }
            }
        } catch {
            # A browser may open and close a probe connection; ignore it.
        } finally {
            try { $client.Close() } catch { }
        }
    }
}
finally {
    $listener.Stop()
}
