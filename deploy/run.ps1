param(
  [Parameter(Position=0)]
  [ValidateSet('mock','gateway','admin','demo')]
  [string]$Command = 'demo'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root

if ($Command -eq 'gateway' -or $Command -eq 'admin') {
  if (-not $env:GM_AUDIT_USER_SALT) { throw 'Set GM_AUDIT_USER_SALT before starting the service.' }
  if ($Command -eq 'gateway' -and -not $env:GM_MASTER_KEK) {
    throw 'Set GM_MASTER_KEK before starting the gateway.'
  }
  if (-not $env:GM_DATA_ADDR) { $env:GM_DATA_ADDR = '127.0.0.1:8443' }
  if (-not $env:GM_ADMIN_ADDR) { $env:GM_ADMIN_ADDR = '127.0.0.1:9090' }
  if (-not $env:GM_UPSTREAM_URL) { $env:GM_UPSTREAM_URL = 'http://127.0.0.1:9001' }
  if (-not $env:GM_SERVER_PUBLIC_KEY_FILE) {
    $env:GM_SERVER_PUBLIC_KEY_FILE = Join-Path $root 'runtime\server-public-key.b64'
  }
  New-Item -ItemType Directory -Force -Path (Join-Path $root 'runtime') | Out-Null
  & (Join-Path $PSScriptRoot 'build.ps1') $Command
  & (Join-Path $root "bin\$Command.exe")
  exit $LASTEXITCODE
}

& (Join-Path $PSScriptRoot 'build.ps1') mock
$mockBinary = Join-Path $root 'bin\mockllm.exe'
if ($Command -eq 'mock') {
  & $mockBinary -addr '127.0.0.1:9001'
  exit $LASTEXITCODE
}

$port = if ($env:MOCK_DEMO_PORT) { [int]$env:MOCK_DEMO_PORT } else { 19001 }
$baseUrl = "http://127.0.0.1:$port"
$mock = Start-Process -FilePath $mockBinary -ArgumentList @('-addr', "127.0.0.1:$port") -PassThru -WindowStyle Hidden
try {
  for ($i = 0; $i -lt 50; $i++) {
    if ($mock.HasExited) { throw "Mock process exited with code $($mock.ExitCode)" }
    try {
      $response = Invoke-WebRequest -UseBasicParsing -Uri "$baseUrl/healthz" -TimeoutSec 1
      if ($response.StatusCode -eq 200) { break }
    } catch { Start-Sleep -Milliseconds 100 }
  }
  $body = '{"model":"mock-1k","messages":[{"role":"user","content":"demo"}]}'
  $response = Invoke-RestMethod -Method Post -Uri "$baseUrl/v1/chat/completions" -ContentType 'application/json' -Body $body -TimeoutSec 5
  $length = [Text.Encoding]::UTF8.GetByteCount($response.choices[0].message.content)
  if ($length -ne 1024) { throw "mock demo returned $length bytes, want 1024" }
  Write-Host 'MOCK_PASS: mockllm 1KB smoke test'
} finally {
  Stop-Process -Id $mock.Id -Force -ErrorAction SilentlyContinue
}
