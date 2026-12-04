$ErrorActionPreference = 'Stop'
& (Join-Path $PSScriptRoot 'test.ps1')
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& (Join-Path $PSScriptRoot 'run.ps1') demo
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host 'VERIFY_PASS: Go tests, vet and mock smoke.'
