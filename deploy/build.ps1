param(
  [Parameter(Position=0)]
  [ValidateSet('mock','gateway','admin','auditverify','all')]
  [string]$Component = 'all'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $root

function Set-TongsuoEnvironment {
  $tongsuo = if ($env:TONGSUO_ROOT) { $env:TONGSUO_ROOT } else { 'C:\msys64\opt\tongsuo' }
  $mingw = if ($env:MINGW64_BIN) { $env:MINGW64_BIN } else { 'C:\msys64\mingw64\bin' }
  if (-not (Test-Path -LiteralPath $tongsuo)) {
    throw "Tongsuo root not found: $tongsuo. Set TONGSUO_ROOT or use deploy/native-evidence.ps1 to inspect the environment."
  }
  if (-not (Test-Path -LiteralPath (Join-Path $tongsuo 'include\openssl\ssl.h'))) {
    throw "Tongsuo headers missing below $tongsuo\include\openssl"
  }
  if (-not (Test-Path -LiteralPath (Join-Path $tongsuo 'lib\libcrypto.dll.a'))) {
    throw "Tongsuo import library missing below $tongsuo\lib"
  }
  $env:PATH = "$mingw;$tongsuo\bin;$env:PATH"
  $unixRoot = $tongsuo.Replace('\','/')
  $env:CGO_ENABLED = '1'
  $env:CC = 'gcc'
  $env:CGO_CFLAGS = "-I$unixRoot/include"
  $env:CGO_LDFLAGS = "-L$unixRoot/lib -lcrypto"
  Write-Host "Tongsuo build environment: root=$tongsuo"
}

function Build-Component([string]$Name) {
  $source = Join-Path $root "cmd\$Name\main.go"
  if (-not (Test-Path -LiteralPath $source)) {
    throw "UNAVAILABLE: $source has not been integrated by its owner. Environment is prepared but this target cannot build it."
  }
  New-Item -ItemType Directory -Force -Path (Join-Path $root 'bin') | Out-Null
  $output = Join-Path $root "bin\$Name.exe"
  & go build -trimpath -o $output "./cmd/$Name"
  if ($LASTEXITCODE -ne 0) { throw "go build ./cmd/$Name failed" }
  Write-Host "Built $output"
}

if ($Component -eq 'mock') {
  $env:CGO_ENABLED = '0'
  Build-Component 'mockllm'
  exit 0
}

Set-TongsuoEnvironment
$targets = if ($Component -eq 'all') { @('gateway','admin','auditverify') } else { @($Component) }
foreach ($target in $targets) { Build-Component $target }
if ($Component -eq 'all') {
  $env:CGO_ENABLED = '0'
  Build-Component 'mockllm'
}