$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

python -m PyInstaller `
  --onefile `
  --windowed `
  --clean `
  --name "CPA-Quota-Checker" `
  --hidden-import socks `
  --collect-all certifi `
  cpa_quota_checker.py

Write-Host "Build complete: $root\dist\CPA-Quota-Checker.exe"
