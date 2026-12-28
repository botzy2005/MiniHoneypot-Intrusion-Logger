<# Starts the honeypot on 127.0.0.1. Extra arguments go to "minihoneypot serve". Ctrl+C stops it. #>
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Test-Path .venv)) { & "$PSScriptRoot\setup.ps1" }
& .\.venv\Scripts\python.exe -m minihoneypot serve @args
exit $LASTEXITCODE
