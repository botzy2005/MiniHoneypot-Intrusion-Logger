<# Full demonstration over real local TCP: server, 8 client scenarios, graceful stop, report. #>
param([string]$Out = 'reports\demo')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Test-Path .venv)) { & "$PSScriptRoot\setup.ps1" }
& .\.venv\Scripts\python.exe tools\demo.py --out $Out
exit $LASTEXITCODE
