<# Creates .venv and installs MiniHoneypot plus its development tools. No admin rights needed. #>
param([switch]$RuntimeOnly)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
if (-not (Test-Path .venv)) { py -3 -m venv .venv; if ($LASTEXITCODE) { throw 'Could not create the virtual environment' } }
$py = '.\.venv\Scripts\python.exe'
& $py -m pip install --quiet --upgrade pip
if (-not $RuntimeOnly) { & $py -m pip install --quiet -r requirements-dev.txt; if ($LASTEXITCODE) { throw 'Dependency install failed' } }
& $py -m pip install --quiet -e .
if ($LASTEXITCODE) { throw 'Package install failed' }
& $py -m minihoneypot --version
