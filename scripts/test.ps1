<# Runs the automated tests, lint and static security scan. Exits non-zero if any fail. #>
$ErrorActionPreference = 'Continue'
Set-Location (Split-Path $PSScriptRoot -Parent)
$py = '.\.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { throw 'Run scripts\setup.ps1 first' }
$failed = 0
& $py -m pytest -q -n 4;                    if ($LASTEXITCODE) { $failed++ }
& $py -m ruff check src tests tools;        if ($LASTEXITCODE) { $failed++ }
& $py -m bandit -q -r src;                  if ($LASTEXITCODE) { $failed++ }
if ($failed) { Write-Host "$failed check(s) FAILED"; exit 1 }
Write-Host 'All checks passed'
