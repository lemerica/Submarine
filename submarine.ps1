#!/usr/bin/env pwsh
# submarine launcher for PowerShell (run without the "python" prefix).
# Usage: .\submarine.ps1 -u example.com   (or put this folder on PATH)
& python "$PSScriptRoot\github.py" @args
exit $LASTEXITCODE
