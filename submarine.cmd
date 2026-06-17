@echo off
rem submarine launcher for Windows cmd/PowerShell (run without the "python" prefix).
rem Put this folder on PATH, or call it from here: submarine -u example.com
python "%~dp0github.py" %*
