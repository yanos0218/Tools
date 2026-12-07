@echo off
rem Launcher: runs wcm-check.ps1 (same folder) with execution policy bypassed for this run only.
if not exist "%~dp0wcm-check.ps1" (
  echo wcm-check.ps1 not found next to this file.
  pause
  exit /b 2
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0wcm-check.ps1"
exit /b %ERRORLEVEL%
