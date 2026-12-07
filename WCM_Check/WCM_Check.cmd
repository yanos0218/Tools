@echo off
rem Launcher: runs WCM_Check.ps1 (same folder) with execution policy bypassed for this run only.
if not exist "%~dp0WCM_Check.ps1" (
  echo WCM_Check.ps1 not found next to this file.
  pause
  exit /b 2
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0WCM_Check.ps1"
exit /b %ERRORLEVEL%
