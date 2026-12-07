@echo off
rem Launcher (bypasses execution policy). Arguments are passed to the script.
rem ex) netmon.cmd -RemotePort 443 -ProcessName myapp
rem     netmon.cmd -Help      (also: -h, help, /?, -?)
set "NM_ARGS=%*"
if "%~1"=="-?" set "NM_ARGS=-Help"
if "%~1"=="/?" set "NM_ARGS=-Help"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0netmon.ps1" %NM_ARGS%
pause
