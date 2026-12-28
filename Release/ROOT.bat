@echo off
setlocal EnableExtensions
title Cranberry - Quest 3 / Quest 3S one-click root

set "PS="
if exist "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not defined PS if exist "%ProgramFiles%\PowerShell\7\pwsh.exe" set "PS=%ProgramFiles%\PowerShell\7\pwsh.exe"
if not defined PS (
    for %%P in (pwsh.exe powershell.exe) do (
        if not defined PS (
            for /f "delims=" %%F in ('where %%P 2^>nul') do if not defined PS set "PS=%%F"
        )
    )
)
if not defined PS (
    echo ERROR: Windows PowerShell 5.1 or PowerShell 7 was not found.
    echo Install PowerShell, then run ROOT.bat again.
    pause
    exit /b 1
)
if not exist "%~dp0host\cranberry_oneclick.ps1" (
    echo ERROR: host\cranberry_oneclick.ps1 was not found next to ROOT.bat.
    echo Extract the entire zip to a folder and run ROOT.bat from there.
    pause
    exit /b 1
)

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%~dp0host\cranberry_oneclick.ps1" %*
set "RC=%ERRORLEVEL%"

echo.
if "%RC%"=="0" (
    echo Cranberry finished. Proof is printed above.
) else (
    echo Cranberry failed. Read the message above, reboot the headset, then run this file again.
)
pause
exit /b %RC%
