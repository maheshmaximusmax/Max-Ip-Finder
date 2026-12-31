@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0sign_windows.ps1" -Files "%~1" -Description "Max Ip Finder"
exit /b %ERRORLEVEL%
