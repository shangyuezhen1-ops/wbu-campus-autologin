@echo off
setlocal
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo [ERROR] Python 3.11+ not found in PATH.
  pause
  exit /b 1
)
python -m wbu_autologin.cli setup
set "RC=%ERRORLEVEL%"
echo.
pause
exit /b %RC%
