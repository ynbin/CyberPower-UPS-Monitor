@echo off
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
  echo Python 3 not found in PATH. Please install Python 3 and add to PATH.
  pause
  exit /b 1
)
python launch_tray.py
