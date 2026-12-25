@echo off
REM One-click launcher for Windows. Double-click this file.
cd /d "%~dp0"
REM -I (isolated mode): ignore PYTHON* environment variables and user site-packages
python -I menu.py
if errorlevel 9009 (
  echo.
  echo Python was not found. Install it from https://www.python.org/downloads/
  echo and tick "Add Python to PATH" during setup, then double-click this again.
  pause
)
