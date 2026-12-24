@echo off
cd /d "%~dp0"
if not exist "data\config.json" (
  echo Copy the data folder from your trusted NAS client package first.
  pause
  exit /b 1
)
python -u main.py --role client --open-ui
if errorlevel 1 pause
