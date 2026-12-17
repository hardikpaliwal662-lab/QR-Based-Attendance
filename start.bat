@echo off
title QR Based Attendance Server
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [QR Based Attendance] Creating virtual environment and installing dependencies...
    python -m venv .venv
    ".venv\Scripts\pip.exe" install -r requirements.txt
)

echo [QR Based Attendance] Launching browser at http://localhost:5000 ...
start "" http://localhost:5000
".venv\Scripts\python.exe" app.py
pause
