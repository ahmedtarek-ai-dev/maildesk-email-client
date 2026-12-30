@echo off
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" email_client_gui.py
) else (
    python email_client_gui.py
)
if errorlevel 1 pause
