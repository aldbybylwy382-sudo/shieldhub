@echo off
chcp 65001 >nul
title ShieldHub — Cybersecurity Assessment Platform
echo ============================================================
echo    ShieldHub — Starting Local Platform Server
echo ============================================================
cd /d "%~dp0"

echo [1/2] Checking database migrations...
"..\venv\Scripts\python.exe" manage.py migrate --noinput

echo [2/2] Opening browser at http://127.0.0.1:8000 ...
start "" "http://127.0.0.1:8000/accounts/login/"

echo.
echo Server is running on http://127.0.0.1:8000
echo Press Ctrl+C in this window to stop the server.
echo ============================================================
"..\venv\Scripts\python.exe" manage.py runserver 127.0.0.1:8000
pause
