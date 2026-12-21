@echo off
chcp 65001 >nul
title ShieldHub — Online Mobile & Web Access (Free HTTPS Link)
echo ====================================================================
echo    ShieldHub — Starting Platform + Free Public HTTPS Mobile Link
echo ====================================================================
cd /d "%~dp0shieldhub" 2>nul || cd /d "%~dp0"

echo [1/3] Checking database migrations...
"D:\my pro7\venv\Scripts\python.exe" manage.py migrate --noinput

echo [2/3] Starting ShieldHub server in background (0.0.0.0:8000)...
start "ShieldHub Django Server" /min cmd /c ""D:\my pro7\venv\Scripts\python.exe" manage.py runserver 0.0.0.0:8000"
timeout /t 3 /nobreak >nul

echo [3/3] Generating Free Public HTTPS Link (Open the https://....serveousercontent.com link below on ANY phone!)
echo ====================================================================
ssh.exe -T -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o ServerAliveInterval=30 -R 80:127.0.0.1:8000 serveo.net
pause
