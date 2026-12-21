@echo off
setlocal
cd /d "%~dp0"
title VITRINA - LAN server
set "VITRINA_HOST=0.0.0.0"
set "VITRINA_PORT=5000"
set "FLASK_DEBUG=0"
set "PYTHON_CMD=python"
py -3 --version >nul 2>&1
if not errorlevel 1 set "PYTHON_CMD=py -3"
if not exist ".env" (
  echo Creating local .env ^(keep this file secret^)...
  %PYTHON_CMD% -c "import secrets;from pathlib import Path;Path('.env').write_text('FLASK_SECRET_KEY='+secrets.token_hex(32)+'\nCODE_HASH_SECRET='+secrets.token_hex(32)+'\nFLASK_DEBUG=0\nCOOKIE_SECURE=0\n',encoding='utf-8')"
  if errorlevel 1 (
    echo Could not generate .env. Install Python 3 or copy your existing .env.
    pause
    exit /b 1
  )
)
echo.
echo === VITRINA: one server for all devices in the same Wi-Fi / LAN ===
echo Find IPv4 on the server computer (example: 192.168.1.15).
echo On OTHER devices open http://SERVER_IPV4:5000, not localhost.
echo Windows Firewall must allow Python for PRIVATE networks.
echo Do NOT open port 5000 to the public internet; use a production HTTPS server.
echo.
ipconfig | findstr /C:"IPv4" 2>nul
echo.
call "%~dp0run.bat"
