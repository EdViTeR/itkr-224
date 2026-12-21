@echo off
setlocal
cd /d "%~dp0"
if exist ".env" goto start
set "PYTHON=python"
py -3 --version >nul 2>&1
if not errorlevel 1 set "PYTHON=py -3"
%PYTHON% -c "import secrets;from pathlib import Path;Path('.env').write_text('FLASK_SECRET_KEY='+secrets.token_hex(32)+'\nCODE_HASH_SECRET='+secrets.token_hex(32)+'\nFLASK_DEBUG=0\nCOOKIE_SECURE=0\n',encoding='utf-8')"
if errorlevel 1 (
 echo Could not create .env. Make sure Python 3 is installed.
 pause
 exit /b 1
)
:start
call "%~dp0run_site_only.bat"
