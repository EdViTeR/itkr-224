@echo off
setlocal
cd /d "%~dp0"

rem Find Python: prefer 3.13, otherwise use installed Python.
set "PYTHON_CMD="

py -3.13 --version >nul 2>&1
if not errorlevel 1 (
    set "PYTHON_CMD=py -3.13"
    goto python_found
)

py -3 --version >nul 2>&1
if not errorlevel 1 (
    set "PYTHON_CMD=py -3"
    goto python_found
)

python --version >nul 2>&1
if not errorlevel 1 (
    set "PYTHON_CMD=python"
    goto python_found
)

echo ERROR: Python is not installed or cannot be found.
echo Install Python 3.13 and run this file again.
goto failed

:python_found
if not exist "app.py" goto missing_files
if not exist "bot.py" goto missing_files
if not exist "requirements.txt" goto missing_files

rem Create an environment for this computer.
if exist ".venv" goto check_environment

echo Creating local environment...
%PYTHON_CMD% -m venv ".venv"
if errorlevel 1 goto failed

:check_environment
set "PYTHON=%CD%\.venv\Scripts\python.exe"

rem Check that the environment belongs to this folder.
"%PYTHON%" -c "import os,sys; assert os.path.normcase(os.path.abspath(sys.prefix)) == os.path.normcase(os.path.abspath('.venv')); assert os.path.isfile(os.path.join(sys.base_prefix,'python.exe'))" >nul 2>&1
if errorlevel 1 (
    echo ERROR: The .venv environment is broken or was copied.
    echo Delete ONLY the .venv folder and run run.bat again.
    goto failed
)

rem Install dependencies once.
if exist ".venv\authflow-ready.txt" (
    "%PYTHON%" -c "import flask,qrcode,PIL" >nul 2>&1
    if not errorlevel 1 goto launch
)

echo Installing project dependencies...
"%PYTHON%" -m pip install -r requirements.txt
if errorlevel 1 goto failed

echo ready>".venv\authflow-ready.txt"

:launch
if not exist ".env" (
    echo ERROR: .env file not found.
    echo Configure .env before starting the project.
    goto failed
)

rem Set AUTHFLOW_START_BOT=0 in this window or environment to run Flask without Telegram.
if "%AUTHFLOW_START_BOT%"=="0" goto skip_bot
echo Starting Telegram bot...
start "VITRINA Telegram Bot" cmd /k ""%PYTHON%" "%~dp0bot.py""
:skip_bot

echo Starting VITRINA website...
"%PYTHON%" "%~dp0app.py"

pause
exit /b 0

:missing_files
echo ERROR: Project files not found.
echo Put run.bat in the same folder as:
echo app.py, bot.py and requirements.txt

:failed
echo.
echo Launch or setup failed. Read the error above.
pause
exit /b 1