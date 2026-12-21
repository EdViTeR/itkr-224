@echo off
cd /d "%~dp0"
set "PYTHON=C:\Users\metraeno\AppData\Local\Programs\Python\Python313\python.exe"
if not exist "%PYTHON%" (
    echo Python 3.13 executable not found. Check the installation path.
    pause
    exit /b 1
)
"%PYTHON%" -m pip install -r requirements.txt
if errorlevel 1 (
    echo Dependencies installation failed. Check the message above.
    pause
    exit /b 1
)
echo Dependencies installed. You can now run run.bat.
pause
