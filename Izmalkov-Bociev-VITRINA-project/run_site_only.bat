@echo off
rem Start Flask only, no Telegram bot process. Google Authenticator still works.
set "AUTHFLOW_START_BOT=0"
call "%~dp0run.bat"
