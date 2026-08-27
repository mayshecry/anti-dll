@echo off
setlocal
cd /d "%~dp0\..\build\bin\Release"
antidll_runner.exe
exit /b %errorlevel%