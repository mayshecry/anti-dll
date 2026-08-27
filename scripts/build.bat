@echo off
setlocal
cd /d "%~dp0\.."

if not exist build mkdir build
cd build
cmake .. -G "Visual Studio 17 2022" -A x64
if errorlevel 1 goto :fail
cmake --build . --config Release
if errorlevel 1 goto :fail

echo.
echo Build complete.
echo Run:  bin\Release\antidll_runner.exe
exit /b 0

:fail
echo Build failed.
exit /b 1