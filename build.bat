@echo off
setlocal
cd /d %~dp0
if not exist build mkdir build
cd build
cmake -G "NMake Makefiles" -DCMAKE_BUILD_TYPE=Release ..
if errorlevel 1 (
  cmake -DCMAKE_BUILD_TYPE=Release ..
)
cmake --build . --config Release
if exist Release\rssh.exe copy /y Release\rssh.exe ..\rssh.exe >nul
if exist rssh.exe copy /y rssh.exe ..\rssh.exe >nul
echo.
echo Built. Try: rssh.exe selftest
