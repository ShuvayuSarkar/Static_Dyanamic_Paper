@echo off
setlocal enabledelayedexpansion

echo ====================================
echo Adaptive Injector DLL Build Script
echo ====================================
echo.

set VCVARS="C:\Program Files\Microsoft Visual Studio\VC\Auxiliary\Build\vcvars64.bat"
set OUT_DIR=.

if not exist "%VCVARS%" (
    echo [ERROR] Visual Studio not found. Please install Visual Studio with C++ tools.
    echo Looking for: %VCVARS%
    exit /b 1
)

call %VCVARS% >nul 2>&1

echo [INFO] Compiling standard_injector.dll...
cl /LD /O2 /W3 /DWIN32 /D_WINDOWS /DNDEBUG ^
    /I%INCLUDE% ^
    common.h standard_injector.cpp ^
    /Fe"%OUT_DIR%\standard_injector.dll" ^
    /link /DLL /NODEFAULTLIB /ENTRY:DllMain ^
    kernel32.lib user32.lib ntdll.libadvapi32.lib

if errorlevel 1 (
    echo [ERROR] Failed to compile standard_injector.dll
    exit /b 1
)

echo [SUCCESS] standard_injector.dll built
echo.

echo [INFO] Compiling apc_injector.dll...
cl /LD /O2 /W3 /DWIN32 /D_WINDOWS /DNDEBUG ^
    /I%INCLUDE% ^
    common.h apc_injector.cpp ^
    /Fe"%OUT_DIR%\apc_injector.dll" ^
    /link /DLL /NODEFAULTLIB /ENTRY:DllMain ^
    kernel32.lib user32.lib ntdll.lib advapi32.lib

if errorlevel 1 (
    echo [ERROR] Failed to compile apc_injector.dll
    exit /b 1
)

echo [SUCCESS] apc_injector.dll built
echo.
echo ====================================
echo Build Complete!
echo ====================================
echo.
echo Output files:
if exist "%OUT_DIR%\standard_injector.dll" echo   - standard_injector.dll
if exist "%OUT_DIR%\apc_injector.dll" echo   - apc_injector.dll
echo.

exit /b 0
