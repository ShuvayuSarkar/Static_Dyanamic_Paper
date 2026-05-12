@echo off
setlocal enabledelayedexpansion

echo ====================================
echo Adaptive Injector DLL Build Script
echo ====================================
echo.

REM --- Auto-detect Visual Studio installation ---
FOR /F "usebackq tokens=*" %%i IN (`"C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) DO SET VS_PATH=%%i

IF NOT DEFINED VS_PATH (
    echo [ERROR] Visual Studio with C++ tools not found.
    exit /b 1
)

REM Construct path to vcvars64.bat
SET VCVARS=%VS_PATH%\VC\Auxiliary\Build\vcvars64.bat

IF NOT EXIST "%VCVARS%" (
    echo [ERROR] vcvars64.bat not found at %VCVARS%
    exit /b 1
)

REM Load Visual Studio environment
call "%VCVARS%" >nul 2>&1

echo [INFO] Visual Studio environment loaded.

set OUT_DIR=.

echo [INFO] Compiling standard_injector.dll...
cl /LD /O2 /W3 /DWIN32 /D_WINDOWS /DNDEBUG ^
    /I"%INCLUDE%" ^
    standard_injector.cpp ^
    /Fe"%OUT_DIR%\standard_injector.dll" ^
    /link /DLL ^
    kernel32.lib user32.lib ntdll.lib advapi32.lib

if errorlevel 1 (
    echo [ERROR] Failed to compile standard_injector.dll
    exit /b 1
)

echo [SUCCESS] standard_injector.dll built
echo.

echo [INFO] Compiling apc_injector.dll...
cl /LD /O2 /W3 /DWIN32 /D_WINDOWS /DNDEBUG ^
    /I"%INCLUDE%" ^
    apc_injector.cpp ^
    /Fe"%OUT_DIR%\apc_injector.dll" ^
    /link /DLL ^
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