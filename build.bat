@echo off
setlocal

set "MOD_VER=%~1"
if "%MOD_VER%"=="" set "MOD_VER=dev"

where cl >nul 2>nul
if errorlevel 1 (
    set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
    if not exist "%VSWHERE%" (
        echo ERROR: cl.exe not in PATH and vswhere.exe not found.
        exit /b 1
    )
    for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%i"
    if "%VSINSTALL%"=="" (
        echo ERROR: Visual Studio C++ x64 build tools not found.
        exit /b 1
    )
    call "%VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat"
    if errorlevel 1 exit /b 1
)

if not exist build mkdir build
cl /nologo /O2 /MT /W4 /EHsc /std:c++17 /DMOD_VERSION=%MOD_VER% /LD ^
   src\plugin.cpp ^
   /Fe:build\convoy_traffic_fix.dll ^
   /Fo:build\plugin.obj ^
   user32.lib ^
   /link /OPT:REF /OPT:ICF
if errorlevel 1 exit /b 1

echo.
echo === Exported symbols ===
dumpbin /nologo /exports build\convoy_traffic_fix.dll
