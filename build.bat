@echo off
cd /d "%~dp0"
chcp 65001 >nul

echo ========================================================
echo       Odoo SCB Bridge Build Script
echo ========================================================

echo.
echo [0/5] Build Option
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\bump-version.ps1"
if errorlevel 1 (
    echo [!] Version selection failed. Build cancelled.
    exit /b 1
)

if not exist dist mkdir dist
if not exist output mkdir output

echo.
echo [1/5] Checking Portable JRE 8 (third_party\jre\bin\java.exe)...
if exist "third_party\jre\bin\java.exe" (
    echo [OK] Portable JRE 8 already present ^(skipping download^).
) else (
    echo [i] Portable JRE 8 not found. Downloading Eclipse Temurin JRE 8 ^(Windows x64^)...
    powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup-scb-runtime.ps1"
    if errorlevel 1 (
        echo [!] Warning: Failed to download Portable JRE 8. Build will continue without bundled JRE.
    )
)

echo.
echo [2/5] Building Microservice (dist\bridge_service.exe)...
go build -ldflags "-s -w" -o dist\bridge_service.exe .\cmd\service
if errorlevel 1 (
    echo [!] Error building bridge_service.exe
    exit /b 1
)

echo.
echo [3/5] Building Electron Desktop App (ServiceMonitor.exe)...
call npm run dist
if errorlevel 1 (
    echo [!] Error packaging Electron Desktop App
    exit /b 1
)
copy /Y dist_electron\win-unpacked\ServiceMonitor.exe dist\ServiceMonitor.exe >nul

echo.
echo [4/5] Compiling Inno Setup GUI Installer (output\OdooSCBBridgeSetup.exe)...

set ISCC_USER=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe
set ISCC_SYS=C:\Program Files (x86)\Inno Setup 6\ISCC.exe

if exist "%ISCC_USER%" goto run_user
if exist "%ISCC_SYS%" goto run_sys

echo [!] Warning: Inno Setup ISCC.exe not found.
goto package_plugin

:run_user
"%ISCC_USER%" /DSourceDir=dist /O"output" installer.iss
if errorlevel 1 exit /b 1
goto package_plugin

:run_sys
"%ISCC_SYS%" /DSourceDir=dist /O"output" installer.iss
if errorlevel 1 exit /b 1
goto package_plugin

:package_plugin
echo.
echo [5/5] Packaging Antigravity Plugin (output\odoo-scb-bridge-plugin.zip)...
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\package-antigravity-plugin.ps1"
if errorlevel 1 (
    echo [!] Error packaging Antigravity Plugin ZIP
    exit /b 1
)

:end
echo.
echo ========================================================
echo   BUILD COMPLETE!
echo   - Binaries (Files)  : dist\
echo   - Setup Installer   : output\OdooSCBBridgeSetup.exe
echo   - Antigravity Plugin: output\odoo-scb-bridge-plugin.zip
echo ========================================================
