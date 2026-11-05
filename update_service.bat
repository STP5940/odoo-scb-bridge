@echo off
title Update OdooSCBBridge Service Binary
echo ========================================================
echo Updating OdooSCBBridge Windows Service with latest build
echo ========================================================
echo.

openfiles >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Administrator privileges required!
    echo Please right-click update_service.bat and select "Run as administrator".
    echo.
    pause
    exit /b 1
)

echo [1/3] Stopping OdooSCBBridge service...
sc.exe stop OdooSCBBridge >nul 2>&1
timeout /t 2 /nobreak >nul

echo [2/3] Copying latest bridge_service.exe to Program Files...
copy /Y "%~dp0dist\bridge_service.exe" "C:\Program Files\OdooSCBBridge\bridge_service.exe"
if %errorlevel% neq 0 (
    echo [ERROR] Failed to copy bridge_service.exe to C:\Program Files\OdooSCBBridge!
    pause
    exit /b %errorlevel%
)

echo [3/3] Starting OdooSCBBridge service...
sc.exe start OdooSCBBridge >nul 2>&1
timeout /t 2 /nobreak >nul

echo.
echo ========================================================
echo [SUCCESS] Service updated and running!
echo ========================================================
pause
