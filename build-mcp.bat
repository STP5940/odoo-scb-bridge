@echo off
cd /d "%~dp0"
chcp 65001 >nul

if not exist dist mkdir dist
echo Building Security-Hardened MCP Server (dist\bridge_mcp.exe)...
go build -ldflags "-s -w" -o dist\bridge_mcp.exe .\cmd\mcp-server
if errorlevel 1 (
    echo [!] Failed to build dist\bridge_mcp.exe
    exit /b 1
)
echo [OK] Built dist\bridge_mcp.exe
echo.
echo Next steps on Windows Server 2022 (with Tailscale installed):
echo   1. dist\bridge_mcp.exe init-token
echo   2. dist\bridge_mcp.exe --listen=<YOUR_TAILSCALE_IP>:9528 install
echo   3. dist\bridge_mcp.exe start
