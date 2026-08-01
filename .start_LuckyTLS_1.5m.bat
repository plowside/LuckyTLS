@echo off
chcp 65001 >nul
title LuckyTLS-Starter

set "PORT=6969"
set /p "INPUT_PORT=Enter port [default: 6969]: "
if not "%INPUT_PORT%"=="" set "PORT=%INPUT_PORT%"

set "WORKERS=4"
set /p "INPUT_WORKERS=Enter workers count [default: 4]: "
if not "%INPUT_WORKERS%"=="" set "WORKERS=%INPUT_WORKERS%"

:loop
cls
echo ===================================================
echo [%TIME%] Starting LuckyTLS (Auto-restart every 1.5m)
echo Port: %PORT% ^| Workers: %WORKERS%
echo ===================================================

start "LUCKY_TLS_WORKER" /min py lucky_tls.py --port %PORT% --workers %WORKERS% --recycle-after 15

echo Proxy server is running on port :%PORT% with %WORKERS% workers. Waiting 90 seconds...
timeout /t 90 /nobreak >nul

echo [%TIME%] Terminating processes...
taskkill /FI "WINDOWTITLE eq LUCKY_TLS_WORKER*" /F /T >nul 2>&1

timeout /t 3 /nobreak >nul

goto loop