@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1

title TalosGuard - Installer Universale

set "ROOT_DIR=%~dp0"
set "BOOTSTRAP=%ROOT_DIR%installer\bootstrap.ps1"

if not exist "%BOOTSTRAP%" (
    echo [ERRORE] File installer\bootstrap.ps1 non trovato in: "%ROOT_DIR%"
    pause
    exit /b 1
)

echo ============================================================
echo   TalosGuard - Installer Universale ^& Pre-Flight Gatekeeper
echo ============================================================
echo Directory di installazione: "%ROOT_DIR%"
echo.

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%BOOTSTRAP%" %*
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if "%EXIT_CODE%"=="0" (
    echo [OK] Installazione e verifica completate con successo.
) else if "%EXIT_CODE%"=="2" (
    echo [BLOCCO] Requisiti minimi di sistema non soddisfatti.
    echo Controlla il report diagnostico sopra per i dettagli.
) else (
    echo [ERRORE] Installazione interrotta con codice di uscita %EXIT_CODE%.
)

echo.
if /I not "%~1"=="--no-pause" pause
exit /b %EXIT_CODE%
