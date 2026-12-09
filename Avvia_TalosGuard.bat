@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1

set "ROOT_DIR=%~dp0"
set "VENV_PYW=%ROOT_DIR%.venv\Scripts\pythonw.exe"
set "VENV_PY=%ROOT_DIR%.venv\Scripts\python.exe"
set "ENTRY=%ROOT_DIR%desktop\run_talosguard.py"

if not exist "%ENTRY%" (
    echo [ERRORE] File desktop\run_talosguard.py non trovato in "%ROOT_DIR%".
    pause
    exit /b 1
)

if exist "%VENV_PYW%" (
    start "" "%VENV_PYW%" "%ENTRY%" %*
    exit /b 0
)

if exist "%VENV_PY%" (
    start "" "%VENV_PY%" "%ENTRY%" %*
    exit /b 0
)

echo [AVVISO] Ambiente virtuale .venv non trovato.
echo Esegui prima "Install_TalosGuard.bat" per completare l'installazione portatile.
echo Tentativo di avvio con Python di sistema...
py -3 "%ENTRY%" %*
if errorlevel 1 pause
exit /b %ERRORLEVEL%
