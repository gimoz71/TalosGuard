@echo off
setlocal EnableExtensions
chcp 65001 >nul 2>&1

title TalosGuard - Build Eseguibile Windows (Onefile + UAC Admin)

set "ROOT_DIR=%~dp0"
set "VENV_PY=%ROOT_DIR%.venv\Scripts\python.exe"
set "SPEC_FILE=%ROOT_DIR%talosguard.spec"

if not exist "%VENV_PY%" (
    echo [ERRORE] Ambiente virtuale .venv non trovato.
    echo Esegui prima "Install_TalosGuard.bat".
    pause
    exit /b 1
)

echo ============================================================
echo   TalosGuard - Build PyInstaller (--onefile + UAC Admin)
echo ============================================================
echo.

echo ==^> 1/3 - Verifica / installazione PyInstaller in .venv
"%VENV_PY%" -m PyInstaller --version >nul 2>&1
if errorlevel 1 (
    "%VENV_PY%" -m pip install --disable-pip-version-check pyinstaller
    if errorlevel 1 (
        echo [ERRORE] Installazione PyInstaller fallita.
        pause
        exit /b 1
    )
)

echo.
echo ==^> 2/3 - Compilazione dist\TalosGuard.exe ...
pushd "%ROOT_DIR%"
"%VENV_PY%" -m PyInstaller --clean --noconfirm "%SPEC_FILE%"
set "BUILD_RC=%ERRORLEVEL%"
popd

if not "%BUILD_RC%"=="0" (
    echo.
    echo [ERRORE] Compilazione fallita con codice %BUILD_RC%.
    pause
    exit /b %BUILD_RC%
)

echo.
echo ==^> 3/3 - Completato!
if exist "%ROOT_DIR%dist\TalosGuard.exe" (
    for %%F in ("%ROOT_DIR%dist\TalosGuard.exe") do (
        echo     [OK] Creato: %%~fF ^(%%~zF bytes^)
    )
) else (
    echo [ERRORE] dist\TalosGuard.exe non trovato dopo la build.
    pause
    exit /b 1
)

echo.
echo Puoi copiare dist\TalosGuard.exe ovunque: le cartelle data\ e tools\
echo verranno create automaticamente accanto all'eseguibile.
echo.
if /I not "%~1"=="--no-pause" pause
exit /b 0
