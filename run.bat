@echo off
setlocal
cd /d "%~dp0"

set "HOST=127.0.0.1"
set "PORT=8899"
if not "%~1"=="" set "PORT=%~1"

echo Starting PureSweep on http://%HOST%:%PORT%/
python -m puresweep serve --host %HOST% --port %PORT%
if errorlevel 1 (
    echo.
    echo PureSweep stopped with an error. Press any key to close.
    pause >nul
)
