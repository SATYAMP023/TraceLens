
@echo off

title TraceLens - Offline C2PA Testing

cd /d "%~dp0"

call venv\Scripts\activate.bat

set OPENBLAS_NUM_THREADS=1
set OMP_NUM_THREADS=1
set MKL_NUM_THREADS=1
set NUMEXPR_NUM_THREADS=1
set GOTO_NUM_THREADS=1

echo ========================================
echo TraceLens C2PA Testing Mode
echo ========================================
echo Disconnect internet before continuing.
echo Use only controlled local test files.

choice /C YN /M "Is internet disconnected"

if errorlevel 2 exit /b

set TRACELENS_ENABLE_C2PA=1

echo C2PA Enabled: %TRACELENS_ENABLE_C2PA%

python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

set TRACELENS_ENABLE_C2PA=0

pause
