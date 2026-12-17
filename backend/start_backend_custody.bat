
@echo off
setlocal

title TraceLens - Custody Server

cd /d "%~dp0"

call venv\Scripts\activate.bat

set OPENBLAS_NUM_THREADS=1
set OMP_NUM_THREADS=1
set MKL_NUM_THREADS=1
set NUMEXPR_NUM_THREADS=1
set GOTO_NUM_THREADS=1

set TRACELENS_ENABLE_C2PA=0
set TRACELENS_ENABLE_CUSTODY=1

echo ========================================
echo TraceLens Custody Server
echo ========================================
echo Custody: %TRACELENS_ENABLE_CUSTODY%
echo C2PA: %TRACELENS_ENABLE_C2PA%
echo Port: 8002
echo ========================================

python -m uvicorn app.main:app --host 127.0.0.1 --port 8002

pause
endlocal
