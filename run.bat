@echo off
setlocal
set "ROOT_DIR=%~dp0"
set "BACKEND_DIR=%ROOT_DIR%backend"
set "FRONTEND_DIR=%ROOT_DIR%frontend"

if not exist "%BACKEND_DIR%\venv\Scripts\python.exe" (
    echo [1/4] Membuat Python virtual environment...
    python -m venv "%BACKEND_DIR%\venv"
    echo [2/4] Menginstal dependensi backend...
    "%BACKEND_DIR%\venv\Scripts\pip.exe" install -r "%BACKEND_DIR%\requirements.txt"
)

if not exist "%FRONTEND_DIR%\node_modules" (
    echo [3/4] Menginstal dependensi frontend...
    pushd "%FRONTEND_DIR%"
    call npm install
    popd
)

echo [4/4] Menjalankan Backend (port 8000) dan Frontend (port 5173)...
start "AMANAH Vault Backend" cmd /k "cd /d ""%BACKEND_DIR%"" && set ENVIRONMENT=development && ""%BACKEND_DIR%\venv\Scripts\uvicorn.exe"" app.main:app --reload --port 8000"
pushd "%FRONTEND_DIR%"
call npm run dev
popd
