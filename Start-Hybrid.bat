@echo off
setlocal

echo ============================================================
echo  Cyber Incident Manager - HYBRID MODE
echo ============================================================
echo  Backend:   local Python Azure Functions  (http://localhost:7071)
echo  Frontend:  local Vite dev server         (http://localhost:5173)
echo  Azure:     cloud services (Cosmos DB, OpenAI, AI Search, ADX, Blob)
echo.
echo  Use this for:
echo    - Day-to-day feature development
echo    - Testing backend changes against real Azure data
echo    - Full pipeline runs (ingest -> correlate -> classify -> narrate)
echo.
echo  Requires:
echo    - First-Time-Setup.bat completed
echo    - backend\local.settings.json present
echo    - Active Azure login session (re-run az login if it expired)
echo ============================================================
echo.

:: Guard: local.settings.json must exist
if not exist "backend\local.settings.json" (
    echo ERROR: backend\local.settings.json not found.
    echo        Run First-Time-Setup.bat to generate it.
    echo        If it expired, re-run: .\scripts\generate-local-settings.ps1
    pause & exit /b 1
)

:: Guard: venv must exist
if not exist ".venv\Scripts\activate.bat" (
    echo ERROR: .venv not found.
    echo        Run First-Time-Setup.bat first.
    pause & exit /b 1
)

:: Guard: node_modules must exist
if not exist "frontend\node_modules" (
    echo [info] frontend\node_modules not found - running npm install...
    pushd frontend
    npm install
    if %ERRORLEVEL% NEQ 0 (
        popd
        echo ERROR: npm install failed.
        pause & exit /b 1
    )
    popd
)

:: ---------------------------------------------------------------
:: Start backend
:: ---------------------------------------------------------------
echo [1/2] Starting backend (Azure Functions)...
echo       Opening new window: "Cyber Incident - Backend"

start "Cyber Incident - Backend" cmd /k "call .venv\Scripts\activate.bat && cd backend && func start"

echo       Waiting 6 seconds for the Functions host to initialize...
timeout /t 6 /nobreak >nul

:: ---------------------------------------------------------------
:: Start frontend
:: ---------------------------------------------------------------
echo [2/2] Starting frontend...
echo       Opening new window: "Cyber Incident - Frontend"

start "Cyber Incident - Frontend" cmd /k "cd frontend && npm run dev"

echo.
echo ============================================================
echo  Both services are starting in separate windows.
echo.
echo  Backend:   http://localhost:7071
echo  Frontend:  http://localhost:5173
echo.
echo  Tips:
echo    - If the frontend shows demo/mock data, check the backend
echo      window for errors (missing env vars, Azure auth expired, etc.)
echo    - If Azure auth expired, run:
echo        az login --tenant baf5b083-4c53-493a-8af7-a6ae9812014c
echo        .\scripts\generate-local-settings.ps1
echo    - Close both terminal windows to stop all services.
echo ============================================================
echo.
pause
