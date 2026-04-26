@echo off
setlocal

echo ============================================================
echo  Cyber Incident Manager - FULLY LOCAL (Mock Mode)
echo ============================================================
echo  No backend required. No Azure connection required.
echo  All data is served from frontend\src\mock\*.json
echo.
echo  Use this for:
echo    - UI development and testing
echo    - Demos without internet / Azure access
echo    - Onboarding without Key Vault access
echo ============================================================
echo.

:: Guard: node_modules must exist
if not exist "frontend\node_modules" (
    echo [info] frontend\node_modules not found - running npm install first...
    pushd frontend
    npm install
    if %ERRORLEVEL% NEQ 0 (
        popd
        echo ERROR: npm install failed. Is Node.js 18+ installed?
        pause & exit /b 1
    )
    popd
)

echo Starting frontend in mock mode...
echo.
echo   URL:  http://localhost:5173
echo   Mode: VITE_USE_MOCK=true (static demo data, no API calls)
echo.
echo Opening in a new window. Close that window to stop the server.
echo.

start "Cyber Incident - Frontend (Mock Mode)" cmd /k "cd frontend && set VITE_USE_MOCK=true && npm run dev"

echo Frontend window opened.
echo Press any key to close this launcher.
pause
