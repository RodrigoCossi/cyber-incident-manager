@echo off
setlocal EnableDelayedExpansion

echo ============================================================
echo  Cyber Incident Manager - First Time Setup
echo ============================================================
echo  Run this ONCE after cloning the repo.
echo  Re-run if secrets expire or a new team member joins.
echo.
echo  What this does:
echo    1. Creates Python virtual environment + installs dependencies
echo    2. Installs frontend Node dependencies
echo    3. Logs you in to Azure and sets the subscription
echo    4. Pulls secrets from Key Vault to backend\local.settings.json
echo.
echo  Prerequisites (must be installed manually first):
echo    - Python 3.11     : python.org
echo    - Node.js 18+     : nodejs.org
echo    - Azure CLI       : winget install Microsoft.AzureCLI
echo    - Azure Functions Core Tools v4:
echo        npm install -g azure-functions-core-tools@4
echo    - Key Vault Secrets User role on cyber-incident-kv-dev
echo        (ask the project architect if not granted yet)
echo ============================================================
echo.
pause

:: ---------------------------------------------------------------
:: Step 1 - Python virtual environment
:: ---------------------------------------------------------------
echo.
echo [1/4] Setting up Python virtual environment...

if not exist ".venv" (
    python -m venv .venv
    if %ERRORLEVEL% NEQ 0 (
        echo.
        echo ERROR: Failed to create virtual environment.
        echo        Make sure Python 3.11 is installed and on PATH.
        echo        Check: python --version
        pause & exit /b 1
    )
    echo       Created .venv
) else (
    echo       [skip] .venv already exists
)

echo       Installing Python dependencies...
call .venv\Scripts\activate.bat
pip install -r backend\requirements.txt
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: pip install failed. Check backend\requirements.txt and your Python version.
    pause & exit /b 1
)
echo       Python dependencies installed.

:: ---------------------------------------------------------------
:: Step 2 - Frontend Node dependencies
:: ---------------------------------------------------------------
echo.
echo [2/4] Installing frontend Node dependencies...

if not exist "frontend\node_modules" (
    pushd frontend
    npm install
    if %ERRORLEVEL% NEQ 0 (
        popd
        echo ERROR: npm install failed. Is Node.js 18+ installed?
        echo        Check: node --version
        pause & exit /b 1
    )
    popd
    echo       Frontend dependencies installed.
) else (
    echo       [skip] frontend\node_modules already exists
)

:: ---------------------------------------------------------------
:: Step 3 - Azure login
:: ---------------------------------------------------------------
echo.
echo [3/4] Logging in to Azure...
echo       Tenant: baf5b083-4c53-493a-8af7-a6ae9812014c
echo       A browser window will open for authentication.
echo.

az login --tenant baf5b083-4c53-493a-8af7-a6ae9812014c
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Azure login failed.
    pause & exit /b 1
)

az account set --subscription 7fd7ff58-e9f2-4046-bbde-1f079336a8a2
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Could not set subscription 7fd7ff58-e9f2-4046-bbde-1f079336a8a2
    echo        Make sure your account has access to this subscription.
    pause & exit /b 1
)
echo       Azure subscription set successfully.

:: ---------------------------------------------------------------
:: Step 4 - Pull secrets from Key Vault
:: ---------------------------------------------------------------
echo.
echo [4/4] Generating backend\local.settings.json from Key Vault...
echo       Vault: cyber-incident-kv-dev

powershell -ExecutionPolicy RemoteSigned -File "scripts\generate-local-settings.ps1"
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo ERROR: Could not generate local.settings.json.
    echo.
    echo        Most likely cause: you do not have the "Key Vault Secrets User" role
    echo        on cyber-incident-kv-dev. Ask the project architect to grant it via:
    echo.
    echo          az role assignment create \
    echo            --role "Key Vault Secrets User" \
    echo            --assignee <your-email> \
    echo            --scope /subscriptions/7fd7ff58-e9f2-4046-bbde-1f079336a8a2/...
    echo.
    pause & exit /b 1
)
echo       backend\local.settings.json created.

:: ---------------------------------------------------------------
:: Done
:: ---------------------------------------------------------------
echo.
echo ============================================================
echo  First-time setup complete!
echo.
echo  Recommended next steps:
echo    1. Deploy-Knowledge-Base.bat  (first time, or after data changes)
echo       Indexes MITRE ATT&CK + Sigma rules into Azure AI Search.
echo.
echo    2. Start-Hybrid.bat
echo       Starts the backend locally and the frontend locally.
echo       Opens http://localhost:5173 in your browser.
echo ============================================================
echo.
pause
