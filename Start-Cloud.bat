@echo off
setlocal

echo ============================================================
echo  Cyber Incident Manager - FULL CLOUD DEPLOY
echo ============================================================
echo  Deploys both services to Azure:
echo    Backend:   Azure Function App   (cyber-incident-func-dev)
echo    Frontend:  Azure Static Web App (cyber-incident-swa-dev)
echo.
echo  Use this for:
echo    - Deploying a release to the shared dev environment
echo    - Sharing a running instance with the team without local setup
echo    - Demo/presentation preparation
echo.
echo  Requires:
echo    - Active Azure login (az login)
echo    - Azure Functions Core Tools v4 (func)
echo    - Azure Static Web Apps CLI (npm install -g @azure/static-web-apps-cli)
echo    - .venv and frontend\node_modules present
echo.
echo  NOTE: This deploys to the SHARED dev environment.
echo        Coordinate with the team before deploying.
echo ============================================================
echo.
pause

:: Guard: venv must exist
if not exist ".venv\Scripts\activate.bat" (
    echo ERROR: .venv not found. Run First-Time-Setup.bat first.
    pause & exit /b 1
)

:: Guard: node_modules must exist
if not exist "frontend\node_modules" (
    echo [info] frontend\node_modules not found - running npm install...
    pushd frontend
    npm install
    if %ERRORLEVEL% NEQ 0 (
        popd & echo ERROR: npm install failed. & pause & exit /b 1
    )
    popd
)

:: ---------------------------------------------------------------
:: Load SWA_DEPLOYMENT_TOKEN from local.settings.json
:: ---------------------------------------------------------------
if not defined SWA_DEPLOYMENT_TOKEN (
    if exist "backend\local.settings.json" (
        for /f "usebackq delims=" %%T in (`powershell -NoProfile -Command "(Get-Content 'backend\local.settings.json' | ConvertFrom-Json).Values.SWA_DEPLOYMENT_TOKEN"`) do set SWA_DEPLOYMENT_TOKEN=%%T
    )
)

:: ---------------------------------------------------------------
:: Step 1 - Verify Azure login
:: ---------------------------------------------------------------
echo.
echo [1/3] Verifying Azure login...
az account show >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo       Not logged in. Starting Azure login...
    az login --tenant baf5b083-4c53-493a-8af7-a6ae9812014c
    if %ERRORLEVEL% NEQ 0 ( echo ERROR: Azure login failed. & pause & exit /b 1 )
    az account set --subscription 7fd7ff58-e9f2-4046-bbde-1f079336a8a2
    if %ERRORLEVEL% NEQ 0 ( echo ERROR: Could not set subscription. & pause & exit /b 1 )
) else (
    echo       Already logged in.
)

:: ---------------------------------------------------------------
:: Step 2 - Deploy backend to Azure Functions
:: ---------------------------------------------------------------
echo.
echo [2/3] Deploying backend to Azure Function App...
echo       Target: cyber-incident-func-dev

call .venv\Scripts\activate.bat
pushd backend
func azure functionapp publish cyber-incident-func-dev --python
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Backend deployment failed.
    echo        Make sure the Function App cyber-incident-func-dev exists
    echo        and you have Contributor access.
    popd & pause & exit /b 1
)
popd
echo       Backend deployed.

:: ---------------------------------------------------------------
:: Step 3 - Build and deploy frontend to Azure Static Web Apps
:: ---------------------------------------------------------------
echo.
echo [3/3] Building and deploying frontend to Azure Static Web Apps...
echo       Target: cyber-incident-swa-dev

echo       Building frontend bundle...
pushd frontend
npm run build
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Frontend build failed. Run "npm run lint" to check for errors.
    popd & pause & exit /b 1
)
popd

echo       Deploying to Static Web App...

if "%SWA_DEPLOYMENT_TOKEN%"=="" (
    echo ERROR: SWA_DEPLOYMENT_TOKEN is not set.
    echo        This token is required to authenticate with Azure Static Web Apps.
    echo        Get it from: Azure Portal -^> cyber-incident-swa-dev -^> Manage deployment token
    echo        It is stored in Key Vault as SWA-DEPLOYMENT-TOKEN and should be
    echo        populated in backend\local.settings.json by generate-local-settings.ps1.
    echo        As a workaround, set it manually:
    echo          set SWA_DEPLOYMENT_TOKEN=^<paste token here^>
    pause & exit /b 1
)

swa deploy frontend\dist ^
    --deployment-token %SWA_DEPLOYMENT_TOKEN% ^
    --env production
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Frontend deployment failed.
    echo        Make sure Azure Static Web Apps CLI is installed:
    echo          npm install -g @azure/static-web-apps-cli
    pause & exit /b 1
)

echo.
echo ============================================================
echo  Full cloud deployment complete.
echo.
echo  Backend:   https://cyber-incident-func-dev.azurewebsites.net

for /f "usebackq" %%U in (`az staticwebapp show --name cyber-incident-swa-dev --resource-group rg-cyber-incident-mvp --query "defaultHostname" -o tsv 2^>nul`) do set SWA_URL=%%U

if defined SWA_URL (
    echo  Frontend:  https://%SWA_URL%
) else (
    echo  Frontend:  Could not retrieve URL - check Azure Portal ^(cyber-incident-swa-dev^)
)
echo ============================================================
echo.
pause
