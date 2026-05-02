@echo off
setlocal EnableDelayedExpansion

echo ============================================================
echo  Cyber Incident Manager - FULL CLOUD DEPLOY
echo ============================================================
echo  Deploys both services to Azure and syncs configuration:
echo    Backend:  Azure Function App   (cyber-incident-func-dev)
echo    Config:   Pulls secrets from Key Vault (equivalent of
echo              local.settings.json for the cloud)
echo    Frontend: Azure Static Web App (cyber-incident-swa-dev)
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
:: Step 1 - Verify Azure login
:: ---------------------------------------------------------------
echo.
echo [1/4] Verifying Azure login...
call az account show >nul 2>&1
if not errorlevel 1 goto :LOGIN_OK
echo       Not logged in. Starting Azure login...
call az login --tenant baf5b083-4c53-493a-8af7-a6ae9812014c
if errorlevel 1 ( echo ERROR: Azure login failed. & pause & exit /b 1 )
call az account set --subscription 7fd7ff58-e9f2-4046-bbde-1f079336a8a2
if errorlevel 1 ( echo ERROR: Could not set subscription. & pause & exit /b 1 )
goto :LOGIN_DONE

:LOGIN_OK
echo       Already logged in.

:LOGIN_DONE

:: ---------------------------------------------------------------
:: Step 2 - Deploy backend to Azure Functions
:: ---------------------------------------------------------------
echo.
echo [2/4] Deploying backend to Azure Function App...
echo       Target: cyber-incident-func-dev

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "Push-Location '%~dp0backend';" ^
    "func azure functionapp publish cyber-incident-func-dev --python;" ^
    "if ($LASTEXITCODE -ne 0) { exit 1 }"
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Backend deployment failed.
    echo        Make sure the Function App cyber-incident-func-dev exists
    echo        and you have Contributor access.
    pause & exit /b 1
)
echo       Backend deployed.

:: ---------------------------------------------------------------
:: Step 3 - Sync Function App settings from Key Vault
::          (Cloud equivalent of local.settings.json)
:: ---------------------------------------------------------------
echo.
echo [3/4] Syncing Function App settings from Key Vault...
echo       This is the cloud equivalent of local.settings.json.
echo       Pulls secrets and pushes them as Azure App Settings.

powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "$sub='7fd7ff58-e9f2-4046-bbde-1f079336a8a2';" ^
    "$rg='rg-cyber-incident-mvp';" ^
    "$func='cyber-incident-func-dev';" ^
    "$kv='cyber-incident-kv-dev';" ^
    "$existing=az functionapp config appsettings list --name $func --resource-group $rg | ConvertFrom-Json;" ^
    "$props=@{}; foreach ($s in $existing) { $props[$s.name]=$s.value };" ^
    "Write-Host '      Fetching secrets...';" ^
    "$props['AZURE_OPENAI_KEY']            = (az keyvault secret show --vault-name $kv --name 'AZURE-OPENAI-KEY'              --query 'value' -o tsv);" ^
    "$props['COSMOS_KEY']                  = (az keyvault secret show --vault-name $kv --name 'COSMOS-KEY'                   --query 'value' -o tsv);" ^
    "$props['AZURE_SEARCH_KEY']            = (az keyvault secret show --vault-name $kv --name 'AZURE-SEARCH-KEY'             --query 'value' -o tsv);" ^
    "$props['AZURE_BLOB_CONNECTION_STRING']= (az keyvault secret show --vault-name $kv --name 'AZURE-BLOB-CONNECTION-STRING' --query 'value' -o tsv);" ^
    "Write-Host '      Applying constants...';" ^
    "$props['COSMOS_GREMLIN_ENDPOINT']           = 'wss://cyber-incident-cosmos-dev.gremlin.cosmos.azure.com:443/';" ^
    "$props['COSMOS_DATABASE']                   = 'cyber-incident-db';" ^
    "$props['COSMOS_GRAPH']                      = 'unified-incident-graph';" ^
    "$props['BLOB_CONTAINER_RAW_LOGS']           = 'raw-logs';" ^
    "$props['BLOB_CONTAINER_REPORTS']            = 'ir-reports';" ^
    "$props['AZURE_OPENAI_DEPLOYMENT_GPT4O']     = 'gpt-4o';" ^
    "$props['AZURE_OPENAI_DEPLOYMENT_EMBEDDING'] = 'text-embedding-ada-002';" ^
    "$props['AZURE_OPENAI_API_VERSION']          = '2024-02-01';" ^
    "$props['AZURE_SEARCH_INDEX_MITRE']          = 'mitre-techniques';" ^
    "$props['AZURE_SEARCH_INDEX_SIGMA']          = 'sigma-rules';" ^
    "$props['ADX_DATABASE']                      = 'cyber-incidents';" ^
    "$props['ADX_TABLE_EVENTS']                  = 'NormalizedEvents';" ^
    "$body=[System.Text.Encoding]::UTF8.GetBytes((@{properties=$props} | ConvertTo-Json -Depth 3));" ^
    "$f=[System.IO.Path]::GetTempFileName();" ^
    "[System.IO.File]::WriteAllBytes($f, $body);" ^
    "$url='https://management.azure.com/subscriptions/'+$sub+'/resourceGroups/'+$rg+'/providers/Microsoft.Web/sites/'+$func+'/config/appsettings?api-version=2022-03-01';" ^
    "az rest --method put --uri $url --body ('@'+$f) --query 'id' -o tsv;" ^
    "Remove-Item $f;" ^
    "Write-Host '      Settings synced.'"

if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Failed to sync Function App settings from Key Vault.
    echo        Make sure you have Key Vault Secrets User role on cyber-incident-kv-dev.
    pause & exit /b 1
)

:: ---------------------------------------------------------------
:: Step 4 - Build and deploy frontend to Azure Static Web Apps
:: ---------------------------------------------------------------
echo.
echo [4/4] Building and deploying frontend to Azure Static Web Apps...
echo       Target: cyber-incident-swa-dev

:: Load SWA_DEPLOYMENT_TOKEN from local.settings.json if not already set
if not defined SWA_DEPLOYMENT_TOKEN (
    if exist "backend\local.settings.json" (
        for /f "usebackq delims=" %%T in (`powershell -NoProfile -Command "(Get-Content 'backend\local.settings.json' | ConvertFrom-Json).Values.SWA_DEPLOYMENT_TOKEN"`) do set SWA_DEPLOYMENT_TOKEN=%%T
    )
)

:: Fallback: fetch token directly from Key Vault
if not defined SWA_DEPLOYMENT_TOKEN (
    for /f "usebackq delims=" %%T in (`az keyvault secret show --vault-name cyber-incident-kv-dev --name SWA-DEPLOYMENT-TOKEN --query "value" -o tsv 2^>nul`) do set SWA_DEPLOYMENT_TOKEN=%%T
)

if not defined SWA_DEPLOYMENT_TOKEN (
    echo ERROR: SWA_DEPLOYMENT_TOKEN could not be loaded from local.settings.json or Key Vault.
    echo        Run scripts\generate-local-settings.ps1 first, or check Key Vault access.
    pause & exit /b 1
)

echo       Building frontend bundle...
pushd frontend
npm run build
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: Frontend build failed. Run "npm run lint" to check for errors.
    popd & pause & exit /b 1
)
popd

echo       Deploying to Static Web App...
set NODE_TLS_REJECT_UNAUTHORIZED=0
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
    echo  Frontend:  Could not retrieve URL - check Azure Portal (cyber-incident-swa-dev)
)
echo ============================================================
echo.
pause
