@echo off
setlocal EnableDelayedExpansion

echo ============================================================
echo  Cyber Incident Manager - START CLOUD SESSION
echo ============================================================
echo  Opens cloud frontend in browser and tails backend logs.
echo.
echo  Use this for:
echo    - Live monitoring during demos or validation
echo    - Verifying backend behavior while using the cloud UI
echo    - Watching backend logs in this same terminal
echo.
echo  Requires:
echo    - Active Azure login (az login)
echo    - Azure CLI with Application Insights query support
echo.
echo  NOTE: This script does NOT deploy anything.
echo        Use Deploy-Clould.bat to deploy backend/frontend.
echo ============================================================
echo.
pause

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
:: Step 2 - Resolve cloud frontend hostname
:: ---------------------------------------------------------------
echo.
echo [2/4] Resolving cloud frontend URL...
for /f "usebackq" %%U in (`call az staticwebapp show --name cyber-incident-swa-dev --resource-group rg-cyber-incident-mvp --query "defaultHostname" -o tsv 2^>nul`) do set SWA_URL=%%U

if not defined SWA_URL (
    echo ERROR: Could not retrieve Static Web App hostname.
    echo        Check access to resource group rg-cyber-incident-mvp.
    pause & exit /b 1
)

echo       Frontend URL: https://%SWA_URL%

:: ---------------------------------------------------------------
:: Step 3 - Open frontend in browser
:: ---------------------------------------------------------------
echo.
echo [3/4] Opening cloud frontend in default browser...
start "" "https://%SWA_URL%"

:: ---------------------------------------------------------------
:: Step 4 - Resolve App Insights and stream backend logs
:: ---------------------------------------------------------------
echo.
echo [4/4] Resolving Application Insights and starting backend log stream...

echo.
echo ============================================================
echo  Cloud session started.
echo  Frontend: https://%SWA_URL%
echo  Backend log stream: this terminal
echo.
echo  Press Ctrl+C to stop log tail.
echo ============================================================
echo.

set "AI_APP_NAME="
set /a AI_COUNT=0
for /f "usebackq delims=" %%A in (`call az resource list --resource-group rg-cyber-incident-mvp --resource-type "microsoft.insights/components" --query "[].name" -o tsv 2^>nul`) do (
    set /a AI_COUNT+=1
    if not defined AI_APP_NAME set "AI_APP_NAME=%%A"
)

if !AI_COUNT! GTR 1 (
    set "FUNC_IK="
    for /f "usebackq delims=" %%K in (`call az functionapp config appsettings list --name cyber-incident-func-dev --resource-group rg-cyber-incident-mvp --query "[?name=='APPINSIGHTS_INSTRUMENTATIONKEY'].value | [0]" -o tsv 2^>nul`) do set "FUNC_IK=%%K"

    if defined FUNC_IK (
        for /f "usebackq delims=" %%A in (`call az resource list --resource-group rg-cyber-incident-mvp --resource-type "microsoft.insights/components" --query "[].name" -o tsv 2^>nul`) do (
            for /f "usebackq delims=" %%K in (`call az resource show --resource-group rg-cyber-incident-mvp --resource-type "microsoft.insights/components" --name %%A --query "properties.InstrumentationKey" -o tsv 2^>nul`) do (
                if /i "%%K"=="!FUNC_IK!" set "AI_APP_NAME=%%A"
            )
        )
    )
)

if not defined AI_APP_NAME (
    echo ERROR: Could not auto-discover Application Insights app in rg-cyber-incident-mvp.
    echo        Open Azure Portal -^> Function App -^> cyber-incident-func-dev -^> Application Insights
    echo        and verify the linked component.
    goto :END
)

echo  Using Application Insights app: !AI_APP_NAME!
echo.
echo  Press Ctrl+C to stop.
echo.

:AI_FALLBACK_LOOP
call az monitor app-insights query ^
    --resource-group rg-cyber-incident-mvp ^
    --app !AI_APP_NAME! ^
    --offset 15m ^
    --analytics-query "union isfuzzy=true traces, requests, exceptions | where timestamp > ago(15m) | extend logType = iif(itemType == 'request', 'request', iif(itemType == 'exception', 'exception', 'trace')) | extend text = coalesce(message, tostring(outerMessage), name) | project timestamp, logType, operation_Name, severityLevel, success, resultCode, text | order by timestamp desc | take 50" ^
    -o table
echo.
echo  Refreshing Application Insights logs in 15 seconds... ^(telemetry can lag 30-120s, Ctrl+C to stop^)
timeout /t 15 /nobreak >nul
goto :AI_FALLBACK_LOOP

:END
