@echo off
setlocal EnableDelayedExpansion

echo ============================================================
echo  Cyber Incident Manager - Build Knowledge Base
echo ============================================================
echo  When to run:
echo    - First time after setup
echo    - After MITRE ATT^&CK data is updated upstream
echo    - After adding or editing Sigma rules in knowledge-base\sigma\rules\
echo.
echo  What this does:
echo    1. Downloads MITRE ATT^&CK Enterprise STIX JSON (~10 MB, skips if exists)
echo    2. Extracts and filters ATT^&CK techniques -^> techniques.json
echo    3. Converts Sigma YAML rules -^> sigma_rules.json
echo    4. Uploads both with vector embeddings to Azure AI Search
echo       (indices: mitre-techniques, sigma-rules)
echo.
echo  Requires: First-Time-Setup.bat must have been run first.
echo            Azure credentials in backend\local.settings.json
echo ============================================================
echo.

:: Guard: venv must exist
if not exist ".venv\Scripts\activate.bat" (
    echo ERROR: .venv not found.
    echo        Run First-Time-Setup.bat first.
    pause & exit /b 1
)

:: Guard: local.settings.json must exist
if not exist "backend\local.settings.json" (
    echo ERROR: backend\local.settings.json not found.
    echo        Run First-Time-Setup.bat first.
    pause & exit /b 1
)

call .venv\Scripts\activate.bat

:: ---------------------------------------------------------------
:: Step 1 - Download MITRE ATT&CK STIX
:: ---------------------------------------------------------------
echo.
echo [1/4] Downloading MITRE ATT^&CK STIX bundle...
echo       (Skips if knowledge-base\mitre\enterprise-attack.json already exists)
echo       To force re-download: python knowledge-base\mitre\download_stix.py --force

pushd knowledge-base\mitre
python download_stix.py
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: download_stix.py failed.
    popd & pause & exit /b 1
)
popd

:: ---------------------------------------------------------------
:: Step 2 - Extract techniques
:: ---------------------------------------------------------------
echo.
echo [2/4] Extracting ATT^&CK techniques from STIX bundle...
echo       Output: knowledge-base\mitre\techniques.json

pushd knowledge-base\mitre
python extract_techniques.py
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: extract_techniques.py failed.
    popd & pause & exit /b 1
)
popd

:: ---------------------------------------------------------------
:: Step 3 - Convert Sigma rules
:: ---------------------------------------------------------------
echo.
echo [3/4] Converting Sigma YAML rules to JSON...
echo       Input:  knowledge-base\sigma\rules\*.yml
echo       Output: knowledge-base\sigma\sigma_rules.json

pushd knowledge-base\sigma
python convert_rules.py
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: convert_rules.py failed.
    popd & pause & exit /b 1
)
popd

:: ---------------------------------------------------------------
:: Step 4 - Index to Azure AI Search
:: ---------------------------------------------------------------
echo.
echo [4/4] Uploading to Azure AI Search with vector embeddings...
echo       This calls Azure OpenAI (text-embedding-ada-002) in batches of 50.
echo       May take several minutes depending on the number of documents.

pushd knowledge-base
python index_to_search.py
if %ERRORLEVEL% NEQ 0 (
    echo ERROR: index_to_search.py failed.
    echo        Check that AZURE_SEARCH_ENDPOINT and AZURE_OPENAI_ENDPOINT are set
    echo        in backend\local.settings.json.
    popd & pause & exit /b 1
)
popd

echo.
echo ============================================================
echo  Knowledge base built and indexed successfully.
echo  Indices updated in Azure AI Search:
echo    - mitre-techniques
echo    - sigma-rules
echo ============================================================
echo.
pause
