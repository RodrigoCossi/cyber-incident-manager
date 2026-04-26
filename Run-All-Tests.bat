@echo off
setlocal

echo ============================================================
echo  Cyber Incident Manager - Run All Tests
echo ============================================================
echo  Suites:
echo    1. Unit tests          (no Azure required - fast)
echo    2. Integration tests   (requires live Azure resources)
echo    3. MITRE accuracy eval (compares classification vs ground truth)
echo.
echo  Requires: First-Time-Setup.bat completed.
echo            For integration tests: backend\local.settings.json present
echo            and active Azure login.
echo ============================================================
echo.

:: Guard: venv must exist
if not exist ".venv\Scripts\activate.bat" (
    echo ERROR: .venv not found. Run First-Time-Setup.bat first.
    pause & exit /b 1
)

call .venv\Scripts\activate.bat

set FAILED=0

:: ---------------------------------------------------------------
:: Suite 1 - Unit tests (no Azure required)
:: ---------------------------------------------------------------
echo.
echo ============================================================
echo  [1/3] Unit Tests  (no Azure required)
echo ============================================================
python -m pytest tests\unit -v
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [FAILED] Unit tests failed.
    set FAILED=1
) else (
    echo [PASSED] Unit tests passed.
)

:: ---------------------------------------------------------------
:: Suite 2 - Integration tests (requires live Azure)
:: ---------------------------------------------------------------
echo.
echo ============================================================
echo  [2/3] Integration Tests  (requires live Azure resources)
echo ============================================================

if not exist "backend\local.settings.json" (
    echo [SKIP] backend\local.settings.json not found.
    echo        Run First-Time-Setup.bat to enable integration tests.
) else (
    python -m pytest tests\integration -v
    if %ERRORLEVEL% NEQ 0 (
        echo.
        echo [FAILED] Integration tests failed.
        set FAILED=1
    ) else (
        echo [PASSED] Integration tests passed.
    )
)

:: ---------------------------------------------------------------
:: Suite 3 - MITRE classification accuracy eval
:: ---------------------------------------------------------------
echo.
echo ============================================================
echo  [3/3] MITRE Classification Accuracy Eval
echo        Compares AI output vs data\ground-truth\expected-classification.json
echo ============================================================

if not exist "backend\local.settings.json" (
    echo [SKIP] backend\local.settings.json not found.
    echo        Run First-Time-Setup.bat to enable the accuracy eval.
) else (
    python tests\eval\mitre_accuracy.py
    if %ERRORLEVEL% NEQ 0 (
        echo.
        echo [FAILED] MITRE accuracy eval failed or below threshold.
        set FAILED=1
    ) else (
        echo [PASSED] MITRE accuracy eval passed.
    )
)

:: ---------------------------------------------------------------
:: Summary
:: ---------------------------------------------------------------
echo.
echo ============================================================
if %FAILED%==1 (
    echo  RESULT: One or more test suites FAILED. See output above.
) else (
    echo  RESULT: All test suites PASSED.
)
echo ============================================================
echo.
pause
