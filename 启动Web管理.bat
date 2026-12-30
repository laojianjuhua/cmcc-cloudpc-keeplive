@echo off
setlocal
cd /d "%~dp0"
title CMCC CloudPC Web Manager 2.34.1-web38
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8

echo ============================================================
echo   CMCC CloudPC Web Manager - 2.34.1-web38 (SC HTTP + ZTE SDK)
echo ============================================================
echo.

if not exist "%~dp0cmcc_webapp.py" (
    echo [ERROR] Cannot find cmcc_webapp.py in the same folder:
    echo         %~dp0
    echo Please put cmcc_webapp.py and this .bat file in ONE folder.
    echo.
    pause
    exit /b 1
)
if not exist "%~dp0cmcc_keepalive.py" (
    echo [ERROR] Cannot find cmcc_keepalive.py in the same folder:
    echo         %~dp0
    echo cmcc_webapp.py needs cmcc_keepalive.py r6 core in the same folder.
    echo.
    pause
    exit /b 1
)

set "PY_EXE="
set "PY_ARGS="
call :FIND_PY
if not defined PY_EXE (
    echo [ERROR] Python 3 not found on this PC.
    echo Tried py launcher, system python, standard install folders, and Doubao bundled Python.
    echo.
    pause
    exit /b 1
)

"%PY_EXE%" %PY_ARGS% -c "import requests, cryptography" >nul 2>nul
if errorlevel 1 (
    echo Installing required packages: requests, cryptography ...
    "%PY_EXE%" %PY_ARGS% -m pip install requests cryptography
)
"%PY_EXE%" %PY_ARGS% -c "import requests, cryptography" >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Required packages missing. Run manually:
    echo         python -m pip install requests cryptography
    echo.
    pause
    exit /b 1
)

echo Using Python: "%PY_EXE%" %PY_ARGS%
echo Starting Web manager at http://127.0.0.1:18080 ...
echo Keep this window open while managing. Press Ctrl+C in this window to stop.
echo.

set "EXTRA_ARGS="
if exist "%~dp0web_args.txt" for /f "usebackq delims=" %%A in ("%~dp0web_args.txt") do if not defined EXTRA_ARGS set "EXTRA_ARGS=%%A"
if not "%~1"=="" (
    "%PY_EXE%" %PY_ARGS% "%~dp0cmcc_webapp.py" --port 18080 %*
) else (
    "%PY_EXE%" %PY_ARGS% "%~dp0cmcc_webapp.py" --port 18080 %EXTRA_ARGS%
)
set "RC=%errorlevel%"
echo.
echo Web manager exited with code %RC%.
if not "%RC%"=="0" pause
endlocal
exit /b %RC%

:FIND_PY
py -3 -c "import sys" >nul 2>nul
if not errorlevel 1 (
    set "PY_EXE=py"
    set "PY_ARGS=-3"
    exit /b 0
)
for /f "delims=" %%P in ('where python 2^>nul') do (
    echo %%P | findstr /i /c:"\WindowsApps\" >nul
    if errorlevel 1 (
        "%%P" -c "import sys" >nul 2>nul
        if not errorlevel 1 (
            if not defined PY_EXE set "PY_EXE=%%P"
        )
    )
)
if defined PY_EXE exit /b 0
for /d %%D in ("%LOCALAPPDATA%\Programs\Python\Python*") do (
    if not defined PY_EXE if exist "%%D\python.exe" set "PY_EXE=%%D\python.exe"
)
for /d %%D in ("C:\Python*") do (
    if not defined PY_EXE if exist "%%D\python.exe" set "PY_EXE=%%D\python.exe"
)
if defined PY_EXE exit /b 0
for /d %%D in ("%LOCALAPPDATA%\Doubao\User Data\sandbox_runtime\bases\*") do (
    if not defined PY_EXE if exist "%%D\python\python.exe" set "PY_EXE=%%D\python\python.exe"
)
exit /b 0