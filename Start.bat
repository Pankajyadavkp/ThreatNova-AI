@echo off
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" python -m venv .venv
if not exist ".venv\Scripts\python.exe" goto fail
".venv\Scripts\python.exe" -c "import sklearn,numpy,joblib,psutil" >nul 2>&1
if errorlevel 1 (
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 goto fail
)
echo Starting ThreatNova. Wait for the local address below.
".venv\Scripts\python.exe" app.py --port 8030
if errorlevel 1 goto fail
exit /b
:fail
echo Setup failed. Check Python and your internet connection.
pause
