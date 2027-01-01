@echo off
cd /d "%~dp0"
set PY=python
where py >nul 2>nul && set PY=py
rem installs the fixed versions in requirements.txt; each download is checked against its checksum
%PY% check_setup.py >nul 2>nul || %PY% -m pip install -r requirements.txt
%PY% app.py
if errorlevel 1 pause
