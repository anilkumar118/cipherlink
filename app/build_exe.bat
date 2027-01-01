@echo off
cd /d "%~dp0"
set PY=python
where py >nul 2>nul && set PY=py
%PY% -m pip install -r requirements-build.txt || goto :failed
rem Python 3.15 keeps python3t.dll, which the program needs, in its abi3t-compat folder.
rem The program builder only finds it if that folder is on PATH.
for /f "delims=" %%D in ('%PY% -c "import sys; print(sys.base_prefix)"') do set "PYBASE=%%D"
set "PATH=%PYBASE%\abi3t-compat;%PATH%"
rem The working folder goes to TEMP: inside OneDrive Windows can refuse to delete it.
%PY% -m PyInstaller --clean --noconfirm --workpath "%TEMP%\0xCipherLink-build" --onefile --windowed --name 0xCipherLink --hidden-import qrcode --hidden-import spake2 --collect-all customtkinter app.py || goto :failed
certutil -hashfile dist\0xCipherLink.exe SHA256 > dist\0xCipherLink.exe.sha256.txt || goto :failed
echo.
echo Done. Your program is dist\0xCipherLink.exe
echo Its checksum is in dist\0xCipherLink.exe.sha256.txt. Publish both files together.
pause
exit /b 0
:failed
echo.
echo Build failed. Read the messages above.
pause
exit /b 1
