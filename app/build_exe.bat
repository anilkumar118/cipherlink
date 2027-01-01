@echo off
cd /d "%~dp0"
set PY=python
where py >nul 2>nul && set PY=py
%PY% -m pip install -r requirements-build.txt || goto :failed
%PY% -m PyInstaller --noconfirm --onefile --windowed --name 0xCipherLink --hidden-import qrcode --hidden-import spake2 --collect-all customtkinter app.py || goto :failed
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
