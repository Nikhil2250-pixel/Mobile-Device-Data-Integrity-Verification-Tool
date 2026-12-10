@echo off
setlocal
cd /d "%~dp0"
python -m PyInstaller --noconfirm --onefile --windowed --name ForensicShield --icon forensic_shield.ico --add-data "forensic_shield.ico;." --collect-all reportlab forensic_shield_v8_5_1.py
if errorlevel 1 goto fail
copy /Y "dist\ForensicShield.exe" "ForensicShield.exe" >nul
if errorlevel 1 goto fail
echo Build complete: %CD%\ForensicShield.exe
pause
exit /b 0
:fail
echo Build failed. Review the errors above.
pause
exit /b 1
