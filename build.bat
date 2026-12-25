@echo off
setlocal
cd /d %~dp0
where python >nul 2>nul
if errorlevel 1 (
    echo Python not found. Install Python 3.10+ from python.org and tick "Add to PATH".
    exit /b 1
)
python -m pip install --upgrade pyinstaller
if errorlevel 1 exit /b 1
python -m PyInstaller --clean --noconfirm killsis-antivirus.spec
if errorlevel 1 exit /b 1
copy /y signatures.json dist\ >nul
copy /y config.example.json dist\config.json >nul
echo.
echo Built:
echo   dist\killsis-antivirus.exe   (CLI scanner)
echo   dist\killsis-guard.exe       (background real-time guard, no window)
echo Edit dist\config.json before first run.
endlocal
