@echo off
title Phone Remote v6 Builder
color 0A
cd /d "%~dp0"
echo.
echo ============================================
echo  PHONE REMOTE v6.0 - ONE CLICK BUILDER
echo  This takes 3-5 min. Do NOT close!
echo  Log: build.log
echo ============================================
echo.
>> build.log echo [%DATE% %TIME%] Build started

set "PYEXE=python"
set "PIPEXE=pip"

echo [1/4] Finding Python...
python --version >nul 2>&1
if %errorlevel% equ 0 goto :found_python

echo Python not in PATH. Searching...
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" (
    set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
    set "PIPEXE=%LOCALAPPDATA%\Programs\Python\Python312\Scripts\pip.exe"
    goto :found_python
)
if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" (
    set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
    set "PIPEXE=%LOCALAPPDATA%\Programs\Python\Python311\Scripts\pip.exe"
    goto :found_python
)
if exist "C:\Python312\python.exe" (
    set "PYEXE=C:\Python312\python.exe"
    set "PIPEXE=C:\Python312\Scripts\pip.exe"
    goto :found_python
)
if exist "C:\Python311\python.exe" (
    set "PYEXE=C:\Python311\python.exe"
    set "PIPEXE=C:\Python311\Scripts\pip.exe"
    goto :found_python
)

echo Python NOT found. Installing...
powershell -Command "[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12; Invoke-WebRequest -Uri 'https://www.python.org/ftp/python/3.12.4/python-3.12.4-amd64.exe' -OutFile '%TEMP%\pysetup.exe'"
if not exist "%TEMP%\pysetup.exe" (
    echo DOWNLOAD FAILED. Check internet.
    echo DOWNLOAD FAILED >> build.log
    pause & exit /b 1
)
echo Installing Python (2 min)...
start /wait %TEMP%\pysetup.exe /quiet InstallAllUsers=0 PrependPath=1 Include_test=0
del "%TEMP%\pysetup.exe" 2>nul
set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
set "PIPEXE=%LOCALAPPDATA%\Programs\Python\Python312\Scripts\pip.exe"
if not exist "%PYEXE%" (
    echo Python install failed. Install manually from python.org
    echo Python install failed >> build.log
    pause & exit /b 1
)

:found_python
echo Found: %PYEXE%
"%PYEXE%" --version
>> build.log echo Using %PYEXE%

echo.
echo [2/4] Installing packages (pinned)...
if exist "%~dp0requirements.txt" (
    "%PIPEXE%" install -r "%~dp0requirements.txt" --disable-pip-version-check >> build.log 2>&1
) else (
    "%PIPEXE%" install flask pynput mss Pillow pyinstaller werkzeug pystray pyperclip qrcode --disable-pip-version-check >> build.log 2>&1
)
if %errorlevel% neq 0 (
    echo pip install failed - see build.log
    echo pip install failed >> build.log
    pause & exit /b 1
)
echo Done!

echo.
echo [3/4] Building EXE (2-3 min)...
"%PYEXE%" -m PyInstaller --onefile --noconsole --name PhoneRemote ^
    --hidden-import=mss ^
    --hidden-import=PIL ^
    --hidden-import=PIL.Image ^
    --hidden-import=PIL.ImageDraw ^
    --hidden-import=pynput ^
    --hidden-import=pynput.keyboard._win32 ^
    --hidden-import=pynput.mouse._win32 ^
    --hidden-import=werkzeug.serving ^
    --hidden-import=pystray ^
    --hidden-import=pystray._win32 ^
    --hidden-import=pyperclip ^
    --hidden-import=qrcode ^
    "%~dp0PhoneRemote.py" ^
    --distpath "%USERPROFILE%\Desktop" ^
    --workpath "%TEMP%\prbuild" ^
    --specpath "%TEMP%\prbuild" ^
    --clean -y >> build.log 2>&1

echo.
echo [4/4] Cleanup...
rmdir /s /q "%TEMP%\prbuild" 2>nul
rmdir /s /q "%~dp0build" 2>nul
del "%~dp0PhoneRemote.spec" 2>nul

echo.
if exist "%USERPROFILE%\Desktop\PhoneRemote.exe" (
    echo ============================================
    echo  SUCCESS!
    echo  PhoneRemote.exe is on your Desktop!
    echo  Double-click it to start.
    echo  Delete this bat file if you want.
    echo ============================================
    echo SUCCESS >> build.log
) else (
    echo ============================================
    echo  BUILD FAILED - see build.log
    echo  Try these fixes:
    echo  1. Turn off antivirus temporarily
    echo  2. Run this bat as Administrator
    echo  3. Check build.log for errors
    echo ============================================
    echo BUILD FAILED >> build.log
)
echo.
pause
