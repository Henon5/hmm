@echo off
title Phone Remote - Updater
color 0B
cd /d "%~dp0"
echo.
echo  ============================================
echo   PHONE REMOTE - Updater
echo   Log: build.log
echo  ============================================
echo.
>> build.log echo [%DATE% %TIME%] Update started

:: ---- find Python (needed for the update + EXE rebuild)
set "PYEXE=python"
set "PIPEXE=pip"
python --version >nul 2>&1
if %errorlevel% equ 0 goto :found_python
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
echo Python not found. Install it from python.org (tick "Add python.exe to PATH").
echo Python not found >> build.log
pause & exit /b 1

:found_python
echo Using: %PYEXE%
echo.

:: ---- stop the running app so files are not locked
taskkill /f /im PhoneRemote.exe >nul 2>&1
timeout /t 2 /nobreak >nul

:: ---- 1) an update file dropped in this folder still works
if exist "%~dp0PhoneRemote_new.py" (
    echo [1] Found PhoneRemote_new.py - installing that...
    "%PYEXE%" -m py_compile "%~dp0PhoneRemote_new.py" >> build.log 2>&1
    if %errorlevel% neq 0 (
        echo SYNTAX ERROR in new file - see build.log. Keeping old version.
        echo Syntax error in update >> build.log
        pause & exit /b 1
    )
    if exist "%~dp0PhoneRemote.py" (
        copy /y "%~dp0PhoneRemote.py" "%~dp0PhoneRemote.py.bak-%DATE:~-4%%TIME:~0,2%%TIME:~3,2%%TIME:~6,2%" >nul
    )
    move /y "%~dp0PhoneRemote_new.py" "%~dp0PhoneRemote.py" >nul
    goto :rebuild
)

:: ---- 2) otherwise pull the newest version straight from GitHub
echo [1] Checking GitHub for a newer version...
"%PYEXE%" "%~dp0PhoneRemote.py" --check-update
echo.
choice /c YN /m "Download and install the newest version from GitHub"
if errorlevel 2 goto :noupd
"%PYEXE%" "%~dp0PhoneRemote.py" --update >> build.log 2>&1
"%PYEXE%" "%~dp0PhoneRemote.py" --update
if %errorlevel% neq 0 (
    echo.
    echo Could not update from GitHub - see build.log. Keeping the current version.
    pause & exit /b 1
)
goto :rebuild

:noupd
echo Skipped. Rebuilding the current version instead.

:rebuild
echo.
echo [2] Installing packages...
if exist "%~dp0requirements.txt" (
    "%PIPEXE%" install -r "%~dp0requirements.txt" --disable-pip-version-check >> build.log 2>&1
) else (
    "%PIPEXE%" install flask pynput mss Pillow pyinstaller werkzeug pystray pyperclip qrcode --disable-pip-version-check >> build.log 2>&1
)

echo [3] Rebuilding EXE (2-3 min)...
"%PYEXE%" -m PyInstaller --onefile --noconsole --name PhoneRemote ^
    --hidden-import=mss --hidden-import=PIL --hidden-import=PIL.Image ^
    --hidden-import=PIL.ImageDraw --hidden-import=pynput ^
    --hidden-import=pynput.keyboard._win32 --hidden-import=pynput.mouse._win32 ^
    --hidden-import=werkzeug.serving --hidden-import=pystray --hidden-import=pystray._win32 ^
    --hidden-import=pyperclip --hidden-import=qrcode ^
    "%~dp0PhoneRemote.py" ^
    --distpath "%USERPROFILE%\Desktop" ^
    --workpath "%TEMP%\prb" --specpath "%TEMP%\prb" --clean -y >> build.log 2>&1
rmdir /s /q "%TEMP%\prb" 2>nul
rmdir /s /q "%~dp0build" 2>nul
del "%~dp0PhoneRemote.spec" 2>nul

echo.
if exist "%USERPROFILE%\Desktop\PhoneRemote.exe" (
    echo   UPDATED! PhoneRemote.exe is on your Desktop. Launching...
    echo UPDATED >> build.log
    start "" "%USERPROFILE%\Desktop\PhoneRemote.exe"
) else (
    echo   UPDATE FAILED - see build.log
    echo UPDATE FAILED >> build.log
)
echo.
pause
