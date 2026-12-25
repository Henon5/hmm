@echo off
title Phone Remote - Auto Updater
color 0B
cd /d "%~dp0"
echo.
echo  ============================================
echo   PHONE REMOTE - Auto Updater
echo   No Notepad needed! Just wait.
echo   Log: build.log
echo  ============================================
echo.
>> build.log echo [%DATE% %TIME%] Update started

:: Kill running app
taskkill /f /im PhoneRemote.exe >nul 2>&1
timeout /t 2 /nobreak >nul

:: Check if new py file exists in same folder
if exist "%~dp0PhoneRemote_new.py" (
    echo Found new version! Checking syntax...
    python -m py_compile "%~dp0PhoneRemote_new.py" >> build.log 2>&1
    if %errorlevel% neq 0 (
        echo SYNTAX ERROR in new file - see build.log. Keeping old version.
        echo Syntax error in update >> build.log
        pause & exit /b 1
    )
    echo Syntax OK. Backing up old version...
    if exist "%~dp0PhoneRemote.py" (
        copy /y "%~dp0PhoneRemote.py" "%~dp0PhoneRemote.py.bak-%DATE:~-4%%TIME:~0,2%%TIME:~3,2%%TIME:~6,2%" >nul
    )
    echo Rebuilding EXE...
    move /y "%~dp0PhoneRemote_new.py" "%~dp0PhoneRemote.py" >nul
    if exist "%~dp0requirements.txt" (
        pip install -r "%~dp0requirements.txt" --disable-pip-version-check >> build.log 2>&1
    ) else (
        pip install flask pynput mss Pillow pyinstaller werkzeug pystray pyperclip qrcode --disable-pip-version-check >> build.log 2>&1
    )
    pyinstaller --onefile --noconsole --name PhoneRemote ^
        --hidden-import=mss --hidden-import=PIL --hidden-import=PIL.Image ^
        --hidden-import=PIL.ImageDraw --hidden-import=pynput ^
        --hidden-import=pynput.keyboard._win32 --hidden-import=pynput.mouse._win32 ^
        --hidden-import=werkzeug.serving --hidden-import=pyperclip --hidden-import=qrcode ^
        "%~dp0PhoneRemote.py" ^
        --distpath "%USERPROFILE%\Desktop" ^
        --workpath "%TEMP%\prb" --specpath "%TEMP%\prb" --clean -y >> build.log 2>&1
    rmdir /s /q "%TEMP%\prb" 2>nul
    rmdir /s /q "%~dp0build" 2>nul
    del "%~dp0PhoneRemote.spec" 2>nul
    echo.
    echo   UPDATED! Launching...
    echo UPDATED >> build.log
    start "" "%USERPROFILE%\Desktop\PhoneRemote.exe"
) else (
    echo No update file found.
    echo.
    echo To update in the future:
    echo 1. Put new PhoneRemote_new.py in this folder
    echo 2. Double-click this GetUpdate.bat
    echo 3. Done! No Notepad needed.
    echo.
    echo OR use the "Update System" box in the app Settings tab.
)
echo.
pause
