@echo off
title Phone Remote - Auto Updater
color 0B
cd /d "%~dp0"
echo.
echo  ============================================
echo   PHONE REMOTE - Auto Updater
echo   No Notepad needed! Just wait.
echo  ============================================
echo.

:: Kill running app
taskkill /f /im PhoneRemote.exe >nul 2>&1
timeout /t 2 /nobreak >nul

:: Check if new py file exists in same folder
if exist "%~dp0PhoneRemote_new.py" (
    echo Found new version! Rebuilding EXE...
    move /y "%~dp0PhoneRemote_new.py" "%~dp0PhoneRemote.py" >nul
    pip install flask pynput mss Pillow pyinstaller werkzeug -q --disable-pip-version-check 2>nul
    pyinstaller --onefile --noconsole --name PhoneRemote ^
        --hidden-import=mss --hidden-import=PIL --hidden-import=PIL.Image ^
        --hidden-import=PIL.ImageDraw --hidden-import=pynput ^
        --hidden-import=pynput.keyboard._win32 --hidden-import=pynput.mouse._win32 ^
        --hidden-import=werkzeug.serving ^
        "%~dp0PhoneRemote.py" ^
        --distpath "%USERPROFILE%\Desktop" ^
        --workpath "%TEMP%\prb" --specpath "%TEMP%\prb" --clean -y 2>nul
    rmdir /s /q "%TEMP%\prb" 2>nul
    rmdir /s /q "%~dp0build" 2>nul
    del "%~dp0PhoneRemote.spec" 2>nul
    echo.
    echo   UPDATED! Launching...
    start "" "%USERPROFILE%\Desktop\PhoneRemote.exe"
) else (
    echo No update file found.
    echo.
    echo To update in the future:
    echo 1. Put new PhoneRemote_new.py in this folder
    echo 2. Double-click this GetUpdate.bat
    echo 3. Done! No Notepad needed.
    echo.
    echo OR use the "Check for Updates" button in the app.
)
echo.
pause