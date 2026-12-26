@echo off
title Phone Remote - Updater
color 0B
setlocal
cd /d "%~dp0"
echo.
echo  ============================================
echo   PHONE REMOTE - Updater (fully automatic)
echo   Pulls the newest build from GitHub and
echo   updates this folder. Log: build.log
echo  ============================================
echo.
>> build.log echo [%DATE% %TIME%] Update started

:: If this is the staged newer updater (GetUpdate_new.bat, placed here by the
:: in-app source update), first put this copy in place as GetUpdate.bat.
if /i "%~nx0"=="GetUpdate_new.bat" copy /y "%~f0" "%~dp0GetUpdate.bat" >nul

:: ---- find Python (needed for the update + EXE rebuild)
set "PYEXE=python"
set "PIPEXE=pip"
python --version >nul 2>&1
if not errorlevel 1 goto :found_python
set "PYEXE="
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python312\python.exe"
if exist "%LOCALAPPDATA%\Programs\Python\Python312\python.exe" set "PIPEXE=%LOCALAPPDATA%\Programs\Python\Python312\Scripts\pip.exe"
if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" if not defined PYEXE set "PYEXE=%LOCALAPPDATA%\Programs\Python\Python311\python.exe"
if exist "%LOCALAPPDATA%\Programs\Python\Python311\python.exe" if not defined PIPEXE set "PIPEXE=%LOCALAPPDATA%\Programs\Python\Python311\Scripts\pip.exe"
if not defined PYEXE goto :no_python
goto :found_python
:no_python
echo Python not found. Install it from python.org (tick "Add python.exe to PATH").
echo Python not found >> build.log
pause
exit /b 1
:found_python
echo Using: %PYEXE%
echo.

:: ---- stop the running app so files are not locked
taskkill /f /im PhoneRemote.exe >nul 2>&1
timeout /t 2 /nobreak >nul

:: ---- 0) an update file dropped in this folder still works
if exist "%~dp0PhoneRemote_new.py" goto :dropped
goto :step_source
:dropped
echo [1] Found PhoneRemote_new.py - installing that...
"%PYEXE%" -m py_compile "%~dp0PhoneRemote_new.py" >> build.log 2>&1
if errorlevel 1 goto :syntax_fail
if exist "%~dp0PhoneRemote.py" copy /y "%~dp0PhoneRemote.py" "%~dp0PhoneRemote.py.bak-%DATE:~-4%%TIME:~0,2%%TIME:~3,2%%TIME:~6,2%" >nul
move /y "%~dp0PhoneRemote_new.py" "%~dp0PhoneRemote.py" >nul
goto :rebuild
:syntax_fail
echo SYNTAX ERROR in new file - see build.log. Keeping old version.
echo Syntax error in update >> build.log
pause
exit /b 1

:: ---- EXE-only folder (no .py next to the EXE): download straight from GitHub
:step_source
if exist "%~dp0PhoneRemote.py" goto :source_update
echo [1] No PhoneRemote.py in this folder - downloading the EXE straight from GitHub...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$r = Invoke-RestMethod -Headers @{'User-Agent'='PhoneRemote-Updater'} 'https://api.github.com/repos/Henon5/hmm/releases/tags/latest-build'; $a = $r.assets | Where-Object { $_.name -eq 'PhoneRemote.exe' }; if (-not $a) { exit 2 }; Invoke-WebRequest $a.browser_download_url -OutFile '%~dp0PhoneRemote_new.exe'"
if errorlevel 1 goto :fail_net
if exist "%~dp0PhoneRemote.exe" copy /y "%~dp0PhoneRemote.exe" "%~dp0PhoneRemote.exe.bak-%DATE:~-4%%TIME:~0,2%%TIME:~3,2%%TIME:~6,2%" >nul
move /y "%~dp0PhoneRemote_new.exe" "%~dp0PhoneRemote.exe" >nul
goto :launch

:: ---- 1) pull the newest source from GitHub (also stages the newest GetUpdate)
:source_update
echo [1] Pulling the newest PhoneRemote.py from GitHub...
"%PYEXE%" "%~dp0PhoneRemote.py" --update
if errorlevel 1 echo   (source already current or GitHub unreachable - continuing with the EXE step)
echo.
echo [2] Downloading and installing the newest PhoneRemote.exe from GitHub...
"%PYEXE%" "%~dp0PhoneRemote.py" --update-exe
if not errorlevel 1 goto :launch
echo.
echo   EXE download unavailable - rebuilding it locally from the newest source...
goto :rebuild

:: ---- fallback: rebuild the EXE locally, into THIS folder
:rebuild
echo.
echo [3] Installing packages (details in build.log; this can take a minute)...
if exist "%~dp0requirements.txt" "%PIPEXE%" install -r "%~dp0requirements.txt" --disable-pip-version-check >> build.log 2>&1
if not exist "%~dp0requirements.txt" "%PIPEXE%" install flask pynput mss Pillow pyinstaller werkzeug pystray pyperclip qrcode --disable-pip-version-check >> build.log 2>&1
echo [4] Rebuilding EXE in this folder (2-3 min; progress in build.log)...
"%PYEXE%" -m PyInstaller --onefile --noconsole --name PhoneRemote ^
    --hidden-import=mss --hidden-import=PIL --hidden-import=PIL.Image ^
    --hidden-import=PIL.ImageDraw --hidden-import=pynput ^
    --hidden-import=pynput.keyboard._win32 --hidden-import=pynput.mouse._win32 ^
    --hidden-import=werkzeug.serving --hidden-import=pystray --hidden-import=pystray._win32 ^
    --hidden-import=pyperclip --hidden-import=qrcode ^
    "%~dp0PhoneRemote.py" ^
    --distpath "%~dp0" ^
    --workpath "%TEMP%\prb" --specpath "%TEMP%\prb" --clean -y >> build.log 2>&1
rmdir /s /q "%TEMP%\prb" 2>nul
if exist "%~dp0PhoneRemote.exe" goto :launch
goto :fail_net

:fail_net
echo.
echo   UPDATE FAILED - GitHub was unreachable or the download was incomplete.
echo   See build.log in this folder. Your current version is untouched.
>> build.log echo UPDATE FAILED
pause
exit /b 1

:launch
echo.
echo   UPDATED! Launching PhoneRemote.exe...
>> build.log echo [%DATE% %TIME%] Update succeeded
start "" "%~dp0PhoneRemote.exe"
echo.
pause
exit /b 0
