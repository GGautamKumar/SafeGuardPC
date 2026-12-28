@echo off
call venv\Scripts\activate
pyinstaller --noconfirm --clean --onefile --noconsole --uac-admin ^
  --name SafeGuardPC --icon assets\shield.ico ^
  --add-data "assets\shield.ico;assets" ^
  --hidden-import pystray._win32 main.py
if errorlevel 1 exit /b 1
echo Done: dist\SafeGuardPC.exe