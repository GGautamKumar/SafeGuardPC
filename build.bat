@echo off
call venv\Scripts\activate
pip install -r requirements.txt
if errorlevel 1 exit /b 1
python -m py_compile main.py modules\blocker.py modules\core.py modules\locales.py modules\payment_guard.py modules\scam_shield.py modules\tamper_guard.py modules\ui.py
if errorlevel 1 exit /b 1
python -m PyInstaller --noconfirm --clean --onefile --noconsole --uac-admin ^
  --name SafeGuardPC --icon assets\shield.ico ^
  --add-data "assets\shield.ico;assets" ^
  --collect-all customtkinter ^
  --hidden-import pystray._win32 ^
  --hidden-import keyboard --hidden-import pyperclip main.py
if errorlevel 1 exit /b 1
echo Done: dist\SafeGuardPC.exe