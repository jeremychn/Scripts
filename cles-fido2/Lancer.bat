@echo off
cd /d "%~dp0"
python -c "import msal, fido2, requests, sv_ttk" 2>nul || python -m pip install -r requirements.txt
rem pythonw n'affiche rien : un module manquant doit se voir ici
python -c "import msal, fido2, requests, tkinter"
if errorlevel 1 (
  echo.
  echo Python ou un module manque : voir le message ci-dessus et le README.
  pause
  exit /b 1
)
rem Lancement en administrateur : PIN pose par l'appli, reinitialisation des cles
powershell -NoProfile -Command "Start-Process -FilePath pythonw -ArgumentList '\"%~dp0gestion_cles_fido2.py\"' -WorkingDirectory '%~dp0' -Verb RunAs"
