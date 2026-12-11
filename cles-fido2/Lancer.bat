@echo off
cd /d "%~dp0"
python -c "import msal, fido2, requests, sv_ttk" 2>nul || python -m pip install -r requirements.txt
rem Lancement en administrateur : PIN pose par l'appli, reinitialisation des cles
powershell -NoProfile -Command "Start-Process -FilePath pythonw -ArgumentList '\"%~dp0gestion_cles_fido2.py\"' -WorkingDirectory '%~dp0' -Verb RunAs"
