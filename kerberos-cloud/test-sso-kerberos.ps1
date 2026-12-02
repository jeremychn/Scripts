# SPDX-License-Identifier: MIT
# Vérifie qu'un poste joint à Entra ID avec Windows Hello obtient ses tickets Kerberos local et cloud.
# A lancer dans la session de l'utilisateur, pas en administrateur.

# 1. Purger tous les tickets Kerberos
Write-Host "1. Purge des tickets Kerberos..."
klist purge

# 2. Verrouiller la session pour régénérer le PRT (Primary Refresh Token)
Write-Host "2. Verrouillez puis déverrouillez la session avec Windows Hello (PIN ou biométrie)."
rundll32.exe user32.dll,LockWorkStation
Read-Host "Appuyez sur Entrée une fois la session déverrouillée"

# 3. Afficher les tickets obtenus
Write-Host "`n3. Tickets Kerberos actuels :"
klist

# 4. Vérifier l'état du SSO
Write-Host "`n4. État du PRT et des tickets :"
dsregcmd /status | Select-String "OnPremTgt","CloudTgt"

Write-Host "`nSi OnPremTgt et CloudTgt sont à YES, le SSO fonctionne."
pause
