#Requires -Modules ActiveDirectory
# Ajoute au groupe d'accès Wi-Fi les postes actifs (hors serveurs) des OU portant les noms donnés, sous-OU comprises.
# Fait pour tourner chaque nuit en tâche planifiée. N'enlève jamais un poste du groupe.
# Journal : Logs\wifi-postes-AAAA-MM.log à côté du script ; code de sortie 1 en cas d'erreur.
param(
  [string]$Groupe = 'GRP-WIFI-POSTES',
  [string[]]$NomsOU = @('PC', 'TEST')
)
$ErrorActionPreference = 'Stop'
$logDir = Join-Path $PSScriptRoot 'Logs'
$log = Join-Path $logDir ('wifi-postes-{0:yyyy-MM}.log' -f (Get-Date))
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
function Write-Journal([string]$Message) {
  Add-Content -Path $log -Value ('{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message) -Encoding UTF8
}

try {
  $NomsOU = @($NomsOU -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })  # « powershell -File » passe PC,TEST en un seul texte
  $filtre = ($NomsOU | ForEach-Object { "Name -eq '{0}'" -f ($_ -replace "'", "''") }) -join ' -or '
  $trouvees = @(Get-ADOrganizationalUnit -Filter $filtre)
  $ous = @($trouvees | Select-Object -ExpandProperty DistinguishedName)
  if (-not $ous) { throw "aucune OU nommée $($NomsOU -join ', ') trouvée" }
  foreach ($nom in $NomsOU) { if ($nom -notin $trouvees.Name) { Write-Journal "ATTENTION : aucune OU nommée $nom (renommée ?)" } }

  $membres = @(Get-ADGroupMember -Identity $Groupe | Select-Object -ExpandProperty distinguishedName)
  $nouveaux = foreach ($ou in $ous) {
    Get-ADComputer -SearchBase $ou -Filter 'Enabled -eq $true -and OperatingSystem -notlike "*Server*"' |
      Where-Object { $_.DistinguishedName -notin $membres }
  }
  # une OU rangée sous une autre OU de la liste ferait voir le même poste deux fois
  $nouveaux = @($nouveaux | Sort-Object -Property DistinguishedName -Unique)

  if ($nouveaux) { Add-ADGroupMember -Identity $Groupe -Members $nouveaux }
  foreach ($c in $nouveaux) { Write-Journal "Ajouté : $($c.Name)" }
  Write-Journal "Total : $($nouveaux.Count) poste(s) ajouté(s), $($ous.Count) OU lue(s)"
}
catch {
  Write-Journal "ERREUR : $_"
  exit 1
}
