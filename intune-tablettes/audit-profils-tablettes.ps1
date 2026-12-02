# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
  Repère les téléphones Android inscrits dans Intune avec un profil d'inscription prévu pour les tablettes.
.DESCRIPTION
  Lit tous les appareils Android d'Intune (Microsoft Graph), garde ceux inscrits avec un profil tablette
  ou nommés comme des tablettes, et signale :
    - les téléphones suspects (numéro de téléphone renseigné, ou modèle de téléphone) ;
    - les noms d'appareil incohérents avec le profil d'inscription.
  Affiche un résumé et exporte tout en CSV (séparateur « ; ») à côté du script.
  Lecture seule : rien n'est modifié dans Intune.
.PARAMETER ProfilsTablette
  Motif des noms de profils d'inscription tablette (ex. 'Tablette-*').
.PARAMETER NomsTablette
  Motif des noms d'appareils tablette (ex. 'TAB-*').
.PARAMETER NomsParProfil
  Pour contrôler les noms : motif de profil => motif de nom attendu. Vide = pas de contrôle.
.PARAMETER ModelesTelephone
  Expression régulière des modèles considérés comme des téléphones (à adapter à votre parc).
.EXAMPLE
  .\audit-profils-tablettes.ps1 -ProfilsTablette 'Tablette-*' -NomsTablette 'TAB-*' `
      -NomsParProfil @{ '*Complet' = 'TAB-C-*'; '*Limite' = 'TAB-L-*' }
#>
param(
    [string]$ProfilsTablette = 'Tablette-*',
    [string]$NomsTablette = 'TAB-*',
    [hashtable]$NomsParProfil = @{},
    [string]$ModelesTelephone = '^SM-(A|S|G|M|F|E|N)'
)
$Scope = 'DeviceManagementManagedDevices.Read.All'
$DossierSortie = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }

# --- Connexion : réutilise la session Graph ouverte si elle a le bon droit ---
Import-Module Microsoft.Graph.Authentication -ErrorAction Stop
$ctx = Get-MgContext
if (-not $ctx -or $ctx.Scopes -notcontains $Scope) {
    Connect-MgGraph -Scopes $Scope -NoWelcome -ErrorAction Stop
    $ctx = Get-MgContext
}
Write-Host ("Connecté : {0}" -f $ctx.Account) -ForegroundColor Green

# --- Appareils Android, toutes pages ---
$uri = "https://graph.microsoft.com/beta/deviceManagement/managedDevices?`$filter=operatingSystem eq 'Android'"
$tous = New-Object System.Collections.Generic.List[object]
do {
    $rep = Invoke-MgGraphRequest -Method GET -Uri $uri -ErrorAction Stop
    foreach ($d in $rep.value) { $tous.Add($d) }
    $uri = $rep.'@odata.nextLink'
} while ($uri)
Write-Host ("Appareils Android dans Intune : {0}" -f $tous.Count)

# --- Ce que Graph renvoie vraiment (utile pour régler les motifs) ---
Write-Host "`n=== Profils d'inscription ===" -ForegroundColor Cyan
$tous | Group-Object { if ($_.enrollmentProfileName) { $_.enrollmentProfileName } else { '(vide)' } } |
    Sort-Object Count -Descending | Select-Object Count, Name | Format-Table -AutoSize

# --- Appareils tablette, par profil ou par nom ---
$appareils = foreach ($d in $tous) {
    if (-not (($d.enrollmentProfileName -like $ProfilsTablette) -or ($d.deviceName -like $NomsTablette))) { continue }
    $nomOk = $true
    foreach ($p in $NomsParProfil.Keys) {
        if ($d.enrollmentProfileName -like $p) { $nomOk = $d.deviceName -like $NomsParProfil[$p] }
    }
    [pscustomobject]@{
        Suspect_Telephone     = [bool]($d.phoneNumber -or ($d.model -match $ModelesTelephone))
        Nom_Incoherent        = -not $nomOk
        DeviceName            = $d.deviceName
        Manufacturer          = $d.manufacturer
        Model                 = $d.model
        EnrollmentProfileName = $d.enrollmentProfileName
        DeviceEnrollmentType  = $d.deviceEnrollmentType
        PhoneNumber           = $d.phoneNumber
        SerialNumber          = $d.serialNumber
        UserPrincipalName     = $d.userPrincipalName
        EnrolledDateTime      = $d.enrolledDateTime
        LastSyncDateTime      = $d.lastSyncDateTime
    }
}
if (-not $appareils) {
    Write-Warning "Aucun appareil (profil '$ProfilsTablette' ou nom '$NomsTablette'). Voir la liste des profils ci-dessus."
    return
}

# --- Résumé ---
Write-Host "=== Appareils par profil ===" -ForegroundColor Cyan
$appareils | Group-Object EnrollmentProfileName | Select-Object Count, Name | Format-Table -AutoSize

$suspects = @($appareils | Where-Object Suspect_Telephone)
Write-Host ("=== Téléphones suspects : {0} ===" -f $suspects.Count) -ForegroundColor Yellow
$suspects | Sort-Object EnrolledDateTime -Descending |
    Select-Object DeviceName, Model, EnrollmentProfileName, PhoneNumber, EnrolledDateTime | Format-Table -AutoSize

$incoherents = @($appareils | Where-Object Nom_Incoherent)
Write-Host ("=== Noms incohérents avec le profil : {0} ===" -f $incoherents.Count) -ForegroundColor Yellow
$incoherents | Select-Object DeviceName, EnrollmentProfileName, Model, EnrolledDateTime | Format-Table -AutoSize

# --- Export ---
$fichier = Join-Path $DossierSortie ("audit_profils_tablettes_{0:yyyyMMdd_HHmm}.csv" -f (Get-Date))
$appareils | Sort-Object @{e = 'Suspect_Telephone'; Descending = $true }, @{e = 'EnrolledDateTime'; Descending = $true } |
    Export-Csv $fichier -NoTypeInformation -Encoding UTF8 -Delimiter ';'
Write-Host "`nExport : $fichier" -ForegroundColor Green
