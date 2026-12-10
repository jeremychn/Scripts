#Requires -Modules ActiveDirectory
# Couverture des certificats Wi-Fi : pour chaque poste du groupe, cherche dans la base de l'AC le certificat délivré
# (non révoqué) le plus récent du modèle indiqué. Lecture seule ; écrit couverture-cert.csv à côté du script.
# Sans -Modele : liste les modèles publiés par les AC d'entreprise, puis s'arrête.
param(
  [string]$Modele,
  [string]$Groupe = 'GRP-WIFI-POSTES'
)
$ErrorActionPreference = 'Stop'
$pks = 'CN=Public Key Services,CN=Services,' + (Get-ADRootDSE).configurationNamingContext
$cas = @(Get-ADObject -SearchBase "CN=Enrollment Services,$pks" -Filter 'objectClass -eq "pKIEnrollmentService"' -Properties dNSHostName, certificateTemplates)
if (-not $cas) { throw "aucune autorité de certification d'entreprise trouvée dans AD" }
$modeles = Get-ADObject -SearchBase "CN=Certificate Templates,$pks" -Filter 'objectClass -eq "pKICertificateTemplate"' -Properties displayName, 'msPKI-Cert-Template-OID'

if (-not $Modele) {
  'Modèles publiés par les AC (relancer avec -Modele <Name>) :'
  $pub = $cas.certificateTemplates | Sort-Object -Unique
  $modeles | Where-Object Name -in $pub | Sort-Object Name | Format-Table Name, displayName -AutoSize
  return
}
$m = @($modeles | Where-Object { $_.Name -eq $Modele -or $_.displayName -eq $Modele })
if ($m.Count -ne 1) { throw "modèle « $Modele » introuvable" }
$m = $m[0]

$fin = @{}  # compte machine -> date de fin la plus lointaine
foreach ($ca in $cas) {
  $cfg = "$($ca.dNSHostName)\$($ca.Name)"
  # modèles v2+ : la colonne contient l'OID ; modèles v1 : le nom
  foreach ($val in @($m.'msPKI-Cert-Template-OID', $m.Name) | Where-Object { $_ }) {
    $out = & certutil.exe -config $cfg -view -restrict "Disposition=20,CertificateTemplate=$val" -out 'RequesterName,NotAfter' csv 2>&1
    if ($LASTEXITCODE -ne 0) { throw "certutil sur $cfg : $($out -join ' ')" }
    $lignes = @($out | Where-Object { "$_" -like '"*' } | Select-Object -Skip 1)
    foreach ($l in ($lignes | ConvertFrom-Csv -Header Demandeur, Fin)) {
      $sam = ($l.Demandeur -split '\\')[-1]
      $d = [datetime]::Parse($l.Fin)  # même machine que certutil : même format de date
      if (-not $fin.ContainsKey($sam) -or $d -gt $fin[$sam]) { $fin[$sam] = $d }
    }
    if ($lignes) { break }
  }
}
if (-not $fin.Count) { Write-Warning "aucun certificat « $($m.Name) » trouvé dans les AC : mauvais modèle, ou droit de lecture manquant sur l'AC ?" }

$maint = Get-Date
$res = foreach ($p in (Get-ADGroupMember -Identity $Groupe | Where-Object objectClass -eq 'computer')) {
  $d = $fin[$p.SamAccountName]
  $etat = if (-not $d) { 'aucun certificat' } elseif ($d -lt $maint) { 'expiré' } elseif ($d -lt $maint.AddDays(30)) { 'expire sous 30 j' } else { 'OK' }
  [pscustomobject]@{ Poste = $p.Name; Etat = $etat; Fin = $d }
}
$res | Group-Object -Property Etat | Sort-Object -Property Name | Format-Table @{ n = 'État'; e = { $_.Name } }, Count -AutoSize
$res | Where-Object Etat -ne 'OK' | Sort-Object -Property Etat, Poste | Format-Table -AutoSize
$csv = Join-Path $PSScriptRoot 'couverture-cert.csv'
$res | Sort-Object -Property Etat, Poste | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
"Détail complet : $csv"
