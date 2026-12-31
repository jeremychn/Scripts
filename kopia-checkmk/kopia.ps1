# Contrôle local Checkmk des sauvegardes Kopia, à poser dans C:\ProgramData\checkmk\agent\local\ (exécution synchrone, réglage par défaut).
# Lecture seule. Installation : README.md à côté. Un seul service, « Sauvegarde Kopia », état du pire dossier :
#   0 tout est récent et complet ; 1 fichiers non sauvegardés, ou dossier oublié dans la liste ; 2 trop vieux, vide ou jamais fait ; 3 rien n'a pu être vérifié.
# $Dossier contient kopia.exe, repository.config (connexion en lecture seule) et dossiers.txt. Réservé à SYSTEM et aux administrateurs.
param([string]$Dossier = 'C:\Program Files\checkmk-kopia', [int]$AgeMaxH = 26, [int]$DelaiS = 30)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false)

function Write-Controle([int]$Etat, [string]$Metrique, [string]$Texte) {
  # « \n » dans D:\nouveau serait pris par Checkmk pour un retour à la ligne.
  $ligne = '{0} "Sauvegarde Kopia" {1} {2}' -f $Etat, $Metrique, ($Texte -replace '\\', '/' -replace '\s+', ' ')
  [Console]::Out.WriteLine($ligne)
}

# Rend @{ Quand; Erreur; Json }. Ne recopie jamais la sortie d'erreur de Kopia : elle peut citer l'adresse ou les clés du stockage.
function Read-Kopia {
  $p = New-Object Diagnostics.Process
  $p.StartInfo.FileName = Join-Path $Dossier 'kopia.exe'
  $p.StartInfo.Arguments = '--config-file="{0}" {1} --disable-file-logging --disable-content-log --no-progress snapshot list --all --json --max-results=1' -f (Join-Path $Dossier 'repository.config'), $(if ($IsLinux) { '--no-use-keyring' } else { '--no-use-credential-manager' })
  $p.StartInfo.UseShellExecute = $false
  $p.StartInfo.EnvironmentVariables['KOPIA_CHECK_FOR_UPDATES'] = 'false'
  $p.StartInfo.RedirectStandardInput = $p.StartInfo.RedirectStandardOutput = $p.StartInfo.RedirectStandardError = $true
  $p.StartInfo.StandardOutputEncoding = New-Object Text.UTF8Encoding($false)
  [void]$p.Start()
  $p.StandardInput.Close()
  $sortie = $p.StandardOutput.ReadToEndAsync(); $erreurs = $p.StandardError.ReadToEndAsync()
  $r = @{ Quand = [DateTime]::UtcNow.ToString('s'); Erreur = ''; Json = '' }
  if (-not $p.WaitForExit($DelaiS * 1000)) {
    $p.Kill()
    $r.Erreur = "Kopia n'a pas répondu en $DelaiS s"
  } elseif ($p.ExitCode -ne 0) {
    $r.Erreur = switch -Regex ($erreurs.Result) {
      'invalid repository password' { 'mot de passe du dépôt refusé'; break }
      'not connected' { 'dépôt non connecté (repository.config absent)'; break }
      default { "Kopia n'a pas pu lire le dépôt (code $($p.ExitCode))" }
    }
  } else { $r.Json = $sortie.Result }
  $r
}

try {
  # dossiers.txt : « compte@machine:chemin », « compte@machine:chemin | 74 » pour un autre âge maximal en heures, « - compte@machine:chemin » pour ne pas suivre.
  $attendus = @{}; $ignores = @{}; $machines = @{}
  foreach ($ligne in [IO.File]::ReadAllLines((Join-Path $Dossier 'dossiers.txt'))) {
    $ligne = $ligne.Trim()
    if (-not $ligne -or $ligne[0] -eq '#') { continue }
    if ($ligne -notmatch '^(-\s*)?([^@]+@([^:]+):[^|]+?)\s*(\|\s*(\d+)\s*)?$') { throw "ligne illisible dans dossiers.txt : $ligne" }
    $machines[$Matches[3]] = $true
    if ($Matches[1]) { $ignores[$Matches[2]] = $true }
    elseif ($Matches[5]) { $attendus[$Matches[2]] = [int]$Matches[5] }
    else { $attendus[$Matches[2]] = $AgeMaxH }
  }
  if (-not $attendus.Count) { throw 'aucun dossier attendu dans dossiers.txt' }

  # L'agent passe chaque minute : le dépôt n'est relu qu'une fois par heure, ou après 10 minutes en cas d'échec.
  $fichier = Join-Path $Dossier 'etat.json'
  $lu = $null
  if (Test-Path $fichier) {
    try {
      $lu = ConvertFrom-Json ([IO.File]::ReadAllText($fichier))
      $minutes = ([DateTime]::UtcNow - [datetime]$lu.Quand).TotalMinutes
      if ($minutes -lt 0 -or $minutes -ge $(if ($lu.Erreur) { 10 } else { 60 })) { $lu = $null }
    } catch { $lu = $null }
  }
  if (-not $lu) {
    $lu = Read-Kopia
    [IO.File]::WriteAllText($fichier, (ConvertTo-Json $lu))
  }
  if ($lu.Erreur) { throw $lu.Erreur }
  if (-not $lu.Json.Trim().StartsWith('[')) { throw 'réponse de Kopia illisible' }

  $dernier = @{}
  # Kopia écrit des nanosecondes, que .NET ne lit pas partout.
  $instantanes = ConvertFrom-Json ($lu.Json -replace '(T\d\d:\d\d:\d\d)\.\d+Z', '$1Z')
  foreach ($i in $instantanes) { if ($i) { $dernier['{0}@{1}:{2}' -f $i.source.userName, $i.source.host, $i.source.path] = $i } }

  $etat = 0; $pireAge = 0; $textes = @()
  foreach ($nom in $attendus.Keys | Sort-Object) {
    $i = $dernier[$nom]
    if (-not $i) { $etat = 2; $textes += "$nom : aucune sauvegarde"; continue }
    $age = ([DateTime]::UtcNow - ([datetime]$i.endTime).ToUniversalTime()).TotalHours
    if ($age -lt -1) { throw "$nom : sauvegarde datée dans le futur, horloge à vérifier" }
    $pireAge = [Math]::Max($pireAge, [int][Math]::Floor($age))
    $bilan = $i.rootEntry.summ
    if ($null -eq $bilan.files) { throw "$nom : bilan de la sauvegarde illisible" }
    if ($age -gt $attendus[$nom]) { $etat = 2; $textes += '{0} : dernière sauvegarde il y a {1} h (maximum {2} h)' -f $nom, [Math]::Floor($age), $attendus[$nom] }
    # Sauvegarde longue : Kopia pose un point de reprise au plus toutes les 45 min. Moins de 2 h (45 min + 1 h de lecture gardée) : elle tourne encore.
    if ($i.incomplete -eq 'checkpoint' -and $age -lt 2) { $textes += "$nom : sauvegarde en cours" }
    elseif ($i.incomplete) { $etat = 2; $textes += "$nom : sauvegarde interrompue" }
    elseif ($bilan.files -eq 0) { $etat = 2; $textes += "$nom : sauvegarde vide, aucun fichier" }
    if ($bilan.numFailed) { $etat = [Math]::Max($etat, 1); $textes += "$nom : $($bilan.numFailed) fichier(s) ou dossier(s) non sauvegardé(s)" }
  }
  foreach ($nom in $dernier.Keys | Sort-Object) {
    if ($machines[$dernier[$nom].source.host] -and -not $attendus.ContainsKey($nom) -and -not $ignores.ContainsKey($nom)) {
      $etat = [Math]::Max($etat, 1); $textes += "$nom : absent de dossiers.txt, non suivi"
    }
  }
  if (-not $textes) { $textes = @("$($attendus.Count) dossier(s) sauvegardé(s), le plus ancien il y a $pireAge h") }
  $toleres = ($attendus.Keys | ForEach-Object { $dernier[$_].rootEntry.summ.numIgnoredErrors } | Measure-Object -Sum).Sum
  if ($toleres) { $textes += "$toleres erreur(s) ignorée(s) par le réglage de Kopia" }
  Write-Controle $etat "age_h=$pireAge" ($textes -join ' ; ')
} catch {
  Write-Controle 3 '-' "Vérification impossible : $($_.Exception.Message)"
}
