#Requires -Version 5.1
<#
.SYNOPSIS
Audit des stratégies de groupe, en lecture seule. Écrit un rapport Markdown et un CSV dans -Sortie, rien ailleurs.
.DESCRIPTION
Lit chaque GPO (Get-GPOReport) et le SYSVOL (Registry.pol, préférences, scripts), puis classe les constats.
Aucun mot de passe trouvé n'est affiché ni écrit : le rapport donne seulement l'endroit.
.EXAMPLE
.\Audit-GPO.ps1
.EXAMPLE
.\Audit-GPO.ps1 -Xml .\rapports -Sysvol .\copie-sysvol     # hors ligne : rapports XML déjà exportés
#>
param(
    [string]$Domaine = $env:USERDNSDOMAIN,
    [string]$Xml,
    [string]$Sysvol,
    [string]$Sortie = 'C:\Audit-GPO'
)
$ErrorActionPreference = 'Stop'

$constats = New-Object Collections.Generic.List[object]
$nonVerifie = New-Object Collections.Generic.List[string]
function Add-Constat($Niveau, $Titre, $Gpo, $Detail, $Action) {
    $constats.Add([pscustomobject]@{ Niveau = $Niveau; Constat = $Titre; GPO = $Gpo; Detail = $Detail; Action = $Action })
}
# local-name() : les préfixes q1, q2... changent d'un rapport à l'autre
function Get-Noeuds($Noeud, [string]$Chemin) {
    $xpath = ($Chemin -split '/' | ForEach-Object { if ($_ -in '.', '', '*') { $_ } else { "*[local-name()='$_']" } }) -join '/'
    , @($Noeud.SelectNodes($xpath))
}
function Get-Texte($Noeud, [string]$Chemin) {
    $n = Get-Noeuds $Noeud $Chemin
    if ($n.Count) { $n[0].InnerText.Trim() } else { '' }
}

# --- Comptes ---
$sidLarge = '^(WD|AU|BU|BG|AN|IU|NU|DU|DC|DG|S-1-1-0|S-1-5-(2|4|7|11)|S-1-5-32-54[56]|S-1-5-21-[\d-]+-51[345])$'
$sidAdmin = '^(DA|EA|SY|BA|CO|LA|ED|S-1-3-0|S-1-5-(9|18)|S-1-5-32-544|S-1-5-21-[\d-]+-(500|512|519))$'
$nomLarge = '^(.*\\)?(Everyone|Tout le monde|Authenticated Users|Utilisateurs authentifi.s|(Domain )?Users|Utilisateurs( du domaine)?|Domain Computers|Ordinateurs du domaine|Domain Guests|Guests|Invit.s( du domaine)?)$'
function Test-Large([string]$Sid, [string]$Nom) { if ($Sid) { $Sid -match $sidLarge } else { $Nom -match $nomLarge } }

# Droits d'une GPO lus dans le SDDL : le libellé GPOGroupedAccessEnum dépend de la langue
function Get-Droits([string]$Sddl) {
    $dacl = ($Sddl -csplit 'S:(?=[A-Z(])')[0]
    foreach ($m in [regex]::Matches($dacl, '\((OA|A);([^;]*);([^;]*);([^;]*);[^;]*;([^;)]+)')) {
        $droits = $m.Groups[3].Value; $objet = $m.Groups[4].Value
        if ($droits -like '0x*') {
            $masque = [Convert]::ToInt64($droits, 16)
            $ecrit = [bool]($masque -band 0x500D0063); $lit = [bool]($masque -band 0x90000010); $controle = [bool]($masque -band 0x10000100)
        } else {
            $lettres = @([regex]::Matches($droits, '..') | ForEach-Object Value)
            $ecrit = [bool]($lettres | Where-Object { $_ -in 'CC', 'DC', 'WP', 'DT', 'SD', 'WD', 'WO', 'GA', 'GW' })
            $lit = [bool]($lettres | Where-Object { $_ -in 'RP', 'GR', 'GA' }); $controle = [bool]($lettres | Where-Object { $_ -in 'CR', 'GA' })
        }
        [pscustomobject]@{ Sid = $m.Groups[5].Value; Ecrit = $ecrit; Lit = $lit
            Applique = $controle -and (-not $objet -or $objet -eq 'edacfd8f-ffb3-11d1-b41d-00a0c968f939') }
    }
}

# Format PReg : [clé;valeur;type;taille;données], en UTF-16. Clé en ligne : KeyPath\Nom -> valeur
function Read-RegistryPol([string]$Chemin) {
    $o = [IO.File]::ReadAllBytes($Chemin)
    if ($o.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($o, 0, 4) -ne 'PReg') { throw 'entête PReg absent' }
    $script:i = 8
    $texte = { $d = $script:i; while ([BitConverter]::ToUInt16($o, $script:i)) { $script:i += 2 }
        [Text.Encoding]::Unicode.GetString($o, $d, $script:i - $d); $script:i += 4 }  # zéro final puis « ; »
    while ($script:i -lt $o.Length) {
        $script:i += 2
        $cle = & $texte; $nom = & $texte
        $type = [BitConverter]::ToInt32($o, $script:i); $taille = [BitConverter]::ToInt32($o, $script:i + 6); $script:i += 12
        $valeur = if ($type -eq 4 -and $taille -eq 4) { [long][BitConverter]::ToUInt32($o, $script:i) }
                  elseif ($type -in 1, 2) { [Text.Encoding]::Unicode.GetString($o, $script:i, $taille).TrimEnd([char]0) }
                  else { [BitConverter]::ToString($o, $script:i, $taille) }
        $script:i += $taille + 2
        if ($nom -and $nom -notlike '`*`*del*') { [pscustomobject]@{ Cle = "$cle\$nom"; Valeur = $valeur } }
    }
}

# --- Réglages faibles : clé de registre sans la ruche, condition, niveau, constat, correction ---
$faibles = @(
    @('system\currentcontrolset\control\lsa\lmcompatibilitylevel', { $v -lt 3 }, 'ÉLEVÉ', 'Ancienne authentification LM / NTLMv1 envoyée', 'Passer à 5 (NTLMv2 seul), après avoir vérifié les vieux appareils.'),
    @('system\currentcontrolset\control\lsa\nolmhash', { $v -eq 0 }, 'ÉLEVÉ', 'Empreintes LM conservées', 'Mettre à 1.'),
    @('system\currentcontrolset\control\lsa\everyoneincludesanonymous', { $v -eq 1 }, 'ÉLEVÉ', 'Les anonymes ont les droits de « Tout le monde »', 'Mettre à 0.'),
    @('system\currentcontrolset\control\securityproviders\wdigest\uselogoncredential', { $v -eq 1 }, 'ÉLEVÉ', 'Mots de passe gardés en clair en mémoire (WDigest)', 'Mettre à 0.'),
    @('system\currentcontrolset\services\lanmanserver\parameters\smb1', { $v -eq 1 }, 'ÉLEVÉ', 'SMBv1 activé', 'Retirer après inventaire des appareils qui en dépendent.'),
    @('system\currentcontrolset\services\lanmanworkstation\parameters\enableplaintextpassword', { $v -eq 1 }, 'ÉLEVÉ', 'Mot de passe SMB envoyé en clair', 'Mettre à 0.'),
    @('software\microsoft\windows\currentversion\policies\system\enablelua', { $v -eq 0 }, 'ÉLEVÉ', 'Contrôle de compte (UAC) coupé', 'Mettre à 1.'),
    @('software\policies\microsoft\windows\installer\alwaysinstallelevated', { $v -eq 1 }, 'ÉLEVÉ', 'Tout utilisateur installe un MSI en administrateur', 'Désactiver côté ordinateur et côté utilisateur.'),
    @('software\policies\microsoft\windows nt\printers\pointandprint\restrictdriverinstallationtoadministrators', { $v -eq 0 }, 'ÉLEVÉ', 'Pilotes d''imprimante installables sans être administrateur (PrintNightmare)', 'Mettre à 1.'),
    @('software\policies\microsoft\windows nt\printers\pointandprint\nowarningnoelevationoninstall', { $v -eq 1 }, 'MOYEN', 'Pilotes d''imprimante installés sans avertissement', 'Mettre à 0.'),
    @('software\policies\microsoft\windows\lanmanworkstation\allowinsecureguestauth', { $v -eq 1 }, 'MOYEN', 'Accès SMB invité autorisé', 'Mettre à 0.'),
    @('system\currentcontrolset\services\ntds\parameters\ldapserverintegrity', { $v -lt 2 }, 'MOYEN', 'Signature LDAP non exigée par les contrôleurs de domaine', 'Repérer les clients en LDAP simple (événement 2889), puis mettre à 2.'),
    @('system\currentcontrolset\services\lanmanserver\parameters\requiresecuritysignature', { $v -eq 0 }, 'MOYEN', 'Signature SMB non exigée', 'Mettre à 1.'),
    @('software\microsoft\windows\currentversion\policies\system\localaccounttokenfilterpolicy', { $v -eq 1 }, 'MOYEN', 'Comptes locaux administrateurs utilisables à distance', 'Retirer, sauf besoin précis.'),
    @('software\microsoft\windows\currentversion\policies\system\consentpromptbehavioradmin', { $v -eq 0 }, 'MOYEN', 'Élévation administrateur sans confirmation', 'Mettre à 2 ou 5.'),
    @('software\policies\microsoft\windows nt\terminal services\userauthentication', { $v -eq 0 }, 'MOYEN', 'Bureau à distance sans authentification préalable (NLA)', 'Mettre à 1.'),
    @('software\policies\microsoft\windows\winrm\client\allowbasic', { $v -eq 1 }, 'MOYEN', 'WinRM : authentification basique', 'Mettre à 0.'),
    @('software\policies\microsoft\windows\winrm\service\allowbasic', { $v -eq 1 }, 'MOYEN', 'WinRM : authentification basique', 'Mettre à 0.'),
    @('software\policies\microsoft\windows\winrm\client\allowunencryptedtraffic', { $v -eq 1 }, 'MOYEN', 'WinRM : trafic non chiffré', 'Mettre à 0.'),
    @('software\policies\microsoft\windows\winrm\service\allowunencryptedtraffic', { $v -eq 1 }, 'MOYEN', 'WinRM : trafic non chiffré', 'Mettre à 0.'),
    @('software\policies\microsoft\windowsfirewall\domainprofile\enablefirewall', { $v -eq 0 }, 'MOYEN', 'Pare-feu Windows coupé', 'Le remettre ; normal seulement si un autre pare-feu est installé.'),
    @('software\policies\microsoft\windowsfirewall\standardprofile\enablefirewall', { $v -eq 0 }, 'MOYEN', 'Pare-feu Windows coupé', 'Le remettre ; normal seulement si un autre pare-feu est installé.'),
    @('software\policies\microsoft\windowsfirewall\publicprofile\enablefirewall', { $v -eq 0 }, 'MOYEN', 'Pare-feu Windows coupé', 'Le remettre ; normal seulement si un autre pare-feu est installé.'),
    @('software\policies\microsoft\windows defender\disableantispyware', { $v -eq 1 }, 'MOYEN', 'Defender coupé', 'Normal seulement si un autre antivirus est installé partout.'),
    @('software\policies\microsoft\windows defender\real-time protection\disablerealtimemonitoring', { $v -eq 1 }, 'MOYEN', 'Defender coupé', 'Normal seulement si un autre antivirus est installé partout.'),
    @('software\policies\microsoft\windows\windowsupdate\wuserver', { $v -like 'http://*' }, 'MOYEN', 'WSUS en HTTP', 'Passer en HTTPS.'),
    @('software\microsoft\cryptography\wintrust\config\enablecertpaddingcheck', { $v -eq 1 }, 'FAIBLE', 'EnableCertPaddingCheck activé', 'Bon durcissement, mais il invalide la signature des programmes modifiés après signature : tester vos outils maison.')
)
# Protections attendues quelque part : clés possibles, valeur bonne, nom
$attendus = @(
    @(@('software\policies\microsoft\windows nt\dnsclient\enablemulticast'), { $v -eq 0 }, 'LLMNR désactivé'),
    @(@('system\currentcontrolset\control\lsa\lmcompatibilitylevel'), { $v -eq 5 }, 'NTLMv2 seul (LmCompatibilityLevel = 5)'),
    @(@('system\currentcontrolset\services\lanmanserver\parameters\requiresecuritysignature'), { $v -eq 1 }, 'signature SMB exigée'),
    @(@('software\policies\microsoft\windowsfirewall\domainprofile\enablefirewall'), { $v -eq 1 }, 'pare-feu activé sur le réseau du domaine'),
    @(@('software\microsoft\windows\currentversion\policies\laps\backupdirectory', 'software\policies\microsoft services\admpwd\admpwdenabled'), { $v -ge 1 }, 'LAPS (mot de passe administrateur local propre à chaque poste)')
)
$droitsForts = 'SeDebugPrivilege', 'SeTcbPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege',
    'SeImpersonatePrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeCreateTokenPrivilege', 'SeEnableDelegationPrivilege', 'SeSyncAgentPrivilege'
$motSecret = 'pass(word|wd|e)?\b|pwd|mdp|mot.?de.?passe|secret|token|api.?key'

# --- 1. Lecture ---
$rapports = New-Object Collections.Generic.List[object]
if ($Xml) {
    $fichiers = @(Get-ChildItem -LiteralPath $Xml -Recurse -File -Filter *.xml)
    foreach ($f in $fichiers) {
        try { $doc = New-Object Xml.XmlDocument; $doc.XmlResolver = $null; $doc.Load($f.FullName); $rapports.Add($doc) }
        catch { $nonVerifie.Add("Fichier $($f.Name) illisible : $($_.Exception.Message)") }
    }
} else {
    if (-not $Domaine) { throw 'Domaine inconnu : ouvrir la session avec un compte du domaine, ou ajouter -Domaine exemple.local' }
    Import-Module GroupPolicy
    if (-not $Sysvol) { $Sysvol = "\\$Domaine\SYSVOL\$Domaine" }
    $toutes = @(Get-GPO -All -Domain $Domaine); $n = 0
    foreach ($g in $toutes) {
        Write-Progress -Activity 'Lecture des GPO' -Status $g.DisplayName -PercentComplete (100 * $n++ / $toutes.Count)
        try { $doc = New-Object Xml.XmlDocument; $doc.LoadXml((Get-GPOReport -Guid $g.Id -ReportType Xml -Domain $Domaine)); $rapports.Add($doc) }
        catch { $nonVerifie.Add("GPO « $($g.DisplayName) » illisible : $($_.Exception.Message)") }
    }
    Write-Progress -Activity 'Lecture des GPO' -Completed
}
$politiques = if ($Sysvol) { Join-Path $Sysvol 'Policies' }
if (-not $politiques -or -not (Test-Path -LiteralPath $politiques)) {
    $politiques = $null
    $nonVerifie.Add('SYSVOL non lu : réglages des modèles d''administration, mots de passe des scripts et dossiers orphelins non vérifiés')
}

# --- 2. Une GPO à la fois ---
$gpos = New-Object Collections.Generic.List[object]
$reglages = New-Object Collections.Generic.List[object]   # sert aux conflits et aux réglages faibles
foreach ($doc in $rapports) { foreach ($x in $doc.SelectNodes("//*[local-name()='GPO']")) {
    $nom = Get-Texte $x 'Name'; $guid = (Get-Texte $x 'Identifier/Identifier').ToUpper()
    $liens = @((Get-Noeuds $x 'LinksTo') | ForEach-Object {
        [pscustomobject]@{ Chemin = Get-Texte $_ 'SOMPath'; Actif = (Get-Texte $_ 'Enabled') -eq 'true'; Impose = (Get-Texte $_ 'NoOverride') -eq 'true' } })
    $actifs = @($liens | Where-Object Actif)
    $sddl = Get-Texte $x 'SecurityDescriptor/SDDL'
    $droits = @(Get-Droits $sddl)
    $noms = @{}
    foreach ($t in (Get-Noeuds $x 'SecurityDescriptor/Permissions/TrusteePermissions/Trustee')) { $noms[(Get-Texte $t 'SID')] = Get-Texte $t 'Name' }
    $filtre = [bool](Get-Texte $x 'FilterName') -or -not ($droits | Where-Object { $_.Applique -and $_.Sid -match $sidLarge })
    $gpo = [pscustomobject]@{ Nom = $nom; Guid = $guid; Liens = $actifs; Filtre = $filtre }
    $gpos.Add($gpo)

    $cotes = @{}
    foreach ($cote in 'Computer', 'User') {
        $c = @(Get-Noeuds $x $cote)[0]
        $ext = @(Get-Noeuds $c 'ExtensionData/Extension' | ForEach-Object { $_ } | Where-Object { $_.HasChildNodes })
        $cotes[$cote] = [pscustomobject]@{ Ext = $ext; Actif = (Get-Texte $c 'Enabled') -eq 'true' }
        if ((Get-Texte $c 'VersionDirectory') -ne (Get-Texte $c 'VersionSysvol')) {
            Add-Constat 'MOYEN' 'Versions différentes entre l''annuaire et SYSVOL' $nom "côté $cote" 'Relancer l''audit ; si l''écart reste, contrôler la réplication SYSVOL (dcdiag /test:dfsrevent).'
        }
    }
    $vide = -not ($cotes.Computer.Ext.Count + $cotes.User.Ext.Count)
    $coupee = -not ($cotes.Computer.Actif -or $cotes.User.Actif)

    # Ménage
    if ($vide) { Add-Constat 'FAIBLE' 'GPO vides' $nom $(if ($actifs) { 'encore liée' } else { 'non liée' }) 'Supprimer après sauvegarde (Backup-GPO).' }
    elseif (-not $liens) { Add-Constat 'FAIBLE' 'GPO non liées' $nom 'liée nulle part' 'Supprimer après sauvegarde (Backup-GPO), ou noter pourquoi elle est gardée.' }
    elseif (-not $actifs) { Add-Constat 'FAIBLE' 'GPO dont tous les liens sont désactivés' $nom "$($liens.Count) lien(s)" 'Supprimer après sauvegarde, ou réactiver.' }
    if ($coupee) { Add-Constat 'FAIBLE' 'GPO entièrement désactivées' $nom 'ordinateur et utilisateur coupés' 'Supprimer après sauvegarde, ou réactiver.' }
    else { foreach ($cote in 'Computer', 'User') { if ($cotes[$cote].Ext.Count -and -not $cotes[$cote].Actif) {
        Add-Constat 'MOYEN' 'Réglages présents dans un côté désactivé' $nom "côté $cote : ces réglages ne s'appliquent pas" 'Réactiver le côté, ou retirer les réglages.' } } }

    # Droits
    if (-not $sddl) { $nonVerifie.Add("GPO « $nom » : droits absents du rapport") }
    else {
        foreach ($sid in ($droits | Where-Object { $_.Ecrit -and $_.Sid -notmatch $sidAdmin } | ForEach-Object Sid | Sort-Object -Unique)) {
            $qui = if ($noms[$sid]) { $noms[$sid] } else { $sid }
            if (Test-Large $sid '') { Add-Constat 'ÉLEVÉ' 'GPO modifiable par un groupe très large' $nom $qui 'Retirer ce droit : qui modifie la GPO prend la main sur les postes visés.' }
            else { Add-Constat 'MOYEN' 'GPO modifiable par un compte hors administrateurs du domaine' $nom $qui 'Vérifier que la délégation est voulue ; un SID sans nom est un compte supprimé, à retirer.' }
        }
        if ($sddl -cmatch '^O:(.+?)G:' -and $Matches[1] -notmatch $sidAdmin) {
            $p = Get-Texte $x 'SecurityDescriptor/Owner/Name'
            Add-Constat 'MOYEN' 'GPO dont le propriétaire n''est pas administrateur du domaine' $nom $(if ($p) { $p } else { $Matches[1] }) 'Donner la propriété à Admins du domaine : un propriétaire peut toujours changer les droits.'
        }
        if ($actifs -and -not $vide) {
            if (-not ($droits | Where-Object Applique)) { Add-Constat 'MOYEN' 'GPO liée qui ne s''applique à personne' $nom 'aucun droit « Appliquer la stratégie de groupe »' 'Ajouter le groupe visé au filtrage de sécurité.' }
            elseif ($cotes.User.Ext.Count -and $cotes.User.Actif -and -not ($droits | Where-Object { $_.Lit -and $_.Sid -match '^(AU|WD|DC|S-1-1-0|S-1-5-11|S-1-5-21-[\d-]+-515)$' })) {
                Add-Constat 'MOYEN' 'Réglages utilisateur peut-être ignorés (lecture par l''ordinateur absente, MS16-072)' $nom 'ni Utilisateurs authentifiés ni Ordinateurs du domaine en lecture' 'Ajouter « Ordinateurs du domaine » en lecture seule.'
            }
        }
    }

    # Mots de passe : l'endroit, jamais la valeur
    $aSecret = 'Changer ce mot de passe d''abord, puis retirer le réglage : tout compte du domaine peut le lire dans SYSVOL.'
    foreach ($p in $x.SelectNodes("//*[@cpassword != '']")) {
        $parent = $p; while ($parent -and $parent.LocalName -ne 'GPO') { $parent = $parent.ParentNode }
        if ($parent -ne $x) { continue }
        $compte = (@($p.GetAttribute('userName'), $p.GetAttribute('runAs'), $p.GetAttribute('accountName')) -ne '')[0]
        Add-Constat 'ÉLEVÉ' 'Mot de passe dans une préférence' $nom "$($p.ParentNode.LocalName) « $($p.ParentNode.GetAttribute('name')) », compte $(if ($compte) { $compte } else { 'non précisé' })" $aSecret
    }

    foreach ($cote in 'Computer', 'User') {
        $enService = $actifs.Count -and $cotes[$cote].Actif
        $ajoute = { param($Id, $Libelle, $Valeur, $Visible) $reglages.Add([pscustomobject]@{ Gpo = $gpo; Actif = [bool]$enService; Id = "$cote|$Id".ToLower(); Libelle = $Libelle; Valeur = $Valeur; Visible = $Visible }) }
        $cles = @()   # Cle, Valeur : tout ce qui finit dans le registre
        $aRegistre = $false
        foreach ($e in $cotes[$cote].Ext) {
            foreach ($r in (Get-Noeuds $e 'RegistrySettings//Registry/Properties')) {
                $v = $r.GetAttribute('value'); if ($r.GetAttribute('type') -like '*DWORD' -and $v -match '^[0-9a-f]{1,8}$') { $v = [Convert]::ToInt64($v, 16) }
                if ($r.GetAttribute('action') -eq 'D') { continue }
                $cle = $r.GetAttribute('key').Trim('\') + '\' + $r.GetAttribute('name')
                $cles += [pscustomobject]@{ Cle = $cle; Valeur = $v }
                if (-not (@(Get-Noeuds $r.ParentNode 'Filters/*').Count)) { & $ajoute "pref|$($r.GetAttribute('hive'))\$cle" "registre $cle" "$v" $null }
            }
            foreach ($o in (Get-Noeuds $e 'SecurityOptions')) {
                $id = Get-Texte $o 'KeyName'; $libelle = Get-Texte $o 'Display/Name'; $v = (Get-Texte $o 'SettingNumber')
                if (-not $v) { $v = (Get-Texte $o 'SettingString').Trim('"') }
                if (-not $v) { $v = (Get-Noeuds $o 'SettingStrings/Value' | ForEach-Object { $_ } | ForEach-Object InnerText) -join '|' }
                if ($id) { $cles += [pscustomobject]@{ Cle = ($id -replace '^MACHINE\\', ''); Valeur = $v } } else { $id = Get-Texte $o 'SystemAccessPolicyName' }
                & $ajoute "secu|$id" $(if ($libelle) { $libelle } else { $id }) $v $(if ($v -match '^\d+$') { $v })
                if ($id -eq 'EnableGuestAccount' -and $v -eq '1') { Add-Constat $(if ($enService) { 'ÉLEVÉ' } else { 'FAIBLE' }) 'Compte Invité activé' $nom $(if (-not $enService) { 'GPO sans effet aujourd''hui' }) 'Désactiver.' }
            }
            foreach ($a in (Get-Noeuds $e 'Account')) {
                $id = Get-Texte $a 'Name'; $v = (Get-Texte $a 'SettingNumber') + (Get-Texte $a 'SettingBoolean')
                & $ajoute "compte|$id" $id $v $v
                $ou = if (-not $enService) { 'GPO sans effet aujourd''hui' } elseif ($actifs | Where-Object { $_.Chemin -notlike '*/*' }) { 'liée à la racine : comptes du domaine' } else { 'liée à une OU : comptes locaux des postes seulement' }
                $mal = switch ($id) {
                    'MinimumPasswordLength' { if ([int]$v -lt 12) { "Mot de passe court accepté"; $ou = "$v caractères, $ou" } }
                    'ClearTextPassword' { if ($v -eq 'true') { 'Mots de passe stockés avec un chiffrement réversible' } }
                    'PasswordComplexity' { if ($v -eq 'false') { 'Complexité des mots de passe désactivée' } }
                    'LockoutBadCount' { if ($v -eq '0') { 'Aucun verrouillage après des mots de passe faux' } }
                }
                if ($mal) { Add-Constat $(if (-not $enService) { 'FAIBLE' } elseif ($id -eq 'ClearTextPassword' -or ($id -eq 'MinimumPasswordLength' -and [int]$v -lt 8)) { 'ÉLEVÉ' } else { 'MOYEN' }) $mal $nom $ou 'Corriger dans la stratégie de mot de passe (les stratégies affinées, PSO, ne sont pas lues ici).' }
            }
            foreach ($u in (Get-Noeuds $e 'UserRightsAssignment')) {
                $id = Get-Texte $u 'Name'; $membres = @(Get-Noeuds $u 'Member' | ForEach-Object { $_ } | ForEach-Object { [pscustomobject]@{ Sid = Get-Texte $_ 'SID'; Nom = Get-Texte $_ 'Name' } })
                & $ajoute "droit|$id" $id (($membres | ForEach-Object { if ($_.Sid) { $_.Sid } else { $_.Nom } } | Sort-Object) -join '|') $null
                foreach ($m in ($membres | Where-Object { Test-Large $_.Sid $_.Nom })) {
                    $niveau = if ($id -in $droitsForts) { 'ÉLEVÉ' } elseif ($id -in 'SeRemoteInteractiveLogonRight', 'SeMachineAccountPrivilege') { 'MOYEN' }
                    if ($niveau) { Add-Constat $(if ($enService) { $niveau } else { 'FAIBLE' }) 'Droit Windows sensible donné à un groupe très large' $nom "$id : $(if ($m.Nom) { $m.Nom } else { $m.Sid })$(if (-not $enService) { ' (GPO sans effet aujourd''hui)' })" 'Le réserver aux comptes qui en ont besoin.' }
                }
            }
            # Administrateurs locaux : préférences « Groupes locaux » et « Groupes restreints »
            $admins = @(Get-Noeuds $e 'LocalUsersAndGroups//Group/Properties' | ForEach-Object { $_ } | Where-Object { $_.GetAttribute('groupSid') -eq 'S-1-5-32-544' -or $_.GetAttribute('groupName') -match '^Administrat(or|eur)s' } |
                ForEach-Object { Get-Noeuds $_ 'Members/Member' | ForEach-Object { $_ } } | Where-Object { $_.GetAttribute('action') -ne 'REMOVE' } | ForEach-Object { [pscustomobject]@{ Sid = $_.GetAttribute('sid'); Nom = $_.GetAttribute('name') } })
            $admins += @(Get-Noeuds $e 'RestrictedGroups' | ForEach-Object { $_ } | Where-Object { (Get-Texte $_ 'GroupName/SID') -eq 'S-1-5-32-544' -or (Get-Texte $_ 'GroupName/Name') -match '(^|\\)Administrat(or|eur)s$' } |
                ForEach-Object { Get-Noeuds $_ 'Member' | ForEach-Object { $_ } } | ForEach-Object { [pscustomobject]@{ Sid = Get-Texte $_ 'SID'; Nom = Get-Texte $_ 'Name' } })
            $admins += @(Get-Noeuds $e 'RestrictedGroups' | ForEach-Object { $_ } | Where-Object { (Get-Noeuds $_ 'Memberof' | ForEach-Object { $_ } | Where-Object { (Get-Texte $_ 'SID') -eq 'S-1-5-32-544' -or (Get-Texte $_ 'Name') -match '(^|\\)Administrat(or|eur)s$' }) } |
                ForEach-Object { [pscustomobject]@{ Sid = Get-Texte $_ 'GroupName/SID'; Nom = Get-Texte $_ 'GroupName/Name' } })
            foreach ($m in $admins) {
                $qui = if ($m.Nom) { $m.Nom } else { $m.Sid }
                if (Test-Large $m.Sid $m.Nom) { Add-Constat $(if ($enService) { 'ÉLEVÉ' } else { 'FAIBLE' }) 'Groupe très large administrateur local' $nom $qui 'Retirer.' }
                elseif ($m.Sid -notmatch $sidAdmin) { Add-Constat 'FAIBLE' 'Administrateurs locaux posés par GPO (inventaire)' $nom "$qui$(if (-not $enService) { ' (GPO sans effet aujourd''hui)' })" 'Vérifier que chaque compte est voulu.' }
            }
            foreach ($s in (Get-Noeuds $e 'Script')) {
                if ((Get-Texte $s 'Parameters') -match "(?i)$motSecret") { Add-Constat 'ÉLEVÉ' 'Secret probable dans les paramètres d''un script' $nom ((Get-Texte $s 'Command') -split '[\\/]')[-1] $aSecret }
            }
            foreach ($p in (Get-Noeuds $e 'Policy')) {
                $etat = Get-Texte $p 'State'
                $options = ($p.ChildNodes | Where-Object { $_.LocalName -notin 'Name', 'State', 'Explain', 'Supported', 'Category', 'Comment' } | ForEach-Object { $_.SelectNodes('.//text()') } | ForEach-Object { $_.Value.Trim() }) -join '|'
                & $ajoute "modele|$(Get-Texte $p 'Category')/$(Get-Texte $p 'Name')" (Get-Texte $p 'Name') "$etat|$options" $etat
            }
            if ((Get-Noeuds $e 'Policy').Count -or (Get-Noeuds $e 'RegistrySetting').Count) { $aRegistre = $true }
        }
        if ($politiques -and $aRegistre) {
            $pol = [IO.Path]::Combine($politiques, $guid, $(if ($cote -eq 'Computer') { 'Machine' } else { 'User' }), 'Registry.pol')
            try { $cles += @(Read-RegistryPol $pol) } catch { $nonVerifie.Add("GPO « $nom », côté $cote : Registry.pol illisible ($($_.Exception.Message))") }
        }
        foreach ($c in $cles) {
            $v = $c.Valeur; $cle = $c.Cle.ToLower() -replace '\\+', '\'
            if ($v -is [string] -and $v -and ($cle -split '\\')[-1] -match $motSecret -and $v -notmatch '^\d$') { Add-Constat 'ÉLEVÉ' 'Secret probable dans une valeur de registre' $nom $c.Cle $aSecret }
            if ($v -is [string] -and $v -match '^\d+$') { $v = [long]$v }
            if ("$v" -eq '') { continue }
            foreach ($f in $faibles) { if ($f[0] -eq $cle -and (& $f[1])) {
                Add-Constat $(if ($enService) { $f[2] } else { 'FAIBLE' }) $f[3] $nom "valeur $v$(if (-not $enService) { ', GPO sans effet aujourd''hui' })" $f[4] } }
            if ($enService) { foreach ($a in $attendus) { if ($a[0] -contains $cle -and (& $a[1])) { $a[0] = @('trouvé') } } }
        }
    }
} }
if (-not $gpos.Count) { throw "Aucune GPO lue. $($nonVerifie -join ' ; ')" }

if ($politiques) {
    foreach ($a in $attendus) { if ($a[0][0] -ne 'trouvé') { Add-Constat 'FAIBLE' 'Protections qu''aucune GPO active ne pose' '(aucune)' $a[2] 'Vérifier si Intune ou un autre outil s''en charge ; sinon, essayer sur une OU de test.' } }
}

# --- 3. Conflits : même réglage, valeurs différentes, portées qui se recouvrent ---
$conflits = @{}
$parId = @{}   # table et non Group-Object, très lent sous PowerShell 5.1 avec des milliers de réglages
foreach ($g in $reglages) { if ($g.Actif) { if (-not $parId[$g.Id]) { $parId[$g.Id] = New-Object Collections.Generic.List[object] }; $parId[$g.Id].Add($g) } }
foreach ($r in $parId.Values) {
    for ($a = 0; $a -lt $r.Count; $a++) { for ($b = $a + 1; $b -lt $r.Count; $b++) {
        if ($r[$a].Valeur -ceq $r[$b].Valeur -or $r[$a].Gpo -eq $r[$b].Gpo) { continue }
        $genre = $null
        foreach ($l in $r[$a].Gpo.Liens) { foreach ($m in $r[$b].Gpo.Liens) {
            if ($l.Chemin -eq $m.Chemin) { $genre = 'meme' }
            elseif (-not $genre -and ($l.Chemin.StartsWith("$($m.Chemin)/") -or $m.Chemin.StartsWith("$($l.Chemin)/"))) { $genre = 'parent' }
        } }
        if (-not $genre) { continue }
        $paire = @($r[$a], $r[$b] | Sort-Object { $_.Gpo.Nom }); $cle = "$genre|$($paire[0].Gpo.Guid)|$($paire[1].Gpo.Guid)"
        if (-not $conflits[$cle]) { $conflits[$cle] = [pscustomobject]@{ Genre = $genre; Paire = $paire; Reglages = New-Object Collections.Generic.List[string] } }
        # un texte peut être un secret (communauté SNMP...) : seuls les nombres et les états sortent
        $valeurs = if ($paire[0].Visible -and $paire[1].Visible -and $paire[0].Visible -ne $paire[1].Visible) { "$($paire[0].Visible) / $($paire[1].Visible)" } else { 'contenu différent' }
        $conflits[$cle].Reglages.Add("$($r[$a].Libelle) ($valeurs)")
    } }
}
foreach ($c in ($conflits.Values | Sort-Object { -$_.Reglages.Count })) {
    $noms = "$($c.Paire[0].Gpo.Nom) ↔ $($c.Paire[1].Gpo.Nom)"
    $detail = ($c.Reglages | Sort-Object) -join ' ; '
    if ($c.Paire[0].Gpo.Filtre -or $c.Paire[1].Gpo.Filtre) { $detail += ' [une des deux est filtrée : le conflit n''existe que si les mêmes postes ou comptes reçoivent les deux]' }
    if ($c.Genre -eq 'meme') { Add-Constat 'MOYEN' 'Réglages en conflit sur le même emplacement' $noms $detail 'Garder le réglage dans une seule GPO. Aujourd''hui l''ordre des liens décide (Get-GPInheritance).' }
    else { Add-Constat 'FAIBLE' 'Réglage redéfini plus bas dans l''arborescence' $noms $detail 'Souvent voulu : le lien le plus proche gagne, sauf si celui du dessus est « Appliqué ». Vérifier seulement les surprises.' }
}

# --- 4. SYSVOL ---
if ($politiques) {
    $guids = @($gpos | ForEach-Object Guid)
    $dossiers = @(Get-ChildItem -LiteralPath $politiques -Directory | Where-Object { $_.Name -match '^\{[0-9A-F-]{36}\}$' } | ForEach-Object { $_.Name.ToUpper() })
    foreach ($d in $dossiers) { if ($d -notin $guids) { Add-Constat 'FAIBLE' 'Dossier SYSVOL sans GPO lue' $d 'orphelin, ou GPO illisible avec ce compte' 'Relancer avec un administrateur du domaine ; s''il reste, chercher ce GUID dans l''annuaire avant tout ménage.' } }
    foreach ($g in $gpos) { if ($g.Guid -notin $dossiers) { Add-Constat 'MOYEN' 'GPO sans dossier SYSVOL' $g.Nom $g.Guid 'Contrôler la réplication SYSVOL, puis restaurer depuis une sauvegarde.' } }

    $dejaVus = @($constats | Where-Object Constat -eq 'Mot de passe dans une préférence' | ForEach-Object GPO)
    $secretScript = "(?i)([-/]\w*($motSecret)\w*[\s:=]+|\b\w*($motSecret)\w*[""']?\s*[=:]\s*)[""']?(?!Read-Host|Get-|New-|ConvertTo-|[\s""'`$%(\[<]|null|true|false)\S{3,}|\bnet1?\s+user\s+\S+\s+[^\s/%`$*]\S*|/user:\S+\s+[^\s/%`$*]\S*|ConvertTo-SecureString\s+(-String\s+)?[""'][^`$]"
    $refus = @()
    foreach ($f in (Get-ChildItem -LiteralPath $Sysvol -Recurse -File -ErrorAction SilentlyContinue -ErrorVariable refus | Where-Object { $_.Extension -in '.xml', '.bat', '.cmd', '.ps1', '.vbs', '.kix', '.js' })) {
        $court = $f.FullName.Substring($Sysvol.Length).TrimStart('\', '/')
        $id = [regex]::Match($court, '\{[0-9A-Fa-f-]{36}\}').Value
        $gpoNom = if ($id) { ($gpos | Where-Object Guid -eq $id.ToUpper() | ForEach-Object Nom) -join '' }
        if (-not $gpoNom) { $gpoNom = if ($id) { $id } else { '(NETLOGON)' } }
        try {
            if ($f.Extension -eq '.xml') {
                if ($gpoNom -notin $dejaVus -and (Select-String -LiteralPath $f.FullName -Pattern 'cpassword="[^"]' -Quiet)) { Add-Constat 'ÉLEVÉ' 'Mot de passe dans une préférence' $gpoNom "fichier $court" $aSecret }
            } else {
                $lignes = @(Select-String -LiteralPath $f.FullName -Pattern $secretScript | ForEach-Object LineNumber)
                if ($lignes) { Add-Constat 'ÉLEVÉ' 'Secret probable dans un script lisible par tous' $gpoNom "$court, ligne $($lignes -join ', ')" 'Ouvrir la ligne. Si c''est un vrai secret : le changer, puis le sortir du script.' }
            }
        } catch { $nonVerifie.Add("Fichier $court illisible") }
    }
    if ($refus.Count) { $nonVerifie.Add("$($refus.Count) dossier(s) ou fichier(s) de SYSVOL refusés à ce compte") }
}

# --- 5. Rapport ---
$null = New-Item -ItemType Directory -Force -Path $Sortie
$Sortie = (Resolve-Path -LiteralPath $Sortie).ProviderPath
$date = Get-Date -Format 'yyyyMMdd-HHmmss'
$niveaux = 'ÉLEVÉ', 'MOYEN', 'FAIBLE'
$md = New-Object Collections.Generic.List[string]
$md.Add('# Audit des GPO'); $md.Add('')
$md.Add("$(Get-Date -Format 'dd/MM/yyyy HH:mm'), compte $([Environment]::UserName), $($gpos.Count) GPO lues. $(($niveaux | ForEach-Object { $n = $_; "$n : $(@($constats | Where-Object Niveau -eq $n).Count)" }) -join ', ').")
$md.Add(''); $md.Add('Ce rapport décrit des failles : ne pas le joindre à un mail. Il ne contient aucun mot de passe.')
if ($nonVerifie.Count) { $md.Add(''); $md.Add('## Non vérifié'); $md.Add(''); foreach ($t in $nonVerifie) { $md.Add("- $t") } }
foreach ($niveau in $niveaux) {
    $duNiveau = @($constats | Where-Object Niveau -eq $niveau); if (-not $duNiveau) { continue }
    $md.Add(''); $md.Add("## $niveau")
    foreach ($g in ($duNiveau | Group-Object Constat | Sort-Object { $_.Name -notmatch 'dans une|dans un |modifiable' }, { -$_.Count })) {
        $md.Add(''); $md.Add("### $($g.Name) ($($g.Count))"); $md.Add(''); $md.Add("$($g.Group[0].Action)"); $md.Add('')
        foreach ($c in ($g.Group | Select-Object -First 25)) {
            $detail = "$($c.Detail)"; if ($detail.Length -gt 400) { $detail = $detail.Substring(0, 400) + '... (suite dans le CSV)' }
            $md.Add("- **$($c.GPO)**$(if ($detail) { " : $detail" })")
        }
        if ($g.Count -gt 25) { $md.Add("- ... et $($g.Count - 25) autres dans le CSV") }
    }
}
$rapport = Join-Path $Sortie "audit-gpo-$date.md"
[IO.File]::WriteAllLines($rapport, $md, (New-Object Text.UTF8Encoding($false)))
$constats | Sort-Object { $niveaux.IndexOf($_.Niveau) }, Constat, GPO | Export-Csv (Join-Path $Sortie "audit-gpo-$date.csv") -Delimiter ';' -Encoding UTF8 -NoTypeInformation
Write-Host "$($gpos.Count) GPO lues, $($constats.Count) constats, $($nonVerifie.Count) point(s) non vérifié(s). Rapport : $rapport"
