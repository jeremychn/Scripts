# Lancement : .\test_audit_gpo.ps1 (faux domaine en mémoire, rien écrit hors du dossier temporaire, aucun appel à l'AD).
$ErrorActionPreference = 'Stop'
$script = Join-Path $PSScriptRoot 'Audit-GPO.ps1'
$tmp = Join-Path ([IO.Path]::GetTempPath()) "test-audit-gpo-$PID"
$sysvol = Join-Path $tmp 'sysvol'
$null = New-Item -ItemType Directory -Force (Join-Path $sysvol 'scripts'), (Join-Path $sysvol 'Policies')
$script:controles = 0
function Assert-Vrai($Condition, $Texte) { if (-not $Condition) { throw "ÉCHEC : $Texte" }; $script:controles++ }

$dom = 'S-1-5-21-1-2-3'
$base = "(A;CI;CCDCLCSWRPWPDTLOSDRCWDWO;;;DA)(A;CI;CCDCLCSWRPWPDTLOSDRCWDWO;;;$dom-519)(A;CI;LCRPLORC;;;ED)(A;CI;CCDCLCSWRPWPDTLOSDRCWDWO;;;SY)(A;CIIO;CCDCLCSWRPWPDTLOSDRCWDWO;;;CO)"
$normal = "O:DAG:DAD:PAI$base(A;CI;LCRPLORC;;;AU)(OA;CI;CR;edacfd8f-ffb3-11d1-b41d-00a0c968f939;;AU)S:AI(OU;CIIDSA;WPWD;;f30e3bc2-9ff0-11d1-b603-0000f80367c1;WD)"
$global:rapportsTest = [ordered]@{}
$global:guidsTest = @{}
function Add-Gpo($Nom, $Ordi = '', $Util = '', $Liens = @('test.local'), $Sddl = $normal, $OrdiActif = 'true', $UtilActif = 'true', $LienActif = 'true', $Trustees = '', $VersionSysvol = '1', [switch]$SansDossier) {
    $g = "{0:X8}-0000-0000-0000-000000000000" -f ($rapportsTest.Count + 1)
    $guidsTest[$Nom] = $g
    if (-not $SansDossier) { $null = New-Item -ItemType Directory -Force (Join-Path $sysvol "Policies/{$g}/Machine"), (Join-Path $sysvol "Policies/{$g}/User") }
    $l = ($Liens | ForEach-Object { "<LinksTo><SOMName>x</SOMName><SOMPath>$_</SOMPath><Enabled>$LienActif</Enabled><NoOverride>false</NoOverride></LinksTo>" }) -join ''
    $e = { param($c) if ($c) { "<ExtensionData><Extension xmlns:q1=`"urn:q$($rapportsTest.Count)`">$c</Extension><Name>x</Name></ExtensionData>" } }
    $rapportsTest[$Nom] = @"
<?xml version="1.0" encoding="utf-16"?>
<GPO xmlns="http://www.microsoft.com/GroupPolicy/Settings"><Identifier><Identifier xmlns="http://www.microsoft.com/GroupPolicy/Types">{$($g.ToLower())}</Identifier></Identifier><Name>$Nom</Name>
<SecurityDescriptor><SDDL xmlns="http://www.microsoft.com/GroupPolicy/Types/Security">$Sddl</SDDL><Permissions>$Trustees</Permissions></SecurityDescriptor>
<Computer><VersionDirectory>1</VersionDirectory><VersionSysvol>$VersionSysvol</VersionSysvol><Enabled>$OrdiActif</Enabled>$(& $e $Ordi)</Computer>
<User><VersionDirectory>1</VersionDirectory><VersionSysvol>1</VersionSysvol><Enabled>$UtilActif</Enabled>$(& $e $Util)</User>$l</GPO>
"@
}
function Get-Modele($Nom, $Etat, $Options = '') { "<q1:Policy><q1:Name>$Nom</q1:Name><q1:State>$Etat</q1:State><q1:Explain>texte $(Get-Random)</q1:Explain><q1:Category>Réseau</q1:Category><q1:EditText><q1:Name>o</q1:Name><q1:Value>$Options</q1:Value></q1:EditText></q1:Policy>" }
function Write-Pol($Nom, $Cote, $Entrees) {
    $o = New-Object Collections.Generic.List[byte]
    $u = { param($t) $o.AddRange([Text.Encoding]::Unicode.GetBytes($t)) }
    $o.AddRange([Text.Encoding]::ASCII.GetBytes('PReg')); $o.AddRange([BitConverter]::GetBytes(1))
    foreach ($x in $Entrees) {
        $donnees = if ($x[2] -is [int]) { [BitConverter]::GetBytes($x[2]) } else { [Text.Encoding]::Unicode.GetBytes("$($x[2])`0") }
        & $u "[$($x[0])`0;$($x[1])`0;"; $o.AddRange([BitConverter]::GetBytes($(if ($x[2] -is [int]) { 4 } else { 1 }))); & $u ';'
        $o.AddRange([BitConverter]::GetBytes([int]$donnees.Length)); & $u ';'; $o.AddRange([byte[]]$donnees); & $u ']'
    }
    [IO.File]::WriteAllBytes((Join-Path $sysvol "Policies/{$($guidsTest[$Nom])}/$Cote/Registry.pol"), $o.ToArray())
}

# --- Faux domaine. CANARI = valeur qui ne doit sortir nulle part ---
Add-Gpo 'Saine' (Get-Modele 'Sain' 'Enabled')
Write-Pol 'Saine' 'Machine' @(, @('Software\X', 'Y', 1))
Add-Gpo 'Vide'
Add-Gpo 'Non liée' (Get-Modele 'A' 'Enabled') -Liens @()
Write-Pol 'Non liée' 'Machine' @(, @('SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 1))
Add-Gpo 'Lien coupé' (Get-Modele 'A' 'Enabled') -LienActif 'false'
Write-Pol 'Lien coupé' 'Machine' @(, @('Software\X', 'Y', 1))
Add-Gpo 'Coupée' '<q1:Account><q1:Name>ClearTextPassword</q1:Name><q1:SettingBoolean>true</q1:SettingBoolean></q1:Account>' -OrdiActif 'false' -UtilActif 'false'
Add-Gpo 'Côté coupé' '<q1:Account><q1:Name>LockoutBadCount</q1:Name><q1:SettingNumber>5</q1:SettingNumber></q1:Account>' -OrdiActif 'false'
Add-Gpo 'Désynchronisée' -VersionSysvol '2'
Add-Gpo 'Sans dossier' -SansDossier

$prefs = '<q1:LocalUsersAndGroups><q1:User name="admin local"><q1:Properties action="U" cpassword="CANARIcpass" userName="adm-poste" /></q1:User>' +
    '<q1:Group name="Administrateurs"><q1:Properties action="U" groupSid="S-1-5-32-544" groupName="Administrateurs (intégré)"><q1:Members><q1:Member name="TEST\Utilisateurs du domaine" action="ADD" sid="" /><q1:Member name="TEST\GRP-Support" action="ADD" sid="S-1-5-21-1-2-3-1500" /></q1:Members></q1:Properties></q1:Group></q1:LocalUsersAndGroups>' +
    '<q1:Drive name="P:"><q1:Properties cpassword="" userName="" /></q1:Drive>' +
    '<q1:RegistrySettings><q1:Registry name="DefaultPassword"><q1:Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" name="DefaultPassword" type="REG_SZ" value="CANARIreg" /><q1:Filters /></q1:Registry>' +
    '<q1:Registry name="LocalAccountTokenFilterPolicy"><q1:Properties action="U" hive="HKEY_LOCAL_MACHINE" key="SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" name="LocalAccountTokenFilterPolicy" type="REG_DWORD" value="00000001" /><q1:Filters /></q1:Registry></q1:RegistrySettings>' +
    '<q1:Script><q1:Command>\\test\netlogon\pose.bat</q1:Command><q1:Parameters>-Password CANARIparam</q1:Parameters></q1:Script>'
Add-Gpo 'Secrets' $prefs
Add-Gpo 'Secret dans le fichier seul'
[IO.File]::WriteAllText((Join-Path $sysvol "Policies/{$($guidsTest['Secret dans le fichier seul'])}/Machine/Groups.xml"), '<Groups><User><Properties cpassword="CANARIfichier"/></User></Groups>')
$orphelin = '{ABCDEF01-0000-0000-0000-000000000000}'; $null = New-Item -ItemType Directory (Join-Path $sysvol "Policies/$orphelin")
[IO.File]::WriteAllLines((Join-Path $sysvol 'scripts/lecteurs.bat'), @('net use P: \\srv\partage /persistent:yes', 'net use Q: \\srv\p CANARInon /user:TEST\svc CANARIuse', 'net user support CANARInet /add', 'agent.exe -EnrollmentSecret CANARIenr'))
[IO.File]::WriteAllLines((Join-Path $sysvol 'scripts/propre.ps1'), @('$password = Read-Host -AsSecureString', '$token = $env:JETON', 'Write-Host "mot de passe expiré"', 'net user'))

$trustee = "<TrusteePermissions><Trustee><SID>$dom-1600</SID><Name>TEST\GRP-Info</Name></Trustee></TrusteePermissions>"
$ecrit = 'CCDCLCRPWPSDRCWDWO'
Add-Gpo 'Droits larges' -Sddl ($normal -replace 'S:AI', "(A;CI;$ecrit;;;$dom-513)S:AI")
Add-Gpo 'Droits masque' -Sddl ($normal -replace 'S:AI', '(A;CI;0x000f00ff;;;AU)S:AI')
Add-Gpo 'Droits délégués' -Sddl ($normal -replace 'S:AI', "(A;CI;$ecrit;;;$dom-1600)S:AI") -Trustees $trustee
Add-Gpo 'Refus' -Sddl ($normal -replace 'S:AI', "(D;CI;$ecrit;;;AU)S:AI")
Add-Gpo 'Propriétaire' -Sddl ($normal -replace '^O:DA', "O:$dom-1601")
Add-Gpo 'Pour personne' (Get-Modele 'Seul' 'Enabled') -Sddl "O:DAG:DAD:PAI$base(A;CI;LCRPLORC;;;AU)"
Write-Pol 'Pour personne' 'Machine' @(, @('Software\X', 'Y', 1))
Add-Gpo 'Filtrée sans lecture' '' (Get-Modele 'Fond' 'Enabled') -Sddl "O:DAG:DAD:PAI$base(A;CI;LCRPLORC;;;$dom-1600)(OA;CI;CR;edacfd8f-ffb3-11d1-b41d-00a0c968f939;;$dom-1600)"
Write-Pol 'Filtrée sans lecture' 'User' @(, @('Software\X', 'Y', 1))

$secu = '<q1:SecurityOptions><q1:KeyName>MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel</q1:KeyName><q1:SettingNumber>{0}</q1:SettingNumber><q1:Display><q1:Name>Niveau LAN Manager</q1:Name></q1:Display></q1:SecurityOptions>'
Add-Gpo 'Faible racine' (($secu -f 1) + '<q1:Account><q1:Name>MinimumPasswordLength</q1:Name><q1:SettingNumber>7</q1:SettingNumber></q1:Account><q1:UserRightsAssignment><q1:Name>SeDebugPrivilege</q1:Name><q1:Member><Name>TEST\Utilisateurs du domaine</Name></q1:Member></q1:UserRightsAssignment>')
Add-Gpo 'Fort OU' ($secu -f 5) -Liens 'test.local/Postes'
Add-Gpo 'Fort OU bis' (($secu -f 3) + (Get-Modele 'Communauté SNMP' 'Enabled' 'CANARIsnmp1')) -Liens 'test.local/Postes'
Write-Pol 'Fort OU bis' 'Machine' @(@('SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 0), @('Software\Policies\Microsoft\Windows\WindowsUpdate', 'WUServer', 'http://wsus.test:8530'), @('Software\X', '**del.Y', ' '), @('SOFTWARE\Policies\Appli', 'ApiToken', 'CANARIpol'))
Add-Gpo 'SNMP' (Get-Modele 'Communauté SNMP' 'Enabled' 'CANARIsnmp2') -Liens 'test.local/Postes'
Add-Gpo 'Ailleurs' ($secu -f 4) -Liens 'test.local/Postes2'
Add-Gpo 'Pol manquant' (Get-Modele 'Z' 'Enabled')

# --- Faux module GroupPolicy ---
function global:Import-Module { param($Name) }
function global:Get-GPO { param([switch]$All, $Domain) $rapportsTest.Keys | ForEach-Object { [pscustomobject]@{ DisplayName = $_; Id = $_ } }; [pscustomobject]@{ DisplayName = 'Interdite'; Id = 'Interdite' } }
function global:Get-GPOReport { param($Guid, $ReportType, $Domain) if ($Guid -eq 'Interdite') { throw 'accès refusé' }; $rapportsTest[$Guid] }
try {
    & $script -Domaine 'test.local' -Sysvol $sysvol -Sortie (Join-Path $tmp 'sortie') 6>&1 | Tee-Object -Variable ecran | Out-Null
    $csv = @(Import-Csv (Get-ChildItem (Join-Path $tmp 'sortie') -Filter *.csv).FullName -Delimiter ';' -Encoding UTF8)
    $md = [IO.File]::ReadAllText((Get-ChildItem (Join-Path $tmp 'sortie') -Filter *.md).FullName)
    function Test-Constat($Gpo, $Constat, $Niveau = '*', $Detail = '*') { [bool]($csv | Where-Object { $_.GPO -like $Gpo -and $_.Constat -like $Constat -and $_.Niveau -like $Niveau -and $_.Detail -like $Detail }) }

    Assert-Vrai (($md + ($csv | Out-String -Width 4000) + ($csv | ConvertTo-Json) + "$ecran") -notmatch 'CANARI') 'aucun secret dans le rapport, le CSV ni à l''écran'
    Assert-Vrai (-not (Test-Constat 'Saine*' '*')) 'une GPO saine ne donne aucun constat'
    foreach ($t in @(
        @('Vide', 'GPO vides'), @('Non liée', 'GPO non liées'), @('Lien coupé', 'GPO dont tous*'), @('Coupée', 'GPO entièrement*'), @('Côté coupé', 'Réglages présents dans un côté*'),
        @('Désynchronisée', 'Versions différentes*'), @('Sans dossier', 'GPO sans dossier*'), @($orphelin, 'Dossier SYSVOL*'),
        @('Secrets', 'Mot de passe dans une préférence', 'ÉLEVÉ', '*admin local*adm-poste*'), @('Secrets', 'Secret probable dans une valeur*', 'ÉLEVÉ'), @('Secrets', 'Secret probable dans les param*', 'ÉLEVÉ'),
        @('Secrets', 'Groupe très large admin*', 'ÉLEVÉ'), @('Secrets', 'Administrateurs locaux*', 'FAIBLE', 'TEST\GRP-Support'), @('Secrets', 'Comptes locaux admin*', 'MOYEN'),
        @('Secret dans le fichier seul', 'Mot de passe dans une préférence', 'ÉLEVÉ'), @('(NETLOGON)', 'Secret probable dans un script*', 'ÉLEVÉ', '*lecteurs.bat, ligne 2, 3, 4'),
        @('Fort OU bis', 'Secret probable dans une valeur*', 'ÉLEVÉ', '*ApiToken'),
        @('Droits larges', 'GPO modifiable par un groupe*', 'ÉLEVÉ'), @('Droits masque', 'GPO modifiable par un groupe*', 'ÉLEVÉ'), @('Droits délégués', 'GPO modifiable par un compte*', 'MOYEN', 'TEST\GRP-Info'),
        @('Propriétaire', '*propriétaire*'), @('Pour personne', '*applique à personne'), @('Filtrée sans lecture', '*MS16-072*'),
        @('Faible racine', 'Ancienne auth*', 'ÉLEVÉ'), @('Faible racine', 'Mot de passe court*', 'ÉLEVÉ', '*racine*'), @('Faible racine', 'Droit Windows*', 'ÉLEVÉ'), @('Fort OU bis', 'WSUS*', 'MOYEN'),
        @('Non liée', '*WDigest*', 'FAIBLE'), @('(aucune)', 'Protections*', 'FAIBLE', 'LAPS*'),
        @('Faible racine*Fort OU', 'Réglage redéfini*', 'FAIBLE', '*1 / 5*'), @('Fort OU*Fort OU bis', 'Réglages en conflit*', 'MOYEN', '*5 / 3*'), @('Fort OU bis*SNMP', 'Réglages en conflit*', 'MOYEN', '*contenu différent*'))) {
        Assert-Vrai (Test-Constat @t) "attendu : $($t -join ' | ')"
    }
    Assert-Vrai (@($csv | Where-Object { $_.GPO -eq 'Secrets' -and $_.Constat -eq 'Mot de passe dans une préférence' }).Count -eq 1) 'cpassword vide ignoré, pas de doublon avec le fichier'
    Assert-Vrai (-not (Test-Constat 'Refus' 'GPO modifiable*')) 'un refus n''est pas un droit'
    Assert-Vrai (-not (Test-Constat 'Ailleurs*Fort OU*' '*')) 'deux OU voisines (Postes, Postes2) ne sont pas en conflit'
    Assert-Vrai (-not (Test-Constat '*' '*' '*' '*propre.ps1*')) 'script sans secret non signalé'
    Assert-Vrai (-not (Test-Constat '(aucune)' 'Protections*' '*' 'LLMNR*')) 'LLMNR trouvé dans Registry.pol'
    Assert-Vrai ($md -match 'Interdite » illisible' -and $md -match 'Pol manquant.*Registry.pol illisible') 'ce qui n''a pas été lu est annoncé'
    $ast = [Management.Automation.Language.Parser]::ParseFile($script, [ref]$null, [ref]$null)
    $ecritures = @($ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '^(Set|Remove|New|Restore|Import|Copy|Move|Clear|Invoke)-' } | Sort-Object -Unique)
    Assert-Vrai (($ecritures -join ',') -eq 'Import-Module,New-Item,New-Object') "aucune commande d'écriture : $ecritures"
    "OK, $controles contrôles"
} finally {
    Remove-Item function:global:Import-Module, function:global:Get-GPO, function:global:Get-GPOReport
    Remove-Variable rapportsTest, guidsTest -Scope Global
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
