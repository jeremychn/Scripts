# SPDX-License-Identifier: MIT
<#
.SYNOPSIS
  Mises à jour du home lab depuis un poste Windows, dans une fenêtre visible.
.DESCRIPTION
  Sans paramètre : mises à jour système de la VM Wazuh puis des VM de hotes.psd1, une par une,
  avec redémarrage si le système le demande et attente du retour avant la suivante.
  Enfin, les conteneurs LXC listés dans Pve.Ct (ex. NetBird), en tâche détachée.
  Avec -Wazuh : d'abord instantané de la VM Wazuh, mise à jour du serveur Wazuh à cette version,
  puis les VM (agents compris), les agents des nœuds Proxmox et ceux listés dans AgentsWpk.
  Les mots de passe et la YubiKey sont demandés dans la fenêtre ; rien n'est stocké.
  Les nœuds Proxmox eux-mêmes ne sont pas mis à jour (pile PVE et noyau à la main).
.EXAMPLE
  .\maj-homelab.ps1
.EXAMPLE
  .\maj-homelab.ps1 -Wazuh 4.14.9
.EXAMPLE
  .\maj-homelab.ps1 -Seulement vm-1 -SansReboot
#>
param(
    [string]$Wazuh,               # version cible du serveur et des agents Wazuh (ex. 4.14.9)
    [string]$FilebeatModule = '0.5',
    [string[]]$Seulement,         # ne traiter que ces VM (Nom dans hotes.psd1)
    [switch]$SansReboot
)
$ErrorActionPreference = 'Continue'
$ici = $PSScriptRoot
$cfgFile = Join-Path $ici 'hotes.psd1'
if (-not (Test-Path $cfgFile)) { Write-Host "hotes.psd1 absent : copier hotes.example.psd1 et le remplir." -ForegroundColor Red; return }
$cfg = Import-PowerShellDataFile $cfgFile
# avec « powershell -File », vm-1,vm-2 arrive en un seul texte
$Seulement = @($Seulement -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
$inconnus = @($Seulement | Where-Object { $_ -notin (@('wazuh') + @($cfg.Vm.Nom) + @($cfg.Pve.Ct)) })
if ($inconnus) { Write-Host "Inconnu dans hotes.psd1 : $($inconnus -join ', '). Rien n'a ete lance." -ForegroundColor Red; return }
$journal = Join-Path $ici ("journal-{0:yyyyMMdd-HHmm}.txt" -f (Get-Date))
$tmp = Join-Path $env:TEMP 'maj-homelab'; New-Item -ItemType Directory -Force $tmp | Out-Null
$lf = New-Object Text.UTF8Encoding($false)
[Console]::OutputEncoding = [Text.Encoding]::UTF8   # sortie ssh/scp en UTF-8 : accents justes à l'écran et dans le journal

# Les .sh partent en LF sans BOM, quel que soit le réglage Git du poste
foreach ($f in 'vm-maj.sh', 'wazuh-maj.sh', 'pve.sh') {
    [IO.File]::WriteAllText((Join-Path $tmp $f), [IO.File]::ReadAllText((Join-Path $ici $f)).Replace("`r", ''), $lf)
}

function Opts($h) {
    if ($h.Auth -eq 'cle') { foreach ($c in $cfg.Cles) { '-i'; $c.Replace('~', $env:USERPROFILE) } }
    else { '-o'; 'PubkeyAuthentication=no' }
}
function Note($t) { Add-Content $journal $t -Encoding utf8 }

# Envoie un script, le lance avec sudo (ou en root), garde la sortie à partir du marqueur
# « == DEBUT » : une saisie sudo ratée ne finit pas dans le journal.
function Lance($h, $script, $arguments, $titre) {
    Write-Host "`n===== $titre ($($h.User)@$($h.Ip)) =====" -ForegroundColor Cyan
    $o = @(Opts $h); $dest = "$($h.User)@$($h.Ip)"
    $sudo = if ($h.User -eq 'root') { '' } else { 'sudo ' }
    # dossier personnel et pas /tmp : un autre compte de la machine ne doit pas pouvoir preparer ce fichier lance en root
    Write-Host "> scp $script puis ssh -t : ${sudo}bash ./.$script $arguments" -ForegroundColor Yellow
    scp @o (Join-Path $tmp $script) "${dest}:.$script"
    if ($LASTEXITCODE) { Note "== ECHEC scp $titre"; return '' }
    $brut = Join-Path $tmp 'brut.txt'
    ssh -t @o $dest "${sudo}bash ./.$script $arguments; rm -f ./.$script" 2>&1 | ForEach-Object { "$_" } | Tee-Object -FilePath $brut | Out-Host
    $l = @(Get-Content -LiteralPath $brut); [IO.File]::Delete($brut)   # chemin TEMP court (~1) : Remove-Item le refuse
    $i = [array]::IndexOf($l, ($l | Where-Object { $_ -match '^== DEBUT' } | Select-Object -First 1))
    $garde = if ($i -ge 0) { $l[$i..($l.Count - 1)] | Where-Object { $_ -notmatch 'NativeCommandError|CategoryInfo|^\+ |^Au caract|^At line' } } else { "== ECHEC $titre : rien recu" }
    if ($i -ge 0 -and -not ($garde -match '^== FIN|ECHEC')) { $garde = @($garde) + "== ECHEC $titre : connexion coupee avant la fin, a verifier" }
    $garde | ForEach-Object { Note $_ }
    ($garde -join "`n")
}

function Port22($ip) { $c = New-Object Net.Sockets.TcpClient; try { $c.ConnectAsync($ip, 22).Wait(2000) } catch { $false } finally { $c.Close() } }
function AttendRetour($h) {
    Write-Host "Attente du retour de $($h.Nom)..." -ForegroundColor Yellow
    $t = 0; while ((Port22 $h.Ip) -and $t -lt 300) { Start-Sleep 3; $t += 3 }
    if ($t -ge 300) {
        Write-Host "$($h.Nom) ne s'est pas arretee : arret, les VM suivantes ne sont pas touchees." -ForegroundColor Red
        Note "== ECHEC $($h.Nom) n'a pas redemarre en 5 min"; return $false
    }
    $t = 0; while (-not (Port22 $h.Ip) -and $t -lt 300) { Start-Sleep 5; $t += 5 }
    if (Port22 $h.Ip) { Start-Sleep 20; Note "$($h.Nom) revenu"; return $true }
    Write-Host "$($h.Nom) ne revient pas : arret, les VM suivantes ne sont pas touchees." -ForegroundColor Red
    Note "== ECHEC $($h.Nom) ne revient pas apres redemarrage"; return $false
}

Note "== maj-homelab $(Get-Date -Format 'yyyy-MM-dd HH:mm')  Wazuh=$Wazuh  Seulement=$($Seulement -join ',')  SansReboot=$SansReboot"
$reboot = if ($SansReboot) { 'non' } else { 'reboot' }
$agent = if ($Wazuh) { $Wazuh } else { '-' }   # '-' : l'agent ne bouge pas
$wz = if ($cfg.Wazuh) { $cfg.Wazuh + @{ Nom = 'wazuh' } }
if ($Wazuh -and -not $wz) { Write-Host 'Pas de section Wazuh dans hotes.psd1.' -ForegroundColor Red; Note '== ARRET'; return }

if ($Wazuh) {
    $nom = "avant-maj-$($Wazuh.Replace('.', ''))"
    $r = Lance $cfg.Pve 'pve.sh' "snap $($wz.NomVm) $nom" 'Instantane de la VM Wazuh'
    if ($r -notmatch "instantane $nom OK") { Write-Host "Pas d'instantane : arret, rien n'a ete change." -ForegroundColor Red; Note '== ARRET'; return }
    $r = Lance $wz 'wazuh-maj.sh' "$Wazuh $FilebeatModule" "Serveur Wazuh $Wazuh"
    if ($r -match 'ECHEC') { Write-Host "Echec sur le serveur Wazuh : arret avant les agents. Voir $journal" -ForegroundColor Red; Note '== ARRET'; return }
}

# VM Wazuh d'abord (système), puis les VM dans l'ordre de hotes.psd1
$liste = @(@($wz) + @($cfg.Vm) | Where-Object { $_ })
if ($Seulement) { $liste = $liste | Where-Object { $Seulement -contains $_.Nom } }
foreach ($h in $liste) {
    $r = Lance $h 'vm-maj.sh' "$agent $reboot" $h.Nom
    if ($r -match ': REBOOT') { if (-not (AttendRetour $h)) { Note '== ARRET'; $arret = $true; break } }
}

if ($Wazuh -and -not $Seulement -and -not $arret) {
    Lance $cfg.Pve 'pve.sh' "agent $Wazuh $($cfg.Pve.Noeuds -join ' ')" 'Agents des noeuds Proxmox' | Out-Null
    if ($cfg.AgentsWpk) {
        $ids = $cfg.AgentsWpk -join ','
        Write-Host "`n===== Agents WPK $ids depuis le manager =====" -ForegroundColor Cyan
        ssh -t @(Opts $wz) "$($wz.User)@$($wz.Ip)" "sudo /var/ossec/bin/agent_upgrade -a $ids; sleep 60; sudo /var/ossec/bin/agent_control -l" 2>&1 | ForEach-Object { "$_" } |
            Tee-Object -FilePath (Join-Path $tmp 'wpk.txt') | Out-Host
        Get-Content -LiteralPath (Join-Path $tmp 'wpk.txt') | Where-Object { $_ -match 'upgraded|upgrade failed|^\s*Agent .* status:|^(Internal )?error|ID:' } | ForEach-Object { if ($_ -match 'failed|status:|error') { "ECHEC WPK $_" } else { $_ } } | ForEach-Object { Note $_ }
        [IO.File]::Delete((Join-Path $tmp 'wpk.txt'))
    }
}

# Conteneurs LXC du nœud Pve en dernier : l'un d'eux peut porter le VPN de cette session
foreach ($ct in $cfg.Pve.Ct) {
    if ($arret) { break }
    if ($Seulement -and $Seulement -notcontains $ct) { continue }
    $r = Lance $cfg.Pve 'pve.sh' "ct $ct" "Conteneur $ct"
    if ($r -match 'lancee') {
        Write-Host "Mise a jour de $ct lancee en tache de fond ; si la connexion saute, elle continue. Attente 90 s..." -ForegroundColor Yellow
        Start-Sleep 90
        Lance $cfg.Pve 'pve.sh' "ctlog $ct" "Resultat $ct" | Out-Null
    }
}

if (-not $arret) { Note '== TOUT FINI' }
Write-Host "`n===== Bilan =====" -ForegroundColor Green
Get-Content $journal | Where-Object { $_ -match '^== (FIN|ECHEC|ARRET)|revenu|^agent|instantane|VERSION|^cluster|agents actifs|ECHEC|^code|en cours|Management|Peers' } | Out-Host
Write-Host "Journal complet : $journal" -ForegroundColor Green
