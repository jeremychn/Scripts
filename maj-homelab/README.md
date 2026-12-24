# Mises à jour d'un home lab

`maj-homelab.ps1` lance les mises à jour d'un petit parc Linux depuis un poste Windows, dans une fenêtre
PowerShell visible. Les scripts envoyés aux serveurs s'affichent avant de tourner ; les mots de passe
et la clé matérielle sont demandés dans la fenêtre, rien n'est stocké.

Explications et choix de conception : [Mettre à jour un home lab sans tout casser](https://jeremychn.fr/tutos/maj-homelab/).

## Prérequis

- Poste Windows 10 ou 11 avec le client OpenSSH intégré et PowerShell 5.1 ou plus.
- VM Debian ou Ubuntu joignables en SSH, avec `sudo` (ou en `root`).
- Pour les instantanés et les conteneurs LXC : un cluster Proxmox VE 8 ou plus, un nœud joignable en SSH.
- Pour `-Wazuh` : un Wazuh 4.x installé en tout-en-un (indexer, manager, dashboard sur la même VM).

Sans Wazuh, supprimer la section `Wazuh` de `hotes.psd1` ; sans Proxmox, supprimer la section `Pve`.

## Mise en place

1. Copier `hotes.example.psd1` en `hotes.psd1` (ignoré par Git) et le remplir : IP, compte, `cle` ou `mdp`.
2. Lancer depuis ce dossier :

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\maj-homelab.ps1
   ```

## Utilisation

| Commande | Effet |
|---|---|
| `.\maj-homelab.ps1` | Mises à jour système de la VM Wazuh puis des VM, une par une, redémarrage si demandé ; enfin les conteneurs LXC de `Pve.Ct` |
| `.\maj-homelab.ps1 -Wazuh 4.14.9` | Instantané de la VM Wazuh, serveur Wazuh à cette version, puis VM et agents (VM, nœuds Proxmox, `AgentsWpk`) |
| `.\maj-homelab.ps1 -Seulement vm-1,vm-2` | Seulement ces VM |
| `.\maj-homelab.ps1 -SansReboot` | Installe sans redémarrer ; le bilan dit qui attend un redémarrage |

Chaque VM redémarrée est attendue (SSH de nouveau joignable) avant de passer à la suivante ;
si elle ne revient pas en 5 minutes, tout s'arrête là. Une VM dont `apt` échoue n'est pas redémarrée et le bilan le dit.
Le bilan s'affiche à la fin et un journal `journal-AAAAMMJJ-HHMM.txt` reste dans ce dossier (ignoré par Git).

## Ce que font les scripts

- `vm-maj.sh` : `apt full-upgrade` en gardant les fichiers de configuration, agent Wazuh à la version demandée
  (laissé en `hold` ensuite), redémarrage si `/var/run/reboot-required`.
  Les paquets Wazuh installés passent en `hold` avant `full-upgrade` : seul `-Wazuh` les monte.
- `wazuh-maj.sh` : procédure officielle « Upgrading central components » pour un tout-en-un :
  indexer, manager, module et template Filebeat, dashboard ; paquets remis en `hold`.
  S'arrête si la version n'est pas dans le dépôt.
- `pve.sh ct` : mise à jour d'un conteneur LXC du nœud, lancée par `systemd-run` dans le conteneur.
  Un conteneur qui porte le VPN de la session peut couper la connexion sans interrompre `apt` ; `pve.sh ctlog` relit le résultat.
- `pve.sh snap` : instantané d'une VM par son nom, quel que soit son nœud dans le cluster.
- `pve.sh agent` : agents Wazuh des nœuds, par rebond SSH avec les clés d'hôte du cluster
  (`/etc/pve/nodes/<nœud>/ssh_known_hosts`).

Hors périmètre : les nœuds Proxmox eux-mêmes (pile PVE et noyau à la main), les images de conteneurs Docker,
le pare-feu.

## Avant de lancer `-Wazuh`

Lire les notes de version : un changement de version mineure (4.14 → 4.15) peut demander une étape de plus
ou un autre module Filebeat (`-FilebeatModule`). Un instantané `avant-maj-<version>` déjà présent (relance
après un échec) est gardé, et le bilan dit sa date. Le supprimer quelques jours après, une fois tout vérifié.

## Bon à savoir

Les scripts sont envoyés dans le dossier personnel du compte SSH (`~/.vm-maj.sh`…), puis effacés.
Ils sont réécrits en LF sans BOM avant l'envoi, puis lancés depuis un fichier :
PowerShell 5.1 abîme les guillemets d'une longue commande passée en ligne à `ssh`.
