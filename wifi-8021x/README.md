# Wi-Fi 802.1X : groupe des postes et couverture des certificats

Deux scripts pour un Wi-Fi 802.1X par certificat machine, quand l'accès est donné à un groupe AD de postes
et que le certificat est délivré par inscription automatique (AD CS).

| Script | Rôle |
|---|---|
| `ajout-postes-groupe.ps1` | Ajoute au groupe les postes actifs (hors serveurs) des OU choisies. Fait pour tourner chaque nuit. |
| `couverture-certificats.ps1` | Pour chaque poste du groupe, cherche dans la base de l'AC le dernier certificat délivré du modèle Wi-Fi : OK, expire sous 30 j, expiré ou aucun certificat. Lecture seule. |

## Prérequis

- Module PowerShell `ActiveDirectory` (RSAT).
- Ajout : un compte qui peut modifier les membres du groupe.
- Couverture : `certutil` (fourni avec Windows) et le droit de lecture sur l'AC (un admin du domaine l'a).

## Ajout des postes au groupe

Paramètres :

- `-Groupe` : groupe d'accès Wi-Fi (défaut `GRP-WIFI-POSTES`).
- `-NomsOU` : noms des OU à parcourir (défaut `PC`, `TEST`). Toutes les OU qui portent ces noms sont lues, sous-OU comprises.
  Un nom sans OU est signalé au journal.

Le journal est écrit dans `Logs\wifi-postes-AAAA-MM.log` à côté du script, un fichier par mois.
En cas d'erreur, le script écrit la cause au journal et sort avec le code 1. Il n'enlève jamais un poste du groupe.

Tâche planifiée chaque nuit, sur un contrôleur de domaine, en SYSTEM :

```powershell
$a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\Scripts\Wifi\ajout-postes-groupe.ps1"'
$t = New-ScheduledTaskTrigger -Daily -At 2:30
$p = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 30) -StartWhenAvailable
Register-ScheduledTask -TaskName 'Wi-Fi : ajout des postes au groupe' -Action $a -Trigger $t -Principal $p -Settings $s
```

- Le script tourne en SYSTEM sur un contrôleur de domaine : son dossier ne doit être modifiable que par les admins.
- Hors contrôleur de domaine, SYSTEM n'a pas le droit de modifier le groupe : utiliser un compte de service (gMSA) qui a ce droit.
- `LastTaskResult` à `267009` juste après le lancement veut dire « encore en cours », pas une erreur. `0` = terminé sans erreur.
- Si le modèle de certificat est réservé au groupe, un poste qui vient d'y entrer n'a son certificat qu'après un redémarrage
  (ou `klist -li 0x3e7 purge` puis `gpupdate /force`).

## Couverture des certificats

```powershell
.\couverture-certificats.ps1                      # liste les modèles publiés par les AC
.\couverture-certificats.ps1 -Modele 'NomDuModele' # contrôle les postes du groupe
```

Le script affiche le nombre de postes par état, puis la liste de ceux qui ne sont pas OK, et écrit le détail dans `couverture-cert.csv` à côté de lui.

- Le rapprochement se fait sur le compte qui a demandé le certificat (`DOMAINE\POSTE$`) : un certificat demandé à la main par un admin pour un poste n'est pas compté.
- « OK » veut dire que l'AC a délivré un certificat encore valable à ce nom de poste. Un poste réinstallé peut l'avoir perdu et rester « OK ».
- Avant de chercher une cause aux postes sans certificat, les trier : inactifs depuis longtemps (`LastLogonDate`), ajoutés au groupe il y a peu, et actifs.
  Pour les actifs, grouper par OU : s'ils se concentrent dans quelques OU, regarder la liaison de la GPO ; s'ils sont dispersés, la cause est sur chaque poste
  (relation d'approbation, GPO qui ne s'applique plus, AC injoignable depuis le site).
