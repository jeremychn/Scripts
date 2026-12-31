# Contrôle Checkmk des sauvegardes Kopia

Contrôle local pour l'agent Checkmk Windows. Lit la date de la dernière sauvegarde de chaque dossier dans le dépôt Kopia et publie un service, `Sauvegarde Kopia`. Lecture seule.

| Fichier | Rôle |
|---|---|
| `kopia.ps1` | Le contrôle, à poser dans `C:\ProgramData\checkmk\agent\local\`. |
| `tests/` | 34 situations rejouées avec un vrai Kopia, dans un conteneur jetable. |

## Installation

Explications pas à pas : [tuto sur jeremychn.fr](https://jeremychn.fr/tutos/kopia-checkmk/). En PowerShell administrateur :

```powershell
$d = 'C:\Program Files\checkmk-kopia'
New-Item -ItemType Directory $d
icacls $d /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
Copy-Item 'C:\chemin\vers\kopia.exe' "$d\kopia.exe"
& "$d\kopia.exe" --config-file="$d\repository.config" --no-use-credential-manager --disable-file-logging repository connect from-config --file="<repository.config du compte qui lance Kopia>" --readonly --cache-directory="$d\cache"
notepad "$d\dossiers.txt"
```

- `dossiers.txt` : une ligne `compte@machine:chemin` par dossier attendu, comme dans `kopia snapshot list --all`. `| 74` à la fin permet 74 h au lieu de 26, `- ` au début écarte un dossier. Fichier en UTF-8 si un chemin contient un accent.
- Ce dossier contient ensuite le mot de passe du dépôt et les clés du stockage, à peine masqués : ne pas sauter `icacls`.

## Tests

```bash
docker build -t labo/kopia kopia-checkmk/tests
docker run --rm --hostname srv-demo -v "$PWD/kopia-checkmk:/s:ro" labo/kopia bash /s/tests/essai.sh
```

## Limites

- Essayé en conteneurs (Kopia 0.23.1, PowerShell 7, Checkmk Community 2.5.0p24) et sur deux serveurs Windows avec un stockage S3 ; pas avec un dépôt sur un partage réseau, ni avec un serveur de dépôt Kopia.
- Un seul dépôt par machine.
- Ne prouve pas que les fichiers sont récupérables : seul un essai de restauration le fait.
