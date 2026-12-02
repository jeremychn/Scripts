# Intune : téléphones inscrits avec un profil tablette

Repère les téléphones Android inscrits par erreur avec le profil d'inscription (QR code) des tablettes, et les noms d'appareils incohérents avec leur profil. Lecture seule, export CSV.

Explications : [Intune : retrouver les téléphones inscrits avec un profil tablette](https://jeremychn.fr/tutos/intune-profil-tablette/).

## Prérequis

- Module PowerShell `Microsoft.Graph.Authentication`.
- Un compte avec le droit `DeviceManagementManagedDevices.Read.All` (consentement administrateur la première fois).

## Utilisation

```powershell
.\audit-profils-tablettes.ps1 -ProfilsTablette 'Tablette-*' -NomsTablette 'TAB-*'

# avec contrôle des noms : motif de profil => motif de nom attendu
.\audit-profils-tablettes.ps1 -ProfilsTablette 'Tablette-*' -NomsTablette 'TAB-*' `
    -NomsParProfil @{ '*Complet' = 'TAB-C-*'; '*Limite' = 'TAB-L-*' }
```

Le script affiche d'abord les profils d'inscription renvoyés par Graph, pour régler les motifs. `-ModelesTelephone` (expression régulière) dit quels modèles sont des téléphones ; la valeur par défaut couvre les téléphones Samsung courants.
