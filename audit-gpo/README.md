# Audit des stratégies de groupe (GPO)

Lit toutes les GPO d'un domaine et le SYSVOL, puis écrit un rapport classé (élevé, moyen, faible).
Lecture seule : les seuls fichiers écrits sont le rapport Markdown et son CSV.

| Script | Rôle |
|---|---|
| `Audit-GPO.ps1` | L'audit. |
| `test_audit_gpo.ps1` | Contrôle le script sur un faux domaine en mémoire, sans appeler l'AD. |

## Ce qui est cherché

- Mots de passe et secrets : préférences (`cpassword`), valeurs de registre, scripts de SYSVOL et de NETLOGON. Le rapport donne l'endroit, **jamais la valeur**.
- GPO modifiables par un groupe très large, délégations, propriétaire hors administrateurs du domaine.
- Réglages faibles : NTLMv1, SMBv1, WDigest, UAC, pare-feu, mots de passe courts, droits Windows sensibles, administrateurs locaux.
- Réglages en conflit entre deux GPO dont les portées se recouvrent.
- Ménage : GPO vides, non liées, désactivées, qui ne s'appliquent à personne, dossiers SYSVOL sans GPO.

## Utilisation

Windows PowerShell 5.1, module `GroupPolicy` (RSAT), compte administrateur du domaine : avec un autre compte, certaines GPO peuvent rester illisibles.

```powershell
.\test_audit_gpo.ps1      # doit finir par « OK, 41 contrôles »
.\Audit-GPO.ps1           # rapport dans C:\Audit-GPO
.\Audit-GPO.ps1 -Xml .\rapports -Sysvol .\copie-sysvol    # hors ligne, sur des rapports XML déjà exportés
```

- Le rapport décrit des failles : le garder à l'abri, ne pas l'envoyer par mail.
- La partie « Non vérifié », en tête, liste ce qui n'a pas pu être lu.

## Limites

- Essayé sur des exports publics (PowerShell 7) et un faux domaine (PowerShell 7 et Windows PowerShell 5.1) ; pas encore sur un domaine réel.
- Ne lit pas l'ordre des liens, le blocage d'héritage ni les liens de sites : confirmer un conflit avec `gpresult /h` ou `Get-GPInheritance`.
- Ne lit pas les stratégies de mot de passe affinées (PSO), les droits de lier une GPO à une OU, ni les réglages posés par Intune.
