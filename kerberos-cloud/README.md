# Tester le SSO Kerberos cloud

Vérifie qu'un poste joint à Entra ID (ou en jonction hybride) avec Windows Hello Entreprise obtient ses tickets Kerberos local et cloud (approbation cloud).

Explications : [Tester le SSO Kerberos cloud d'un poste Entra](https://jeremychn.fr/tutos/sso-kerberos-cloud/).

## Prérequis

- Windows 10 ou 11 joint à Entra ID ou en jonction hybride.
- Windows Hello Entreprise et Kerberos cloud (objet `AzureADKerberos`) déjà déployés.

## Utilisation

Dans la session de l'utilisateur, sans élévation :

```powershell
powershell -ExecutionPolicy Bypass -File .\test-sso-kerberos.ps1
```

Le script purge les tickets, verrouille la session (à déverrouiller avec Hello), puis affiche `klist` et les lignes `OnPremTgt` / `CloudTgt` de `dsregcmd /status` : les deux doivent être à `YES`.
