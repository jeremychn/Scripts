# Scripts

Scripts d'administration système et réseau, tirés de mes tutos sur [jeremychn.fr](https://jeremychn.fr/tutos/).
Chaque dossier a son README : à quoi sert le script, prérequis, utilisation.

| Dossier | Contenu |
|---|---|
| [`audit-gpo/`](audit-gpo/) | Audit en lecture seule des stratégies de groupe : secrets oubliés, droits trop larges, réglages faibles, conflits, ménage (PowerShell) |
| [`cles-fido2/`](cles-fido2/) | Application Windows de gestion des clés de sécurité FIDO2 d'un tenant Entra ID : inventaire, enregistrement au nom des utilisateurs, stock, réinitialisation |
| [`dmarc/`](dmarc/) | Résumé des rapports DMARC agrégés par IP source et par résultat (Python, bibliothèque standard) |
| [`intune-tablettes/`](intune-tablettes/) | Repérer les téléphones Android inscrits dans Intune avec un profil tablette (PowerShell, Graph) |
| [`kerberos-cloud/`](kerberos-cloud/) | Tester le SSO Kerberos cloud d'un poste joint à Entra ID avec Windows Hello |
| [`kopia-checkmk/`](kopia-checkmk/) | Contrôle local Checkmk des sauvegardes Kopia d'un serveur Windows : trop vieilles, vides, jamais faites (PowerShell) |
| [`maj-homelab/`](maj-homelab/) | Mises à jour d'un parc Debian/Ubuntu et d'un cluster Proxmox depuis un poste Windows, une machine à la fois |
| [`mikrotik-switch/`](mikrotik-switch/) | Switch MikroTik de petit site en VLAN, un script RouterOS à importer |
| [`wifi-8021x/`](wifi-8021x/) | Wi-Fi 802.1X par certificat machine : ajout automatique des postes au groupe d'accès, couverture des certificats délivrés par l'AC |

Testés chez moi, pas sur toutes les configurations : lisez-les avant de les lancer, et essayez-les d'abord
sur une machine de test.

Licence MIT, voir [LICENSE](LICENSE).
