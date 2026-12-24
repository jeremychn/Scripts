# Gestion des clés FIDO2 (Entra ID)

`gestion_cles_fido2.py` est une petite application Windows (Python, Tkinter) pour gérer les clés de sécurité
FIDO2 d'un tenant Microsoft Entra ID : voir toutes les clés, en enregistrer une au nom d'un utilisateur,
la retirer, la réinitialiser, et tenir le stock de clés physiques.

L'enregistrement passe par l'API Microsoft Graph qui permet d'inscrire une clé à la place de l'utilisateur
(en préversion chez Microsoft) : l'utilisateur reçoit une clé déjà prête et un PIN provisoire à changer.

## Aperçu

![Onglet Clés](captures/capture-cles.png)

| Onglet Comptes | Clic droit sur une clé | Clic droit dans le stock | Ajouter au stock |
|---|---|---|---|
| ![Onglet Comptes](captures/capture-comptes.png) | ![Menu d'une clé](captures/capture-menu-cle.png) | ![Menu du stock](captures/capture-menu-stock.png) | ![Ajouter au stock](captures/capture-ajout-stock.png) |

Comptes et adresses fictifs.

## Prérequis

- Windows 10 ou 11, Python 3.9 ou plus (avec Tkinter, inclus dans l'installeur python.org).
- Un compte Entra avec le rôle **Administrateur d'authentification**.
- La méthode « Clé d'accès (FIDO2) » activée dans Entra pour les utilisateurs concernés.
- Facultatif, pour une lecture rapide de l'inventaire : la permission `AuditLog.Read.All` et un rôle
  **Lecteur de rapports**, **Lecteur de sécurité** ou **Lecteur général**. Sans eux, l'application lit
  tous les comptes un par un, en plus long.

La connexion utilise l'application publique « Microsoft Graph Command Line Tools » (celle de `Connect-MgGraph`).
Pour utiliser une application inscrite dans votre tenant : variables d'environnement `FIDO_APP_CLIENT_ID`
et `FIDO_APP_TENANT`.

## Lancement

Double-clic sur `Lancer.bat` : il installe les dépendances au premier lancement (`requirements.txt`) puis
démarre l'application **en administrateur** (demande UAC).

Les droits administrateur Windows servent à parler directement à la clé : l'application pose elle-même
un PIN provisoire aléatoire, sans la fenêtre de sécurité Windows, et peut réinitialiser une clé.
Sans ces droits, l'ajout passe par la fenêtre de sécurité Windows et le PIN est saisi à la main.

## Utilisation

| Onglet / action | Effet |
|---|---|
| **Clés** | Toutes les clés FIDO2 du tenant : clés physiques, clés d'accès Authenticator, Windows Hello ou synchronisées |
| **Comptes** | Tous les comptes, avec ou sans clé, et leurs méthodes enregistrées ; filtre « sans clé physique » pour suivre un déploiement |
| **Stock** | Les clés physiques et leur état : En stock, Attribuée, À récupérer, Perdue, HS |
| Clic droit sur un compte › Ajouter une clé | Reconnaît la clé branchée (n° USB enregistré à l'ajout au stock, sinon n° gravé demandé), pose un PIN provisoire, enregistre la clé sur le compte, propose la fiche de remise à imprimer |
| Ajouter un lot (CSV) | Même chose pour une liste `UPN;NumeroCle` ; les clés déjà enregistrées sont ignorées, une clé branchée qui n'est pas celle de la ligne est refusée |
| Retirer la sélection | Une seule question : clé rendue (repasse « En stock » et réinitialisation guidée enchaînée) ou non rendue (« À récupérer ») |
| Clic droit › Remplacer la clé (perdue) | Retire l'ancienne clé, la note « Perdue », enregistre la suivante |
| Clic droit › Code temporaire (TAP) | Passe d'accès temporaire : 8 h et plusieurs connexions, ou 1 h et une seule |
| Ajouter au stock | Clés une par une : branchement, lecture du n° USB et du modèle, réinitialisation si besoin, saisie du n° gravé (douchette 2D ou clavier), « Suivant » pour la clé d'après |
| Clic droit dans le stock › Renommer | Change le n° d'une clé du stock (ex. ancien n° CLE-0001 → n° gravé) ; refusé si la clé est enregistrée sur un compte |
| Identifier la clé branchée | Retrouve le numéro et le porteur de la clé, sans PIN ni appui (par son n° USB, sinon par l'identifiant enregistré par l'application) |
| Réinitialiser une clé physique | Efface les identifiants et le PIN de la clé (retirer, rebrancher, toucher). Après un retrait ou un ajout, refuse si la clé rebranchée n'est pas celle attendue (n° USB) |
| Actualiser / Relecture complète | Relit l'inventaire ; la relecture complète inclut les comptes désactivés (clés à récupérer). Le rapport d'Entra a jusqu'à 36 h de retard : les comptes porteurs d'après le stock sont lus en plus |

Les étapes qui demandent d'agir sur la clé (brancher, retirer, toucher) s'affichent dans une fenêtre au
centre de l'application.

« Retirer » coupe l'accès dans Entra ; si la clé est rendue, l'application enchaîne sur sa
réinitialisation, qui la vide pour la réattribuer.
L'enregistrement au nom d'un utilisateur ne marche pas sur son propre compte (Microsoft le refuse).
Une clé déjà utilisée est détectée au moment d'un ajout, et l'application propose de la réinitialiser.

## Fichiers créés dans le dossier

Tous ignorés par Git :

- `cache-cles.json` : dernier inventaire, affiché au lancement (noms et adresses des comptes) ;
- `stock-cles.json` : le stock de clés physiques (abîmé, l'application refuse de démarrer plutôt que de
  repartir d'un stock vide) ;
- `journal-cles.csv` : chaque action, avec l'opérateur et le résultat (jamais de PIN ni de code) ;
- `erreurs.log` : détail technique des erreurs.

Si l'un d'eux est ouvert dans Excel, l'application demande de le fermer puis réessaie.

Les PIN provisoires n'apparaissent qu'à l'écran et sur la fiche de remise, ouverte depuis un fichier
temporaire effacé au bout de 5 minutes, ou au lancement suivant après un plantage. Un code temporaire copié
est retiré du presse-papiers au bout d'une minute (l'historique Windows + V, s'il est activé, le garde).

## Limites

- L'API d'enregistrement au nom d'un utilisateur est en préversion chez Microsoft.
- Le numéro gravé sur la clé n'est pas lisible par logiciel : il est saisi une fois, à l'ajout au stock
  (le code DataMatrix gravé à côté contient ce numéro, une douchette 2D le saisit directement).
  L'application l'associe au n° de série USB de la clé, propre à chaque clé Thales : ensuite, brancher
  la clé suffit à la reconnaître. Une clé sans n° USB lisible (YubiKey par défaut) n'est reconnue que si
  elle a été enregistrée sur un compte par l'application.
- Testé avec des clés Thales eToken FIDO et YubiKey, pas avec tous les modèles.

## Contrôle

`python test_gestion.py` vérifie la logique hors interface (inventaire, stock, données envoyées à Entra et à la clé).
