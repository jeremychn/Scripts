# Lire les rapports DMARC

Résume des rapports DMARC agrégés (RUA) : nombre de messages par IP source, disposition appliquée, alignement DKIM et SPF, signatures DKIM.

Explications : [Sécuriser un domaine mail avec SPF, DKIM et DMARC](https://jeremychn.fr/tutos/domaine-mail/).

## Prérequis

- Python 3.8 ou plus, bibliothèque standard seule.
- Les rapports reçus à l'adresse `rua=` de l'enregistrement DMARC (`.xml`, `.xml.gz` ou `.zip`).

## Utilisation

```
python lire_dmarc.py rapport.xml.gz autre.zip dossier-des-rapports/
```

Un fichier illisible est signalé, laissé hors du total, et le script sort avec le code 1.

Une IP inconnue avec `fail` partout est soit un service légitime oublié dans le SPF (outil d'envoi, copieur), soit une usurpation : c'est ce qu'il faut regarder avant de passer la politique à `quarantine` puis `reject`.
