# Switch MikroTik de petit site en VLAN

Script RouterOS pour un switch MikroTik 8 ports derrière un pare-feu : VLAN 10 non tagué et VLAN 150 tagué sur tous les ports, pour qu'un poste ou une borne Wi‑Fi se branche n'importe où.

Explications : [Configurer un switch MikroTik de petit site en VLAN](https://jeremychn.fr/tutos/mikrotik-switch/).

## Prérequis

- Switch MikroTik sous RouterOS 7, remis à zéro sans configuration par défaut.
- Winbox, connexion par adresse MAC depuis `ether1`.

## Utilisation

1. Remplacer `<mot de passe>`, le nom et les adresses `10.0.10.x` dans `switch-petit-site.rsc`.
2. Glisser le fichier dans **Files** de Winbox, puis :

   ```
   /import file-name=switch-petit-site.rsc verbose=yes
   ```
3. Supprimer le fichier du switch : il contient le mot de passe.

Tout ce qui touche `ether1` est appliqué à la fin, en tâche de fond (`:execute`) : la coupure de Winbox n'interrompt pas l'import.
