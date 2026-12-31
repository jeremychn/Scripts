#!/bin/bash
# Essais du contrôle avec un vrai Kopia, dans un conteneur jetable qui a pwsh et kopia (Dockerfile à côté) :
#   docker run --rm --hostname srv-demo -v "$PWD/kopia-checkmk:/s:ro" <image> bash /s/tests/essai.sh
export KOPIA_CHECK_FOR_UPDATES=false KOPIA_PASSWORD='Mot de passe LABO "é/@'
B=$(mktemp -d); D=$B/controle; mkdir -p "$D" "$B/src/"{ok,part,vide,vieux,neuf,jamais}; echo a >"$B/src/ok/a"; echo b >"$B/src/vieux/b"; echo n >"$B/src/neuf/n"
k(){ kopia --config-file="$B/client.config" "$@" >/dev/null 2>&1; }
S="$(id -un)@$(hostname)"; echecs=0; n=0
controle(){ env -u KOPIA_PASSWORD pwsh -NoProfile -File "${PS1:-/s/kopia.ps1}" -Dossier "$D" "$@" 2>&1; }
# attendu <état> <texte> <titre> [options] : relit le dépôt, sauf si GARDE=1
attendu(){ local e=$1 t=$2 titre=$3; shift 3; [ "$GARDE" ] || rm -f "$D/etat.json"; r=$(controle "$@"); n=$((n+1))
  if [[ $(wc -l <<<"$r") = 1 && $r == "$e \"Sauvegarde Kopia\" "* && $r == *"$t"* && $r != *LABO* ]]; then echo "ok     $titre"; else echo "ÉCHEC  $titre"; echecs=$((echecs+1)); fi; echo "         $r"; }
liste(){ printf '%s\n' "$@" >"$D/dossiers.txt"; }

k repository create filesystem --path "$B/depot"; cp "$(command -v kopia)" "$D/kopia.exe"
k snapshot create "$B/src/ok"
attendu 3 "Vérification impossible" "liste absente"
liste '# rien'; attendu 3 "aucun dossier attendu" "liste vide"
liste "n'importe quoi"; attendu 3 "ligne illisible" "liste mal écrite"
liste "$S:$B/src/ok"; attendu 3 "non connecté" "connexion absente"
# Commande du README
kopia --config-file="$D/repository.config" --no-use-keyring --disable-file-logging repository connect from-config --file="$B/client.config" --readonly --cache-directory="$D/cache" >/dev/null 2>&1 || echo "connexion en échec"
grep -q '"readonly": true' "$D/repository.config" || { echo "ÉCHEC  connexion pas en lecture seule"; echecs=1; }
attendu 0 "1 dossier(s) sauvegardé(s), le plus ancien il y a 0 h" "sauvegarde du jour"
liste "${S^^}:$B/src/ok"; attendu 0 "sauvegardé(s)" "majuscules dans le nom de la machine"
liste "$S:$B/src/ok" "$S:$B/src/jamais"; attendu 2 "jamais : aucune sauvegarde" "dossier jamais sauvegardé"
k snapshot create "$B/src/absent"; liste "$S:$B/src/absent"; attendu 2 "aucune sauvegarde" "dossier introuvable, sauvegarde en échec"
liste "$S:$B/src/ok"
k snapshot create "$B/src/vide"; attendu 1 "vide : absent de dossiers.txt" "dossier sauvegardé mais pas suivi"
liste "$S:$B/src/ok" "- $S:$B/src/vide"; attendu 0 "1 dossier(s)" "dossier laissé de côté exprès"
liste "$S:$B/src/vide" "- $S:$B/src/ok"; attendu 2 "sauvegarde vide" "dossier source vide"
T=$(date -u -d '-30 hours' +'%Y-%m-%d %H:%M:%S UTC'); k snapshot create "$B/src/vieux" --start-time="$T" --end-time="$T"
liste "$S:$B/src/vieux" "- $S:$B/src/ok" "- $S:$B/src/vide"; attendu 2 "il y a 30 h (maximum 26 h)" "sauvegarde arrêtée depuis 30 h"
liste "$S:$B/src/vieux | 74" "- $S:$B/src/ok" "- $S:$B/src/vide"; attendu 0 "il y a 30 h" "même âge, 74 h permises"
echo p >"$B/src/part/p"; echo q >"$B/src/part/q"; chmod 000 "$B/src/part/q"; k snapshot create "$B/src/part"
liste "$S:$B/src/part" "- $S:$B/src/vieux" "- $S:$B/src/ok" "- $S:$B/src/vide"; attendu 1 "1 fichier(s) ou dossier(s) non sauvegardé(s)" "fichier illisible"
k policy set "$B/src/part" --ignore-file-errors=true; k snapshot create "$B/src/part"; attendu 0 "1 erreur(s) ignorée(s)" "erreur ignorée par réglage, signalée"
T=$(date -u -d '+5 hours' +'%Y-%m-%d %H:%M:%S UTC'); k snapshot create "$B/src/neuf" --start-time="$T" --end-time="$T"
liste "$S:$B/src/neuf" "- $S:$B/src/part" "- $S:$B/src/vieux" "- $S:$B/src/ok" "- $S:$B/src/vide"; attendu 3 "dans le futur" "horloge fausse"

# Point de reprise d'une sauvegarde longue, vrai format de Kopia, âge en minutes
reprise(){ faux 'echo "[{\"source\":{\"host\":\"'"$(hostname)"'\",\"userName\":\"'"$(id -un)"'\",\"path\":\"'"$B/src/ok"'\"},\"endTime\":\"'"$(date -u -d "-$1 minutes" +%FT%TZ)"'\",\"incomplete\":\"'"$2"'\",\"rootEntry\":{\"summ\":{\"files\":'"$3"',\"incomplete\":\"'"$2"'\"}}}]"'; }
faux(){ rm -f "$D/kopia.exe"; printf '#!/bin/sh\n%s\n' "$1" >"$D/kopia.exe"; chmod +x "$D/kopia.exe"; }
liste "$S:$B/src/ok"
reprise 100 checkpoint 3; attendu 0 "sauvegarde en cours" "sauvegarde longue, point de reprise récent"
reprise 5 checkpoint 0; attendu 0 "sauvegarde en cours" "sauvegarde longue, premier fichier pas fini"
reprise 130 checkpoint 3; attendu 2 "sauvegarde interrompue" "sauvegarde tuée, point de reprise ancien"
reprise 5 canceled 3; attendu 2 "sauvegarde interrompue" "sauvegarde annulée"
rm "$D/kopia.exe"; cp "$(command -v kopia)" "$D/kopia.exe"

# Lecture gardée une heure : l'âge continue d'avancer, puis le dépôt est relu
liste "$S:$B/src/ok" "- $S:$B/src/neuf" "- $S:$B/src/part" "- $S:$B/src/vieux" "- $S:$B/src/vide"
attendu 0 "" "avant coupure du dépôt"
mv "$B/depot" "$B/coupe"
GARDE=1 attendu 0 "" "dépôt coupé depuis moins d'une heure : dernière lecture gardée"
recule(){ sed -i "s/\"Quand\": \"[^\"]*\"/\"Quand\": \"$(date -u -d "-$1 minutes" +%FT%T)\"/" "$D/etat.json"; }
recule 61; GARDE=1 attendu 3 "pas pu lire le dépôt" "dépôt coupé depuis une heure"
mv "$B/coupe" "$B/depot"; GARDE=1 attendu 3 "pas pu lire" "échec gardé 10 minutes"
recule 11; GARDE=1 attendu 0 "" "dépôt revenu"
echo '{"Quand' >"$D/etat.json"; GARDE=1 attendu 0 "" "fichier d'état abîmé"
echo -n bWF1dmFpcw== >"$D/repository.config.kopia-password"; attendu 3 "mot de passe du dépôt refusé" "mauvais mot de passe"
rm "$D/repository.config.kopia-password"; attendu 3 "Vérification impossible" "mot de passe absent"
faux(){ printf '#!/bin/sh\n%s\n' "$1" >"$D/kopia.exe"; }
faux 'sleep 60'; attendu 3 "pas répondu en 2 s" "Kopia bloqué" -DelaiS 2
faux 'echo "cle LABO" >&2; exit 1'; attendu 3 "code 1" "message de Kopia jamais recopié"
faux 'echo'; attendu 3 "illisible" "réponse vide"
faux 'echo "[]"'; attendu 2 "aucune sauvegarde" "dépôt vide"
faux 'echo "[{\"source\":{\"host\":\"'"$(hostname)"'\",\"userName\":\"'"$(id -un)"'\",\"path\":\"'"$B/src/ok"'\"},\"endTime\":\"'"$(date -u +%FT%T.123456789Z)"'\"}]"'; attendu 3 "bilan de la sauvegarde illisible" "format de Kopia changé"
rm "$D/kopia.exe"; attendu 3 "Vérification impossible" "kopia.exe absent"
echo "$n essais, $echecs échec(s)"; [ $echecs = 0 ]
