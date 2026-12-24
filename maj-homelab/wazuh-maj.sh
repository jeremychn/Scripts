#!/bin/bash
# SPDX-License-Identifier: MIT
# Mise à jour d'un Wazuh tout-en-un (indexer, manager, Filebeat, dashboard), lancé en root.
# Suit la doc officielle « Upgrading central components » ; les fichiers de config existants sont gardés.
#   $1 : version cible (ex. 4.14.9)   $2 : version du module Filebeat (défaut 0.5)
set -uo pipefail
V=${1:?version cible, ex. 4.14.9}; FB=${2:-0.5}
C=/etc/wazuh-indexer/certs
q() { curl -s --cacert $C/root-ca.pem --cert $C/admin.pem --key $C/admin-key.pem "https://127.0.0.1:9200/$1" "${@:2}"; }
J='Content-Type: application/json'
alloc() { q "_cluster/settings" -XPUT -H "$J" -d "{\"persistent\":{\"cluster.routing.allocation.enable\":\"$1\"}}"; echo; }
etat() { q "_cluster/health" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["status"], "non alloues", d["unassigned_shards"])' 2>/dev/null; }
attendre() { for _ in $(seq 60); do s=$(etat) && [ "${s%% *}" != red ] && { echo "indexer $s"; return 0; }; sleep 5; done; echo "ECHEC indexer ne repond pas"; return 1; }
arret() { echo "ECHEC $1 : mise a jour a moitie faite, des services Wazuh sont arretes ; corriger ou revenir a l'instantane"; exit 1; }
inst() { DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold "$@"; }
echo "== DEBUT wazuh $V"
apt-get update -qq
apt-cache policy wazuh-manager | sed -n 2,3p
[[ $(apt-cache madison wazuh-manager) == *" ${V}-1 "* ]] || { echo "ECHEC version ${V}-1 absente du dépôt"; exit 1; }
# remis en hold même après un échec : sinon le prochain full-upgrade monterait Wazuh sans procédure
trap 'apt-mark hold wazuh-manager wazuh-indexer wazuh-dashboard' EXIT
apt-mark unhold wazuh-manager wazuh-indexer wazuh-dashboard
echo "== PREPARATION"
/usr/share/wazuh-indexer/bin/indexer-security-init.sh --options "-backup /etc/wazuh-indexer/opensearch-security -icl -nhnv" | tail -1
systemctl stop filebeat wazuh-dashboard
alloc primaries; q "_flush" -XPOST; echo
systemctl stop wazuh-manager
echo "== INDEXER"
systemctl stop wazuh-indexer
inst "wazuh-indexer=${V}-1" || arret indexer
grep -E '^-Xm[sx]' /etc/wazuh-indexer/jvm.options
systemctl daemon-reload; systemctl enable wazuh-indexer; systemctl start wazuh-indexer
attendre || arret "demarrage de l'indexer"
/usr/share/wazuh-indexer/bin/indexer-security-init.sh | tail -1
alloc all
echo "== MANAGER (le paramétrage prend plusieurs minutes)"
inst "wazuh-manager=${V}-1" || arret manager
systemctl daemon-reload; systemctl enable wazuh-manager; systemctl start wazuh-manager
echo "== FILEBEAT"
curl -sf "https://packages.wazuh.com/4.x/filebeat/wazuh-filebeat-${FB}.tar.gz" | tar -xz -C /usr/share/filebeat/module && echo "module $FB OK" || echo "ECHEC module filebeat"
curl -sfo /etc/filebeat/wazuh-template.json "https://raw.githubusercontent.com/wazuh/wazuh/v${V}/extensions/elasticsearch/7.x/wazuh-template.json" \
  && chmod go+r /etc/filebeat/wazuh-template.json && echo "template OK" || echo "ECHEC template"
cp -a /etc/filebeat/filebeat.yml /etc/filebeat/filebeat.yml.old
inst filebeat | tail -1
cp -a /etc/filebeat/filebeat.yml.old /etc/filebeat/filebeat.yml
systemctl daemon-reload; systemctl enable filebeat; systemctl restart filebeat
filebeat setup --pipelines 2>&1 | tail -1
filebeat setup --index-management -E output.logstash.enabled=false 2>&1 | tail -1
T=$(filebeat test output 2>&1 | grep 'talk to server'); echo "$T"
[[ $T == *OK* ]] || echo "ECHEC filebeat ne joint pas l'indexer"
echo "== DASHBOARD"
inst "wazuh-dashboard=${V}-1" || arret dashboard
systemctl daemon-reload; systemctl enable wazuh-dashboard; systemctl restart wazuh-dashboard
echo "== CONTROLE"
sleep 30
for s in wazuh-manager wazuh-indexer wazuh-dashboard filebeat; do
  e=$(systemctl is-active $s); echo "$s $e"; [ "$e" = active ] || echo "ECHEC $s $e"
done
/var/ossec/bin/wazuh-control info | grep VERSION
echo "cluster $(etat)"
/var/ossec/bin/wazuh-analysisd -t 2>&1 | grep -E "ERROR|CRITICAL" | tail -5
echo "agents actifs : $(/var/ossec/bin/agent_control -l | grep -c Active)"
echo "== FIN wazuh"
