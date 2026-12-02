#!/bin/bash
# SPDX-License-Identifier: MIT
# Lancé en root sur un nœud Proxmox.
#   snap <nom-vm> <nom-instantané> : instantané d'une VM du cluster, quel que soit son nœud
#   agent <version> <nœud>... : agent Wazuh à cette version sur les nœuds, par rebond SSH du cluster
#   ct <nom-ct> : lance la mise à jour d'un conteneur LXC de ce nœud, détachée (survit à une coupure SSH)
#   ctlog <nom-ct> : résultat de cette mise à jour
set -uo pipefail
case "${1:-}" in
snap)
  echo "== DEBUT instantane"
  read -r N ID < <(pvesh get /cluster/resources --type vm --output-format json | python3 -c '
import json,sys
v=[x for x in json.load(sys.stdin) if (x.get("name") or "").lower()==sys.argv[1].lower()]
print(v[0]["node"], v[0]["vmid"]) if v else None' "$2")
  [ -n "${ID:-}" ] || { echo "ECHEC VM $2 introuvable"; exit 1; }
  echo "VM $2 : $ID sur $N"
  pvesh create /nodes/"$N"/qemu/"$ID"/snapshot --snapname "$3" --description "avant mise a jour"
  for _ in $(seq 30); do pvesh get /nodes/"$N"/qemu/"$ID"/snapshot --output-format json | grep -q "\"$3\"" && break; sleep 2; done
  pvesh get /nodes/"$N"/qemu/"$ID"/snapshot --output-format json | grep -q "\"$3\"" && echo "instantane $3 OK" || echo "ECHEC instantane"
  ;;
agent)
  V=$2; shift 2
  echo "== DEBUT agents pve"
  for n in "$@"; do
    # depuis PVE 8, les clés d'hôte du cluster sont rangées par nœud
    ssh -o BatchMode=yes -o ConnectTimeout=5 -o HostKeyAlias="$n" -o UserKnownHostsFile="/etc/pve/nodes/$n/ssh_known_hosts" "root@$n" "
      apt-get update -qq; apt-mark unhold wazuh-agent >/dev/null
      DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold wazuh-agent=${V}-1 2>&1 | tail -1
      apt-mark hold wazuh-agent >/dev/null; systemctl restart wazuh-agent; sleep 3
      echo \"\$(hostname) agent \$(systemctl is-active wazuh-agent) \$(dpkg-query -W -f='\${Version}' wazuh-agent)\"" 2>&1 | tail -3 || echo "ECHEC $n"
  done
  echo "== FIN agents pve"
  ;;
ct|ctlog)
  echo "== DEBUT conteneur $2"
  read -r N ID < <(pvesh get /cluster/resources --type vm --output-format json | python3 -c '
import json,sys
v=[x for x in json.load(sys.stdin) if x.get("type")=="lxc" and (x.get("name") or "").lower()==sys.argv[1].lower()]
print(v[0]["node"], v[0]["vmid"]) if v else None' "$2")
  [ -n "${ID:-}" ] || { echo "ECHEC conteneur $2 introuvable"; exit 1; }
  [ "$N" = "$(hostname)" ] || { echo "ECHEC conteneur $2 sur $N, lancer depuis ce noeud"; exit 1; }
  if [ "$1" = ct ]; then
    # détaché : si le conteneur porte le VPN de cette session, la coupure ne tue pas apt
    pct exec "$ID" -- systemd-run --unit maj-ct --collect bash -c \
      'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold full-upgrade > /var/log/maj-ct.log 2>&1; echo "code $?" >> /var/log/maj-ct.log' \
      && echo "mise a jour de $2 ($ID) lancee"
  else
    # shellcheck disable=SC2016  # le script s'exécute dans le conteneur
    pct exec "$ID" -- bash -c '[ "$(systemctl is-active maj-ct 2>/dev/null)" = active ] && echo "encore en cours"; grep -E "mis à jour|upgraded,|^code" /var/log/maj-ct.log; command -v netbird >/dev/null && netbird version && netbird status | grep -E "Management|Signal|Peers count"'
  fi
  ;;
*) echo "usage : pve.sh snap <vm> <nom> | agent <version> <noeud>... | ct|ctlog <conteneur>"; exit 1 ;;
esac
