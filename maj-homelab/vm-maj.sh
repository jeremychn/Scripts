#!/bin/bash
# SPDX-License-Identifier: MIT
# Mises à jour d'une VM Debian ou Ubuntu, lancé en root.
#   $1 : version de l'agent Wazuh à poser (ex. 4.14.9), "-" = l'agent ne bouge pas
#   $2 : "reboot" pour redémarrer si le système le demande
set -uo pipefail
AGENT=${1:--}; REBOOT=${2:-}; [ "$AGENT" = - ] && AGENT=
echo "== DEBUT $(hostname) noyau en service $(uname -r)"
OK=oui
# Error-Mode=any : sans lui, un dépôt injoignable n'est qu'un avertissement et apt « réussit » sans rien voir
apt-get update -qq -o APT::Update::Error-Mode=any || { echo "ECHEC apt-get update"; OK=; }
# full-upgrade ne doit jamais monter Wazuh : le serveur a sa procédure, l'agent ne doit pas dépasser le serveur
for p in wazuh-agent wazuh-manager wazuh-indexer wazuh-dashboard; do
  dpkg -s "$p" >/dev/null 2>&1 && apt-mark hold "$p" >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confold full-upgrade 2>&1 \
  | grep -E 'mis à jour|upgraded,|^(Paramétrage|Setting up) (linux-image|.*mariadb)'
[ "${PIPESTATUS[0]}" -eq 0 ] || { echo "ECHEC full-upgrade, voir /var/log/apt/term.log"; OK=; }
if [ -n "$AGENT" ] && dpkg -s wazuh-agent >/dev/null 2>&1; then
  apt-mark unhold wazuh-agent >/dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold "wazuh-agent=${AGENT}-1" 2>&1 | tail -1 \
    || echo "ECHEC agent"
  apt-mark hold wazuh-agent >/dev/null
  systemctl restart wazuh-agent; sleep 3
fi
dpkg -s wazuh-agent >/dev/null 2>&1 && echo "agent $(systemctl is-active wazuh-agent) $(dpkg-query -W -f='${Version}' wazuh-agent)"
echo "noyau le plus récent installé : $(printf '%s\n' /boot/vmlinuz-* | sort -V | tail -1)"
if [ -z "$OK" ]; then
  echo "== FIN $(hostname) : ECHEC, pas de redémarrage"   # paquets peut-être à moitié configurés
elif [ -f /var/run/reboot-required ]; then
  if [ "$REBOOT" = reboot ]; then echo "== FIN $(hostname) : REBOOT"; systemctl reboot
  else echo "== FIN $(hostname) : reboot requis, non fait"; fi
else
  echo "== FIN $(hostname) : pas de reboot requis"
fi
