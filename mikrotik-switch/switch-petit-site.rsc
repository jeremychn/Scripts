# SPDX-License-Identifier: MIT
# Switch MikroTik 8 ports de petit site : VLAN 10 non tagué et VLAN 150 tagué sur tous les ports.
# A importer sur un switch remis à zéro (/system reset-configuration no-defaults=yes skip-backup=yes),
# connecté en Winbox par adresse MAC depuis ether1 : /import file-name=switch-petit-site.rsc verbose=yes
# Remplacer <mot de passe> et les adresses 10.0.10.x avant l'import ; supprimer le fichier ensuite.

/system identity set name=SW-SITE
/user set admin password="<mot de passe>"
/ip service disable telnet,ftp,www,api,api-ssl
/tool mac-server set allowed-interface-list=none
/tool mac-server mac-winbox set allowed-interface-list=all

/interface bridge add name=bridge1 vlan-filtering=no
/interface bridge port
add bridge=bridge1 interface=ether2 pvid=10
add bridge=bridge1 interface=ether3 pvid=10
add bridge=bridge1 interface=ether4 pvid=10
add bridge=bridge1 interface=ether5 pvid=10
add bridge=bridge1 interface=ether6 pvid=10
add bridge=bridge1 interface=ether7 pvid=10
add bridge=bridge1 interface=ether8 pvid=10
/interface bridge vlan
add bridge=bridge1 vlan-ids=10 tagged=bridge1 untagged=ether2,ether3,ether4,ether5,ether6,ether7,ether8
add bridge=bridge1 vlan-ids=150 tagged=ether2,ether3,ether4,ether5,ether6,ether7,ether8

/interface vlan add interface=bridge1 name=vlan10-mgmt vlan-id=10
/ip address add address=10.0.10.253/24 interface=vlan10-mgmt
/ip route add gateway=10.0.10.254
/ip dns set servers=10.0.10.254
/system clock set time-zone-name=Europe/Paris
/system ntp client set enabled=yes servers=10.0.10.254

:execute script="/interface bridge port add bridge=bridge1 interface=ether1 pvid=10; /interface bridge vlan set [find vlan-ids=10] untagged=ether1,ether2,ether3,ether4,ether5,ether6,ether7,ether8; /interface bridge vlan set [find vlan-ids=150] tagged=ether1,ether2,ether3,ether4,ether5,ether6,ether7,ether8; /interface bridge set bridge1 vlan-filtering=yes"
