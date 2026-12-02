# SPDX-License-Identifier: MIT
# Copier en hotes.psd1 (ignoré par Git) et remplir avec les vraies valeurs.
# Auth : 'cle' = clés listées dans Cles (YubiKey possible), 'mdp' = mot de passe seul.
@{
    Cles  = @('~/.ssh/id_ed25519_sk')

    # Nœud Proxmox joignable en SSH : instantanés, rebond vers les autres nœuds,
    # et conteneurs LXC de ce nœud à mettre à jour (nom dans Proxmox, casse ignorée)
    Pve   = @{ Ip = '192.0.2.11'; User = 'root'; Auth = 'mdp'; Noeuds = @('pve1', 'pve2', 'pve3'); Ct = @('vpn') }

    # Manager Wazuh tout-en-un ; NomVm = nom de la VM dans Proxmox (casse ignorée)
    Wazuh = @{ Ip = '192.0.2.30'; User = 'admin'; Auth = 'mdp'; NomVm = 'wazuh' }

    # VM mises à jour une par une, dans cet ordre (la suivante attend le retour de la précédente)
    Vm    = @(
        @{ Nom = 'vm-1'; Ip = '192.0.2.21'; User = 'admin'; Auth = 'cle' }
        @{ Nom = 'vm-2'; Ip = '192.0.2.22'; User = 'admin'; Auth = 'cle' }
    )

    # Agents mis à jour depuis le manager (paquet WPK) : postes Windows, par ID d'agent
    AgentsWpk = @()
}
