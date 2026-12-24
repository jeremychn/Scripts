"""Gestion des clés FIDO2 dans Entra ID.

Onglet « Clés » : toutes les clés FIDO2 du tenant (ajout au nom d'un utilisateur, une par une
ou par lot CSV, retrait, export). Onglet « Comptes » : tous les comptes, avec ou sans clé,
pour suivre le déploiement. Réinitialisation d'une clé physique pour la réattribuer.
Chaque action est tracée dans journal-cles.csv ; l'inventaire est gardé dans cache-cles.json.

Prérequis : Windows 10/11, Python 3.9+, rôle Administrateur d'authentification.
Lecture rapide par le rapport d'inscription Entra : permission AuditLog.Read.All et un rôle
Lecteur de rapports, Lecteur de sécurité ou Lecteur général ; sinon lecture complète, plus lente.
La réinitialisation d'une clé physique demande de lancer l'application en administrateur.
"""
import csv
import ctypes
import datetime
import glob
import json
import os
import queue
import re
import secrets
import sys
import tempfile
import threading
import time
import traceback
import tkinter as tk
from concurrent.futures import ThreadPoolExecutor
from tkinter import filedialog, messagebox, simpledialog, ttk
from urllib.parse import quote
import webbrowser

import msal
import requests
from fido2.utils import websafe_encode

# Application publique « Microsoft Graph Command Line Tools » (celle de Connect-MgGraph).
# Remplaçable par l'ID d'une application inscrite dans le tenant.
CLIENT_ID = os.environ.get("FIDO_APP_CLIENT_ID", "14d82eec-204b-4c2f-b7e8-296a70dab67e")
TENANT = os.environ.get("FIDO_APP_TENANT", "organizations")
SCOPES = ["UserAuthenticationMethod.ReadWrite.All", "User.ReadBasic.All"]
SCOPES_RAPPORT = ["AuditLog.Read.All"]
GRAPH = "https://graph.microsoft.com"
ORIGIN = "https://login.microsoft.com"
DOSSIER = os.path.dirname(os.path.abspath(__file__))
JOURNAL = os.path.join(DOSSIER, "journal-cles.csv")
CACHE = os.path.join(DOSSIER, "cache-cles.json")
STOCK = os.path.join(DOSSIER, "stock-cles.json")
PARALLELE = 4  # appels $batch simultanés

COLONNES_CLES = [("nom", "Utilisateur", 200), ("upn", "Compte", 240), ("cle", "N° / nom de la clé", 150),
                 ("type", "Type", 160), ("modele", "Modèle", 220), ("date", "Enregistrée le", 100)]
COLONNES_COMPTES = [("nom", "Utilisateur", 200), ("upn", "Compte", 240), ("cles", "Clé(s) physique(s)", 160),
                    ("authenticator", "Authenticator", 100), ("methodes", "Méthodes enregistrées", 420)]
NOMS_METHODES = {
    "passKeyDeviceBound": "Clé d'accès (clé physique)",
    "passKeyDeviceBoundAuthenticator": "Clé d'accès (Authenticator)",
    "passKeyDeviceBoundWindowsHello": "Clé d'accès (Windows Hello)",
    "fido2": "Clé FIDO2",
    "microsoftAuthenticatorPush": "Authenticator (notification)",
    "microsoftAuthenticatorPasswordless": "Authenticator (sans mot de passe)",
    "softwareOneTimePasscode": "Code OTP (appli)",
    "hardwareOneTimePasscode": "Jeton OTP matériel",
    "windowsHelloForBusiness": "Windows Hello Entreprise",
    "mobilePhone": "Téléphone (SMS/appel)",
    "alternateMobilePhone": "Téléphone secondaire",
    "officePhone": "Téléphone bureau",
    "email": "E-mail",
    "temporaryAccessPass": "Passe d'accès temporaire",
    "securityQuestion": "Questions de sécurité",
}

# Modèles des clés les plus répandues, par AAGUID (liste Microsoft « FIDO2 security key vendors », 12/2026).
# Complétée à l'usage par les modèles vus dans Entra et le stock.
MODELES = {
    # Thales
    "a6c5f5d8-2ad0-48b6-8257-e502c8970931": "eToken FIDO NFC Enterprise",
    "b113a455-cfb6-4c17-8cba-cd952feb7d48": "eToken FIDO NFC",
    "efb96b10-a9ee-4b6c-a4a9-d32125ccd4a4": "SafeNet eToken FIDO",
    "74820b05-a6c9-40f9-8fb0-9f86aca93998": "SafeNet eToken Fusion",
    "23786452-f02d-4344-87ed-aaf703726881": "SafeNet eToken Fusion CC",
    "9152406a-de8e-46dd-8685-3875c067e486": "SafeNet eToken Fusion NFC 930C FIDO2.1",
    "050dd0bc-ff20-4265-8d5d-305c4b215192": "eToken Fusion FIPS",
    "10c70715-2a9a-4de1-b0aa-3cff6d496d39": "eToken Fusion NFC FIPS",
    "146e77ef-11eb-4423-b847-ce77864e9411": "eToken Fusion NFC PIV",
    "c3f47802-de73-4dfc-ba22-671fe3304f90": "eToken Fusion NFC PIV Enterprise",
    "d716019a-9f4e-4041-9750-17c78f8ae81a": "eToken Fusion BIO",
    "33d6d7d0-279f-4ef3-96b3-2d3282f4bde6": "Thales eToken Fusion BIO Enterprise",
    "4d41190c-7beb-4a84-8018-adf265a6352d": "Thales IDPrime FIDO Bio",
    # Yubico
    "19083c3d-8383-4b18-bc03-8f1c9ab2fd1b": "YubiKey 5 Series",
    "cb69481e-8ff7-4039-93ec-0a2729a154a8": "YubiKey 5 Series",
    "ee882879-721c-4913-9775-3dfcce97072a": "YubiKey 5 Series",
    "ff4dac45-ede8-4ec2-aced-cf66103f4335": "YubiKey 5 Series",
    "2fc0579f-8113-47ea-b116-bb5a8db9202a": "YubiKey 5 Series with NFC",
    "a25342c0-3cdc-4414-8e46-f4807fca511c": "YubiKey 5 Series with NFC",
    "d7781e5d-e353-46aa-afe2-3ca49f13332a": "YubiKey 5 Series with NFC",
    "fa2b99dc-9e39-4257-8f92-4a30d23c4118": "YubiKey 5 Series with NFC",
    "1ac71f64-468d-4fe0-bef1-0e5f2f551f18": "YubiKey 5 Series with NFC (Enterprise Profile)",
    "41e39911-c669-4811-b860-c6ad0b411b96": "YubiKey 5 Series with NFC (Enterprise Profile)",
    "6ab56fad-881f-4a43-acb2-0be065924522": "YubiKey 5 Series with NFC (Enterprise Profile)",
    "662ef48a-95e2-4aaa-a6c1-5b9c40375824": "YubiKey 5 Series with NFC - Enhanced PIN",
    "c1f9a0bc-1dd2-404a-b27f-8e29047a43fd": "YubiKey 5 FIPS Series with NFC",
    "fcc0118f-cd45-435b-8da1-9782b2da0715": "YubiKey 5 FIPS Series with NFC",
    "a4e9fc6d-4cbe-4758-b8ba-37598bb5bbaa": "Security Key NFC by Yubico",
    "b7d3f68e-88a6-471e-9ecf-2df26d041ede": "Security Key NFC by Yubico",
    "e77e3c64-05e3-428b-8824-0cbeb04b829d": "Security Key NFC by Yubico",
    "0bb43545-fd2c-4185-87dd-feb0b2916ace": "Security Key NFC by Yubico - Enterprise Edition",
    "47ab2fb4-66ac-4184-9ae1-86be814012d5": "Security Key NFC by Yubico - Enterprise Edition",
    "ed042a3a-4b22-4455-bb69-a267b652ae7e": "Security Key NFC by Yubico - Enterprise Edition",
    "b92c3f9a-c014-4056-887f-140a2501163b": "Security Key by Yubico",
    "f8a011f3-8c0a-4d15-8006-17111f9edc7d": "Security Key by Yubico",
    "7409272d-1ff9-4e10-9fc9-ac0019c124fd": "YubiKey Bio Series - FIDO Edition",
    "d8522d9f-575b-4866-88a9-ba99fa02f35b": "YubiKey Bio Series - FIDO Edition",
    "dd86a2da-86a0-4cbe-b462-4bd31f57bc6f": "YubiKey Bio Series - FIDO Edition",
    # Feitian
    "12755c32-8ad1-46eb-881c-e0b38d848b09": "Feitian ePass FIDO Authenticator",
    "78ba3993-d784-4f44-8d6e-cc0a8ad5230e": "Feitian ePass FIDO-NFC",
    "833b721a-ff5f-4d00-bb2e-bdda3ec01e29": "Feitian ePass FIDO2 Authenticator",
    "ee041bce-25e5-4cdb-8f86-897fd6418464": "Feitian ePass FIDO2-NFC Authenticator",
    "77010bd7-212a-4fc9-b236-d2ca5e9d4084": "Feitian BioPass FIDO2 Authenticator",
    # Autres
    "42b4fb4a-2866-43b2-9bf7-6c6669c2e5d3": "Google Titan Security Key v2",
    "ab32f0c6-2239-afbb-c470-d2ef4e254db7": "TOKEN2 FIDO2 Security Key",
    "eabb46cc-e241-80bf-ae9e-96fa6d2975cf": "TOKEN2 PIN Plus Security Key Series",
    "7787a482-13e8-4784-8a06-c7ed49a7aaf4": "Swissbit iShield Key 2",
    "931327dd-c89b-406c-a81e-ed7058ef36c6": "Swissbit iShield Key FIDO2",
    "2cd2f727-f6ca-44da-8f48-5c2e5da000a2": "Nitrokey 3 AM",
}


# --------------------------------------------------------------------------- Graph

class Graph:
    def __init__(self):
        self.app = msal.PublicClientApplication(
            CLIENT_ID, authority=f"https://login.microsoftonline.com/{TENANT}")
        self.session = requests.Session()
        self.compte = None
        self.refus_rapport = None  # raison du refus de AuditLog.Read.All, pour ne pas redemander

    def connecter(self):
        r = self.app.acquire_token_interactive(SCOPES, prompt="select_account")
        if "access_token" not in r:
            raise RuntimeError(r.get("error_description") or r.get("error") or "Connexion refusée")
        upn = r.get("id_token_claims", {}).get("preferred_username", "")
        comptes = self.app.get_accounts(username=upn) or self.app.get_accounts()
        self.compte = comptes[0]
        return upn

    def autoriser_rapport(self):
        """Jeton AuditLog.Read.All : silencieux si déjà accordé, sinon une demande dans le navigateur."""
        r = self.app.acquire_token_silent(SCOPES_RAPPORT, account=self.compte) if self.compte else None
        if r and "access_token" in r:
            return True
        if self.refus_rapport:
            return False
        r = self.app.acquire_token_interactive(SCOPES_RAPPORT, login_hint=(self.compte or {}).get("username"))
        if "access_token" in r:
            return True
        self.refus_rapport = r.get("error_description") or r.get("error") or "refusé"
        return False

    def _jeton(self, scopes):
        r = self.app.acquire_token_silent(scopes, account=self.compte) if self.compte else None
        if not r or "access_token" not in r:
            raise RuntimeError("Session expirée : reconnectez-vous.")
        return r["access_token"]

    def appel(self, methode, chemin, corps=None, scopes=SCOPES):
        for _ in range(6):
            r = self.session.request(methode, f"{GRAPH}/{chemin}", json=corps, timeout=60,
                                     headers={"Authorization": "Bearer " + self._jeton(scopes)})
            if r.status_code == 429:
                time.sleep(int(r.headers.get("Retry-After", "5")))
                continue
            if r.status_code >= 400:
                try:
                    msg = r.json()["error"]["message"]
                except Exception:
                    msg = r.text[:300]
                raise RuntimeError(f"Graph {r.status_code} : {msg}")
            return r.json() if r.content else None
        raise RuntimeError("Microsoft Graph limite les requêtes, réessayez dans quelques minutes.")

    def toutes_pages(self, chemin, scopes=SCOPES):
        res = []
        while chemin:
            d = self.appel("GET", chemin, scopes=scopes)
            res += d["value"]
            chemin = (d.get("@odata.nextLink") or "").replace(GRAPH + "/", "") or None
        return res


# --------------------------------------------------------------------------- Inventaire

AUTHENTICATOR = "Authenticator (téléphone)"
# https://learn.microsoft.com/entra/identity/authentication/how-to-authentication-entra-passkeys-on-windows
WINDOWS_HELLO = {"08987058-cadc-4b81-b6e1-30de50dcbe96", "9ddd1817-af5a-4672-a2b9-3e3dd95000a9",
                 "6028b017-b1d4-4c02-b4b3-afcdafc96bb2"}


def type_cle(m):
    """Seules les vraies clés entrent au stock : une clé d'accès gardée par Windows ou synchronisée n'en est pas une."""
    if (m.get("aaGuid") or "").lower() in WINDOWS_HELLO:
        return "Windows Hello (PC)"
    if "authenticator" in (m.get("model") or "").lower():
        return AUTHENTICATOR
    return "Clé d'accès synchronisée" if m.get("passkeyType") == "synced" else "Clé physique"


def ligne(u, m):
    return {"uid": u["id"], "mid": m["id"], "nom": u.get("displayName") or "",
            "upn": u.get("userPrincipalName") or "", "cle": m.get("displayName") or "",
            "type": type_cle(m), "modele": m.get("model") or "",
            "date": (m.get("createdDateTime") or "")[:10], "aaguid": (m.get("aaGuid") or "").lower()}


def compte(u, methodes):
    return {"uid": u["id"], "nom": u.get("displayName") or "", "upn": u.get("userPrincipalName") or "",
            "methodes": methodes}


def a_cle_fido(methodes):
    return any(m.lower().startswith("passkey") or m.lower() == "fido2" for m in methodes)


def lire_cles(g, users, progression):
    """Clés FIDO2 des comptes donnés, par $batch de 20, PARALLELE appels à la fois, 429 et pannes de Graph rejoués."""
    def traiter_lot(lot):
        reqs = {str(j): {"id": str(j), "method": "GET", "url": f"/users/{u['id']}/authentication/fido2Methods"}
                for j, u in enumerate(lot)}
        trouvees, illisibles, attente, essais = [], 0, list(reqs.values()), 0
        while attente:
            reponses = g.appel("POST", "v1.0/$batch", {"requests": attente})["responses"]
            attente, pause = [], 0
            for r in reponses:
                if r["status"] == 200:
                    trouvees += [ligne(lot[int(r["id"])], m) for m in r["body"]["value"]]
                elif r["status"] in (403, 404):  # administrateur hors du rôle, ou compte supprimé entre-temps
                    illisibles += 1
                elif essais >= 5:  # une clé manquante sans le dire serait pire que pas d'inventaire
                    raise RuntimeError(f"Microsoft Graph répond {r['status']} sur certains comptes, réessayez "
                                       "dans quelques minutes.")
                else:
                    attente.append(reqs[r["id"]])
                    pause = max(pause, int((r.get("headers") or {}).get("Retry-After", 5)))
            if attente:
                essais += 1
                time.sleep(pause)
        return trouvees, illisibles, len(lot)

    lignes, illisibles, faits = [], 0, 0
    with ThreadPoolExecutor(max_workers=PARALLELE) as ex:
        for trouvees, ill, n in ex.map(traiter_lot, [users[i:i + 20] for i in range(0, len(users), 20)]):
            lignes += trouvees
            illisibles += ill
            faits += n
            progression(faits, len(users))
    return lignes, illisibles


def lister(g, progression, complet=False, connus=()):
    """Inventaire : par le rapport d'inscription Entra si possible (seuls les comptes ayant une
    clé d'accès sont lus en détail), sinon lecture complète de tous les comptes.
    connus : comptes porteurs d'après le stock, lus aussi car le rapport a jusqu'à 36 h de retard."""
    rapport, source = None, "lecture complète de tous les comptes"
    if not complet:
        try:
            if g.autoriser_rapport():
                rapport = g.toutes_pages("v1.0/reports/authenticationMethods/userRegistrationDetails",
                                         SCOPES_RAPPORT)
                source = "rapport d'inscription Entra (comptes actifs)"
            else:
                source += f" (rapport non autorisé : {g.refus_rapport})"
        except RuntimeError as e:
            source += f" (rapport indisponible : {e})"

    if rapport is not None:
        users = [{"id": r["id"], "displayName": r.get("userDisplayName"),
                  "userPrincipalName": r.get("userPrincipalName")} for r in rapport]
        comptes = [compte(u, r.get("methodsRegistered") or []) for u, r in zip(users, rapport)]
        cibles = [u for u, r in zip(users, rapport) if a_cle_fido(r.get("methodsRegistered") or [])
                  or (u["userPrincipalName"] or "").lower() in connus]
    else:
        users = g.toutes_pages("v1.0/users?$select=id,displayName,userPrincipalName&$top=999")
        comptes = [compte(u, None) for u in users]
        cibles = users

    lignes, illisibles = lire_cles(g, cibles, progression)
    lignes.sort(key=lambda l: (l["nom"].lower(), l["cle"]))
    comptes.sort(key=lambda c: c["nom"].lower())
    return {"date": datetime.datetime.now().strftime("%d/%m/%Y %H:%M"), "source": source,
            "lignes": lignes, "comptes": comptes, "illisibles": illisibles}


def vue_comptes(comptes, lignes):
    """Une ligne par compte : clés physiques, Authenticator, méthodes enregistrées."""
    par_uid = {}
    for l in lignes:
        par_uid.setdefault(l["uid"], []).append(l)
    res = []
    for c in comptes:
        siennes = par_uid.get(c["uid"], [])
        phys = [l["cle"] for l in siennes if l["type"] == "Clé physique"]
        m = c["methodes"]
        auth = (any(l["type"] == AUTHENTICATOR for l in siennes)
                or (m is not None and any("authenticator" in x.lower() for x in m)))
        res.append({"uid": c["uid"], "nom": c["nom"], "upn": c["upn"], "cles": ", ".join(phys),
                    "authenticator": "Oui" if auth else ("Non" if m is not None else "?"),
                    "methodes": ", ".join(NOMS_METHODES.get(x, x) for x in m) if m is not None
                    else "(inconnues : lecture complète)"})
    return res


def cles_du_compte(g, upn_ou_id):
    """Relit un seul compte : (utilisateur, lignes de ses clés)."""
    u = g.appel("GET", f"v1.0/users/{quote(upn_ou_id)}?$select=id,displayName,userPrincipalName")
    return u, [ligne(u, m) for m in g.appel("GET", f"v1.0/users/{u['id']}/authentication/fido2Methods")["value"]]


def lire_cache():
    try:
        with open(CACHE, encoding="utf-8") as f:
            d = json.load(f)
        if {"date", "lignes", "comptes"} <= set(d):
            return d
    except (OSError, ValueError, TypeError):
        pass
    return None


def insister(chemin, ecrire):
    """Fichier tenu par Excel, un antivirus… : proposer de réessayer. Une erreur ici ferait perdre la suite
    de l'action (PIN ou code temporaire jamais affiché alors qu'Entra est déjà modifié)."""
    while True:
        try:
            return ecrire()
        except OSError as e:
            if not messagebox.askretrycancel("Fichier occupé", f"Écriture impossible : {chemin}\n\n{e}\n\n"
                                             "Fermez-le s'il est ouvert (Excel…), puis réessayez.\n"
                                             "Annuler = continuer sans l'écrire."):
                tracer_erreur(f"Non écrit : {chemin}")
                return None


def ecrire_cache(inv):
    def ecrire():
        with open(CACHE, "w", encoding="utf-8") as f:
            json.dump(inv, f, ensure_ascii=False)
    insister(CACHE, ecrire)


# --------------------------------------------------------------------------- Enregistrement

# Entra écrit parfois « …CredentialIdList » ; python-fido2 n'accepte que l'orthographe WebAuthn « …CredentialIDList »
CREDPROTECT = {"userVerificationOptionalWithCredentialIdList": "userVerificationOptionalWithCredentialIDList"}


def b64url(s):
    return s.replace("+", "-").replace("/", "_").rstrip("=") if isinstance(s, str) else s


def options_creation(g, uid):
    d = g.appel("GET", f"beta/users/{uid}/authentication/fido2Methods/creationOptions(challengeTimeoutInMinutes=10)")
    pk = d["publicKey"]
    pk["challenge"] = b64url(pk["challenge"])
    pk["user"]["id"] = b64url(pk["user"]["id"])
    for c in pk.get("excludeCredentials") or []:
        c["id"] = b64url(c["id"])
    # Clé physique uniquement : Windows ne propose ni Windows Hello ni téléphone
    pk.setdefault("authenticatorSelection", {})["authenticatorAttachment"] = "cross-platform"
    # credProtect au format WebAuthn (userVerificationOptional…), attendu par python-fido2 2.x
    # pour la fenêtre Windows comme pour l'accès direct
    ext = pk.get("extensions") or {}
    if "credentialProtectionPolicy" in ext:
        ext["credentialProtectionPolicy"] = CREDPROTECT.get(ext["credentialProtectionPolicy"],
                                                            ext["credentialProtectionPolicy"])
    return pk


def corps_enregistrement(reponse, nom):
    """reponse : RegistrationResponse de python-fido2 (make_credential)."""
    att = reponse.response
    return {"displayName": nom, "publicKeyCredential": {
        "id": websafe_encode(reponse.raw_id),
        "response": {"clientDataJSON": websafe_encode(bytes(att.client_data)),
                     "attestationObject": websafe_encode(bytes(att.attestation_object))}}}


def enroler(g, uid, nom, hwnd=None):
    """Crée la clé d'accès sur la clé branchée (fenêtre Windows) et l'enregistre sur le compte."""
    from fido2.client import DefaultClientDataCollector
    from fido2.client.windows import WindowsClient
    pk = options_creation(g, uid)
    # allow_hmac_secret : extension demandée par Entra, nécessaire à l'ouverture de session Windows.
    # hwnd : fenêtre de l'appli, pour que la fenêtre de sécurité Windows s'ouvre au premier plan.
    reponse = WindowsClient(DefaultClientDataCollector(ORIGIN), handle=hwnd,
                            allow_hmac_secret=True).make_credential(pk)
    corps = corps_enregistrement(reponse, nom)
    return g.appel("POST", f"beta/users/{uid}/authentication/fido2Methods", corps), corps["publicKeyCredential"]["id"]


# --- Accès direct à la clé (mode administrateur) : PIN posé par l'appli, aucune fenêtre Windows

def cles_branchees():
    from fido2.hid import CtapHidDevice
    for _ in range(3):
        try:
            return list(CtapHidDevice.list_devices())
        except OSError:  # clé retirée pendant la lecture (WinError 433) : on relit, elle aura disparu
            time.sleep(0.2)
    return list(CtapHidDevice.list_devices())


def a_un_pin(dev):
    from fido2.ctap2 import Ctap2
    return bool(Ctap2(dev).info.options.get("clientPin"))


def poser_pin(dev, pin):
    from fido2.ctap2 import Ctap2
    from fido2.ctap2.pin import ClientPin
    ClientPin(Ctap2(dev)).set_pin(pin)


def enroler_direct(g, uid, nom, dev, pin, toucher, enregistrement=lambda: None):
    """Crée la clé d'accès sur dev avec son PIN, sans fenêtre Windows ; toucher() est appelé
    quand la clé attend l'appui de l'utilisateur."""
    from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
    from fido2.ctap2.extensions import CredPropsExtension, CredProtectExtension, HmacSecretExtension

    class Interaction(UserInteraction):
        def prompt_up(self):
            toucher()

        def request_pin(self, permissions, rp_id):
            return pin

        def request_uv(self, permissions, rp_id):
            return True

    pk = options_creation(g, uid)
    client = Fido2Client(dev, DefaultClientDataCollector(ORIGIN), user_interaction=Interaction(),
                         extensions=[HmacSecretExtension(allow_hmac_secret=True), CredProtectExtension(),
                                     CredPropsExtension()])
    reponse = client.make_credential(pk)
    enregistrement()
    corps = corps_enregistrement(reponse, nom)
    return g.appel("POST", f"beta/users/{uid}/authentication/fido2Methods", corps), corps["publicKeyCredential"]["id"]


def numero_neuf(lignes, stock=None):
    """Le numéro qui suit le plus grand connu (Entra et stock)."""
    nums = [int(m.group(1)) for n in [l["cle"] for l in lignes] + list(stock or {})
            if (m := re.fullmatch(r"CLE-(\d+)", n))]
    return f"CLE-{max(nums, default=0) + 1:04d}"


def numero_grave(texte):
    """N° gravé sur la clé, scanné (DataMatrix) ou tapé : « 837 tpp 66 » -> « 837TPP66 »."""
    return re.sub(r"\s+", "", texte or "").upper()


def serie_usb(dev):
    """N° de série USB : propre à chaque clé Thales, lisible sans PIN ni appui (souvent vide sur YubiKey)."""
    return (dev.descriptor.serial_number or "").strip()


def cle_par_usb(stock, usb):
    """N° de la clé du stock qui a ce n° USB, sinon None."""
    return next((n for n, c in stock.items() if usb and c.get("usb") == usb), None)


# --------------------------------------------------------------------------- Passe d'accès temporaire (TAP)

def taps_existants(g, uid):
    return g.appel("GET", f"v1.0/users/{uid}/authentication/temporaryAccessPassMethods")["value"]


def creer_tap(g, uid, minutes, unique):
    return g.appel("POST", f"v1.0/users/{uid}/authentication/temporaryAccessPassMethods",
                   {"lifetimeInMinutes": minutes, "isUsableOnce": unique})


# --------------------------------------------------------------------------- Lecture d'une clé branchée

RP_ID = "login.microsoft.com"


def infos_cle(dev):
    from fido2.ctap2 import Ctap2
    info = Ctap2(dev).info
    return {"aaguid": str(info.aaguid).lower(), "pin": bool(info.options.get("clientPin")), "usb": serie_usb(dev)}


def identifier(ctap, candidats):
    """N° de la clé dont un identifiant enregistré est présent sur la clé, sinon None.
    candidats : {n° : identifiant base64url}. Sans PIN ni appui (up=False) : possible car
    Entra crée ses identifiants en credProtect « userVerificationOptional »."""
    from fido2.ctap import CtapError
    from fido2.utils import websafe_decode
    items = [(n, websafe_decode(c)) for n, c in candidats.items() if c]
    if ctap.info.max_cred_id_length:
        items = [x for x in items if len(x[1]) <= ctap.info.max_cred_id_length]
    taille = max(ctap.info.max_creds_in_list or 1, 1)
    for i in range(0, len(items), taille):
        lot = items[i:i + taille]
        try:
            r = ctap.get_assertion(RP_ID, secrets.token_bytes(32),
                                   allow_list=[{"type": "public-key", "id": cid} for _, cid in lot],
                                   options={"up": False})
        except CtapError as e:
            if e.code == CtapError.ERR.NO_CREDENTIALS:
                continue
            raise
        if not r.credential:  # la clé peut l'omettre quand la liste n'a qu'un élément
            return lot[0][0]
        return next((n for n, cid in lot if cid == r.credential["id"]), None)
    return None


# --------------------------------------------------------------------------- Stock des clés physiques

ETATS = ["En stock", "Attribuée", "À récupérer", "Perdue", "HS"]
COLONNES_STOCK = [("cle", "N° de clé", 110), ("etat", "État", 110), ("upn", "Attribuée à", 260),
                  ("modele", "Modèle", 220), ("maj", "Mis à jour", 130), ("note", "Note", 260)]


def lire_stock():
    try:
        with open(STOCK, encoding="utf-8") as f:
            stock = json.load(f)
        if not isinstance(stock, dict):
            raise ValueError("liste de clés attendue")
        return stock
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:  # repartir d'un stock vide effacerait le vrai à la prochaine écriture
        raise RuntimeError(f"Stock illisible : {STOCK}\n\n{e}\n\nLe fichier n'a pas été modifié. "
                           "Restaurez-le depuis une sauvegarde, ou renommez-le pour repartir d'un stock vide.") from e


def ecrire_stock(stock):
    """Fichier d'à côté puis remplacement : une coupure en pleine écriture laisse l'ancien stock intact."""
    def ecrire():
        provisoire = STOCK + ".tmp"
        with open(provisoire, "w", encoding="utf-8") as f:
            json.dump(stock, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(provisoire, STOCK)
    insister(STOCK, ecrire)


def stock_maj(stock, num, **champs):
    c = stock.setdefault(num, {"etat": "En stock", "upn": "", "modele": "", "note": ""})
    c.update(champs, maj=datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))


def synchro_stock(stock, lignes):
    """Toute clé physique vue dans Entra est « Attribuée » à son compte dans le stock, sauf si elle y est
    notée Perdue, À récupérer ou HS pour ce même compte : l'état mis à la main reste.
    Renvoie le nombre de fiches modifiées."""
    n = 0
    for l in lignes:
        if l["type"] != "Clé physique" or not l["cle"]:
            continue
        c = stock.get(l["cle"])
        if not c or c["etat"] == "En stock" or c["upn"].lower() != l["upn"].lower():
            stock_maj(stock, l["cle"], etat="Attribuée", upn=l["upn"], modele=l["modele"])
            n += 1
    return n


# --------------------------------------------------------------------------- Fiche de remise

def fiche_html(fiches):
    """Fiches A4 à imprimer (une page par clé) : identité, n° de clé, PIN provisoire, consignes, signatures.
    fiches : liste de dicts nom, upn, cle, modele, pin."""
    def esc(t):
        return (str(t or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))

    date = datetime.date.today().strftime("%d/%m/%Y")
    pages = []
    for f in fiches:
        pages.append(f"""<section>
<h1>Remise d'une clé de sécurité</h1>
<table class="id">
<tr><th>Salarié</th><td>{esc(f['nom'])}</td></tr>
<tr><th>Compte</th><td>{esc(f['upn'])}</td></tr>
<tr><th>N° de clé</th><td><b>{esc(f['cle'])}</b></td></tr>
<tr><th>Modèle</th><td>{esc(f['modele'])}</td></tr>
<tr><th>Date de remise</th><td>{date}</td></tr>
</table>
<div class="pin"><span>Code PIN provisoire</span><strong>{esc(f['pin'])}</strong>
<em>À changer dès la première utilisation, puis détruire ce papier ou découper ce cadre.</em></div>
<h2>Utilisation</h2>
<ol>
<li><b>Ouvrir une session Windows :</b> « Options de connexion », icône de clé, insérez la clé,
saisissez le PIN puis touchez la clé quand elle clignote.</li>
<li><b>Office 365 dans un navigateur :</b> choisissez « Se connecter avec une clé de sécurité » ou
« clé d'accès », puis PIN et toucher la clé.</li>
<li><b>Changer le PIN provisoire :</b> Paramètres Windows &gt; Comptes &gt; Options de connexion &gt;
Clé de sécurité &gt; Gérer &gt; Modifier le PIN de la clé de sécurité.</li>
<li>Retirez la clé et verrouillez le poste (touches Windows + L) quand vous le quittez.</li>
<li>Ne prêtez jamais votre clé ni votre PIN. Plusieurs PIN faux de suite bloquent la clé.</li>
<li><b>Clé perdue, oubliée ou bloquée :</b> prévenez tout de suite le service informatique.</li>
</ol>
<p class="eng">Je reconnais avoir reçu la clé ci-dessus, en être responsable et la restituer à mon départ.</p>
<table class="sig"><tr><td>Remise par (nom, signature)</td><td>Reçue par le salarié (signature)</td></tr>
<tr><td class="z"></td><td class="z"></td></tr></table>
</section>""")
    return f"""<!DOCTYPE html><html lang="fr"><head><meta charset="utf-8"><title>Fiches de remise</title>
<style>
@page {{ size: A4; margin: 18mm; }}
body {{ font-family: "Segoe UI", Arial, sans-serif; font-size: 11pt; color: #111; }}
section {{ page-break-after: always; }} section:last-child {{ page-break-after: auto; }}
h1 {{ font-size: 18pt; margin: 0 0 12pt; }} h2 {{ font-size: 13pt; margin: 16pt 0 6pt; }}
table.id {{ border-collapse: collapse; width: 100%; }}
table.id th {{ text-align: left; width: 32%; padding: 4pt 6pt; background: #f2f2f2; }}
table.id td {{ padding: 4pt 6pt; border-bottom: 1px solid #ddd; }}
.pin {{ border: 2px dashed #444; padding: 10pt; margin: 14pt 0; text-align: center; }}
.pin span {{ display: block; }} .pin strong {{ display: block; font-size: 26pt; letter-spacing: 6pt; margin: 4pt 0; }}
.pin em {{ font-size: 9pt; }}
ol li {{ margin-bottom: 5pt; }} .eng {{ margin-top: 16pt; }}
table.sig {{ width: 100%; border-collapse: collapse; margin-top: 8pt; }}
table.sig td {{ width: 50%; border: 1px solid #999; padding: 4pt 6pt; vertical-align: top; }}
table.sig td.z {{ height: 60pt; }}
@media screen {{ body {{ max-width: 190mm; margin: 10mm auto; }} section {{ border-bottom: 1px dotted #aaa; padding-bottom: 20pt; margin-bottom: 20pt; }} }}
</style></head><body onload="window.print()">{''.join(pages)}</body></html>"""


def ouvrir_html(contenu, apres=None):
    """Écrit la page dans un fichier temporaire et l'ouvre dans le navigateur (impression).
    Renvoie le chemin ; apres(chemin) sert à planifier sa suppression (les fiches contiennent le PIN)."""
    fd, chemin = tempfile.mkstemp(prefix="cles-fido2-", suffix=".html")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(contenu)
    try:
        os.startfile(chemin)  # Windows
    except AttributeError:
        webbrowser.open("file://" + chemin)
    if apres:
        apres(chemin)
    return chemin


def effacer_fiches_oubliees():
    """Fiches (avec PIN) restées dans le dossier temporaire après un plantage. Moins de 5 min : peut-être
    ouvertes par une autre fenêtre de l'appli, laissées."""
    for chemin in glob.glob(os.path.join(tempfile.gettempdir(), "cles-fido2-*.html")):
        try:
            if time.time() - os.path.getmtime(chemin) > 300:
                os.remove(chemin)
        except OSError:
            pass


def pin_provisoire():
    return f"{secrets.randbelow(10 ** 6):06d}"


def est_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relancer_en_admin():
    exe = sys.executable
    w = os.path.join(os.path.dirname(exe), "pythonw.exe")
    ctypes.windll.shell32.ShellExecuteW(None, "runas", w if os.path.exists(w) else exe,
                                        f'"{os.path.abspath(__file__)}"', DOSSIER, 1)


def tracer_erreur(contexte):
    """Détail technique de la dernière exception dans erreurs.log, pour le diagnostic."""
    try:
        with open(os.path.join(DOSSIER, "erreurs.log"), "a", encoding="utf-8") as f:
            f.write(f"--- {datetime.datetime.now():%Y-%m-%d %H:%M:%S} {contexte}\n{traceback.format_exc()}\n")
    except OSError:  # disque plein, dossier protégé : l'erreur d'origine reste affichée à l'écran
        pass


def journaliser(operateur, action, upn, cle, modele, resultat):
    trace = [datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), operateur, action, upn, cle, modele, resultat]

    def ecrire():
        neuf = not os.path.exists(JOURNAL)
        with open(JOURNAL, "a", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            if neuf:
                w.writerow(["Date", "Operateur", "Action", "Compte", "Cle", "Modele", "Resultat"])
            w.writerow(trace)
    insister(JOURNAL, ecrire)


# --------------------------------------------------------------------------- Interface

# Attribuée : couleur normale, seuls les états à surveiller ressortent
COULEURS_ETAT = {"En stock": "#2e7d32", "À récupérer": "#e65100", "Perdue": "#c62828", "HS": "#757575"}


def styler(root):
    """Thème Windows 11 (sv-ttk), sinon thème Windows classique ; police Segoe UI, listes aérées."""
    style = ttk.Style(root)
    try:
        import sv_ttk
        sv_ttk.set_theme("light")
    except ImportError:
        if "vista" in style.theme_names():
            style.theme_use("vista")
    from tkinter import font
    for nom in ("TkDefaultFont", "TkTextFont", "TkMenuFont", "TkHeadingFont"):
        try:
            font.nametofont(nom).configure(family="Segoe UI", size=10)
        except tk.TclError:
            pass
    haut = font.nametofont("TkDefaultFont").metrics("linespace")
    style.configure("Treeview", rowheight=haut + 10)
    style.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"))
    style.configure("Titre.TLabel", font=("Segoe UI", 14, "bold"))
    style.configure("Compte.TLabel", foreground="#555555")
    style.configure("Etat.TLabel", background="#eef1f5", padding=(10, 5))


class Appli:
    def __init__(self, root):
        self.root, self.g, self.operateur, self.progres = root, Graph(), "", None
        root.report_callback_exception = self.erreur_imprevue
        self.guide, self.etape_fond = None, None
        self.inv = {"date": None, "source": "", "lignes": [], "comptes": [], "illisibles": 0}
        self.vue = []  # lignes de l'onglet Comptes, recalculées à l'affichage
        self.stock, self.vue_stock = lire_stock(), []
        effacer_fiches_oubliees()
        self.code_copie = None  # dernier TAP copié, à retirer du presse-papiers
        self.fiches_lot, self.temporaires = None, []  # fiches d'un lot en cours ; fichiers de fiches à effacer
        root.protocol("WM_DELETE_WINDOW", self.quitter)
        root.title("Gestion des clés FIDO2" + (" (administrateur)" if est_admin() else ""))
        root.geometry("1280x720")
        root.minsize(1000, 500)
        styler(root)

        haut = ttk.Frame(root, padding=(12, 10, 12, 6))
        haut.pack(fill="x")
        ttk.Label(haut, text="Clés FIDO2", style="Titre.TLabel").pack(side="left", padx=(0, 16))
        ttk.Button(haut, text="Se connecter", command=self.connecter, style="Accent.TButton").pack(side="left")
        self.l_compte = ttk.Label(haut, text="Non connecté", style="Compte.TLabel")
        self.l_compte.pack(side="left", padx=10)
        self.b_complet = ttk.Button(haut, text="Relecture complète", command=lambda: self.actualiser(True))
        self.b_complet.pack(side="right")
        self.b_actualiser = ttk.Button(haut, text="Actualiser", command=self.actualiser)
        self.b_actualiser.pack(side="right", padx=4)
        self.filtre = tk.StringVar()
        self.filtre.trace_add("write", lambda *_: self.afficher())
        ttk.Entry(haut, textvariable=self.filtre, width=30).pack(side="right", padx=(0, 10))
        ttk.Label(haut, text="Rechercher :").pack(side="right", padx=4)

        self.onglets = ttk.Notebook(root, padding=(12, 0))
        self.onglets.pack(fill="both", expand=True)
        self.physiques = tk.BooleanVar(value=False)
        self.sans_cle = tk.BooleanVar(value=False)
        self.sans_auth = tk.BooleanVar(value=False)
        self.arbre_cles = self.creer_onglet("Clés", COLONNES_CLES, ("Clés physiques uniquement", self.physiques))
        self.arbre_comptes = self.creer_onglet("Comptes", COLONNES_COMPTES,
                                               ("Sans clé physique uniquement", self.sans_cle),
                                               ("Avec clé mais sans Authenticator", self.sans_auth))
        self.en_stock = tk.BooleanVar(value=False)
        self.arbre_stock = self.creer_onglet("Stock", COLONNES_STOCK, ("En stock uniquement", self.en_stock))
        self.tri = {self.arbre_cles: ("nom", False), self.arbre_comptes: ("nom", False),
                    self.arbre_stock: ("cle", False)}

        bas = ttk.Frame(root, padding=(12, 8, 12, 10))
        bas.pack(fill="x")
        self.actions = []
        groupes = [[("Ajouter une clé…", self.ajouter), ("Ajouter un lot (CSV)…", self.ajouter_lot),
                    ("Retirer la sélection", self.retirer)],
                   [("Ajouter au stock…", self.controler_stock)],
                   [("Exporter l'onglet…", self.exporter)]]
        for n, groupe in enumerate(groupes):
            if n:
                ttk.Separator(bas, orient="vertical").pack(side="left", fill="y", padx=8)
            for texte, cmd in groupe:
                principal = cmd in (self.ajouter, self.controler_stock)
                b = ttk.Button(bas, text=texte, command=cmd, style="Accent.TButton" if principal else "TButton")
                b.pack(side="left", padx=(0, 6))
                self.actions.append(b)
        ttk.Button(bas, text="Réinitialiser une clé physique…", command=self.reinitialiser).pack(side="right")
        ttk.Button(bas, text="Identifier la clé branchée…", command=self.identifier_cle).pack(side="right", padx=6)

        self.etat = ttk.Label(root, text="Connectez-vous avec un compte Administrateur d'authentification.",
                              style="Etat.TLabel", anchor="w")
        self.etat.pack(fill="x", side="bottom")
        self.activer(False)

    def creer_onglet(self, titre, colonnes, *filtres):
        cadre = ttk.Frame(self.onglets)
        self.onglets.add(cadre, text=titre)
        barre = ttk.Frame(cadre)
        barre.pack(anchor="w", pady=6)
        for libelle, var in filtres:
            ttk.Checkbutton(barre, text=libelle, variable=var, command=self.afficher).pack(side="left", padx=(0, 16))
        arbre = ttk.Treeview(cadre, columns=[c[0] for c in colonnes], show="headings")
        arbre.tag_configure("pair", background="#f5f7fa")
        for etat, couleur in COULEURS_ETAT.items():
            arbre.tag_configure(etat, foreground=couleur)
        for cle, t, larg in colonnes:
            arbre.heading(cle, text=t, command=lambda c=cle, a=arbre: self.trier(a, c))
            arbre.column(cle, width=larg, anchor="w")
        defil = ttk.Scrollbar(cadre, orient="vertical", command=arbre.yview)
        arbre.configure(yscrollcommand=defil.set)
        arbre.pack(side="left", fill="both", expand=True)
        defil.pack(side="right", fill="y")
        arbre.bind("<Button-3>", lambda e, a=arbre: self.menu_contextuel(e, a))
        if titre == "Stock":
            arbre.bind("<Delete>", lambda e: self.stock_supprimer())
        return arbre

    # -- outils
    def erreur_imprevue(self, _type, erreur, _trace):
        """Sous pythonw il n'y a pas de console : sans ceci, une erreur ne se voit nulle part."""
        tracer_erreur("Erreur imprévue")
        self.guide_fermer()
        self.activer(bool(self.operateur))
        messagebox.showerror("Erreur", f"Action interrompue : {erreur or _type.__name__}\n\nDétail dans erreurs.log.",
                             parent=self.root)

    @property
    def lignes(self):
        return self.inv["lignes"]

    def info(self, texte):
        self.etat.config(text=texte)
        self.root.update_idletasks()

    def activer(self, oui):
        for b in self.actions + [self.b_actualiser, self.b_complet]:
            b.state(["!disabled"] if oui else ["disabled"])

    def en_fond(self, fn, ensuite):
        """Exécute fn dans un thread et appelle ensuite(résultat) dans l'interface."""
        q = queue.Queue()

        def tache():
            try:
                q.put((True, fn()))
            except Exception as e:
                q.put((False, e))

        threading.Thread(target=tache, daemon=True).start()

        def attendre():
            try:
                ok, val = q.get_nowait()
            except queue.Empty:
                if self.progres:
                    self.info(self.progres)
                self.root.after(150, attendre)
                return
            self.progres = None
            if ok:
                ensuite(val)
            else:
                self.activer(bool(self.operateur))
                self.info("Erreur.")
                messagebox.showerror("Erreur", str(val))

        self.progres = None
        attendre()

    def hwnd(self):
        """Fenêtre principale Windows de l'appli (propriétaire de la fenêtre de sécurité)."""
        try:
            return int(self.root.wm_frame(), 16)
        except Exception:
            return None

    # -- fenêtre-guide : étapes en cours au centre de l'appli
    def guide_ouvrir(self, titre, etapes):
        self.guide_fermer()
        p = tk.Toplevel(self.root)
        p.title("Clé de sécurité")
        p.transient(self.root)
        p.attributes("-topmost", True)
        p.resizable(False, False)
        p.protocol("WM_DELETE_WINDOW", lambda: None)  # se ferme toute seule à la fin
        ttk.Label(p, text=titre, font=("Segoe UI", 15, "bold"), padding=(30, 20, 30, 12)).pack(anchor="w")
        self.guide_lignes = []
        for e in etapes:
            lbl = ttk.Label(p, text=e, padding=(30, 3, 30, 3))
            lbl.pack(anchor="w")
            self.guide_lignes.append((lbl, e))
        self.guide_detail = ttk.Label(p, text="", font=("Segoe UI", 11, "italic"), padding=(30, 14, 30, 22))
        self.guide_detail.pack(anchor="w")
        self.guide = p
        self.guide_etape(0)

    def guide_etape(self, i, detail=""):
        """Étapes avant i : faites ; étape i : en cours ; après : à venir."""
        if not self.guide:
            return
        for j, (lbl, t) in enumerate(self.guide_lignes):
            if j < i:
                lbl.config(text=f"✔  {t}", font=("Segoe UI", 12), foreground="#2e7d32")
            elif j == i:
                lbl.config(text=f"➜  {t}", font=("Segoe UI", 14, "bold"), foreground="#000000")
            else:
                lbl.config(text=f"○  {t}", font=("Segoe UI", 12), foreground="#888888")
        self.guide_detail.config(text=detail)
        self.guide.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - self.guide.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - self.guide.winfo_reqheight()) // 2
        self.guide.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        self.guide.lift()

    def guide_fermer(self):
        if self.guide:
            self.guide.destroy()
            self.guide = None

    def attendre_fond(self, fn):
        """Exécute fn dans un thread en laissant l'interface vivante ; renvoie son résultat.
        Le thread peut demander un changement d'étape du guide via self.etape_fond = (i, détail)."""
        res = {}
        self.etape_fond = None

        def tache():
            try:
                res["ok"] = fn()
            except Exception as e:
                res["err"] = e

        self.activer(False)
        self.progres = None
        t = threading.Thread(target=tache, daemon=True)
        t.start()
        while t.is_alive():
            if self.progres:
                self.info(self.progres)
            if self.etape_fond:
                self.guide_etape(*self.etape_fond)
                self.etape_fond = None
            self.root.update()
            time.sleep(0.05)
        self.progres = None
        self.activer(True)
        if "err" in res:
            raise res["err"]
        return res.get("ok")

    def menu_contextuel(self, evt, arbre):
        iid = arbre.identify_row(evt.y)
        if not iid or not self.operateur:
            return
        arbre.selection_set(iid)
        menu = tk.Menu(self.root, tearoff=0)
        if arbre is self.arbre_stock:
            x = self.vue_stock[int(iid)]
            etats = tk.Menu(menu, tearoff=0)
            for e in ETATS:
                etats.add_command(label=e, command=lambda e=e: self.stock_etat(x["cle"], e))
            menu.add_cascade(label=f"Changer l'état de {x['cle']}", menu=etats)
            menu.add_command(label="Modifier la note…", command=lambda: self.stock_note(x["cle"]))
            menu.add_command(label=f"Renommer {x['cle']} (n° gravé)…", command=lambda: self.stock_renommer(x["cle"]))
            menu.add_separator()
            menu.add_command(label=f"Supprimer du stock ({len(arbre.selection())})…", command=self.stock_supprimer)
        else:
            x = (self.lignes if arbre is self.arbre_cles else self.vue)[int(iid)]
            qui = x["nom"] or x["upn"]
            menu.add_command(label=f"Ajouter une clé à {qui}…", command=lambda: self.ajouter(x["upn"]))
            if arbre is self.arbre_cles:
                menu.add_command(label=f"Retirer la clé {x['cle']}…", command=self.retirer)
                if x["type"] == "Clé physique":
                    menu.add_command(label=f"Remplacer la clé {x['cle']} (perdue)…",
                                     command=lambda: self.remplacer_cle(x))
            menu.add_separator()
            menu.add_command(label=f"Code temporaire (TAP) pour {qui}…", command=lambda: self.tap(x["upn"], qui))
        menu.tk_popup(evt.x_root, evt.y_root)

    def sauver(self):
        ecrire_cache(self.inv)
        if synchro_stock(self.stock, self.lignes):
            ecrire_stock(self.stock)
        self.afficher()

    # -- connexion et inventaire
    def connecter(self):
        self.info("Connexion dans le navigateur…")
        self.en_fond(self.g.connecter, self.connecte)

    def connecte(self, upn):
        self.operateur = upn
        self.l_compte.config(text=f"Connecté : {upn}")
        cache = lire_cache()
        if not cache:
            self.actualiser()
            return
        self.inv = cache
        self.activer(True)
        self.sauver()
        self.info(f"Inventaire du {cache['date']} (cache local, {cache.get('source', '')}). "
                  "« Actualiser » pour relire.")

    def actualiser(self, complet=False):
        self.activer(False)
        self.info("Lecture de l'inventaire…")

        def progression(n, total):
            self.progres = f"Lecture des clés : {n} / {total} comptes…"

        connus = {c["upn"].lower() for c in self.stock.values() if c.get("upn")}
        self.en_fond(lambda: lister(self.g, progression, complet, connus), self.charge)

    def charge(self, inv):
        self.inv = inv
        self.activer(True)
        self.sauver()
        nb_phys = sum(l["type"] == "Clé physique" for l in self.lignes)
        sans = sum(not v["cles"] for v in self.vue)
        msg = (f"{len(inv['comptes'])} comptes, {nb_phys} clé(s) physique(s), {sans} compte(s) sans clé physique. "
               f"Source : {inv['source']}.")
        if inv["illisibles"]:
            msg += f" {inv['illisibles']} compte(s) administrateur non lisible(s) avec ce rôle."
        self.info(msg)

    # -- affichage
    def visibles_cles(self):
        f = self.filtre.get().lower()
        return [l for l in self.lignes
                if (not self.physiques.get() or l["type"] == "Clé physique")
                and (not f or any(f in l[c].lower() for c in ("nom", "upn", "cle", "modele")))]

    def visibles_comptes(self):
        f = self.filtre.get().lower()
        return [v for v in self.vue
                if (not self.sans_cle.get() or not v["cles"])
                and (not self.sans_auth.get() or (v["cles"] and v["authenticator"] == "Non"))
                and (not f or any(f in v[c].lower() for c in ("nom", "upn", "cles")))]

    def visibles_stock(self):
        f = self.filtre.get().lower()
        return [v for v in self.vue_stock
                if (not self.en_stock.get() or v["etat"] == "En stock")
                and (not f or any(f in v[c].lower() for c in ("cle", "etat", "upn", "modele", "note")))]

    def remplir(self, arbre, source, visibles, colonnes):
        arbre.delete(*arbre.get_children())
        col, inv = self.tri[arbre]
        vis = {id(x) for x in visibles}
        n = 0
        for i, x in sorted(enumerate(source), key=lambda e: e[1][col].lower(), reverse=inv):
            if id(x) in vis:
                tags = (("pair",) if n % 2 else ()) + ((x["etat"],) if x.get("etat") in COULEURS_ETAT else ())
                arbre.insert("", "end", iid=str(i), values=[x[c[0]] for c in colonnes], tags=tags)
                n += 1

    def afficher(self):
        self.vue = vue_comptes(self.inv["comptes"], self.lignes)
        self.remplir(self.arbre_cles, self.lignes, self.visibles_cles(), COLONNES_CLES)
        self.remplir(self.arbre_comptes, self.vue, self.visibles_comptes(), COLONNES_COMPTES)
        self.vue_stock = [{"cle": n, **{k: str(c.get(k) or "") for k in ("etat", "upn", "modele", "maj", "note")}}
                          for n, c in sorted(self.stock.items())]
        self.remplir(self.arbre_stock, self.vue_stock, self.visibles_stock(), COLONNES_STOCK)
        for i, (titre, arbre) in enumerate((("Clés", self.arbre_cles), ("Comptes", self.arbre_comptes),
                                            ("Stock", self.arbre_stock))):
            self.onglets.tab(i, text=f"  {titre} ({len(arbre.get_children())})  ")

    def trier(self, arbre, col):
        c, inv = self.tri[arbre]
        self.tri[arbre] = (col, not inv if c == col else False)
        self.afficher()

    def remplacer_compte(self, u, nouvelles):
        """Met à jour un seul compte dans l'inventaire et le cache, sans relire le tenant."""
        self.inv["lignes"] = sorted([l for l in self.lignes if l["uid"] != u["id"]] + nouvelles,
                                    key=lambda l: (l["nom"].lower(), l["cle"]))
        if not any(c["uid"] == u["id"] for c in self.inv["comptes"]):
            self.inv["comptes"].append(compte(u, None))
        self.sauver()

    # -- ajout
    def mode_ajout(self):
        """True pour continuer. Hors administrateur, propose de relancer en mode automatique."""
        if est_admin():
            return True
        rep = messagebox.askyesnocancel(
            "Mode d'ajout",
            "En administrateur, l'appli pose le PIN elle-même et ne passe pas par la fenêtre Windows "
            "(pas de choix QR code / clé) : il suffit de brancher et de toucher la clé.\n\n"
            "Relancer l'appli en administrateur ?\n\n"
            "Oui = relancer   Non = continuer avec la fenêtre Windows", parent=self.root)
        if rep:
            self.relancer_admin()
        return rep is False

    def relancer_admin(self):
        relancer_en_admin()
        self.quitter()  # efface aussi les fiches (PIN) et le code copié
        sys.exit(0)

    def ajouter(self, upn=None, mode_choisi=False):
        if not mode_choisi and not self.mode_ajout():
            return
        if not upn:
            sel = self.arbre_comptes.selection() if self.onglets.index("current") == 1 else ()
            upn = simpledialog.askstring("Ajouter une clé", "Compte (UPN) :", parent=self.root,
                                         initialvalue=self.vue[int(sel[0])]["upn"] if sel else "")
        if not upn:
            return
        if est_admin():
            num = None  # la clé branchée donne son n° (n° USB connu du stock, sinon n° gravé)
        else:
            libres = sorted(n for n, c in self.stock.items() if c["etat"] == "En stock")
            if libres:  # clé disponible suivante, sans rien demander
                num = libres[0]
            else:
                num = numero_grave(simpledialog.askstring(
                    "Ajouter une clé", "Aucune clé « En stock ».\n\nN° gravé sur la clé à utiliser :",
                    parent=self.root))
                if not num:
                    return
        res = self.ajouter_une(upn.strip(), num)
        if res not in ("Arrêt", "Passée", "Enregistrée"):
            messagebox.showinfo("Ajout", f"{num or 'Clé'} → {upn} : {res}")

    def cle_utilisable(self, num, upn=""):
        """False si la clé est sur un autre compte dans Entra, ou si son état de stock est refusé."""
        autre = next((l for l in self.lignes if l["cle"] == num and l["upn"].lower() != upn.lower()), None)
        if autre:
            messagebox.showerror("Stock", f"La clé {num} est enregistrée sur le compte de {autre['nom']} "
                                 f"({autre['upn']}). Retirez-la de ce compte d'abord.", parent=self.root)
            return False
        etat = self.stock.get(num, {}).get("etat")
        qui = self.porteur(num)
        return not etat or etat == "En stock" or messagebox.askyesno(
            "Stock", f"La clé {num} est notée « {etat} » dans le stock" + (f", attribuée à {qui}" if qui else "") +
                     ".\n\nL'utiliser quand même ?", icon="warning", parent=self.root)

    def porteur(self, num):
        """« Nom (compte) » du porteur de la clé : d'après Entra, sinon d'après le stock."""
        l = next((x for x in self.lignes if x["cle"] == num), None)
        if l:
            return f"{l['nom']} ({l['upn']})" if l["nom"] else l["upn"]
        return self.stock.get(num, {}).get("upn", "")

    def ajouter_lot(self):
        chemin = filedialog.askopenfilename(title="Lot de clés (UPN;NumeroCle)",
                                            filetypes=[("CSV", "*.csv"), ("Tous", "*.*")])
        if not chemin:
            return
        with open(chemin, newline="", encoding="utf-8-sig") as f:
            lot = list(csv.DictReader(f, delimiter=";"))
        if not lot or not {"UPN", "NumeroCle"} <= set(lot[0]):
            messagebox.showerror("CSV", "Le fichier doit contenir les colonnes UPN;NumeroCle (séparateur point-virgule).")
            return
        if not self.mode_ajout():
            return
        bilan, self.fiches_lot = [], []
        try:
            for l in lot:
                res = self.ajouter_une(l["UPN"].strip(), numero_grave(l["NumeroCle"]))
                if res == "Arrêt":
                    break
                bilan.append(f"{l['NumeroCle']} → {l['UPN']} : {res}")
        finally:  # même en cas d'erreur, les fiches déjà faites restent imprimables
            fiches, self.fiches_lot = self.fiches_lot, None
        texte = "\n".join(bilan) or "Aucune clé traitée."
        if fiches and messagebox.askyesno("Bilan du lot", f"{texte}\n\nImprimer les {len(fiches)} fiche(s) de remise ?",
                                          parent=self.root):
            self.imprimer(fiches)
        elif not fiches:
            messagebox.showinfo("Bilan du lot", texte)

    def ajouter_une(self, upn, num):
        """Ajoute une clé ; renvoie le résultat en texte ('Arrêt' pour stopper un lot)."""
        if upn.lower() == self.operateur.lower():  # l'API refuse l'enregistrement sur son propre compte (405)
            res = ("Impossible sur votre propre compte : Microsoft n'autorise l'enregistrement au nom d'un "
                   "utilisateur que pour les autres comptes. Utilisez un compte de test, ou enregistrez la clé "
                   "vous-même sur https://mysignins.microsoft.com/security-info.")
            messagebox.showwarning("Ajout", res, parent=self.root)
            return "Passée : propre compte"
        try:
            u, existantes = cles_du_compte(self.g, upn)
        except Exception as e:
            journaliser(self.operateur, "Ajout", upn, num, "", f"Compte introuvable : {e}")
            return f"Compte introuvable : {e}"
        self.remplacer_compte(u, existantes)
        if any(l["cle"] == num for l in existantes):
            return "Déjà enregistrée"
        if num and not self.cle_utilisable(num, upn):  # aussi pour les lots CSV
            return f"Passée : clé {num} refusée"
        if est_admin():
            return self.ajouter_direct(u, upn, num)

        pin = pin_provisoire()
        rep = messagebox.askyesnocancel(
            f"Clé {num}",
            f"Compte : {u.get('displayName')} ({upn})\n\n"
            f"1. Insérez la clé {num}.\n"
            f"2. Dans la fenêtre Windows, définissez ce PIN provisoire puis touchez la clé :\n\n"
            f"        {pin}\n\n"
            f"Notez-le pour la remise. Si la clé a déjà un PIN, réinitialisez-la d'abord.\n\n"
            f"Oui = continuer   Non = passer cette clé   Annuler = arrêter",
            parent=self.root)
        if rep is None:
            return "Arrêt"
        if not rep:
            return "Passée"

        self.info(f"Enregistrement de {num} pour {upn} : suivez la fenêtre de sécurité Windows "
                  "(si elle n'apparaît pas, regardez dans la barre des tâches)…")
        hwnd = self.hwnd()
        try:
            m, cred = self.attendre_fond(lambda: enroler(self.g, u["id"], num, hwnd))
        except Exception as e:
            tracer_erreur(f"Ajout {num} -> {upn}")
            if "-2147023673" in str(e):  # 0x800704C7 : fenêtre de sécurité Windows fermée ou refusée
                res = ("Échec : la fenêtre de sécurité Windows a été fermée ou a refusé la clé. Causes "
                       "fréquentes : clé déjà enregistrée sur ce compte, clé qui a déjà un PIN (à "
                       "réinitialiser), délai dépassé, ou bouton Annuler.")
            else:
                res = f"Échec : {e or type(e).__name__} (détail dans erreurs.log)"
            modele = ""
            messagebox.showerror(f"Clé {num}", res, parent=self.root)
        else:
            res, modele = "Enregistrée", (m or {}).get("model", "")
            self.cle_remise(u, upn, num, modele, pin, cred)
        journaliser(self.operateur, "Ajout", upn, num, modele, res)
        try:
            self.remplacer_compte(u, cles_du_compte(self.g, u["id"])[1])
        except Exception:
            pass  # la liste sera juste à la prochaine actualisation
        self.info(f"{num} → {upn} : {res}")
        return res

    def ajouter_direct(self, u, upn, num):
        """Mode administrateur : l'appli pose un PIN provisoire et crée la clé d'accès elle-même."""
        nom = u.get("displayName") or upn
        cle = f"la clé {num}" if num else "une clé"
        rep = messagebox.askyesnocancel(
            "Ajout", f"Ajouter {cle} à {nom} ({upn}) ?\n\n"
                     f"Oui = continuer   Non = passer   Annuler = arrêter", parent=self.root)
        if rep is None:
            return "Arrêt"
        if not rep:
            return "Passée"

        etapes = [f"Branchez {cle} (une seule clé sur le PC)", "Préparation de la clé (PIN provisoire)",
                  "Touchez la clé pour valider", "Enregistrement dans Entra"]
        pin, m, res, modele, usb = pin_provisoire(), None, "", "", ""
        self.guide_ouvrir(f"Ajout  →  {nom}", etapes)
        try:
            if not self.attendre_condition(lambda: len(cles_branchees()) == 1, "En attente de la clé"):
                res = "Passée : aucune clé ou plusieurs clés branchées"
            else:
                dev = cles_branchees()[0]
                usb = serie_usb(dev)
                connue = cle_par_usb(self.stock, usb)
                if num and connue and connue != num:
                    self.guide_fermer()
                    return f"Passée : la clé branchée est la {connue}, pas la {num}"
                if not num:
                    self.guide_fermer()
                    num = connue or numero_grave(simpledialog.askstring(
                        "Clé inconnue du stock", "N° gravé sur la clé (scannez le code ou tapez-le) :",
                        parent=self.root))
                    if not num:
                        return "Passée : pas de n° de clé"
                    if not self.cle_utilisable(num, upn):
                        return f"Passée : clé {num} refusée"
                    self.guide_ouvrir(f"Clé {num}  →  {nom}", etapes)
                    self.guide_etape(0, "Clé reconnue." if connue else "")
                if a_un_pin(dev):
                    self.guide_fermer()
                    if not messagebox.askyesno(f"Clé {num}", "Cette clé a déjà un PIN : elle a déjà servi.\n\n"
                                               "La réinitialiser maintenant ? (efface tout ce qu'elle contient)",
                                               icon="warning", parent=self.root):
                        return "Passée : clé déjà utilisée"
                    if not self.reset_guide(num, usb):
                        return "Passée : réinitialisation non faite"
                    self.guide_ouvrir(f"Clé {num}  →  {nom}", etapes)
                    dev = cles_branchees()[0]
                self.guide_etape(1)

                def toucher():  # appelé depuis le thread
                    self.etape_fond = (2, "Elle clignote : posez le doigt dessus.")

                def enregistrement():
                    self.etape_fond = (3, "")

                def faire():
                    poser_pin(dev, pin)
                    return enroler_direct(self.g, u["id"], num, dev, pin, toucher, enregistrement)

                m, cred = self.attendre_fond(faire)
                res, modele = "Enregistrée", (m or {}).get("model", "")
                self.guide_etape(4, "Terminé.")
                self.root.update()
                time.sleep(0.8)
        except Exception as e:
            tracer_erreur(f"Ajout direct {num} -> {upn}")
            res = f"Échec : {e or type(e).__name__} (détail dans erreurs.log)"
        finally:
            self.guide_fermer()

        if res == "Enregistrée":
            self.cle_remise(u, upn, num, modele, pin, cred, usb)
        elif res.startswith("Échec"):
            messagebox.showerror(f"Clé {num}", f"{res}\n\nSi le PIN a été posé, c'est {pin} "
                                 "(ou réinitialisez la clé avant de recommencer).", parent=self.root)
        journaliser(self.operateur, "Ajout", upn, num, modele, res)
        try:
            self.remplacer_compte(u, cles_du_compte(self.g, u["id"])[1])
        except Exception:
            pass
        self.info(f"{num} → {upn} : {res}")
        return res

    def cle_remise(self, u, upn, num, modele, pin, cred="", usb=""):
        """Après un ajout réussi : stock à jour (identifiant et n° USB pour « Identifier la clé »),
        PIN à l'écran, fiche de remise (tout de suite, ou en fin de lot)."""
        stock_maj(self.stock, num, etat="Attribuée", upn=upn, modele=modele, credential=cred,
                  **({"usb": usb} if usb else {}))
        ecrire_stock(self.stock)
        self.afficher()
        fiche = {"nom": u.get("displayName") or upn, "upn": upn, "cle": num, "modele": modele, "pin": pin}
        texte = (f"Clé {num} enregistrée pour {fiche['nom']}.\n{modele}\n\n"
                 f"PIN provisoire à remettre avec la clé :\n\n        {pin}\n\nRetirez la clé.")
        if self.fiches_lot is not None:
            self.fiches_lot.append(fiche)
            messagebox.showinfo(f"Clé {num}", texte + "\n\nLa fiche de remise sera proposée en fin de lot.",
                                parent=self.root)
        elif messagebox.askyesno(f"Clé {num}", texte + "\n\nImprimer la fiche de remise ?", parent=self.root):
            self.imprimer([fiche])

    def imprimer(self, fiches):
        """Ouvre les fiches dans le navigateur ; le fichier (qui contient les PIN) est effacé après 5 min."""
        def planifier(chemin):
            self.temporaires.append(chemin)
            self.root.after(300000, lambda: self.effacer(chemin))
        ouvrir_html(fiche_html(fiches), planifier)

    def effacer(self, chemin):
        try:
            os.remove(chemin)
        except OSError:
            pass
        if chemin in self.temporaires:
            self.temporaires.remove(chemin)

    def quitter(self):
        for c in list(self.temporaires):
            self.effacer(c)
        self.oublier_code(self.code_copie)
        self.root.destroy()

    # -- stock
    def exiger_admin(self, action):
        if est_admin():
            return True
        if messagebox.askyesno("Droits administrateur", f"{action} demande de lancer l'application en "
                               "administrateur.\n\nRelancer en administrateur maintenant ?", parent=self.root):
            self.relancer_admin()
        return False

    def modeles_connus(self):
        """AAGUID -> nom du modèle : liste intégrée, complétée par le stock et Entra."""
        m = dict(MODELES)
        m.update({c.get("aaguid"): c["modele"] for c in self.stock.values() if c.get("aaguid") and c.get("modele")})
        m.update({l["aaguid"]: l["modele"] for l in self.lignes if l.get("aaguid") and l["modele"]})
        return m

    def controler_stock(self):
        """Ajout au stock, clé par clé : lecture du n° USB et du modèle, réinitialisation si besoin,
        saisie du n° gravé, puis « Suivant » pour la clé d'après."""
        if not self.exiger_admin("L'ajout au stock"):
            return
        ajoutees, suite = [], True
        while suite:
            self.guide_ouvrir("Ajouter au stock", ["Branchez une clé (une seule sur le PC)", "Lecture de la clé"])
            try:
                if not self.attendre_condition(lambda: len(cles_branchees()) == 1, "En attente de la clé", 120):
                    break
                self.guide_etape(1)
                inf = self.attendre_fond(lambda: infos_cle(cles_branchees()[0]))
            except Exception as e:
                tracer_erreur("Lecture d'une clé")
                self.guide_fermer()
                messagebox.showerror("Ajouter au stock", f"Clé illisible ou défectueuse : {e}\n\nMettez-la de côté "
                                     "(état HS si elle a un n°).", parent=self.root)
                inf = None
            finally:
                self.guide_fermer()
            deja = inf and cle_par_usb(self.stock, inf["usb"])
            if deja:
                qui = self.porteur(deja)
                messagebox.showinfo("Ajouter au stock", f"Clé déjà connue : {deja}\n\n"
                                    f"État : {self.stock[deja]['etat']}" + (f"\nAttribuée à : {qui}" if qui else ""),
                                    parent=self.root)
                inf = None
            if inf and inf["pin"]:
                if not messagebox.askyesno("Ajouter au stock", "Cette clé a déjà un PIN : elle a déjà servi.\n\n"
                                           "La réinitialiser pour la mettre en stock ?", parent=self.root):
                    inf = None
                elif not self.reset_guide(usb=inf["usb"]):
                    inf = None
            if inf:
                modele = self.modeles_connus().get(inf["aaguid"]) or simpledialog.askstring(
                    "Modèle", "Modèle non reconnu, nom à enregistrer :", parent=self.root,
                    initialvalue=next((c["modele"] for c in reversed(list(self.stock.values())) if c.get("modele")),
                                      ""))
                num, suite = self.saisie_stock(
                    f"Clé lue : {modele or 'modèle inconnu'}",
                    f"N° USB : {inf['usb'] or 'non lisible (la clé ne sera reconnue que par son n° gravé)'}"
                    f"\n{len(ajoutees)} clé(s) ajoutée(s) pour l'instant.\n\n"
                    "N° gravé sur la clé (scannez le code ou tapez-le) :",
                    "" if inf["usb"] else numero_neuf(self.lignes, self.stock))
                if suite is None:  # Échap ou fermeture : rien n'est enregistré
                    break
                if num and (num not in self.stock or messagebox.askyesno(
                        "Ajouter au stock", f"{num} existe déjà dans le stock ({self.stock[num]['etat']}). "
                                            "Le remplacer par cette clé ?", icon="warning", parent=self.root)):
                    stock_maj(self.stock, num, etat="En stock", upn="", modele=modele or "", aaguid=inf["aaguid"],
                              credential="", usb=inf["usb"], note=f"ajoutée le {datetime.date.today():%d/%m/%Y}")
                    ecrire_stock(self.stock)
                    journaliser(self.operateur, "Ajout au stock", "", num, modele, "En stock")
                    ajoutees.append(num)
                    self.afficher()
            if suite:
                self.guide_ouvrir("Ajouter au stock", ["Retirez la clé du PC"])
                self.attendre_condition(lambda: not cles_branchees(), "En attente du retrait")
                self.guide_fermer()
        if ajoutees:
            self.info(f"{len(ajoutees)} clé(s) ajoutée(s) au stock : {', '.join(ajoutees)}.")

    def saisie_stock(self, titre, texte, initial=""):
        """Fenêtre du n° gravé. Renvoie (n°, True) pour Suivant, (n°, False) pour Terminer,
        ("", None) pour Échap ou fermeture."""
        p = tk.Toplevel(self.root)
        p.title("Ajouter au stock")
        p.transient(self.root)
        p.resizable(False, False)
        ttk.Label(p, text=titre, font=("Segoe UI", 13, "bold"), padding=(24, 18, 24, 4)).pack(anchor="w")
        ttk.Label(p, text=texte, padding=(24, 2, 24, 8), justify="left").pack(anchor="w")
        valeur = tk.StringVar(value=initial)
        champ = ttk.Entry(p, textvariable=valeur, font=("Consolas", 18), width=14)
        champ.pack(padx=24, pady=4)
        res = {"num": "", "suite": None}

        def fin(suite):
            if suite is not None:
                res.update(num=numero_grave(valeur.get()), suite=suite)
            p.destroy()

        boutons = ttk.Frame(p, padding=(24, 10, 24, 18))
        boutons.pack(fill="x")
        ttk.Button(boutons, text="Suivant ▶", command=lambda: fin(True)).pack(side="right")
        ttk.Button(boutons, text="Terminer", command=lambda: fin(False)).pack(side="right", padx=8)
        p.bind("<Return>", lambda e: fin(True))  # une douchette termine son scan par Entrée
        p.bind("<Escape>", lambda e: fin(None))
        p.protocol("WM_DELETE_WINDOW", lambda: fin(None))
        p.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - p.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - p.winfo_reqheight()) // 2
        p.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        p.grab_set()
        champ.focus_force()
        p.wait_window()
        return res["num"], res["suite"]

    def identifier_cle(self):
        if not self.exiger_admin("L'identification d'une clé"):
            return
        from fido2.ctap2 import Ctap2
        candidats = {n: c["credential"] for n, c in self.stock.items() if c.get("credential")}
        num, inf, erreur = None, None, None
        self.guide_ouvrir("Identifier une clé", ["Branchez la clé à identifier (une seule sur le PC)",
                                                 "Recherche (sans PIN ni appui)"])
        try:
            if not self.attendre_condition(lambda: len(cles_branchees()) == 1, "En attente de la clé"):
                return
            self.guide_etape(1)

            def chercher():
                dev = cles_branchees()[0]
                inf = infos_cle(dev)
                return inf, cle_par_usb(self.stock, inf["usb"]) or identifier(Ctap2(dev), candidats)

            inf, num = self.attendre_fond(chercher)
        except Exception as e:
            tracer_erreur("Identification")
            erreur = str(e) or type(e).__name__
        finally:
            self.guide_fermer()
        if erreur:
            messagebox.showerror("Identifier", f"Lecture impossible : {erreur}", parent=self.root)
        elif num:
            c = self.stock[num]
            if inf["usb"] and not c.get("usb"):  # clé reconnue par son identifiant : on retient son n° USB
                stock_maj(self.stock, num, usb=inf["usb"])
                ecrire_stock(self.stock)
            porteur = next((l for l in self.lignes if l["cle"] == num), None)
            messagebox.showinfo("Identifier", f"Cette clé est la {num}.\n\nÉtat dans le stock : {c['etat']}\n"
                                f"Modèle : {c.get('modele', '')}\n" +
                                (f"Enregistrée dans Entra pour : {porteur['nom']} ({porteur['upn']})"
                                 if porteur else "Plus enregistrée sur aucun compte dans Entra."), parent=self.root)
            self.onglets.select(2)
            iid = next((str(i) for i, v in enumerate(self.vue_stock) if v["cle"] == num), None)
            if iid and self.arbre_stock.exists(iid):
                self.arbre_stock.selection_set(iid)
                self.arbre_stock.see(iid)
        else:
            modele = self.modeles_connus().get(inf["aaguid"], "modèle inconnu")
            messagebox.showinfo("Identifier", f"Clé non reconnue ({modele}, "
                                f"{'avec' if inf['pin'] else 'sans'} PIN).\n\n"
                                + ("Elle semble vierge : mettez-la en stock avec son n° gravé." if not inf["pin"] else
                                   "Elle a été enregistrée hors de l'appli, ou avant l'ajout de cette "
                                   "fonction : fiez-vous à son n° gravé, ou réinitialisez-la."), parent=self.root)

    def stock_etat(self, num, etat):
        sur = [l for l in self.lignes if l["cle"] == num and l["type"] == "Clé physique"]
        if sur and etat != "Attribuée" and not messagebox.askyesno(
                "Stock", f"La clé {num} est encore enregistrée sur le compte de {sur[0]['nom']} dans Entra : "
                         "elle y fonctionne toujours. Pensez à la retirer du compte.\n\nChanger l'état quand même ?",
                icon="warning", parent=self.root):
            return
        stock_maj(self.stock, num, etat=etat, **({"upn": ""} if etat == "En stock" else {}))
        ecrire_stock(self.stock)
        journaliser(self.operateur, "État du stock", self.stock[num]["upn"], num, self.stock[num]["modele"], etat)
        self.afficher()

    def stock_supprimer(self):
        nums = [self.vue_stock[int(i)]["cle"] for i in self.arbre_stock.selection()]
        if not nums:
            return
        actives = [n for n in nums if any(l["cle"] == n and l["type"] == "Clé physique" for l in self.lignes)]
        texte = f"Supprimer {len(nums)} ligne(s) du stock ?\n\n" + ", ".join(nums[:15]) + ("…" if len(nums) > 15 else "")
        if actives:
            texte += (f"\n\nAttention : {', '.join(actives)} reste(nt) enregistrée(s) sur un compte dans Entra ; "
                      "elle(s) réapparaîtra(ont) au stock comme « Attribuée ». Retirez-les du compte d'abord.")
        if not messagebox.askyesno("Stock", texte, icon="warning", parent=self.root):
            return
        for n in nums:
            c = self.stock.pop(n, {})
            journaliser(self.operateur, "Suppression du stock", c.get("upn", ""), n, c.get("modele", ""), c.get("etat", ""))
        ecrire_stock(self.stock)
        self.afficher()
        self.info(f"{len(nums)} ligne(s) supprimée(s) du stock.")

    def stock_renommer(self, num):
        """Change le n° d'une clé du stock, par exemple CLE-0001 -> n° gravé. Stock seulement :
        une clé enregistrée sur un compte garde son nom dans Entra, il faut la retirer d'abord."""
        qui = next((l for l in self.lignes if l["cle"] == num), None)
        if qui:
            messagebox.showerror("Renommer", f"La clé {num} est enregistrée sur le compte de {qui['nom']} "
                                 f"({qui['upn']}) sous ce nom. Retirez-la du compte, renommez-la, puis "
                                 "réenregistrez-la.", parent=self.root)
            return
        nouveau = numero_grave(simpledialog.askstring("Renommer", f"Nouveau n° pour {num} (n° gravé sur la clé) :",
                                                      parent=self.root))
        if not nouveau or nouveau == num:
            return
        if nouveau in self.stock:
            messagebox.showerror("Renommer", f"{nouveau} existe déjà dans le stock.", parent=self.root)
            return
        self.stock[nouveau] = self.stock.pop(num)
        stock_maj(self.stock, nouveau)
        ecrire_stock(self.stock)
        journaliser(self.operateur, "Renommage", self.stock[nouveau].get("upn", ""), f"{num} -> {nouveau}",
                    self.stock[nouveau].get("modele", ""), "Fait")
        self.afficher()
        self.info(f"{num} renommée en {nouveau}.")

    def stock_note(self, num):
        note = simpledialog.askstring("Note", f"Note pour {num} :", parent=self.root,
                                      initialvalue=self.stock.get(num, {}).get("note", ""))
        if note is not None:
            stock_maj(self.stock, num, note=note)
            ecrire_stock(self.stock)
            self.afficher()

    # -- clé perdue et code temporaire
    def supprimer_cle(self, l, etat_stock=None):
        """Retire une clé du compte dans Entra ; met à jour liste, cache, stock et journal. True si réussi."""
        try:
            self.g.appel("DELETE", f"v1.0/users/{l['uid']}/authentication/fido2Methods/{l['mid']}")
        except Exception as e:
            journaliser(self.operateur, "Retrait", l["upn"], l["cle"], l["modele"], f"Échec : {e}")
            messagebox.showerror("Retrait", f"{l['cle']} : {e}", parent=self.root)
            return False
        journaliser(self.operateur, "Retrait", l["upn"], l["cle"], l["modele"],
                    "Supprimée" + (f" (stock : {etat_stock})" if etat_stock else ""))
        if etat_stock and l["type"] == "Clé physique" and l["cle"]:
            stock_maj(self.stock, l["cle"], etat=etat_stock, upn=l["upn"], modele=l["modele"])
            ecrire_stock(self.stock)
        self.inv["lignes"] = [x for x in self.lignes if x["mid"] != l["mid"]]
        self.sauver()
        return True

    def remplacer_cle(self, l):
        if not messagebox.askyesno(
                "Clé perdue", f"Remplacer la clé {l['cle']} de {l['nom']} ?\n\n"
                              f"L'ancienne clé est retirée du compte (elle n'ouvrira plus rien) et notée "
                              f"« Perdue » dans le stock, puis on enregistre une nouvelle clé.",
                icon="warning", parent=self.root):
            return
        if not self.mode_ajout():  # avant le retrait : une relance en administrateur ne doit rien avoir coupé
            return
        if self.supprimer_cle(l, "Perdue"):
            self.ajouter(l["upn"], mode_choisi=True)

    def tap(self, upn, nom):
        rep = messagebox.askyesnocancel(
            "Code temporaire", f"Créer un code temporaire (TAP) pour {nom} ?\n\n"
                               "Oui = valable 8 h, plusieurs connexions (journée sans clé)\n"
                               "Non = valable 1 h, une seule connexion (enregistrer une nouvelle clé soi-même)",
            parent=self.root)
        if rep is None:
            return
        minutes, unique = (480, False) if rep else (60, True)
        try:
            u = self.g.appel("GET", f"v1.0/users/{quote(upn)}?$select=id")
            anciens = taps_existants(self.g, u["id"])
            if anciens:
                if not messagebox.askyesno("Code temporaire", f"{nom} a déjà un code temporaire. Le remplacer ?",
                                           parent=self.root):
                    return
                for t in anciens:
                    self.g.appel("DELETE", f"v1.0/users/{u['id']}/authentication/temporaryAccessPassMethods/{t['id']}")
            t = creer_tap(self.g, u["id"], minutes, unique)
        except Exception as e:
            tracer_erreur(f"TAP {upn}")
            journaliser(self.operateur, "Code temporaire", upn, "", "", f"Échec : {e}")
            messagebox.showerror("Code temporaire", f"Échec : {e}\n\n(La durée doit rester dans les limites "
                                 "de la stratégie « Passe d'accès temporaire » d'Entra.)", parent=self.root)
            return
        duree = f"{t.get('lifetimeInMinutes', minutes) // 60} h"
        journaliser(self.operateur, "Code temporaire", upn, "", "", f"Créé ({duree}, "
                    f"{'usage unique' if t.get('isUsableOnce', unique) else 'plusieurs connexions'})")
        self.afficher_code(f"Code temporaire de {nom}", t.get("temporaryAccessPass", ""),
                           f"Valable {duree}, {'une seule connexion' if t.get('isUsableOnce', unique) else 'plusieurs connexions'}. "
                           "À saisir à la place du mot de passe.\nTransmettez-le de vive voix ou par téléphone, pas par mail.")

    def afficher_code(self, titre, code, detail):
        p = tk.Toplevel(self.root)
        p.title(titre)
        p.transient(self.root)
        p.attributes("-topmost", True)
        p.resizable(False, False)
        ttk.Label(p, text=titre, font=("Segoe UI", 13, "bold"), padding=(30, 20, 30, 6)).pack()
        champ = ttk.Entry(p, font=("Consolas", 22), justify="center", width=max(len(code), 10))
        champ.insert(0, code)
        champ.configure(state="readonly")
        champ.pack(padx=30, pady=6)
        ttk.Label(p, text=detail, font=("Segoe UI", 10), padding=(30, 4, 30, 8), justify="center").pack()
        boutons = ttk.Frame(p, padding=(0, 0, 0, 18))
        boutons.pack()

        def copier():
            self.root.clipboard_clear()
            self.root.clipboard_append(code)
            self.code_copie = code
            self.root.after(60000, lambda: self.oublier_code(code))
            self.info("Code copié dans le presse-papiers, effacé dans 1 minute.")

        ttk.Button(boutons, text="Copier", command=copier).pack(side="left", padx=6)
        ttk.Button(boutons, text="Fermer", command=p.destroy).pack(side="left", padx=6)
        p.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - p.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - p.winfo_reqheight()) // 2
        p.geometry(f"+{max(x, 0)}+{max(y, 0)}")

    def oublier_code(self, code):
        """Vide le presse-papiers s'il contient encore ce code (TAP)."""
        try:
            if code and self.root.clipboard_get() == code:
                self.root.clipboard_clear()
        except tk.TclError:  # presse-papiers vide ou sans texte
            pass

    # -- retrait
    def retirer(self):
        if self.onglets.index("current") != 0:
            messagebox.showinfo("Retrait", "Le retrait se fait depuis l'onglet « Clés ».")
            return
        choix = [self.lignes[int(i)] for i in self.arbre_cles.selection()]
        if not choix:
            messagebox.showinfo("Retrait", "Sélectionnez une ou plusieurs clés dans la liste.")
            return
        detail = "\n".join(f"• {l['cle']} ({l['modele']}) – {l['upn']}" for l in choix)
        texte = (f"Supprimer ces clés des comptes ?\n\n{detail}\n\n"
                 "Les personnes ne pourront plus se connecter avec.")
        if any(l["type"] == "Clé physique" for l in choix):
            rep = messagebox.askyesnocancel(
                "Retrait", texte + "\n\nOui = clé rendue, elle repasse « En stock »\n"
                                   "Non = clé pas rendue, notée « À récupérer »\nAnnuler = ne rien faire",
                icon="warning", parent=self.root)
            if rep is None:
                return
            rendues = rep
        else:
            if not messagebox.askyesno("Retrait", texte, icon="warning", parent=self.root):
                return
            rendues = False
        faites = [l for l in choix if self.supprimer_cle(l, "En stock" if rendues else "À récupérer")]
        rendues_ici = [l["cle"] for l in faites if rendues and l["type"] == "Clé physique"]
        for num in rendues_ici:  # remise en stock : plus de porteur
            stock_maj(self.stock, num, upn="")
        if rendues_ici:
            ecrire_stock(self.stock)
            self.afficher()
        msg = f"{len(faites)} clé(s) retirée(s)" + (" et remise(s) en stock" if rendues_ici else "")
        if rendues_ici and not est_admin():
            self.info(msg + ". Réinitialisation à faire en administrateur (proposée au prochain ajout).")
            return
        faits = []
        for num in rendues_ici:  # clé en main : on la vide tout de suite pour la réattribuer
            if self.reset_guide(num):
                stock_maj(self.stock, num, credential="")
                ecrire_stock(self.stock)
                faits.append(num)
        self.info(msg + (f", {len(faits)} réinitialisée(s)." if rendues_ici else "."))

    # -- réinitialisation
    def attendre_condition(self, condition, texte, delai=60):
        fin = time.time() + delai
        while time.time() < fin:
            reste = f"{texte}… ({int(fin - time.time())} s restantes)"
            self.info(reste)
            if self.guide:
                self.guide_detail.config(text=reste)
            if condition():
                return True
            self.root.update()
            time.sleep(0.2)
        return False

    def reinitialiser(self):
        if not est_admin():
            if messagebox.askyesno("Droits administrateur",
                                   "La réinitialisation d'une clé demande de lancer l'application en administrateur.\n\n"
                                   "Relancer en administrateur maintenant ?"):
                self.relancer_admin()
            return
        if not messagebox.askyesno("Réinitialiser une clé physique",
                                   "La réinitialisation efface tous les identifiants et le PIN de la clé.\n"
                                   "Pensez à retirer la clé du compte avant (bouton « Retirer la sélection »).\n\n"
                                   "Continuer ?", icon="warning"):
            return
        if self.reset_guide():
            messagebox.showinfo("Réinitialisation", "Clé réinitialisée. Elle peut être réattribuée.")

    def mauvaise_cle(self, dev, num, usb):
        """Raison de ne pas vider la clé rebranchée (ce n'est pas celle attendue), sinon None.
        num, usb : clé attendue, si connue. Une clé sans n° USB ne peut pas être vérifiée."""
        lu = serie_usb(dev)
        attendu = usb or self.stock.get(num, {}).get("usb")
        connue = cle_par_usb(self.stock, lu)
        if (attendu and lu != attendu) or (num and connue and connue != num):
            return (f"Réinitialisation annulée : la clé branchée est {'la ' + connue if connue else 'une autre clé'}, "
                    f"pas {'la ' + num if num else 'celle de départ'}. Rien n'a été effacé.")
        return None

    def reset_guide(self, num="", usb=""):
        """Guide retrait / rebranchement / appui, puis réinitialise la clé. True si réussi."""
        from fido2.ctap import CtapError
        from fido2.ctap2 import Ctap2

        erreur = None
        self.guide_ouvrir(f"Réinitialisation de la clé {num}".strip(), [
            "Retirez toutes les clés de sécurité du PC",
            f"Rebranchez la clé {num or 'à réinitialiser'}",
            "Touchez la clé pour confirmer (tout sera effacé)"])
        try:
            if not self.attendre_condition(lambda: not cles_branchees(), "En attente du retrait"):
                erreur = "Réinitialisation annulée : une clé est restée branchée."
            else:
                self.guide_etape(1)
                if not self.attendre_condition(lambda: cles_branchees(), "En attente de la clé"):
                    erreur = "Réinitialisation annulée : aucune clé branchée."
                else:
                    devs = cles_branchees()
                    erreur = ("Réinitialisation annulée : branchez une seule clé." if len(devs) != 1
                              else self.mauvaise_cle(devs[0], num, usb))
                    if not erreur:
                        self.guide_etape(2, "Elle clignote : posez le doigt dessus, vite.")
                        self.attendre_fond(lambda: Ctap2(devs[0]).reset())
                        self.guide_etape(3, "Clé réinitialisée.")
                        self.root.update()
                        time.sleep(0.8)
        except CtapError as e:
            erreur = ("Trop tard : la réinitialisation doit être confirmée dans les secondes qui suivent "
                      "le branchement. Recommencez." if e.code == CtapError.ERR.NOT_ALLOWED else f"Échec : {e}")
        except Exception as e:
            tracer_erreur("Réinitialisation")
            erreur = f"Échec : {e}"
        finally:
            self.guide_fermer()

        journaliser(self.operateur, "Réinitialisation", "", num, "", erreur or "Clé réinitialisée")
        if erreur:
            self.info(erreur)
            messagebox.showerror("Réinitialisation", erreur, parent=self.root)
            return False
        self.info("Clé réinitialisée.")
        return True

    # -- export
    def exporter(self):
        onglet = self.onglets.index("current")
        if onglet == 0:
            nom, colonnes, lignes = "inventaire-cles", COLONNES_CLES, self.visibles_cles()
        elif onglet == 1:
            nom, colonnes, lignes = "comptes", COLONNES_COMPTES, self.visibles_comptes()
        else:
            nom, colonnes, lignes = "stock-cles", COLONNES_STOCK, self.visibles_stock()
        chemin = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")],
                                              initialfile=f"{nom}-{datetime.date.today():%Y%m%d}.csv")
        if not chemin:
            return
        with open(chemin, "w", newline="", encoding="utf-8-sig") as f:
            w = csv.writer(f, delimiter=";")
            w.writerow([c[1] for c in colonnes])
            w.writerows([x[c[0]] for c in colonnes] for x in lignes)
        self.info(f"Export : {chemin} ({len(lignes)} ligne(s))")


if __name__ == "__main__":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # texte net sur écran haute résolution
    except Exception:
        pass
    racine = tk.Tk()
    try:
        Appli(racine)
    except RuntimeError as e:  # stock illisible
        racine.withdraw()
        messagebox.showerror("Gestion des clés FIDO2", str(e))
        sys.exit(1)
    racine.mainloop()
