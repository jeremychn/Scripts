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
import fido2.features

fido2.features.webauthn_json_mapping.enabled = True
from fido2.utils import websafe_encode  # noqa: E402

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

def type_cle(modele):
    return "Authenticator (téléphone)" if "authenticator" in (modele or "").lower() else "Clé physique"


def ligne(u, m):
    return {"uid": u["id"], "mid": m["id"], "nom": u.get("displayName") or "",
            "upn": u.get("userPrincipalName") or "", "cle": m.get("displayName") or "",
            "type": type_cle(m.get("model")), "modele": m.get("model") or "",
            "date": (m.get("createdDateTime") or "")[:10], "aaguid": (m.get("aaGuid") or "").lower()}


def compte(u, methodes):
    return {"uid": u["id"], "nom": u.get("displayName") or "", "upn": u.get("userPrincipalName") or "",
            "methodes": methodes}


def a_cle_fido(methodes):
    return any(m.lower().startswith("passkey") or m.lower() == "fido2" for m in methodes)


def lire_cles(g, users, progression):
    """Clés FIDO2 des comptes donnés, par $batch de 20, PARALLELE appels à la fois, 429 rejoués."""
    def traiter_lot(lot):
        reqs = {str(j): {"id": str(j), "method": "GET", "url": f"/users/{u['id']}/authentication/fido2Methods"}
                for j, u in enumerate(lot)}
        trouvees, illisibles, attente = [], 0, list(reqs.values())
        while attente:
            reponses = g.appel("POST", "v1.0/$batch", {"requests": attente})["responses"]
            attente, pause = [], 0
            for r in reponses:
                if r["status"] == 429:
                    attente.append(reqs[r["id"]])
                    pause = max(pause, int((r.get("headers") or {}).get("Retry-After", 5)))
                elif r["status"] == 200:
                    trouvees += [ligne(lot[int(r["id"])], m) for m in r["body"]["value"]]
                else:  # 403 : compte administrateur privilégié, hors du rôle Administrateur d'authentification
                    illisibles += 1
            if attente:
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


def lister(g, progression, complet=False):
    """Inventaire : par le rapport d'inscription Entra si possible (seuls les comptes ayant une
    clé d'accès sont lus en détail), sinon lecture complète de tous les comptes."""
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
        cibles = [u for u, r in zip(users, rapport) if a_cle_fido(r.get("methodsRegistered") or [])]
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
        auth = (any(l["type"] != "Clé physique" for l in siennes)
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


def ecrire_cache(inv):
    with open(CACHE, "w", encoding="utf-8") as f:
        json.dump(inv, f, ensure_ascii=False)


# --------------------------------------------------------------------------- Enregistrement

CREDPROTECT = {"userVerificationOptional": "optional",
               "userVerificationOptionalWithCredentialIDList": "optional-with-credential-id-list",
               "userVerificationOptionalWithCredentialIdList": "optional-with-credential-id-list",
               "userVerificationRequired": "required"}


def b64url(s):
    return s.replace("+", "-").replace("/", "_").rstrip("=") if isinstance(s, str) else s


def options_creation(g, uid, windows=True):
    d = g.appel("GET", f"beta/users/{uid}/authentication/fido2Methods/creationOptions(challengeTimeoutInMinutes=10)")
    pk = d["publicKey"]
    pk["challenge"] = b64url(pk["challenge"])
    pk["user"]["id"] = b64url(pk["user"]["id"])
    for c in pk.get("excludeCredentials") or []:
        c["id"] = b64url(c["id"])
    # Clé physique uniquement : Windows ne propose ni Windows Hello ni téléphone
    pk.setdefault("authenticatorSelection", {})["authenticatorAttachment"] = "cross-platform"
    # Entra envoie la politique credProtect au format WebAuthn (userVerificationOptional…) : c'est
    # ce qu'attend l'accès direct ; l'API Windows de python-fido2 attend optional / required…
    ext = pk.get("extensions") or {}
    if windows and "credentialProtectionPolicy" in ext:
        ext["credentialProtectionPolicy"] = CREDPROTECT.get(ext["credentialProtectionPolicy"],
                                                            ext["credentialProtectionPolicy"])
    return pk


def corps_enregistrement(reponse, nom):
    cred_id = reponse.attestation_object.auth_data.credential_data.credential_id
    return {"displayName": nom, "publicKeyCredential": {
        "id": websafe_encode(cred_id),
        "response": {"clientDataJSON": websafe_encode(bytes(reponse.client_data)),
                     "attestationObject": websafe_encode(bytes(reponse.attestation_object))}}}


def enroler(g, uid, nom, hwnd=None):
    """Crée la clé d'accès sur la clé branchée (fenêtre Windows) et l'enregistre sur le compte."""
    from fido2.client import WindowsClient
    pk = options_creation(g, uid)
    # allow_hmac_secret : extension demandée par Entra, nécessaire à l'ouverture de session Windows.
    # hwnd : fenêtre de l'appli, pour que la fenêtre de sécurité Windows s'ouvre au premier plan.
    reponse = WindowsClient(ORIGIN, handle=hwnd, allow_hmac_secret=True).make_credential(pk)
    corps = corps_enregistrement(reponse, nom)
    return g.appel("POST", f"beta/users/{uid}/authentication/fido2Methods", corps), corps["publicKeyCredential"]["id"]


# --- Accès direct à la clé (mode administrateur) : PIN posé par l'appli, aucune fenêtre Windows

def cles_branchees():
    from fido2.hid import CtapHidDevice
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
    from fido2.client import Fido2Client, UserInteraction
    from fido2.ctap2.extensions import CredPropsExtension, CredProtectExtension, HmacSecretExtension

    class Interaction(UserInteraction):
        def prompt_up(self):
            toucher()

        def request_pin(self, permissions, rp_id):
            return pin

        def request_uv(self, permissions, rp_id):
            return True

    pk = options_creation(g, uid, windows=False)
    client = Fido2Client(dev, ORIGIN, user_interaction=Interaction(),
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


def prochain_numero(lignes, stock=None):
    """Première clé « En stock », sinon un numéro neuf."""
    libres = sorted(n for n, c in (stock or {}).items() if c["etat"] == "En stock")
    return libres[0] if libres else numero_neuf(lignes, stock)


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
    return {"aaguid": str(info.aaguid).lower(), "pin": bool(info.options.get("clientPin"))}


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
            return json.load(f)
    except (OSError, ValueError):
        return {}


def ecrire_stock(stock):
    with open(STOCK, "w", encoding="utf-8") as f:
        json.dump(stock, f, ensure_ascii=False, indent=1)


def stock_maj(stock, num, **champs):
    c = stock.setdefault(num, {"etat": "En stock", "upn": "", "modele": "", "note": ""})
    c.update(champs, maj=datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))


def plage(debut, fin):
    """CLE-0010 .. CLE-0015 -> liste des numéros (même préfixe et même largeur)."""
    a, b = re.fullmatch(r"(.*?)(\d+)", debut), re.fullmatch(r"(.*?)(\d+)", fin)
    if not a or not b or a.group(1) != b.group(1) or int(b.group(2)) < int(a.group(2)):
        raise ValueError("Plage invalide : donnez deux numéros de même forme, ex. CLE-0010 et CLE-0060.")
    largeur = len(a.group(2))
    return [f"{a.group(1)}{i:0{largeur}d}" for i in range(int(a.group(2)), int(b.group(2)) + 1)]


def synchro_stock(stock, lignes):
    """Toute clé physique vue dans Entra est « Attribuée » à son compte dans le stock.
    Renvoie le nombre de fiches modifiées."""
    n = 0
    for l in lignes:
        if l["type"] != "Clé physique" or not l["cle"]:
            continue
        c = stock.get(l["cle"])
        if not c or c["etat"] != "Attribuée" or c["upn"].lower() != l["upn"].lower():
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
    with open(os.path.join(DOSSIER, "erreurs.log"), "a", encoding="utf-8") as f:
        f.write(f"--- {datetime.datetime.now():%Y-%m-%d %H:%M:%S} {contexte}\n{traceback.format_exc()}\n")


def journaliser(operateur, action, upn, cle, modele, resultat):
    neuf = not os.path.exists(JOURNAL)
    with open(JOURNAL, "a", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f, delimiter=";")
        if neuf:
            w.writerow(["Date", "Operateur", "Action", "Compte", "Cle", "Modele", "Resultat"])
        w.writerow([datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), operateur, action, upn, cle, modele, resultat])


# --------------------------------------------------------------------------- Interface

class Appli:
    def __init__(self, root):
        self.root, self.g, self.operateur, self.progres = root, Graph(), "", None
        self.guide, self.etape_fond = None, None
        self.inv = {"date": None, "source": "", "lignes": [], "comptes": [], "illisibles": 0}
        self.vue = []  # lignes de l'onglet Comptes, recalculées à l'affichage
        self.stock, self.vue_stock = lire_stock(), []
        self.fiches_lot, self.temporaires = None, []  # fiches d'un lot en cours ; fichiers de fiches à effacer
        root.protocol("WM_DELETE_WINDOW", self.quitter)
        root.title("Gestion des clés FIDO2" + (" (administrateur)" if est_admin() else ""))
        root.geometry("1200x650")

        haut = ttk.Frame(root, padding=6)
        haut.pack(fill="x")
        ttk.Button(haut, text="Se connecter", command=self.connecter).pack(side="left")
        self.l_compte = ttk.Label(haut, text="Non connecté")
        self.l_compte.pack(side="left", padx=10)
        self.b_complet = ttk.Button(haut, text="Relecture complète", command=lambda: self.actualiser(True))
        self.b_complet.pack(side="right")
        self.b_actualiser = ttk.Button(haut, text="Actualiser", command=self.actualiser)
        self.b_actualiser.pack(side="right", padx=4)
        self.filtre = tk.StringVar()
        self.filtre.trace_add("write", lambda *_: self.afficher())
        ttk.Entry(haut, textvariable=self.filtre, width=30).pack(side="right", padx=(0, 10))
        ttk.Label(haut, text="Rechercher :").pack(side="right", padx=4)

        self.onglets = ttk.Notebook(root, padding=(6, 0))
        self.onglets.pack(fill="both", expand=True)
        self.physiques = tk.BooleanVar(value=False)
        self.sans_cle = tk.BooleanVar(value=False)
        self.arbre_cles = self.creer_onglet("Clés", COLONNES_CLES, "Clés physiques uniquement", self.physiques)
        self.arbre_comptes = self.creer_onglet("Comptes", COLONNES_COMPTES, "Sans clé physique uniquement",
                                               self.sans_cle)
        self.en_stock = tk.BooleanVar(value=False)
        self.arbre_stock = self.creer_onglet("Stock", COLONNES_STOCK, "En stock uniquement", self.en_stock)
        self.tri = {self.arbre_cles: ("nom", False), self.arbre_comptes: ("nom", False),
                    self.arbre_stock: ("cle", False)}

        bas = ttk.Frame(root, padding=6)
        bas.pack(fill="x")
        self.actions = [
            ttk.Button(bas, text="Ajouter une clé…", command=self.ajouter),
            ttk.Button(bas, text="Ajouter un lot (CSV)…", command=self.ajouter_lot),
            ttk.Button(bas, text="Retirer la sélection", command=self.retirer),
            ttk.Button(bas, text="Contrôler et mettre en stock…", command=self.controler_stock),
            ttk.Button(bas, text="Ajouter au stock (n° seuls)…", command=self.ajouter_stock),
            ttk.Button(bas, text="Exporter l'onglet…", command=self.exporter),
        ]
        for b in self.actions:
            b.pack(side="left", padx=(0, 6))
        ttk.Button(bas, text="Réinitialiser une clé physique…", command=self.reinitialiser).pack(side="right")
        ttk.Button(bas, text="Identifier la clé branchée…", command=self.identifier_cle).pack(side="right", padx=6)

        self.etat = ttk.Label(root, text="Connectez-vous avec un compte Administrateur d'authentification.",
                              relief="sunken", anchor="w", padding=3)
        self.etat.pack(fill="x", side="bottom")
        self.activer(False)

    def creer_onglet(self, titre, colonnes, libelle_filtre, var_filtre):
        cadre = ttk.Frame(self.onglets)
        self.onglets.add(cadre, text=titre)
        ttk.Checkbutton(cadre, text=libelle_filtre, variable=var_filtre,
                        command=self.afficher).pack(anchor="w", pady=4)
        arbre = ttk.Treeview(cadre, columns=[c[0] for c in colonnes], show="headings")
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

        self.en_fond(lambda: lister(self.g, progression, complet), self.charge)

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
        for i, x in sorted(enumerate(source), key=lambda e: e[1][col].lower(), reverse=inv):
            if id(x) in vis:
                arbre.insert("", "end", iid=str(i), values=[x[c[0]] for c in colonnes])

    def afficher(self):
        self.vue = vue_comptes(self.inv["comptes"], self.lignes)
        self.remplir(self.arbre_cles, self.lignes, self.visibles_cles(), COLONNES_CLES)
        self.remplir(self.arbre_comptes, self.vue, self.visibles_comptes(), COLONNES_COMPTES)
        self.vue_stock = [{"cle": n, **{k: str(c.get(k) or "") for k in ("etat", "upn", "modele", "maj", "note")}}
                          for n, c in sorted(self.stock.items())]
        self.remplir(self.arbre_stock, self.vue_stock, self.visibles_stock(), COLONNES_STOCK)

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
        self.root.destroy()
        sys.exit(0)

    def ajouter(self, upn=None):
        if not self.mode_ajout():
            return
        if not upn:
            sel = self.arbre_comptes.selection() if self.onglets.index("current") == 1 else ()
            upn = simpledialog.askstring("Ajouter une clé", "Compte (UPN) :", parent=self.root,
                                         initialvalue=self.vue[int(sel[0])]["upn"] if sel else "")
        if not upn:
            return
        libres = sorted(n for n, c in self.stock.items() if c["etat"] == "En stock")
        if libres:  # clé disponible suivante, sans rien demander
            num = libres[0]
        else:
            num = simpledialog.askstring("Ajouter une clé", "Aucune clé « En stock ».\n\nN° de la clé à utiliser :",
                                         parent=self.root, initialvalue=numero_neuf(self.lignes, self.stock))
            if not num:
                return
            num = num.strip()
        etat = self.stock.get(num, {}).get("etat")
        if etat and etat != "En stock" and not messagebox.askyesno(
                "Stock", f"La clé {num} est notée « {etat} » dans le stock. L'utiliser quand même ?",
                icon="warning", parent=self.root):
            return
        res = self.ajouter_une(upn.strip(), num)
        if res not in ("Arrêt", "Passée", "Enregistrée"):
            messagebox.showinfo("Ajout", f"{num} → {upn} : {res}")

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
                res = self.ajouter_une(l["UPN"].strip(), l["NumeroCle"].strip())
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
        try:
            u, existantes = cles_du_compte(self.g, upn)
        except Exception as e:
            journaliser(self.operateur, "Ajout", upn, num, "", f"Compte introuvable : {e}")
            return f"Compte introuvable : {e}"
        self.remplacer_compte(u, existantes)
        if any(l["cle"] == num for l in existantes):
            return "Déjà enregistrée"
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
        rep = messagebox.askyesnocancel(
            f"Clé {num}", f"Ajouter la clé {num} à {nom} ({upn}) ?\n\n"
                          f"Oui = continuer   Non = passer cette clé   Annuler = arrêter", parent=self.root)
        if rep is None:
            return "Arrêt"
        if not rep:
            return "Passée"

        etapes = [f"Branchez la clé {num} (une seule clé sur le PC)", "Préparation de la clé (PIN provisoire)",
                  f"Touchez la clé {num} pour valider", "Enregistrement dans Entra"]
        pin, m, res, modele = pin_provisoire(), None, "", ""
        self.guide_ouvrir(f"Clé {num}  →  {nom}", etapes)
        try:
            if not self.attendre_condition(lambda: len(cles_branchees()) == 1, "En attente de la clé"):
                res = "Passée : aucune clé ou plusieurs clés branchées"
            else:
                dev = cles_branchees()[0]
                if a_un_pin(dev):
                    self.guide_fermer()
                    if not messagebox.askyesno(f"Clé {num}", "Cette clé a déjà un PIN : elle a déjà servi.\n\n"
                                               "La réinitialiser maintenant ? (efface tout ce qu'elle contient)",
                                               icon="warning", parent=self.root):
                        return "Passée : clé déjà utilisée"
                    if not self.reset_guide():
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
            self.cle_remise(u, upn, num, modele, pin, cred)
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

    def cle_remise(self, u, upn, num, modele, pin, cred=""):
        """Après un ajout réussi : stock à jour (avec l'identifiant pour « Identifier la clé »),
        PIN à l'écran, fiche de remise (tout de suite, ou en fin de lot)."""
        stock_maj(self.stock, num, etat="Attribuée", upn=upn, modele=modele, credential=cred)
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
        self.root.destroy()

    # -- stock
    def ajouter_stock(self):
        debut = simpledialog.askstring("Ajouter au stock", "Premier n° de clé :", parent=self.root,
                                       initialvalue=prochain_numero(self.lignes))
        if not debut:
            return
        fin = simpledialog.askstring("Ajouter au stock", "Dernier n° (vide pour une seule clé) :",
                                     parent=self.root) or debut
        dernier_modele = next((c["modele"] for c in reversed(list(self.stock.values())) if c.get("modele")),
                              "eToken FIDO NFC Enterprise")
        modele = simpledialog.askstring("Ajouter au stock", "Modèle :", parent=self.root,
                                        initialvalue=dernier_modele)
        if modele is None:
            return
        try:
            nums = plage(debut.strip(), fin.strip())
        except ValueError as e:
            messagebox.showerror("Stock", str(e), parent=self.root)
            return
        nouveaux = [n for n in nums if n not in self.stock]
        for n in nouveaux:
            stock_maj(self.stock, n, etat="En stock", modele=modele.strip())
        ecrire_stock(self.stock)
        journaliser(self.operateur, "Entrée en stock", "", f"{nums[0]} à {nums[-1]}", modele, f"{len(nouveaux)} clé(s)")
        self.afficher()
        self.info(f"{len(nouveaux)} clé(s) ajoutée(s) au stock" +
                  (f", {len(nums) - len(nouveaux)} déjà connue(s)." if len(nouveaux) < len(nums) else "."))

    def exiger_admin(self, action):
        if est_admin():
            return True
        if messagebox.askyesno("Droits administrateur", f"{action} demande de lancer l'application en "
                               "administrateur.\n\nRelancer en administrateur maintenant ?", parent=self.root):
            self.relancer_admin()
        return False

    def modeles_connus(self):
        """AAGUID -> nom du modèle, d'après Entra et le stock."""
        m = {c.get("aaguid"): c["modele"] for c in self.stock.values() if c.get("aaguid") and c.get("modele")}
        m.update({l["aaguid"]: l["modele"] for l in self.lignes if l.get("aaguid") and l["modele"]})
        return m

    def controler_stock(self):
        """Clés neuves une par une : contrôle, modèle détecté, réinitialisation si besoin, n°, stock."""
        if not self.exiger_admin("Le contrôle des clés"):
            return
        ajoutees = []
        while True:
            self.guide_ouvrir("Contrôle et mise en stock", [
                "Branchez une clé neuve (une seule sur le PC)", "Contrôle de la clé", "N° et mise en stock"])
            try:
                if not self.attendre_condition(lambda: len(cles_branchees()) == 1, "En attente de la clé", 120):
                    break
                self.guide_etape(1)
                inf = self.attendre_fond(lambda: infos_cle(cles_branchees()[0]))
            except Exception as e:
                tracer_erreur("Contrôle d'une clé")
                self.guide_fermer()
                messagebox.showerror("Contrôle", f"Clé illisible ou défectueuse : {e}\n\nMettez-la de côté "
                                     "(état HS si elle a un n°).", parent=self.root)
                inf = None
            finally:
                self.guide_fermer()
            if inf and inf["pin"]:
                if not messagebox.askyesno("Contrôle", "Cette clé a déjà un PIN : elle a déjà servi.\n\n"
                                           "La réinitialiser pour la mettre en stock ?", parent=self.root):
                    inf = None
                elif not self.reset_guide():
                    inf = None
            if inf:
                modele = self.modeles_connus().get(inf["aaguid"]) or simpledialog.askstring(
                    "Modèle", "Modèle non reconnu, nom à enregistrer :", parent=self.root,
                    initialvalue=next((c["modele"] for c in reversed(list(self.stock.values())) if c.get("modele")),
                                      ""))
                num = simpledialog.askstring("Mise en stock", f"Clé OK ({modele}).\n\nN° à coller sur cette clé :",
                                             parent=self.root, initialvalue=numero_neuf(self.lignes, self.stock))
                if not num:
                    break
                num = num.strip()
                if num in self.stock and not messagebox.askyesno(
                        "Mise en stock", f"{num} existe déjà dans le stock ({self.stock[num]['etat']}). "
                                         "Le remplacer par cette clé ?", icon="warning", parent=self.root):
                    continue
                stock_maj(self.stock, num, etat="En stock", upn="", modele=modele or "", aaguid=inf["aaguid"],
                          credential="", note=f"contrôlée le {datetime.date.today():%d/%m/%Y}")
                ecrire_stock(self.stock)
                journaliser(self.operateur, "Contrôle et mise en stock", "", num, modele, "En stock")
                ajoutees.append(num)
                self.afficher()
            suite = messagebox.askyesno("Mise en stock", (f"Clé {ajoutees[-1]} en stock : collez son étiquette.\n\n"
                                                          if inf and ajoutees else "") +
                                        "Retirez la clé. Contrôler une autre clé ?", parent=self.root)
            self.guide_ouvrir("Contrôle et mise en stock", ["Retirez la clé du PC"])
            self.attendre_condition(lambda: not cles_branchees(), "En attente du retrait")
            self.guide_fermer()
            if not suite:
                break
        if ajoutees:
            self.info(f"{len(ajoutees)} clé(s) contrôlée(s) et mise(s) en stock : {', '.join(ajoutees)}.")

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
                return infos_cle(dev), identifier(Ctap2(dev), candidats)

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
                                + ("Elle semble vierge : fiez-vous à son étiquette." if not inf["pin"] else
                                   "Elle a été enregistrée hors de l'appli, ou avant l'ajout de cette "
                                   "fonction : fiez-vous à son étiquette, ou réinitialisez-la."), parent=self.root)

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
        if self.supprimer_cle(l, "Perdue"):
            self.ajouter(l["upn"])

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
            self.info("Code copié dans le presse-papiers.")

        ttk.Button(boutons, text="Copier", command=copier).pack(side="left", padx=6)
        ttk.Button(boutons, text="Fermer", command=p.destroy).pack(side="left", padx=6)
        p.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - p.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - p.winfo_reqheight()) // 2
        p.geometry(f"+{max(x, 0)}+{max(y, 0)}")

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
        if not messagebox.askyesno("Retrait définitif",
                                   f"Supprimer ces clés des comptes ?\n\n{detail}\n\n"
                                   "Les personnes ne pourront plus se connecter avec.", icon="warning"):
            return
        physiques = [l for l in choix if l["type"] == "Clé physique"]
        rendues = bool(physiques) and messagebox.askyesno(
            "Retrait", "Les clés physiques ont-elles été rendues au service informatique ?\n\n"
                       "Oui = elles repassent « En stock »   Non = notées « À récupérer »", parent=self.root)
        faites = [l for l in choix if self.supprimer_cle(l, "En stock" if rendues else "À récupérer")]
        if rendues:
            for l in faites:
                if l["type"] == "Clé physique":
                    stock_maj(self.stock, l["cle"], upn="")
            ecrire_stock(self.stock)
            self.afficher()
            if messagebox.askyesno("Réutiliser la clé", "Pour réattribuer une clé, il faut la réinitialiser "
                                   "(sinon l'appli le proposera au prochain ajout).\n\nLa réinitialiser maintenant ?",
                                   parent=self.root):
                self.reinitialiser()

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

    def reset_guide(self):
        """Guide retrait / rebranchement / appui, puis réinitialise la clé. True si réussi."""
        from fido2.ctap import CtapError
        from fido2.ctap2 import Ctap2

        erreur = None
        self.guide_ouvrir("Réinitialisation de la clé", [
            "Retirez toutes les clés de sécurité du PC",
            "Rebranchez la clé à réinitialiser",
            "Touchez la clé pour confirmer (tout sera effacé)"])
        try:
            if not self.attendre_condition(lambda: not cles_branchees(), "En attente du retrait"):
                erreur = "Réinitialisation annulée : une clé est restée branchée."
            else:
                self.guide_etape(1)
                if not self.attendre_condition(lambda: cles_branchees(), "En attente de la clé"):
                    erreur = "Réinitialisation annulée : aucune clé branchée."
                else:
                    dev = cles_branchees()[0]
                    self.guide_etape(2, "Elle clignote : posez le doigt dessus, vite.")
                    self.attendre_fond(lambda: Ctap2(dev).reset())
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

        journaliser(self.operateur, "Réinitialisation", "", "", "", erreur or "Clé réinitialisée")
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
    racine = tk.Tk()
    Appli(racine)
    racine.mainloop()
