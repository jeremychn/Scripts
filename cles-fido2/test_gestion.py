"""Contrôle de la logique hors interface : python test_gestion.py"""
import os
import re
import sys
import tempfile
import time
import types

sys.modules.setdefault("tkinter", types.ModuleType("tkinter"))  # l'interface n'est pas testée ici
for sub in ("filedialog", "messagebox", "simpledialog", "ttk"):
    sys.modules.setdefault(f"tkinter.{sub}", types.ModuleType(sub))
    setattr(sys.modules["tkinter"], sub, sys.modules[f"tkinter.{sub}"])

import gestion_cles_fido2 as g  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from fido2.cose import ES256  # noqa: E402
from fido2.utils import websafe_decode  # noqa: E402
from fido2.webauthn import (Aaguid, AttestationObject, AttestedCredentialData,  # noqa: E402
                            AuthenticatorAttestationResponse, AuthenticatorData,
                            CollectedClientData, PublicKeyCredentialCreationOptions,
                            RegistrationResponse)

CLE = {"id": "m1", "displayName": "CLE-0007", "model": "eToken FIDO NFC Enterprise",
       "createdDateTime": "2026-12-02T10:00:00Z"}
TEL = {"id": "m2", "displayName": "Tel", "model": "Microsoft Authenticator - Android"}


class FauxGraph(g.Graph):
    """Simule Graph : 3 comptes, u1 a une clé et Authenticator, u2 rien, u3 admin illisible."""
    def __init__(self, rapport_ok=True, n=3, policy="userVerificationOptional"):
        self.rapport_ok, self.n, self.refus_rapport, self.lus = rapport_ok, n, None, []
        self.policy = policy

    def autoriser_rapport(self):
        if not self.rapport_ok:
            self.refus_rapport = "consentement refusé"
        return self.rapport_ok

    def appel(self, methode, chemin, corps=None, scopes=g.SCOPES):
        noms = {"u1": "Jean", "u2": "Marie", "u3": "Admin"}
        if chemin.startswith("v1.0/reports/"):
            assert scopes == g.SCOPES_RAPPORT
            return {"value": [
                {"id": "u1", "userDisplayName": "Jean", "userPrincipalName": "j@x",
                 "methodsRegistered": ["passKeyDeviceBound", "microsoftAuthenticatorPush"]},
                {"id": "u2", "userDisplayName": "Marie", "userPrincipalName": "m@x", "methodsRegistered": ["email"]},
                {"id": "u3", "userDisplayName": "Admin", "userPrincipalName": "a@x",
                 "methodsRegistered": ["passKeyDeviceBound"]}]}
        if chemin.startswith("v1.0/users?"):
            if self.n > 3:
                return {"value": [{"id": f"p{i}", "displayName": f"P{i}", "userPrincipalName": f"p{i}@x"}
                                  for i in range(self.n)]}
            return {"value": [{"id": k, "displayName": v, "userPrincipalName": v[0].lower() + "@x"}
                              for k, v in noms.items()]}
        if chemin == "v1.0/$batch":
            rep = []
            for q in corps["requests"]:
                uid = q["url"].split("/")[2]
                self.lus.append(uid)
                if uid == "u1":
                    rep.append({"id": q["id"], "status": 200, "body": {"value": [CLE, TEL]}})
                elif uid == "u3":
                    rep.append({"id": q["id"], "status": 403})
                else:
                    rep.append({"id": q["id"], "status": 200,
                                "body": {"value": [dict(CLE, id=uid)] if uid.startswith("p") else []}})
            return {"responses": rep}
        if "creationOptions" in chemin:
            return {"publicKey": {
                "challenge": "Q1RL+aGVs/bG8x", "timeout": 0, "attestation": "direct",
                "rp": {"id": "login.microsoft.com", "name": "Microsoft"},
                "user": {"id": "T0Y6Ehqp2EfQ", "displayName": "Jean", "name": "j@x"},
                "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
                "excludeCredentials": [{"type": "public-key", "id": "pgIf+j2/=="}],
                "authenticatorSelection": {"requireResidentKey": True, "userVerification": "required"},
                "extensions": {"hmacCreateSecret": True, "enforceCredentialProtectionPolicy": True,
                               "credentialProtectionPolicy": self.policy}}}
        raise AssertionError(chemin)


def demo():
    # Par le rapport : seuls u1 et u3 (clé d'accès) sont lus en détail, u2 apparaît sans clé
    fg = FauxGraph()
    inv = g.lister(fg, lambda n, t: None)
    assert sorted(fg.lus) == ["u1", "u3"] and inv["illisibles"] == 1 and "rapport" in inv["source"]
    assert {l["type"] for l in inv["lignes"]} == {"Clé physique", "Authenticator (téléphone)"}
    vue = {v["uid"]: v for v in g.vue_comptes(inv["comptes"], inv["lignes"])}
    assert vue["u1"]["cles"] == "CLE-0007" and vue["u1"]["authenticator"] == "Oui"
    assert vue["u2"]["cles"] == "" and vue["u2"]["authenticator"] == "Non" and vue["u2"]["methodes"] == "E-mail"
    assert g.numero_neuf(inv["lignes"]) == "CLE-0008" and g.numero_neuf([]) == "CLE-0001"

    # Rapport refusé : lecture complète, tous les comptes lus, méthodes inconnues
    fg = FauxGraph(rapport_ok=False)
    inv = g.lister(fg, lambda n, t: None)
    assert sorted(fg.lus) == ["u1", "u2", "u3"] and "consentement refusé" in inv["source"]
    vue = {v["uid"]: v for v in g.vue_comptes(inv["comptes"], inv["lignes"])}
    assert vue["u1"]["authenticator"] == "Oui" and vue["u2"]["authenticator"] == "?"

    # Rapport en retard (36 h) : un compte porteur d'après le stock est lu quand même
    fg = FauxGraph()
    g.lister(fg, lambda n, t: None, connus={"m@x"})
    assert sorted(fg.lus) == ["u1", "u2", "u3"]

    # Graph en panne sur un compte : rejoué, et jamais compté comme « administrateur illisible »
    class Panne(FauxGraph):
        def __init__(self, fois):
            super().__init__()
            self.fois = fois

        def appel(self, methode, chemin, corps=None, scopes=g.SCOPES):
            d = super().appel(methode, chemin, corps, scopes)
            if chemin == "v1.0/$batch" and self.fois:
                self.fois -= 1
                d["responses"][0] = {"id": d["responses"][0]["id"], "status": 503, "headers": {"Retry-After": "0"}}
            return d

    inv2 = g.lister(Panne(2), lambda n, t: None)
    assert len(inv2["lignes"]) == 2 and inv2["illisibles"] == 1
    try:
        g.lister(Panne(99), lambda n, t: None)
        raise AssertionError("panne de Graph passée sous silence")
    except RuntimeError as e:
        assert "503" in str(e)

    # Clés d'accès de Windows ou synchronisées : ni clé physique, ni Authenticator
    assert g.type_cle({"model": "x", "aaGuid": "08987058-CADC-4B81-B6E1-30DE50DCBE96"}) == "Windows Hello (PC)"
    assert g.type_cle({"model": "iCloud", "passkeyType": "synced"}) == "Clé d'accès synchronisée"
    assert g.type_cle({"model": None, "passkeyType": "deviceBound"}) == "Clé physique"

    # Relecture complète forcée : pas d'appel au rapport ; 55 comptes en 3 lots parallèles
    fg = FauxGraph(n=55)
    vus = []
    inv = g.lister(fg, lambda n, t: vus.append((n, t)), complet=True)
    assert len(inv["lignes"]) == 55 and vus[-1] == (55, 55) and len(fg.lus) == 55

    # Cache : aller-retour, et cache absent, abîmé ou d'une ancienne version sans erreur
    g.CACHE = os.path.join(tempfile.mkdtemp(), "cache.json")
    assert g.lire_cache() is None
    g.ecrire_cache(inv)
    assert g.lire_cache() == inv
    with open(g.CACHE, "w", encoding="utf-8") as f:
        f.write("{abîmé")
    assert g.lire_cache() is None
    with open(g.CACHE, "w", encoding="utf-8") as f:
        f.write('{"date": "x", "lignes": []}')
    assert g.lire_cache() is None

    # Options de création : base64 normalisé et lisible par python-fido2
    pk = g.options_creation(FauxGraph(), "u1")
    assert pk["challenge"] == "Q1RL-aGVs_bG8x" and pk["excludeCredentials"][0]["id"] == "pgIf-j2_"
    PublicKeyCredentialCreationOptions.from_dict(pk)
    assert pk["authenticatorSelection"]["authenticatorAttachment"] == "cross-platform"
    # credProtect au format WebAuthn, lu par python-fido2 (fenêtre Windows et accès direct)
    from fido2.ctap2.extensions import CredProtectExtension, HmacSecretExtension
    assert CredProtectExtension.POLICY.str2int(pk["extensions"]["credentialProtectionPolicy"]) == 1
    HmacSecretExtension(allow_hmac_secret=True)
    # Orthographe « …CredentialIdList » d'Entra ramenée à celle de WebAuthn
    pk2 = g.options_creation(FauxGraph(policy="userVerificationOptionalWithCredentialIdList"), "u1")
    assert CredProtectExtension.POLICY.str2int(pk2["extensions"]["credentialProtectionPolicy"]) == 2

    # Corps d'enregistrement : id = identifiant de la clé, réponses en base64url
    cle = ES256.from_cryptography_key(ec.generate_private_key(ec.SECP256R1()).public_key())
    cd = AttestedCredentialData.create(Aaguid(b"\x11" * 16), b"cred-42", cle)
    ad = AuthenticatorData.create(b"\0" * 32, AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.AT, 0, cd)
    rep = RegistrationResponse(raw_id=b"cred-42", response=AuthenticatorAttestationResponse(
        client_data=CollectedClientData.create(CollectedClientData.TYPE.CREATE, b"c", g.ORIGIN),
        attestation_object=AttestationObject.create("none", ad, {})))
    corps = g.corps_enregistrement(rep, "CLE-0008")
    assert corps["displayName"] == "CLE-0008"
    assert websafe_decode(corps["publicKeyCredential"]["id"]) == b"cred-42"
    assert AttestationObject(websafe_decode(corps["publicKeyCredential"]["response"]["attestationObject"])) \
        == rep.response.attestation_object

    assert len(g.pin_provisoire()) == 6 and g.pin_provisoire().isdigit()

    # Modèles intégrés : AAGUID au format de infos_cle (minuscules), eToken FIDO NFC Enterprise reconnue
    assert all(re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", a) for a in g.MODELES)
    assert g.MODELES["a6c5f5d8-2ad0-48b6-8257-e502c8970931"] == "eToken FIDO NFC Enterprise"

    # N° gravé (scan ou saisie) et reconnaissance par n° USB
    assert g.numero_grave(" 837 tpp\t66 ") == "837TPP66" and g.numero_grave(None) == ""
    faux = types.SimpleNamespace(descriptor=types.SimpleNamespace(serial_number="2B000A0001T1C 60V "))
    assert g.serie_usb(faux) == "2B000A0001T1C 60V"
    assert g.serie_usb(types.SimpleNamespace(descriptor=types.SimpleNamespace(serial_number=None))) == ""
    st = {"837TPP66": {"usb": "2B000A0001T1C 60V"}, "607BEF78": {"usb": ""}, "CLE-0001": {}}
    assert g.cle_par_usb(st, "2B000A0001T1C 60V") == "837TPP66"
    assert g.cle_par_usb(st, "") is None and g.cle_par_usb(st, "autre") is None

    # Stock : synchro avec Entra, numéro proposé
    stock = {}
    for n in ("CLE-0005", "CLE-0006", "CLE-0007", "CLE-0008"):
        g.stock_maj(stock, n, etat="En stock", modele="eToken")
    lignes = [g.ligne({"id": "u1", "displayName": "Jean", "userPrincipalName": "j@x"},
                      dict(CLE, displayName="CLE-0005")),
              g.ligne({"id": "u1", "displayName": "Jean", "userPrincipalName": "j@x"}, TEL)]
    assert g.synchro_stock(stock, lignes) == 1 and g.synchro_stock(stock, lignes) == 0
    assert stock["CLE-0005"]["etat"] == "Attribuée" and stock["CLE-0005"]["upn"] == "j@x"
    g.stock_maj(stock, "CLE-0005", etat="Perdue")  # encore dans Entra : l'état mis à la main reste
    assert g.synchro_stock(stock, lignes) == 0 and stock["CLE-0005"]["etat"] == "Perdue"
    g.stock_maj(stock, "CLE-0005", upn="autre@x")  # passée sur un autre compte : l'attribution gagne
    assert g.synchro_stock(stock, lignes) == 1 and stock["CLE-0005"]["etat"] == "Attribuée"
    assert "Tel" not in stock  # Authenticator : pas dans le stock physique
    g.STOCK = os.path.join(tempfile.mkdtemp(), "stock.json")
    assert g.lire_stock() == {}
    g.ecrire_stock(stock)
    assert g.lire_stock() == stock and os.listdir(os.path.dirname(g.STOCK)) == ["stock.json"]
    # Écriture interrompue : l'ancien stock reste ; fichier abîmé : refus, sans y toucher
    try:
        g.ecrire_stock({"CLE-0005": object()})
        raise AssertionError("écriture impossible acceptée")
    except TypeError:
        assert g.lire_stock() == stock
    for abime in ("{abîmé", "[]", ""):
        with open(g.STOCK, "w", encoding="utf-8") as f:
            f.write(abime)
        try:
            g.lire_stock()
            raise AssertionError("stock abîmé accepté")
        except RuntimeError:
            assert open(g.STOCK, encoding="utf-8").read() == abime

    # Journal ouvert dans Excel : réessayer jusqu'à ce qu'il soit fermé ; Annuler n'interrompt pas l'action
    d = g.DOSSIER = tempfile.mkdtemp()
    g.JOURNAL = os.path.join(d, "journal.csv")
    os.mkdir(g.JOURNAL)  # un dossier à la place : même OSError qu'un fichier verrouillé
    reponses = []

    def fermer_excel(*_):
        os.rmdir(g.JOURNAL)
        reponses.append(1)
        return True

    g.messagebox.askretrycancel = fermer_excel
    g.journaliser("op", "Ajout", "j@x", "CLE-1", "eToken", "Enregistrée")
    g.journaliser("op", "Retrait", "j@x", "CLE-1", "eToken", "Supprimée")
    with open(g.JOURNAL, "rb") as f:
        brut = f.read()
    assert reponses == [1] and brut.count(b"\xef\xbb\xbf") == 1 and len(brut.splitlines()) == 3
    os.remove(g.JOURNAL)
    os.mkdir(g.JOURNAL)
    g.messagebox.askretrycancel = lambda *_: False
    g.journaliser("op", "Ajout", "j@x", "CLE-1", "", "Enregistrée")
    assert "Non écrit" in open(os.path.join(d, "erreurs.log"), encoding="utf-8").read()

    # Réinitialisation : une autre clé rebranchée à la place n'est pas vidée
    appli = types.SimpleNamespace(stock={"A1": {"usb": "U1"}, "B2": {"usb": "U2"}, "C3": {}})

    def verif(usb_lu, num="", usb=""):
        dev = types.SimpleNamespace(descriptor=types.SimpleNamespace(serial_number=usb_lu))
        return g.Appli.mauvaise_cle(appli, dev, num, usb)

    assert verif("U1", "A1") is None and verif("U9", "C3") is None and verif("", "C3") is None and verif("U1") is None
    assert "la B2, pas la A1" in verif("U2", "A1") and "B2" in verif("U2", "C3")
    assert "une autre clé" in verif("U9", usb="U1")

    # Fiches oubliées dans le dossier temporaire : effacées après 5 min, les autres fichiers restent
    ancien_tmp, tempfile.tempdir = tempfile.tempdir, tempfile.mkdtemp()
    try:
        for nom, age in (("cles-fido2-a.html", 900), ("cles-fido2-b.html", 0), ("autre.html", 900)):
            chemin = os.path.join(tempfile.tempdir, nom)
            open(chemin, "w").close()
            os.utime(chemin, (time.time() - age,) * 2)
        g.effacer_fiches_oubliees()
        assert sorted(os.listdir(tempfile.tempdir)) == ["autre.html", "cles-fido2-b.html"]
    finally:
        tempfile.tempdir = ancien_tmp

    # Fiche de remise : PIN et n° présents, texte échappé, une page par clé
    html = g.fiche_html([{"nom": "Jean <Dupont>", "upn": "j@x", "cle": "CLE-0005", "modele": "eToken", "pin": "012345"},
                         {"nom": "Marie", "upn": "m@x", "cle": "CLE-0009", "modele": "eToken", "pin": "999999"}])
    assert "012345" in html and "CLE-0009" in html and "Jean &lt;Dupont&gt;" in html
    assert html.count("<section>") == 2

    # Numéro neuf
    assert g.numero_neuf(lignes, stock) == "CLE-0009" and g.numero_neuf([], {}) == "CLE-0001"

    # Identification d'une clé branchée : fausse clé qui détient l'identifiant de CLE-0042
    from fido2.ctap import CtapError
    from fido2.utils import websafe_encode

    class FausseCle:
        def __init__(self, detenu, par_lot, omet=False):
            self.detenu, self.omet, self.appels = detenu, omet, 0
            self.info = types.SimpleNamespace(max_creds_in_list=par_lot, max_cred_id_length=64)

        def get_assertion(self, rp_id, cdh, allow_list=None, options=None):
            assert rp_id == "login.microsoft.com" and options == {"up": False} and len(allow_list) <= max(self.info.max_creds_in_list or 1, 1)
            self.appels += 1
            for a in allow_list:
                if a["id"] == self.detenu:
                    return types.SimpleNamespace(credential=None if self.omet else {"id": a["id"], "type": "public-key"})
            raise CtapError(CtapError.ERR.NO_CREDENTIALS)

    cands = {f"CLE-{i:04d}": websafe_encode(f"cred-{i}".encode()) for i in range(1, 60)}
    assert g.identifier(FausseCle(b"cred-42", 8), cands) == "CLE-0042"
    assert g.identifier(FausseCle(b"cred-42", None, omet=True), cands) == "CLE-0042"  # 1 par 1, id omis
    assert g.identifier(FausseCle(b"inconnu", 8), cands) is None
    assert g.identifier(FausseCle(b"x", 8), {}) is None

    # clé retirée pendant la lecture : l'erreur Windows ne remonte pas, on relit
    import fido2.hid
    appels = []

    def liste_instable():
        appels.append(1)
        if len(appels) == 1:
            raise OSError("WinError 433")
        return iter([])

    vraie, fido2.hid.CtapHidDevice.list_devices = fido2.hid.CtapHidDevice.list_devices, liste_instable
    try:
        assert g.cles_branchees() == [] and len(appels) == 2
    finally:
        fido2.hid.CtapHidDevice.list_devices = vraie
    print("OK")


if __name__ == "__main__":
    demo()
