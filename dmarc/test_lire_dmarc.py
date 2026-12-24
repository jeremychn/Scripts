"""Contrôle : python test_lire_dmarc.py"""
import collections
import gzip
import pathlib
import tempfile
import zipfile

import lire_dmarc as d

CORPS = """<report_metadata><org_name>x</org_name></report_metadata>
<record><row><source_ip>192.0.2.1</source_ip><count>3</count><policy_evaluated><disposition>none</disposition>
<dkim>pass</dkim><spf>fail</spf></policy_evaluated></row><auth_results><dkim><domain>a.fr</domain>
<result>pass</result></dkim></auth_results></record>"""
SIMPLE = f"<feedback>{CORPS}</feedback>".encode()
ESPACE = f'<feedback xmlns="urn:ietf:params:xml:ns:dmarc-2.0">{CORPS}</feedback>'.encode()
CLE = ("192.0.2.1", "none", "pass", "fail", "a.fr=pass")

for xml in (SIMPLE, ESPACE):  # avec espace de noms, le rapport était compté à zéro sans rien dire
    c = collections.Counter()
    assert d.resumer(xml, c) == "x" and c == {CLE: 3}

# Rapport cassé au deuxième enregistrement : rien n'est compté
c = collections.Counter()
try:
    d.resumer(SIMPLE.replace(b"</feedback>", b"<record><row/></record></feedback>"), c)
    raise SystemExit("rapport cassé accepté")
except AttributeError:
    assert not c

dossier = pathlib.Path(tempfile.mkdtemp())
(dossier / "a.XML.GZ").write_bytes(gzip.compress(SIMPLE))
(dossier / "b.xml").write_bytes(ESPACE)
with zipfile.ZipFile(dossier / "c.zip", "w") as z:
    z.writestr("r.xml", SIMPLE)
d.main([dossier])  # tout est lisible : pas de sortie en erreur

(dossier / "coupe.gz").write_bytes(gzip.compress(SIMPLE)[:-20])
(dossier / "page.xml").write_bytes(b"<html/>")
d.TAILLE_MAX = 10_000
(dossier / "bombe.gz").write_bytes(gzip.compress(b" " * 20_000))
try:
    d.main([dossier])
    raise AssertionError("fichiers illisibles passés sous silence")
except SystemExit as e:
    assert "3 fichier(s)" in str(e)
print("OK")
