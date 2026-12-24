# SPDX-License-Identifier: MIT
"""Résume des rapports DMARC agrégés (RUA) : messages par IP source et par résultat.

Usage : python lire_dmarc.py rapport1.xml.gz rapport2.zip dossier/ ...
Formats lus : .xml, .xml.gz, .zip. Seule la bibliothèque standard est utilisée.
"""
import collections
import gzip
import pathlib
import sys
import xml.etree.ElementTree as ET
import zipfile

TAILLE_MAX = 50_000_000  # n'importe qui peut écrire à l'adresse des rapports : pas de fichier qui gonfle sans fin


def lire(fichier):
    if fichier.suffix.lower() == ".zip":
        with zipfile.ZipFile(fichier) as z, z.open(z.namelist()[0]) as f:
            donnees = f.read(TAILLE_MAX + 1)
    else:
        ouvrir = gzip.open if fichier.suffix.lower() == ".gz" else open
        with ouvrir(fichier, "rb") as f:
            donnees = f.read(TAILLE_MAX + 1)
    if len(donnees) > TAILLE_MAX:
        raise ValueError("trop gros")
    return donnees


def resumer(donnees, compteur):
    rapport = ET.fromstring(donnees)
    for e in rapport.iter():  # certains rapports déclarent un espace de noms : « {urn:…}record »
        e.tag = e.tag.rpartition("}")[2]
    if rapport.tag != "feedback":
        raise ValueError("pas un rapport DMARC")
    lu = collections.Counter()  # ajouté d'un bloc : un rapport cassé au milieu ne compte pas à moitié
    for rec in rapport.findall("record"):
        row = rec.find("row")
        pe = row.find("policy_evaluated")
        dkim = ";".join(sorted({f"{x.findtext('domain') or ''}={x.findtext('result')}"
                                for x in rec.find("auth_results").findall("dkim")})) or "-"
        cle = (row.findtext("source_ip"), pe.findtext("disposition"), pe.findtext("dkim"), pe.findtext("spf"), dkim)
        lu[cle] += int(row.findtext("count"))
    compteur.update(lu)
    return rapport.findtext("report_metadata/org_name") or "?"


def main(chemins):
    fichiers = []
    for c in map(pathlib.Path, chemins):
        fichiers += sorted(f for f in c.iterdir() if f.is_file()) if c.is_dir() else [c]
    compteur, illisibles = collections.Counter(), 0
    for f in fichiers:
        try:
            print(f"{f.name} : rapport de {resumer(lire(f), compteur)}")
        except Exception as e:  # fichier reçu par mail : quel que soit le défaut, on passe au suivant
            illisibles += 1
            print(f"{f.name} : illisible ({e})", file=sys.stderr)
    print("\nmessages | IP source | disposition | DKIM aligné | SPF aligné | signatures DKIM")
    for cle, n in compteur.most_common():
        print(n, *cle, sep=" | ")
    if illisibles:
        sys.exit(f"\n{illisibles} fichier(s) illisible(s), absent(s) du total.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
