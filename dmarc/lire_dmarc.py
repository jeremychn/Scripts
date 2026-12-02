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


def lire(fichier):
    if fichier.suffix == ".zip":
        with zipfile.ZipFile(fichier) as z:
            return z.read(z.namelist()[0])
    if fichier.suffix == ".gz":
        return gzip.open(fichier).read()
    return fichier.read_bytes()


def resumer(donnees, compteur):
    rapport = ET.fromstring(donnees)
    for rec in rapport.findall("record"):
        row = rec.find("row")
        pe = row.find("policy_evaluated")
        dkim = ";".join(sorted({f"{x.findtext('domain') or ''}={x.findtext('result')}"
                                for x in rec.find("auth_results").findall("dkim")})) or "-"
        cle = (row.findtext("source_ip"), pe.findtext("disposition"), pe.findtext("dkim"), pe.findtext("spf"), dkim)
        compteur[cle] += int(row.findtext("count"))
    return rapport.findtext("report_metadata/org_name") or "?"


def main(chemins):
    fichiers = []
    for c in map(pathlib.Path, chemins):
        fichiers += sorted(f for f in c.iterdir() if f.is_file()) if c.is_dir() else [c]
    compteur = collections.Counter()
    for f in fichiers:
        try:
            print(f"{f.name} : rapport de {resumer(lire(f), compteur)}")
        except (OSError, zipfile.BadZipFile, ET.ParseError, AttributeError) as e:
            print(f"{f.name} : illisible ({e})", file=sys.stderr)
    print("\nmessages | IP source | disposition | DKIM aligné | SPF aligné | signatures DKIM")
    for cle, n in compteur.most_common():
        print(n, *cle, sep=" | ")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    main(sys.argv[1:])
