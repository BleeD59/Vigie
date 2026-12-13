#!/usr/bin/env python3
"""Télécharge les noms de paquets publiés et les paquets populaires pour
l'index de slopsquatting de Vigie (CI de publication des bases uniquement).

Sources (vérifiées, voir docs/VERIFICATIONS.md) :
- npm   : https://replicate.npmjs.com/registry/_all_docs (pagination par
          startkey, limit <= 10000) ; populaires : paquet npm `npm-high-impact`
          (MIT), lu par la commande `node` appelée par le workflow ;
- PyPI  : https://pypi.org/simple/ (PEP 691, Accept:
          application/vnd.pypi.simple.v1+json) ; populaires :
          https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json ;
- crates.io : https://static.crates.io/db-dump.tar.gz (crates.csv, et
          crate_downloads.csv si les téléchargements n'y sont pas ;
          versions.csv pour la dernière version stable non retirée).

Usage : fetch-package-indexes.py <dossier de sortie>
Écrit <eco>-names.txt et <eco>-popular.txt (un nom par ligne), et
crates-latest.tsv (`nom<TAB>version`).
Standard library uniquement. Toute erreur arrête le script (code != 0).
"""

import csv
import io
import json
import re
import sys
import tarfile
import urllib.parse
import urllib.request

UA = {"User-Agent": "vigie-bases (https://github.com/BleeD59/Vigie)"}


def get(url, headers=None, timeout=120):
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def write(path, names):
    with open(path, "w", encoding="utf-8") as f:
        for name in names:
            f.write(name + "\n")
    print(f"{path}: {len(names)} noms", file=sys.stderr)


def npm_names(out):
    names, startkey = [], None
    while True:
        params = {"limit": "10000"}
        if startkey is not None:
            # `skip` n'est plus accepté par l'API de réplication (2025) :
            # la première ligne (= startkey) est retirée ci-dessous.
            params["startkey"] = json.dumps(startkey)
        url = "https://replicate.npmjs.com/registry/_all_docs?" + urllib.parse.urlencode(params)
        rows = json.loads(get(url))["rows"]
        if startkey is not None and rows and rows[0]["id"] == startkey:
            rows = rows[1:]
        if not rows:
            break
        names.extend(r["id"] for r in rows if not r["id"].startswith("_design/"))
        startkey = rows[-1]["id"]
    if len(names) < 1_000_000:
        raise SystemExit(f"npm : seulement {len(names)} noms, liste incomplète")
    write(f"{out}/npm-names.txt", names)


def pypi(out):
    data = json.loads(get("https://pypi.org/simple/", {"Accept": "application/vnd.pypi.simple.v1+json"}))
    names = [p["name"] for p in data["projects"]]
    if len(names) < 400_000:
        raise SystemExit(f"PyPI : seulement {len(names)} noms, liste incomplète")
    write(f"{out}/pypi-names.txt", names)
    top = json.loads(get("https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"))
    rows = top["rows"] if isinstance(top, dict) else top
    write(f"{out}/pypi-popular.txt", [row["project"] for row in rows])


# Version SemVer stable (sans pré-version ; métadonnées de build ignorées).
STABLE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:\+.*)?$")


def latest_stable(versions_rows):
    """Dernière version stable non retirée par crate_id : {crate_id: num}."""
    best = {}
    for row in versions_rows:
        if row.get("yanked") in ("t", "true", "True", "1"):
            continue
        m = STABLE.match(row["num"])
        if not m:
            continue
        key = tuple(int(x) for x in m.groups())
        current = best.get(row["crate_id"])
        if current is None or key > current[0]:
            best[row["crate_id"]] = (key, row["num"].split("+")[0])
    return {crate_id: num for crate_id, (_, num) in best.items()}


def crates(out):
    raw = get("https://static.crates.io/db-dump.tar.gz", timeout=900)
    csv.field_size_limit(1 << 30)
    crates_rows, downloads, latest = None, {}, None
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as tar:
        for member in tar:
            if member.name.endswith("/data/crates.csv"):
                text = tar.extractfile(member).read().decode("utf-8")
                crates_rows = list(csv.DictReader(io.StringIO(text)))
            elif member.name.endswith("/data/crate_downloads.csv"):
                text = tar.extractfile(member).read().decode("utf-8")
                for row in csv.DictReader(io.StringIO(text)):
                    downloads[row["crate_id"]] = int(row["downloads"])
            elif member.name.endswith("/data/versions.csv"):
                stream = io.TextIOWrapper(tar.extractfile(member), encoding="utf-8")
                latest = latest_stable(csv.DictReader(stream))
    if not crates_rows:
        raise SystemExit("crates.io : crates.csv introuvable dans le dump")
    if not latest:
        raise SystemExit("crates.io : versions.csv introuvable ou vide dans le dump")
    names = [r["name"] for r in crates_rows]
    write(f"{out}/crates-names.txt", names)
    lines = [f"{r['name']}\t{latest[r['id']]}" for r in crates_rows if r["id"] in latest]
    if len(lines) < 100_000:
        raise SystemExit(f"crates.io : seulement {len(lines)} dernières versions, liste incomplète")
    write(f"{out}/crates-latest.tsv", lines)

    def count(row):
        if row.get("downloads"):
            return int(row["downloads"])
        return downloads.get(row["id"], 0)

    ranked = sorted(crates_rows, key=count, reverse=True)
    write(f"{out}/crates-popular.txt", [r["name"] for r in ranked[:5000]])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    target = sys.argv[1]
    npm_names(target)
    pypi(target)
    crates(target)
