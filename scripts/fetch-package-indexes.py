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
import logging
import os
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.parse
import urllib.request

LOG = logging.getLogger("fetch-package-indexes")
UA = {"User-Agent": "vigie-bases (https://github.com/BleeD59/Vigie)"}


def get(url, headers=None, timeout=120):
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def write(path, names):
    with open(path, "w", encoding="utf-8") as f:
        for name in names:
            f.write(name + "\n")
    LOG.info("%s : %d noms", path, len(names))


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


def download(url, path, timeout=900):
    """Télécharge `url` dans `path` par blocs (rien n'est gardé en mémoire)."""
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as resp, open(path, "wb") as f:
        shutil.copyfileobj(resp, f, 1 << 20)
    LOG.info("%s : %d Mo", url, os.path.getsize(path) // (1 << 20))


class _Sequential(io.RawIOBase):
    """Lecteur séquentiel d'un membre d'archive lue en flux (`r|gz`) :
    TextIOWrapper exige `seekable()`, que ces membres n'ont pas."""

    def __init__(self, member):
        self.member = member

    def readable(self):
        return True

    def readinto(self, buffer):
        data = self.member.read(len(buffer))
        buffer[: len(data)] = data
        return len(data)


def csv_rows(fileobj, wanted, optional=()):
    """Lignes d'un CSV du dump réduites aux colonnes `wanted` (obligatoires)
    puis `optional` ("" si la colonne manque), en tuples."""
    text = io.TextIOWrapper(io.BufferedReader(_Sequential(fileobj), 1 << 20), encoding="utf-8", newline="")
    reader = csv.reader(text)
    header = next(reader)
    missing = [c for c in wanted if c not in header]
    if missing:
        raise SystemExit(f"crates.io : colonnes absentes du dump : {missing}")
    idx = [header.index(c) if c in header else None for c in (*wanted, *optional)]
    for n, row in enumerate(reader, 1):
        if n % 500_000 == 0:
            LOG.info("  … %d lignes", n)
        yield tuple(row[i] if i is not None else "" for i in idx)


def read_dump(dump):
    """Lit le dump en flux (`r|gz`) : lignes de crates.csv, téléchargements par
    identifiant et dernière version stable par identifiant."""
    crates_rows, downloads, latest = None, {}, None
    with tarfile.open(dump, mode="r|gz") as tar:
        for member in tar:
            name = member.name
            if name.endswith("/data/crates.csv"):
                crates_rows = list(csv_rows(tar.extractfile(member), ["id", "name"], ["downloads"]))
            elif name.endswith("/data/crate_downloads.csv"):
                rows = csv_rows(tar.extractfile(member), ["crate_id", "downloads"])
                downloads.update((crate_id, int(count)) for crate_id, count in rows)
            elif name.endswith("/data/versions.csv"):
                LOG.info("crates.io : lecture de versions.csv")
                rows = csv_rows(tar.extractfile(member), ["crate_id", "num", "yanked"])
                latest = latest_stable({"crate_id": c, "num": n, "yanked": y} for c, n, y in rows)
    return crates_rows, downloads, latest


def crates(out):
    """Dump crates.io lu en flux : archive sur disque, lecture séquentielle
    (`r|gz`), seules les colonnes utiles sont gardées. (La lecture en mémoire
    de toute l'archive, `readme` compris, saturait le runner.)"""
    csv.field_size_limit(1 << 30)
    with tempfile.TemporaryDirectory() as tmp:
        dump = os.path.join(tmp, "db-dump.tar.gz")
        download("https://static.crates.io/db-dump.tar.gz", dump)
        crates_rows, downloads, latest = read_dump(dump)
    if not crates_rows:
        raise SystemExit("crates.io : crates.csv introuvable dans le dump")
    if not latest:
        raise SystemExit("crates.io : versions.csv introuvable ou vide dans le dump")
    write(f"{out}/crates-names.txt", [name for _, name, _ in crates_rows])
    lines = [f"{name}\t{latest[cid]}" for cid, name, _ in crates_rows if cid in latest]
    if len(lines) < 100_000:
        raise SystemExit(f"crates.io : seulement {len(lines)} dernières versions, liste incomplète")
    write(f"{out}/crates-latest.tsv", lines)

    def count(row):
        cid, _, dl = row
        return int(dl) if dl else downloads.get(cid, 0)

    ranked = sorted(crates_rows, key=count, reverse=True)
    write(f"{out}/crates-popular.txt", [name for _, name, _ in ranked[:5000]])


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    logging.basicConfig(level=logging.INFO, format="%(message)s", stream=sys.stderr)
    target = sys.argv[1]
    npm_names(target)
    pypi(target)
    crates(target)
