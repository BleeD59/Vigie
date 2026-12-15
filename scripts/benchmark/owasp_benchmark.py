#!/usr/bin/env python3
"""Note Vigie sur l'OWASP Benchmark (Python ou Java).

Entrées : le fichier `expectedresults-*.csv` du Benchmark et le rapport JSON de
`vigie scan --format json` lancé sur le dossier `testcode` du Benchmark.

Méthode (celle des scorecards officielles de l'OWASP Benchmark) : un cas de test
est « signalé » pour son CWE si au moins un constat Vigie, dans ce fichier,
correspond à ce CWE (table RULE_CWE ci-dessous). Par catégorie :
TPR = TP / (TP + FN), FPR = FP / (FP + TN), score = TPR - FPR (indice de Youden).
Le score global est la moyenne des scores par catégorie, comme dans l'OWASP
Benchmark.

Avec --baseline (fichier obligatoirement présent), le script échoue dès qu'un
cas mal classé apparaît qui ne l'était pas dans la référence : nouveau faux
négatif ou nouveau faux positif, même si une correction ailleurs garde le même
score (non-régression stricte en CI). --write-baseline enregistre les résultats
du jour, avec la liste des cas mal classés, comme nouvelle référence.

Avec --root, chaque cas attendu doit correspondre à exactement un fichier du
Benchmark : un cas manquant ou deux fichiers de même nom font échouer la mesure
(sinon un cas absent compterait comme vrai négatif).

Aucune dépendance hors bibliothèque standard ; aucun accès réseau.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

# Règle Vigie -> CWE déclaré. Une règle absente ne compte pour aucune catégorie.
RULE_CWE: dict[str, int] = {
    "command_injection": 78,
    "taint-command-injection": 78,
    "no_eval": 94,
    "taint-code-injection": 94,
    "settimeout-string": 94,
    "unsafe_deserialization": 502,
    "weak_crypto": 328,
    "insecure-random": 330,
    "path-traversal": 22,
    "zip-slip": 22,
    "open-redirect": 601,
    "insecure_cookie": 614,
    "sql_injection": 89,
    "sql-string-format": 89,
    "taint-sql-injection": 89,
    "taint-xss": 79,
    "no_inner_html": 79,
    "document-write": 79,
    "xxe": 611,
    "taint-path-traversal": 22,
    "taint-ldap-injection": 90,
    "taint-xpath-injection": 643,
    "taint-open-redirect": 601,
    "taint-deserialization": 502,
    "taint-trust-boundary": 501,
    "taint-weak-random": 330,
    "weak-cipher": 327,
    "weak-hash": 328,
    "cookie-not-secure": 614,
    "taint-ssrf": 918,
    "taint-nosql-injection": 943,
}


def load_expected(path: Path) -> list[tuple[str, str, bool, int]]:
    rows = []
    with path.open(newline="", encoding="utf-8") as fh:
        for row in csv.reader(fh):
            if not row or row[0].lstrip().startswith("#"):
                continue
            name, category, real, cwe = (c.strip() for c in row[:4])
            rows.append((name, category, real.lower() == "true", int(cwe)))
    return rows


class MeasureError(Exception):
    """Mesure non fiable : elle ne doit pas produire de score."""


def check_cases(expected, root: Path) -> None:
    """Chaque cas attendu a exactement un fichier source sous `root`."""
    names = {name for name, *_ in expected}
    found: dict[str, list[Path]] = defaultdict(list)
    for path in root.rglob("*"):
        if path.suffix in (".py", ".java") and path.stem in names and path.is_file():
            found[path.stem].append(path)
    missing = sorted(names - found.keys())
    double = sorted(n for n, paths in found.items() if len(paths) > 1)
    if missing:
        raise MeasureError(f"{len(missing)} cas sans fichier (ex. {missing[0]})")
    if double:
        raise MeasureError(f"{len(double)} cas à plusieurs fichiers (ex. {double[0]})")


def load_findings(path: Path) -> tuple[dict[str, set[int]], dict[str, set[str]]]:
    """Nom du cas de test -> CWE signalés, et -> règles déclenchées."""
    report = json.loads(path.read_text(encoding="utf-8"))
    cwes: dict[str, set[int]] = defaultdict(set)
    rules: dict[str, set[str]] = defaultdict(set)
    paths: dict[str, str] = {}
    for entry in report.get("files", []):
        test = Path(entry["path"]).stem
        if paths.setdefault(test, entry["path"]) != entry["path"]:
            raise MeasureError(f"deux fichiers rapportés pour {test} : {paths[test]}, {entry['path']}")
        for issue in entry.get("issues", []):
            rules[test].add(issue["rule"])
            cwe = RULE_CWE.get(issue["rule"])
            if cwe is not None:
                cwes[test].add(cwe)
    return cwes, rules


def classify(real: bool, flagged: bool) -> str:
    if real:
        return "tp" if flagged else "fn"
    return "fp" if flagged else "tn"


def category_result(c: Counter, wrong: dict[str, list[str]]) -> dict:
    p, n = c["tp"] + c["fn"], c["fp"] + c["tn"]
    tpr = c["tp"] / p if p else 0.0
    fpr = c["fp"] / n if n else 0.0
    return {
        "cwe": c["cwe"],
        "tp": c["tp"], "fn": c["fn"], "tn": c["tn"], "fp": c["fp"],
        "tpr": round(tpr * 100, 1),
        "fpr": round(fpr * 100, 1),
        "score": round((tpr - fpr) * 100, 1),
        "fn_ids": sorted(wrong["fn"]),
        "fp_ids": sorted(wrong["fp"]),
    }


def score(expected, cwes, rules) -> dict:
    cats: dict[str, Counter] = defaultdict(Counter)
    wrong: dict[str, dict[str, list[str]]] = defaultdict(lambda: {"fn": [], "fp": []})
    fp_rules: Counter = Counter()
    for name, category, real, cwe in expected:
        key = classify(real, cwe in cwes.get(name, set()))
        cats[category][key] += 1
        cats[category]["cwe"] = cwe
        if key in ("fn", "fp"):
            wrong[category][key].append(name)
        if key == "fp":
            fp_rules.update(r for r in rules.get(name, ()) if RULE_CWE.get(r) == cwe)
    out = {category: category_result(c, wrong[category]) for category, c in sorted(cats.items())}
    overall = {
        k: round(sum(v[k] for v in out.values()) / len(out), 1)
        for k in ("tpr", "fpr", "score")
    }
    tp = sum(v["tp"] for v in out.values())
    fp = sum(v["fp"] for v in out.values())
    overall["precision"] = round(tp / (tp + fp) * 100, 1) if tp + fp else 0.0
    return {"categories": out, "overall": overall, "fp_rules": dict(fp_rules.most_common())}


def undiscriminating(result: dict) -> list[str]:
    """Catégories où l'outil ne distingue pas vrai et faux (score ≤ 0 ou TN = 0)."""
    return [
        cat
        for cat, v in result["categories"].items()
        if v["score"] <= 0 or (v["fp"] + v["tn"] and v["tn"] == 0)
    ]


def delta(now: float, ref: dict | None) -> str:
    """Écart au score de référence : « +1.5 », « = », ou vide sans référence."""
    if not ref:
        return ""
    d = round(now - ref["score"], 1)
    return f"{d:+.1f}" if d else "="


def markdown(result: dict, baseline: dict | None) -> str:
    base = (baseline or {}).get("categories", {})
    lines = [
        "| Catégorie | CWE | TP | FN | TN | FP | TPR | FPR | Score | Δ réf. |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for cat, v in result["categories"].items():
        lines.append(
            f"| {cat} | {v['cwe']} | {v['tp']} | {v['fn']} | {v['tn']} | {v['fp']} "
            f"| {v['tpr']} % | {v['fpr']} % | **{v['score']}** | {delta(v['score'], base.get(cat))} |"
        )
    o = result["overall"]
    delta_all = delta(o["score"], (baseline or {}).get("overall"))
    lines.append(f"| **Moyenne** | | | | | | {o['tpr']} % | {o['fpr']} % | **{o['score']}** | {delta_all} |")
    lines.append("")
    lines.append(f"Précision globale (tous cas regroupés) : {o['precision']} %.")
    weak = undiscriminating(result)
    if weak:
        lines.append(
            "Catégories sans discrimination (aucun vrai négatif ou score nul) : "
            + ", ".join(f"`{c}`" for c in weak)
            + ". La moyenne les masque : les lire à part."
        )
    if result["fp_rules"]:
        lines.append("")
        lines.append("Faux positifs par règle : " + ", ".join(
            f"`{r}` {n}" for r, n in result["fp_rules"].items()))
    return "\n".join(lines)


def new_errors(cat: str, kind: str, now: dict, ref: dict) -> list[str]:
    """Nouveaux cas d'un type (fn ou fp) ; comptes bruts pour une ancienne référence."""
    key = f"{kind}_ids"
    if key not in ref:
        bad = now[kind] > ref[kind]
        return [f"{cat} : {kind.upper()} {ref[kind]} -> {now[kind]}"] if bad else []
    new = sorted(set(now[key]) - set(ref[key]))
    if not new:
        return []
    more = f" (+{len(new) - 3})" if len(new) > 3 else ""
    return [f"{cat} : nouveau(x) {kind.upper()} {', '.join(new[:3])}{more}"]


def regressions(result: dict, baseline: dict) -> list[str]:
    """Nouveaux cas mal classés par rapport à la référence, catégorie par catégorie.

    Une référence sans listes (ancien format) est comparée sur les comptes bruts
    de FN et de FP, sans tolérance."""
    out = []
    for cat, ref in baseline["categories"].items():
        now = result["categories"].get(cat)
        if now is None:
            out.append(f"{cat} : catégorie absente")
            continue
        for kind in ("fn", "fp"):
            out.extend(new_errors(cat, kind, now, ref))
    return out


def load_baseline(path: Path) -> dict:
    if not path.is_file():
        raise MeasureError(f"référence introuvable : {path}")
    baseline = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(baseline, dict) or not baseline.get("categories"):
        raise MeasureError(f"référence sans catégories : {path}")
    return baseline


def emit(text: str, err: bool = False) -> None:
    """Sortie du script (résultats sur stdout, diagnostics sur stderr)."""
    (sys.stderr if err else sys.stdout).write(text + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--expected", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--baseline", type=Path)
    ap.add_argument("--root", type=Path, help="dossier du Benchmark : vérifie que chaque cas existe")
    ap.add_argument("--write-baseline", type=Path)
    ap.add_argument("--json-out", type=Path)
    args = ap.parse_args()

    try:
        expected = load_expected(args.expected)
        if not expected:
            raise MeasureError(f"aucun cas attendu dans {args.expected}")
        if args.root:
            check_cases(expected, args.root)
        cwes, rules = load_findings(args.report)
        baseline = load_baseline(args.baseline) if args.baseline else None
    except MeasureError as e:
        emit(f"Mesure invalide : {e}", err=True)
        return 2
    result = score(expected, cwes, rules)

    table = markdown(result, baseline)
    emit(table)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write("### OWASP Benchmark\n\n" + table + "\n")
    if args.json_out:
        args.json_out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.write_baseline:
        keep = {"categories": result["categories"], "overall": result["overall"]}
        args.write_baseline.write_text(json.dumps(keep, indent=2) + "\n", encoding="utf-8")

    if baseline:
        bad = regressions(result, baseline)
        if bad:
            emit("\nRégression par rapport à la référence :\n- " + "\n- ".join(bad), err=True)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
