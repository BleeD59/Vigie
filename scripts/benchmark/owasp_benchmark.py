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

Avec --baseline, le script échoue si une catégorie perd plus de --tolerance
points par rapport à la référence (non-régression en CI). --write-baseline
enregistre les résultats du jour comme nouvelle référence.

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


def load_findings(path: Path) -> tuple[dict[str, set[int]], dict[str, set[str]]]:
    """Nom du cas de test -> CWE signalés, et -> règles déclenchées."""
    report = json.loads(path.read_text(encoding="utf-8"))
    cwes: dict[str, set[int]] = defaultdict(set)
    rules: dict[str, set[str]] = defaultdict(set)
    for entry in report.get("files", []):
        test = Path(entry["path"]).stem
        for issue in entry.get("issues", []):
            rules[test].add(issue["rule"])
            cwe = RULE_CWE.get(issue["rule"])
            if cwe is not None:
                cwes[test].add(cwe)
    return cwes, rules


def score(expected, cwes, rules) -> dict:
    cats: dict[str, Counter] = defaultdict(Counter)
    fp_rules: Counter = Counter()
    for name, category, real, cwe in expected:
        flagged = cwe in cwes.get(name, set())
        key = ("tp" if flagged else "fn") if real else ("fp" if flagged else "tn")
        cats[category][key] += 1
        cats[category]["cwe"] = cwe
        if key == "fp":
            for rule in rules.get(name, ()):
                if RULE_CWE.get(rule) == cwe:
                    fp_rules[rule] += 1
    out = {}
    for category, c in sorted(cats.items()):
        p, n = c["tp"] + c["fn"], c["fp"] + c["tn"]
        tpr = c["tp"] / p if p else 0.0
        fpr = c["fp"] / n if n else 0.0
        out[category] = {
            "cwe": c["cwe"],
            "tp": c["tp"], "fn": c["fn"], "tn": c["tn"], "fp": c["fp"],
            "tpr": round(tpr * 100, 1),
            "fpr": round(fpr * 100, 1),
            "score": round((tpr - fpr) * 100, 1),
        }
    overall = {
        k: round(sum(v[k] for v in out.values()) / len(out), 1)
        for k in ("tpr", "fpr", "score")
    }
    return {"categories": out, "overall": overall, "fp_rules": dict(fp_rules.most_common())}


def markdown(result: dict, baseline: dict | None) -> str:
    base = (baseline or {}).get("categories", {})
    lines = [
        "| Catégorie | CWE | TP | FN | TN | FP | TPR | FPR | Score | Δ réf. |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for cat, v in result["categories"].items():
        delta = ""
        if cat in base:
            d = round(v["score"] - base[cat]["score"], 1)
            delta = f"{d:+.1f}" if d else "="
        lines.append(
            f"| {cat} | {v['cwe']} | {v['tp']} | {v['fn']} | {v['tn']} | {v['fp']} "
            f"| {v['tpr']} % | {v['fpr']} % | **{v['score']}** | {delta} |"
        )
    o = result["overall"]
    delta = ""
    if baseline:
        d = round(o["score"] - baseline["overall"]["score"], 1)
        delta = f"{d:+.1f}" if d else "="
    lines.append(f"| **Moyenne** | | | | | | {o['tpr']} % | {o['fpr']} % | **{o['score']}** | {delta} |")
    if result["fp_rules"]:
        lines.append("")
        lines.append("Faux positifs par règle : " + ", ".join(
            f"`{r}` {n}" for r, n in result["fp_rules"].items()))
    return "\n".join(lines)


def regressions(result: dict, baseline: dict, tolerance: float) -> list[str]:
    out = []
    for cat, ref in baseline.get("categories", {}).items():
        now = result["categories"].get(cat)
        if now is None:
            out.append(f"{cat} : catégorie absente")
        elif now["score"] < ref["score"] - tolerance:
            out.append(f"{cat} : {ref['score']} -> {now['score']}")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--expected", type=Path, required=True)
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--baseline", type=Path)
    ap.add_argument("--tolerance", type=float, default=0.5)
    ap.add_argument("--write-baseline", type=Path)
    ap.add_argument("--json-out", type=Path)
    args = ap.parse_args()

    expected = load_expected(args.expected)
    cwes, rules = load_findings(args.report)
    result = score(expected, cwes, rules)
    baseline = None
    if args.baseline and args.baseline.exists():
        baseline = json.loads(args.baseline.read_text(encoding="utf-8"))

    table = markdown(result, baseline)
    print(table)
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
        bad = regressions(result, baseline, args.tolerance)
        if bad:
            print("\nRégression par rapport à la référence :", *bad, sep="\n- ", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
