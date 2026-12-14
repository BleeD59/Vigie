# Mesure de la détection : OWASP Benchmark

Vigie est noté à chaque PR sur l'[OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython)
(v0.1, 1 230 cas de test, 14 catégories CWE). Chaque cas contient une seule faille,
réelle ou non : un bon outil signale les vraies et ignore les fausses.

- **TPR** (taux de vrais positifs) = TP / (TP + FN) : part des vraies failles trouvées.
- **FPR** (taux de faux positifs) = FP / (FP + TN) : part des fausses failles signalées.
- **Score** = TPR − FPR (indice de Youden), de −100 à 100 ; 0 = pas mieux que le hasard.
- **Moyenne** : moyenne des scores par catégorie, comme les scorecards officielles.

La suite (GPLv3) n'est pas copiée dans le dépôt : la CI la récupère à un commit
épinglé. Un cas est « signalé » si un constat Vigie du fichier porte le CWE de la
catégorie (table `RULE_CWE` de `scripts/benchmark/owasp_benchmark.py`).

## Lancer en local

```sh
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/bp
cargo run -q -p vigie-cli -- scan /tmp/bp/testcode --phases 3 --format json -o /tmp/bench.json --fail-on none
python3 scripts/benchmark/owasp_benchmark.py --expected /tmp/bp/expectedresults-0.1.csv \
  --report /tmp/bench.json --baseline docs/benchmark/python-baseline.json
```

`--write-baseline docs/benchmark/python-baseline.json` enregistre une nouvelle référence,
à faire dans la PR qui améliore le score. La CI échoue si une catégorie perd plus de
0,5 point.

## Référence de départ (14/12/2026)

Score moyen **19,1** (TPR 35,7 %, FPR 16,7 %). Points forts : hachage faible et SQL
(100). Non couverts ou non détectés : injection de commande via des flux indirects,
path traversal, LDAP, XPath, redirection, XSS, XXE, aléa faible, frontière de confiance.
Faux positifs principaux : `no_eval` et `taint-code-injection` (code non atteignable),
`insecure_cookie`, `unsafe_deserialization`.
