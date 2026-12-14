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

## Historique

| Date | Changement | Score moyen | TPR | FPR |
|---|---|---|---|---|
| 14/12/2026 | Référence (taint ligne par ligne, JS/Python) | 19,1 | 35,7 % | 16,7 % |
| 14/12/2026 | Analyse de flux Python sur l'arbre syntaxique, cookies, aléa faible, XXE SAX | 76,5 | 92,5 % | 15,9 % |

## Détail actuel

| Catégorie | CWE | TP | FN | TN | FP | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|---|
| cmdi | 78 | 11 | 2 | 6 | 1 | 84.6 % | 14.3 % | **70.3** |
| codeinj | 94 | 20 | 0 | 0 | 33 | 100.0 % | 100.0 % | **0.0** |
| deserialization | 502 | 18 | 0 | 24 | 12 | 100.0 % | 33.3 % | **66.7** |
| hash | 328 | 71 | 0 | 80 | 0 | 100.0 % | 0.0 % | **100.0** |
| ldapi | 90 | 12 | 4 | 11 | 2 | 75.0 % | 15.4 % | **59.6** |
| pathtraver | 22 | 54 | 11 | 99 | 4 | 83.1 % | 3.9 % | **79.2** |
| redirect | 601 | 10 | 3 | 20 | 1 | 76.9 % | 4.8 % | **72.2** |
| securecookie | 614 | 24 | 0 | 15 | 0 | 100.0 % | 0.0 % | **100.0** |
| sqli | 89 | 5 | 0 | 11 | 0 | 100.0 % | 0.0 % | **100.0** |
| trustbound | 501 | 17 | 1 | 17 | 2 | 94.4 % | 10.5 % | **83.9** |
| weakrand | 330 | 99 | 0 | 227 | 0 | 100.0 % | 0.0 % | **100.0** |
| xpathi | 643 | 46 | 5 | 134 | 1 | 90.2 % | 0.7 % | **89.5** |
| xss | 79 | 28 | 3 | 55 | 3 | 90.3 % | 5.2 % | **85.2** |
| xxe | 611 | 8 | 0 | 13 | 7 | 100.0 % | 35.0 % | **65.0** |
| **Moyenne** | | | | | | 92.5 % | 15.9 % | **76.5** |

Faux positifs restants : `no_eval` et `unsafe_deserialization` signalent tout appel à
`eval`/`exec`/`pickle.loads`, même sur une constante (règles de vigilance, voulues) ;
`xxe` signale la configuration dangereuse du parseur même quand le XML lu est fixe.
Faux négatifs principaux : fonctions d'aide définies dans un autre fichier (pas encore
de suivi entre fichiers).
