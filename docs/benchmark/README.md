# Mesure de la détection : OWASP Benchmark

Vigie est noté à chaque PR sur l'[OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython)
(v0.1, 1 230 cas de test, 14 catégories CWE). Chaque cas contient une seule faille,
réelle ou non : un bon outil signale les vraies et ignore les fausses.

- **TPR** (taux de vrais positifs) = TP / (TP + FN) : part des vraies failles trouvées.
- **FPR** (taux de faux positifs) = FP / (FP + TN) : part des fausses failles signalées.
- **Score** = TPR − FPR (indice de Youden), de −100 à 100 ; 0 = pas mieux que le hasard.
- **Moyenne** : moyenne des scores par catégorie, comme les scorecards officielles.

La suite (GPLv3) n'est pas copiée dans le dépôt : la CI la récupère à un commit
épinglé et analyse tout le dépôt du Benchmark (ses fonctions d'aide comprises). Un cas est « signalé » si un constat Vigie du fichier porte le CWE de la
catégorie (table `RULE_CWE` de `scripts/benchmark/owasp_benchmark.py`).

## Lancer en local

```sh
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/bp
cargo run -q -p vigie-cli -- scan /tmp/bp --phases 3 --format json -o /tmp/bench.json --fail-on none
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
| 14/12/2026 | Suivi entre fichiers (résumés de fonctions), `break` dans les boucles | 88,0 | 100 % | 12,0 % |

## Détail actuel

| Catégorie | CWE | TP | FN | TN | FP | TPR | FPR | Score |
|---|---|---|---|---|---|---|---|---|
| cmdi | 78 | 13 | 0 | 7 | 0 | 100.0 % | 0.0 % | **100.0** |
| codeinj | 94 | 20 | 0 | 0 | 33 | 100.0 % | 100.0 % | **0.0** |
| deserialization | 502 | 18 | 0 | 24 | 12 | 100.0 % | 33.3 % | **66.7** |
| hash | 328 | 71 | 0 | 80 | 0 | 100.0 % | 0.0 % | **100.0** |
| ldapi | 90 | 16 | 0 | 13 | 0 | 100.0 % | 0.0 % | **100.0** |
| pathtraver | 22 | 65 | 0 | 103 | 0 | 100.0 % | 0.0 % | **100.0** |
| redirect | 601 | 13 | 0 | 21 | 0 | 100.0 % | 0.0 % | **100.0** |
| securecookie | 614 | 24 | 0 | 15 | 0 | 100.0 % | 0.0 % | **100.0** |
| sqli | 89 | 5 | 0 | 11 | 0 | 100.0 % | 0.0 % | **100.0** |
| trustbound | 501 | 18 | 0 | 19 | 0 | 100.0 % | 0.0 % | **100.0** |
| weakrand | 330 | 99 | 0 | 227 | 0 | 100.0 % | 0.0 % | **100.0** |
| xpathi | 643 | 51 | 0 | 135 | 0 | 100.0 % | 0.0 % | **100.0** |
| xss | 79 | 31 | 0 | 58 | 0 | 100.0 % | 0.0 % | **100.0** |
| xxe | 611 | 8 | 0 | 13 | 7 | 100.0 % | 35.0 % | **65.0** |
| **Moyenne** | | | | | | 100.0 % | 12.0 % | **88.0** |

Faux positifs restants : `no_eval` et `unsafe_deserialization` signalent tout appel à
`eval`/`exec`/`pickle.loads`, même sur une constante (règles de vigilance, voulues) ;
`xxe` signale la configuration dangereuse du parseur même quand le XML lu est fixe.
Aucun faux positif ni faux négatif des règles de flux (`taint-*`) sur cette version du
Benchmark.

## Contrôle hors Benchmark

Il n'existe pas d'OWASP Benchmark pour JavaScript : le moteur est contrôlé sur des
applications connues, volontairement vulnérables ou non (constats `taint-*`, hors tests).

| Projet | Langage | Constats de flux | Commentaire |
|---|---|---|---|
| Django | Python | 0 | framework, pas de faille attendue |
| Flask | Python | 0 | framework, pas de faille attendue |
| Express | JS | 0 | framework, pas de faille attendue |
| parse-server | JS | 1 | client OAuth (adresse issue de la configuration) |
| vulpy | Python | 6 | SQL ×3, fichier, session, aléa (version « bad » surtout) |
| PyGoat | Python | 15 | labs : commande, eval, SQL, désérialisation, SSRF… |
| NodeGoat | JS | 7 | eval ×3, NoSQL, redirection, SSRF |
| DVNA | JS | 4 | SQL, commande, redirection, désérialisation |
| OWASP Juice Shop | TS | 15 | SQL (login, recherche), NoSQL (avis), SSRF, fichiers, XSS |
