# Mesure de la détection : OWASP Benchmark

Vigie est noté à chaque PR sur l'[OWASP Benchmark for Python](https://github.com/OWASP-Benchmark/BenchmarkPython)
(v0.1, 1 230 cas de test, 14 catégories CWE) et l'[OWASP Benchmark for Java](https://github.com/OWASP-Benchmark/BenchmarkJava)
(v1.2, 2 740 cas, 11 catégories CWE). Chaque cas contient une seule faille,
réelle ou non : un bon outil signale les vraies et ignore les fausses.

- **TPR** (taux de vrais positifs) = TP / (TP + FN) : part des vraies failles trouvées.
- **FPR** (taux de faux positifs) = FP / (FP + TN) : part des fausses failles signalées.
- **Score** = TPR − FPR (indice de Youden), de −100 à 100 ; 0 = pas mieux que le hasard.
- **Moyenne** : moyenne des scores par catégorie, comme les scorecards officielles.

Les suites (GPLv3 pour Python, GPL-2.0 pour Java) ne sont pas copiées dans le dépôt : la CI la récupère à un commit
épinglé et analyse tout le dépôt du Benchmark (ses fonctions d'aide comprises). Un cas est « signalé » si un constat Vigie du fichier porte le CWE de la
catégorie (table `RULE_CWE` de `scripts/benchmark/owasp_benchmark.py`).

## Lancer en local

```sh
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkPython /tmp/bp
cargo run -q -p vigie-cli -- scan /tmp/bp --phases 3 --format json -o /tmp/bench.json --fail-on none
python3 scripts/benchmark/owasp_benchmark.py --expected /tmp/bp/expectedresults-0.1.csv \
  --report /tmp/bench.json --baseline docs/benchmark/python-baseline.json
```

Pour Java : même commande avec `BenchmarkJava`, `expectedresults-1.2.csv` et
`docs/benchmark/java-baseline.json`. Supprimer d'abord le `.gitignore` de la copie :
il exclut `src/main/resources/benchmark.properties`, pourtant versionné, d'où les cas
« crypto » et « hash » lisent leur algorithme.

`--write-baseline docs/benchmark/python-baseline.json` enregistre une nouvelle référence
(avec la liste des cas mal classés), à faire dans la PR qui améliore le score.

**Non-régression stricte.** La CI échoue dès qu'un cas devient faux négatif ou faux
positif alors qu'il était bien classé dans la référence, même si le score arrondi ne
bouge pas ou si une correction ailleurs compense. `--root` vérifie que chaque cas attendu
a exactement un fichier dans le Benchmark (un cas absent compterait sinon comme vrai
négatif). Une référence absente ou vide fait échouer la mesure.

**Lire la moyenne avec prudence.** Elle donne le même poids à chaque catégorie. Le
script affiche aussi la précision globale et liste les catégories sans discrimination
(aucun vrai négatif ou score nul) : en Python, `codeinj` (CWE-94) signale tous les cas,
vrais comme faux ; son 0 est inclus dans le 88.

## Historique

| Date | Changement | Score moyen | TPR | FPR |
|---|---|---|---|---|
| 14/12/2026 | Référence (taint ligne par ligne, JS/Python) | 19,1 | 35,7 % | 16,7 % |
| 14/12/2026 | Analyse de flux Python sur l'arbre syntaxique, cookies, aléa faible, XXE SAX | 76,5 | 92,5 % | 15,9 % |
| 14/12/2026 | Suivi entre fichiers (résumés de fonctions), `break` dans les boucles | 88,0 | 100 % | 12,0 % |

### Java

| Date | Changement | Score moyen | TPR | FPR |
|---|---|---|---|---|
| 14/12/2026 | Référence (règles textuelles seules) | 6,3 | — | — |
| 14/12/2026 | Analyse de flux Java, `weak-cipher`/`weak-hash` sur la valeur de l'algorithme, `cookie-not-secure` | 100,0 | 100 % | 0 % |

Les 11 catégories sont à 100 (aucun faux positif ni faux négatif). C'est la mesure
d'un jeu de test synthétique dont les motifs sont connus : elle garantit la
non-régression, pas un taux de détection sur du code réel.

## Détail actuel (Python)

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

Il n'existe pas d'OWASP Benchmark pour JavaScript, PHP, Go ou C#, et un Benchmark ne dit rien des
faux positifs sur du vrai code : le moteur est aussi contrôlé sur des applications
connues, volontairement vulnérables ou non (constats des règles de flux, hors tests).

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
| Spring PetClinic | Java | 0 | application d'exemple, pas de faille attendue |
| Apache Shiro | Java | 0 | bibliothèque de sécurité |
| mall (macrozheng) | Java | 0 | e-commerce Spring Boot/MyBatis |
| Jenkins (core) | Java | 9 | MD5/SHA-1 ×5 et `new Random()` pour un mot de passe factice (annotés `@SuppressFBWarnings` par le projet), chemins venant d'un formulaire ×2, redirection côté navigateur (`loading.js`) |
| WebGoat | Java | 21 | leçons : SQL ×15, cookies JWT sans Secure ×3, chemins ×2, MD5 |
| Symfony Demo | PHP | 0 | application d'exemple |
| Contact Form 7 | PHP | 1 | extension WordPress : nom de fichier envoyé passé à une fonction de copie |
| Laravel (framework) | PHP | 2 | `Redirector` (adresse précédente, adresse « intended » en session) |
| koel | PHP | 2 | ajout d'un podcast par son adresse (requête sortante voulue) |
| DVWA | PHP | 48 | leçons (SQL, commandes, fichiers, cookies, XSS, ECB…) ; 2 faux positifs au niveau « impossible » (extension validée après la construction du chemin) |
| Gogs | Go | 3 | cookies sans `Secure` (statut de connexion, langue) |
| Gitea | Go | 22 | redirections et chemins dans son propre framework (validations internes non suivies), à trier |
| RealWorld (Gin) | Go | 0 | application d'exemple GORM |
| eShopOnWeb | C# | 0 | application d'exemple ASP.NET Core |
| Bitwarden server | C# | 0 | |
| Jellyfin | C# | 11 | chemins et adresses de médias issus d'objets construits à partir de la requête, à trier |
| DVCSharp API | C# | 3 | leçons : SQL (`FromSql`), SSRF, `XmlSerializer` sur un type choisi |
| GoVWA | Go | 10 | leçons : XSS ×5, SQL ×2, cookies, session |
| XVWA | PHP | 19 | leçons : XSS, SQL, commandes, fichiers, redirections, XPath, désérialisation |

Le cœur de WordPress (`wp-admin`) donne encore beaucoup de constats peu fiables
(~130) : ses fonctions internes valident leurs entrées d'une manière que l'analyse ne
suit pas (validation dans une fonction appelée, objets d'erreur, capacités). Une
extension analysée seule n'a pas ce problème (le cœur n'est pas dans le projet).
La CLI dépasse son budget de 50 s sur WordPress entier, avec ou sans l'analyse PHP
(rapport partiel signalé) ; l'app de bureau n'a pas de budget.
