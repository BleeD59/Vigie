# Vigie — audit de sécurité de code, sans IA, 100 % hors ligne

> **Statut : en développement.** Le README définitif (installation, mode air-gap, mise à
> jour des bases, lecture du rapport, limites) arrivera avec les étapes suivantes.

```bash
cargo build --release -p vigie-cli
vigie update                                   # bases signées (vulnérabilités, paquets)
vigie scan <chemin>                            # rapport terminal
vigie scan <chemin> --format html -o audit.html
vigie scan <chemin> --format sarif -o vigie.sarif --fail-on warning
vigie scan <chemin> --baseline baseline.json   # en CI : seuls les nouveaux constats échouent
vigie status                                   # état et date des bases
```

Configuration du projet audité : `vigie.toml` à sa racine (l'ancien
`herald.config.json` reste lu). Exclusions : `.vigieignore` (TOML, justification
et date d'expiration obligatoires) :

```toml
[[ignore]]
rule = "secret-detected"
path = "tests/fixtures/**"
reason = "Jetons factices des tests d'intégration"
expires = "2027-06-30"
```

GitHub Actions (épinglez un SHA de commit) :

```yaml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@<sha>
  - id: vigie
    uses: BleeD59/Vigie@<sha>
    with: { fail-on: error }
  - uses: github/codeql-action/upload-sarif@<sha>
    if: always()
    with: { sarif_file: "${{ steps.vigie.outputs.report }}" }
```

Vigie est un outil d'audit de sécurité de code :

- **sans aucune IA** ni appel à un LLM : chaque constat vient d'une règle lisible et testée ;
- **utilisable 100 % hors ligne** : aucun appel réseau pendant une analyse ;
- avec un **mécanisme explicite et signé de mise à jour** de ses bases de connaissances
  (vulnérabilités, index de paquets, règles, référentiels OWASP) ;
- qui signale toujours un contrôle non effectué (base absente ou périmée) au lieu de
  renvoyer un résultat vide silencieux.

## Origine du projet

Vigie est un **fork de [Herald](https://github.com/async-herald/herald)** (async-herald),
moteur d'analyse de code déterministe écrit en Rust : parsers tree-sitter, langage de
règles `.herald`, analyseurs intégrés, note sur 100, CLI et app de bureau GPUI.
Merci à ses auteurs. Vigie reprend son moteur et l'étend vers l'audit de sécurité
(SCA hors ligne, secrets dans l'historique git, slopsquatting, Supabase/Firebase,
SARIF, OWASP ASVS, plugins SAST/IaC/DAST optionnels).

Le format de règles `.herald` est conservé pour rester compatible avec les règles
d'upstream. Commit de base du fork et attribution : voir [NOTICE](NOTICE).

## Licence

**AGPL-3.0-only**, héritée de Herald — voir [LICENSE](LICENSE) et [NOTICE](NOTICE).
