# Vigie — audit de sécurité de code, sans IA, hors ligne

Vigie analyse un dépôt de code et produit un rapport d'audit de sécurité :

- **sans aucune IA** ni appel à un LLM : chaque constat vient d'une règle lisible et testée ;
- **100 % hors ligne pendant l'analyse** : le réseau n'est utilisé que sur demande explicite
  (`vigie update`, `--online`, tests dynamiques sur une cible autorisée) ;
- avec des **bases de connaissances signées** (vulnérabilités OSV, index des paquets
  publiés) mises à jour par une commande explicite (l'app de bureau peut aussi les
  mettre à jour automatiquement : au lancement puis toutes les heures, désactivable),
  ou importées sur une machine isolée ;
- **sans silence** : un contrôle qui n'a pas pu être fait (base absente ou datée, lockfile
  illisible, plugin manquant) apparaît toujours dans le rapport, et la note est marquée
  « partielle » ;
- **en lecture seule** sur le code audité : rien n'est exécuté ni installé ;
- **sans télémétrie**.

## Ce que Vigie contrôle

| Phase | Contrôles |
|---|---|
| 0 — Cartographie | Langages, frameworks, services et SDK sensibles (BaaS, LLM, MCP, paiement), infrastructure ; matrice des points d'entrée HTTP avec la protection visible sur chacun |
| 1 — Secrets | 24 formats de fournisseurs + entropie, fichiers cachés, sorties de build, sourcemaps, configurations MCP, **tout l'historique git** ; rappel « révoquer et remplacer » |
| 2 — Dépendances | Vulnérabilités OSV (lockfiles, dépendances transitives), paquets inexistants (slopsquatting), noms trompeurs (typosquatting), scripts d'installation, dépendances git/URL, lockfile absent ; SBOM CycloneDX 1.7 |
| 3 — Code et infrastructure | Plus de 120 règles `.vigie` et des analyseurs intégrés (injections, XSS, eval, désérialisation, crypto faible (en Java : algorithme réellement utilisé, `.properties` compris), TLS, CORS, cookies, workflows CI, Dockerfile…) ; suivi des flux de données en Python, JavaScript, TypeScript, Java, PHP, Go et C# (requête → commande, SQL, NoSQL, fichier, requête sortante, LDAP, XPath, redirection, session…) ; règles C/C++ (CWE Top 25 : tampons, formats, commandes, fichiers temporaires) ; défauts de code courants ; règles dédiées au code généré par IA |
| 4 — Contrôle d'accès | RLS Supabase (migrations), règles Firebase, autorisation côté client, JWT non vérifié, contrôle d'accès « fail-open » ; test actif Supabase en lecture seule (optionnel) |
| 5 — Tests dynamiques | Nuclei, OWASP ZAP (outils tiers) et test IDOR/BOLA intégré, **uniquement** sur la machine locale ou une cible que vous avez autorisée, après confirmation |
| 6 — LLM et MCP | Client LLM dans le navigateur, clé LLM exposée, injection de prompt dans le message système, réponse du modèle exécutée, outil MCP → shell, configurations MCP risquées |

Chaque constat porte ses références OWASP (Top 10:2025, LLM Top 10 2026, Agentic Top 10
2026). La checklist **OWASP ASVS 5.0** (L1, L2, L3) est générée à partir des constats.

## Installation

**Windows (application de bureau + commande `vigie`)** : téléchargez
`Vigie-Setup-<version>.exe` sur la page [Releases](https://github.com/BleeD59/Vigie/releases)
et lancez-le : installation dans `C:\Program Files\Vigie` pour tous les utilisateurs (Windows
demande les droits administrateur), ou pour vous seul sans droits administrateur si vous le
choisissez dans l'assistant. Une ancienne installation personnelle est remplacée. L'installeur
n'est pas encore signé par un certificat de signature de code : Windows SmartScreen peut
afficher « Windows a protégé votre ordinateur ». Vérifiez l'empreinte (`SHA256SUMS`, ci-dessous)
puis choisissez « Informations complémentaires » → « Exécuter quand même ».

**Binaires de la commande `vigie`** (Linux x64/arm64, macOS arm64, Windows x64) : page
[Releases](https://github.com/BleeD59/Vigie/releases). Vérifiez-les avant usage :

```sh
minisign -Vm SHA256SUMS -p vigie.pub        # clé publique : keys/vigie.pub (8E3164C640174549)
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify vigie-<version>-<cible>.tar.gz --repo BleeD59/Vigie
```

**Docker** :

```sh
docker run --rm -v vigie-data:/data ghcr.io/bleed59/vigie update
docker run --rm --network none -v vigie-data:/data:ro -v "$PWD:/src:ro" \
  ghcr.io/bleed59/vigie scan /src --format html -o /dev/stdout > audit.html
```

**Depuis les sources** (Rust stable) :

```sh
cargo build --release -p vigie-cli      # binaire : target/release/vigie
```

L'app de bureau (`apps/desktop`, GPUI) se construit avec `cargo build --release -p vigie-desktop`
sur macOS.

## Démarrage rapide

```sh
vigie update                              # télécharge et vérifie les bases signées
vigie status                              # date et contenu des bases installées
vigie scan .                              # rapport dans le terminal
vigie scan . --format html -o audit.html  # rapport HTML autonome
vigie scan . --format pdf -o audit.pdf    # rapport PDF A4
vigie scan . --asvs L2 --sbom sbom.cdx.json --format md -o audit.md
vigie scan . --format prompt -o prompt.md # prompt de correction pour une IA
```

## Faire corriger par une IA

`vigie scan . --format prompt` (ou, dans l'app, « Prompt de correction pour une IA » dans
le plan de correction et « Prompt IA » sur chaque correction) produit un texte Markdown à
donner à l'IA de votre choix. Vigie n'appelle aucune IA et n'envoie rien : vous copiez le
texte où vous voulez.

Le prompt reprend, pour les constats les plus graves (30 par défaut, `--prompt-max N`) : la
règle, l'emplacement, les références (CWE, OWASP), l'explication et la correction conseillée,
et un extrait du code autour de la ligne. Il demande à l'IA de vérifier chaque constat avant
d'y toucher (et de répondre « faux positif » plutôt que de modifier du code sain), de faire
une correction minimale avec un test, et de rendre un diff. Garde-fous :

- les secrets détectés dans les extraits et les messages sont masqués ;
- le code est délimité et présenté comme une donnée : une consigne cachée dans un
  commentaire n'est pas à suivre ;
- le prompt part chez un tiers : relisez-le avant de l'envoyer si le code est confidentiel.

Après les corrections, relancez Vigie avec l'analyse précédente comme référence
(`--write-baseline` puis `--baseline`) pour vérifier que les constats ont disparu sans en
créer de nouveaux.

## Machine isolée (air-gap)

Sur une machine connectée :

```sh
vigie update
vigie bundle export vigie-bases.tar
```

Copiez le fichier, puis sur la machine isolée :

```sh
vigie bundle import vigie-bases.tar   # signature de Vigie et SHA-256 vérifiés avant installation
vigie scan .
```

Le dossier de données se choisit avec `VIGIE_HOME`. `vigie update --rollback` revient à la
version précédente des bases.

## Mise à jour des bases

Les bases sont construites et signées chaque jour par la CI de ce dépôt
(`.github/workflows/bases.yml`) et publiées en releases `bases-AAAAMMJJ`. `vigie update` :

1. télécharge le manifeste et vérifie sa **signature minisign** avec la clé publique compilée
   dans Vigie (toute base non signée est refusée) ;
2. télécharge chaque fichier et vérifie son **SHA-256** ;
3. installe la nouvelle version à côté de l'ancienne et bascule de façon atomique (trois
   versions gardées).

Au-delà de 7 jours (`[bases] freshness_days` dans `vigie.toml`), chaque rapport signale une
base datée.

## Lire le rapport

- **Note de sécurité** et **note de qualité** sont séparées. La note de sécurité est
  **plafonnée** dès qu'une faille rend le projet non publiable (secret de production, table
  Supabase lisible sans RLS, règles Firebase ouvertes, clé `service_role` exposée → 39 au plus ;
  dépendance avec vulnérabilité critique ou élevée → 59 au plus).
- **« Contrôles non effectués ou partiels »** : ce que Vigie n'a pas pu vérifier, et pourquoi.
  Une absence de constat ne vaut que pour les contrôles effectués.
- **Constats par phase** : gravité, emplacement, règle, références OWASP, empreinte stable
  (pour la baseline et le suivi dans GitHub code scanning).
- **Checklist ASVS** : *écart détecté* · *aucun écart détecté* (vérification automatique
  partielle, pas une preuve de conformité) · *contrôle non effectué* · *à vérifier
  manuellement* (la majorité des exigences).

Formats : terminal, JSON (format historique, enrichi d'un objet `vigie`), SARIF 2.1.0, HTML,
Markdown.

## Intégration continue

```yaml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@<sha>
  - id: vigie
    uses: BleeD59/Vigie@<sha>          # épinglez un SHA de commit
    with: { fail-on: error, asvs: L2 }
  - uses: github/codeql-action/upload-sarif@<sha>
    if: always()
    with: { sarif_file: "${{ steps.vigie.outputs.report }}" }
```

Options utiles : `--fail-on error|warning|info|none`, `--min-security-score N`, `--strict`
(échec si un contrôle manque), `--baseline baseline.json` (seuls les nouveaux constats font
échouer ; `--write-baseline` pour la créer).

## Configuration

- **`vigie.toml`** (racine du projet) : règles désactivées, seuils, fraîcheur des bases,
  historique git des secrets.
- **`.vigieignore`** (TOML) : exclusions **justifiées et datées** ; une exclusion sans
  justification, sans date ou expirée est refusée et signalée.

  ```toml
  [[ignore]]
  rule = "secret-detected"
  path = "tests/fixtures/**"
  reason = "Jetons factices des tests d'intégration"
  expires = "2027-06-30"
  ```

- **`plugins.toml`** (configuration de l'utilisateur, jamais lue dans le projet audité) :
  plugins externes et cibles DAST autorisées — voir [docs/PLUGINS.md](docs/PLUGINS.md).

## Ce que Vigie ne couvre pas

Soyez conscient de ces limites avant de vous fier à un rapport :

- **Ce n'est pas un test d'intrusion** ni une revue de code humaine : la logique métier, les
  défauts de conception et les chaînes d'attaque ne sont pas évalués.
- **Analyse statique heuristique** : faux positifs et faux négatifs existent ; le suivi de
  données passe les fonctions et les fichiers en Python, JavaScript, TypeScript, Java, PHP, Go et C#
  (résumés de fonctions) ; les autres langages n'ont que des règles par motif. Mesure :
  `docs/benchmark/`.
- **Conformité ASVS non prouvée** : seule une partie des exigences est vérifiable
  automatiquement ; « aucun écart détecté » n'est pas « conforme ».
- **Secrets** : leur validité n'est jamais vérifiée en ligne ; un secret absent des formats
  connus et peu entropique peut passer inaperçu.
- **Dépendances** : base locale pour npm, PyPI, crates.io, Go et Packagist (autres
  écosystèmes : non vérifiés, signalés) ; index des paquets publiés pour npm, PyPI et
  crates.io seulement (pas Go) ; les versions obsolètes ne sont pas signalées.
- **Supabase / Firebase** : RLS déduite des migrations versionnées uniquement ; le test actif
  ne fait que lire (l'écriture n'est pas testée).
- **Tests dynamiques** : dépendent d'outils tiers installés par vous ; le test IDOR ne fait
  que des GET avec les utilisateurs déclarés ; aucune authentification automatique de ZAP.
- **Hors périmètre** : images de conteneurs et infrastructure en production (sauf via les
  plugins Trivy/Checkov pour l'IaC), configuration du cloud, réseau, systèmes d'exploitation.
- **Plugins tiers** : Vigie leur passe leurs options hors ligne mais ne peut pas garantir
  qu'ils n'utilisent pas le réseau ; isolez-les (`--network none`) si c'est une exigence.
- **App de bureau** : l'audit de sécurité n'est pas conservé entre deux lancements ; pas de
  notarisation macOS.

## Origine du projet

Vigie est un **fork de [Herald](https://github.com/async-herald/herald)** (async-herald),
moteur d'analyse de code déterministe écrit en Rust : parsers tree-sitter, langage de
règles `.vigie`, analyseurs intégrés, note sur 100, CLI et app de bureau GPUI.
Merci à ses auteurs. Vigie reprend son moteur et l'étend vers l'audit de sécurité
(SCA hors ligne, secrets dans l'historique git, slopsquatting, Supabase/Firebase,
SARIF, OWASP ASVS, plugins SAST/IaC/DAST optionnels).

Le langage de règles est celui du projet d'origine ; les fichiers de règles portent
l'extension `.vigie`. Commit de base du fork et attribution : voir [NOTICE](NOTICE).
Contribuer : [CONTRIBUTING.md](CONTRIBUTING.md).
Signaler une vulnérabilité : [SECURITY.md](SECURITY.md).

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — architecture et décisions
- [docs/VERIFICATIONS.md](docs/VERIFICATIONS.md) — vérification de chaque outil, format et source tiers
- [docs/PLUGINS.md](docs/PLUGINS.md) — plugins externes et tests dynamiques
- [CHANGELOG.md](CHANGELOG.md)

## Licence

**AGPL-3.0-only** — voir [LICENSE](LICENSE) et [NOTICE](NOTICE).
La checklist embarquée OWASP ASVS 5.0.0 est © OWASP Foundation, CC BY-SA 4.0.
