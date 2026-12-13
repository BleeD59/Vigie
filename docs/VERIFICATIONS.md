# Vérifications des composants et sources tiers

Chaque composant, option CLI, URL ou licence utilisé par Vigie est vérifié dans une source
officielle avant usage et consigné ici. Statut : ✅ vérifié · 🔜 à vérifier dans la PR qui
l'introduit (rien n'est utilisé avant d'être passé à ✅).

Compatibilité AGPL-3.0-only : MIT, Apache-2.0, BSD, ISC, Unlicense, MPL-2.0, LGPL et
AGPL-3.0 sont compatibles pour un composant **lié**. Un outil externe (plugin) est exécuté
comme **programme séparé**, installé par l'utilisateur : sa licence ne contamine pas Vigie,
mais elle conditionne sa redistribution dans l'image Docker « full ».

## Crates Rust (versions relevées le 2026-12-11 via `cargo info`, registre crates.io)

| Crate | Version | Licence | Usage prévu | Statut |
|---|---|---|---|---|
| `gix` (gitoxide) | 0.91.0 (MSRV 1.95), fonctionnalités `sha1`, `revision`, `max-performance` uniquement (aucun transport réseau, vérifié par `cargo info gix@0.91.0 -v`) | MIT OR Apache-2.0 | Parcours de l'historique git (secrets) | ✅ (choix motivé : pur Rust, pas de libgit2/OpenSSL à lier, important pour les binaires statiques et l'image Docker ; CVE-2026-82253 corrigée dans les versions ≥ 0.73, [osv.dev](https://osv.dev/vulnerability/CVE-2026-82253)) |
| `git2` | 0.22.0-rc.1 (stable 0.21) | MIT OR Apache-2.0 | Écarté | ✅ (dépend de libgit2 en C ; dernière version publiée = release candidate) |
| `rusqlite` | 0.44.0 disponible ; **0.37 utilisée** (feature `bundled`) | MIT | Base OSV locale, index de paquets | ✅ moteur et app doivent partager la même version (une seule `libsqlite3-sys` liée) : montée commune à faire séparément |
| `minisign-verify` | 0.3.2 | MIT | Vérification des signatures des bases et de l'app | ✅ ([docs.rs](https://docs.rs/crate/minisign-verify/latest) : zéro dépendance, Ed25519) ; API `PublicKey::from_base64` / `Signature::decode` vérifiée dans les sources 0.3.2 ; aller-retour signé par `minisign` 0.11 testé |
| `minisign` | 0.11.0 | MIT | Signature côté CI (`vigie bases sign`) | ✅ ; algorithme par défaut SLH-DSA (post-quantique) : Vigie impose `KeyAlgorithm::Ed25519` (clé de Vigie générée par `rsign generate -E`, rsign2 0.7.0, MIT) pour rester compatible avec minisign 0.x et `minisign-verify` |
| `directories` | 6.0.0 | MIT OR Apache-2.0 | Répertoires de données par OS (XDG, Application Support, AppData) | ✅ |
| `zip` | 9.9.0 | MIT | Lecture des dumps OSV `all.zip` (feature `deflate-flate2-zlib-rs` seule, vérifiée par `cargo info zip@9.9.0`) | ✅ |
| `sha2` | 0.11.3 | MIT OR Apache-2.0 | SHA-256 des bases et bundles | ✅ |
| `tar` | 0.4.46 | MIT OR Apache-2.0 | Bundles air-gap | ✅ ; noms d'entrées revalidés par Vigie (pas de chemin, pas de `..`), entrées non-fichiers refusées |
| `flate2` | 1.1.11 | MIT OR Apache-2.0 | Compression `.gz` des bases publiées | ✅ |
| `cyclonedx-bom` | 0.9.0 | Apache-2.0 | Génération SBOM CycloneDX | 🔜 PR (b) : vérifier la version de spécification produite (1.5/1.6) |
| `serde-sarif` | 0.8.0 | MIT | Types SARIF 2.1.0 | ❌ non retenu : SARIF écrit directement (`report/sarif.rs`), sous-ensemble GitHub vérifié |
| `strsim` | 0.11.1 | MIT | Damerau-Levenshtein (typosquatting) | ✅ |
| `clap` | 4.6.10 | MIT OR Apache-2.0 | CLI `vigie` | ✅ |
| `ignore` / `globset` | 0.4.35 / 0.4.22 | Unlicense OR MIT | Parcours de fichiers (lockfiles), `.vigieignore` | ✅ |
| `csv` | 1.4.0 | Unlicense OR MIT | Import ASVS CSV | ✅ |
| `ureq` | 3.6.0 | MIT OR Apache-2.0 | HTTP de `vigie update` et du mode `--online` (fonctionnalité `online` du moteur, absente par défaut) | ✅ |
| `reqwest` | 0.13.5 | MIT OR Apache-2.0 | Retiré du moteur (PR b) | ✅ |
| `tree-sitter` | 0.27.2 (moteur : 0.25) | MIT | Montée de version à évaluer séparément (grammaires) | 🔜 hors périmètre initial |

## Formats de secrets

Les détecteurs (`crates/vigie-engine/src/secrets/detectors.rs`) reprennent les
préfixes publics des jetons, recoupés avec la configuration par défaut de
gitleaks (MIT, v8.30.1). Les jetons de test sont assemblés à l'exécution
(aucun secret au format valide n'est versionné, la protection de push de GitHub
resterait ainsi silencieuse). 🔜 Revue des formats à chaque montée de version
de gitleaks (comparaison de `config/gitleaks.toml`).

## Sources de données

| Source | URL / format | Licence | Mode hors ligne | Statut |
|---|---|---|---|---|
| OSV, dumps par écosystème | `https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip`, liste dans `…/ecosystems.txt`, incrémental `…/<ECOSYSTEM>/modified_id.csv` ([doc OSV « Data sources »](https://google.github.io/osv.dev/data)) | Variable selon la source amont (GHSA : CC-BY-4.0, PyPA : CC-BY-4.0, RustSec : CC0…) | Oui : dump téléchargé par `vigie update`, base SQLite locale | ✅ URL. ⚠️ OSV ne signe pas ses dumps : intégrité assurée par la chaîne Vigie (voir ARCHITECTURE §4). Noms exacts des écosystèmes (`npm`, `PyPI`, `crates.io`, `Go`, `Packagist`) : 🔜 PR (b) depuis `ecosystems.txt` (hôte bloqué depuis l'environnement de développement). |
| OWASP ASVS 5.0.0 | CSV officiel : `https://github.com/OWASP/ASVS/raw/v5.0.0/5.0/docs_en/OWASP_Application_Security_Verification_Standard_5.0.0_en.csv` ([README OWASP/ASVS](https://github.com/OWASP/ASVS)) | CC BY-SA 4.0 | Oui (fichier embarqué/téléchargé) | ✅ version 5.0.0 stable ([owasp.org](https://owasp.org/projects/asvs)). Colonnes vérifiées : `chapter_id, chapter_name, section_id, section_name, req_id, req_description, L` ; 345 exigences (L1 70, L2 183, L3 92). Fichier récupéré par clone git de l'étiquette v5.0.0 (commit `c0930bfd…`), SHA-256 `98c8fe91…cf680`, embarqué non modifié ; attribution CC BY-SA dans NOTICE et les rapports. |
| OWASP Top 10:2025 | A01 Broken Access Control … A10 Mishandling of Exceptional Conditions ([owasp.org](https://owasp.org/Top10/2025/0x00_2025-Introduction/)) | CC BY-SA 4.0 | Oui (table embarquée) | ✅ liste finale ; mapping CWE par catégorie : 🔜 PR (g) |
| OWASP Top 10 for Agentic Applications 2026 | ASI01 Agent Goal Hijack … ASI10, publié le 2025-12-09 ([genai.owasp.org](https://genai.owasp.org/top-10-for-agentic-applications-2026/)) | CC BY-SA 4.0 | Oui | ✅ ASI01–ASI10 confirmés : Goal Hijack, Tool Misuse, Identity & Privilege Abuse, Agentic Supply Chain, Unexpected Code Execution, Memory & Context Poisoning, Insecure Inter-Agent Communication, Cascading Failures, Human-Agent Trust Exploitation, Rogue Agents ([genai.owasp.org](https://genai.owasp.org/agentic-applications-2026/), [TechRepublic](https://www.techrepublic.com/article/news-owasp-ai-agent-risk-list/)) |
| OWASP Top 10 for LLM Applications **2026** | Publié le 2026-08-04 (remplace 2025) : LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure, LLM03 Excessive Agency, LLM04 Supply Chain, LLM05 Data and Model Poisoning, LLM06 Unbounded Consumption, LLM07 Misinformation, LLM08 Hidden Context Exposure, LLM09 Vector and Embedding Weaknesses, LLM10 Improper Output Handling ([owasp.org](https://owasp.org/www-project-top-10-for-large-language-model-applications/), [table 2025→2026](https://guptadeepak.com/owasp-top-10-for-llm-applications-mapped-to-controls/), recoupée par [Forcepoint](https://www.forcepoint.com/tr/blog/insights/owasp-llm-top-10)) | CC BY-SA 4.0 | Oui (références dans les règles) | ✅ ; la page principale d'OWASP affichait encore 2025 fin octobre 2026 (source secondaire) |
| CWE (MITRE) | Export XML/CSV | Conditions d'usage MITRE (libre avec attribution) | Oui | 🔜 PR (g) |
| Noms npm | `https://replicate.npmjs.com/registry/_all_docs`, `limit` ≤ 10 000, pagination par `startkey` (`skip` refusé depuis la refonte de l'API de réplication de 2025 : nouveaux points d'accès au 18/03/2025, anciens retirés le 29/05/2025) ([discussion npm](https://github.com/orgs/community/discussions/152515), [limites](https://apis.io/rate-limits/npm/npm-rate-limits/)) | Métadonnées publiques du registre | Oui (index local) | ✅ |
| npm populaires | Paquet `npm-high-impact` (MIT) : paquets à ≥ 1 M téléchargements/semaine ou ≥ 500 dépendants ([dépôt](https://www.Github.com/wooorm/npm-high-impact)) | MIT | Oui | ✅ |
| Noms PyPI | `GET https://pypi.org/simple/` avec `Accept: application/vnd.pypi.simple.v1+json` (PEP 691) ([docs PyPI](https://docs.pypi.org/api/index-api/)) | Métadonnées publiques | Oui | ✅ |
| PyPI populaires | `https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json` (15 000 plus téléchargés, mensuel) ([site](https://hugovk.dev/top-pypi-packages/)) | 🔜 licence du jeu de données à confirmer (liste factuelle de noms) | Oui | ⚠️ |
| Noms crates.io | `https://static.crates.io/db-dump.tar.gz`, mis à jour toutes les 24 h ([docs db-dump](https://docs.rs/crate/db-dump/0.8.0)) ; `crates.csv` (+ `crate_downloads.csv`) | Données publiques crates.io | Oui | ✅ |
| Noms Go | `https://index.golang.org/index` ne fournit qu'un flux de versions par date ([proxy.golang.org](https://proxy.golang.org)) : des millions d'entrées à parcourir | — | — | ❌ non construit : contrôle « Go non couvert » signalé dans chaque rapport |

## Outils externes (plugins optionnels)

Dernières versions relevées le 2026-12-11 par `git ls-remote --tags` sur les dépôts officiels ; licences lues dans le fichier `LICENSE` à la racine de chaque dépôt officiel (HEAD du 2026-12-11).

| Outil | Version | Licence | Sortie | Mode hors ligne (options vérifiées) | Statut |
|---|---|---|---|---|---|
| Opengrep | v2.1.0 | LGPL-2.1 ([semgrep.dev](https://docs.semgrep.dev/faq/comparisons/opengrep)) | `--sarif-output FICHIER` | `opengrep scan --config <règles locales> --sarif-output F --quiet <chemin>` ; ne contacte aucun serveur (`--disable-version-check` inerte, commentaire de `Scan_CLI.ml` au tag v2.1.0). Le dépôt `opengrep-rules` est sous **Commons Clause** : non embarqué, règles fournies par l'utilisateur | ✅ (sources du tag v2.1.0) |
| Semgrep CE | v1.189.0 | Moteur LGPL-2.1 ; règles `semgrep-rules` sous Semgrep Rules License v1.0 (usage interne, pas de revente) | SARIF/JSON | Règles locales | ✅ licence. ⚠️ Les règles Semgrep **ne peuvent pas** être redistribuées dans l'image Docker ni dans les bundles Vigie. |
| Trivy | v0.77.0 | Apache-2.0 | `--format sarif --output F` | `trivy fs --scanners vuln,misconfig --skip-db-update --skip-java-db-update --skip-check-update --skip-vex-repo-update --offline-scan --skip-version-check --disable-telemetry --no-progress --quiet --exit-code 0 [--cache-dir D]` | ✅ options lues dans `docs/guide/references/configuration/cli/trivy_filesystem.md` du tag v0.77.0 ; la base de vulnérabilités Trivy doit déjà être dans le cache (sinon contrôle « non effectué ») |
| Checkov | 3.4.14 | Apache-2.0 | `--output sarif --output-file-path DIR` → `DIR/results_sarif.sarif` | `--directory=<chemin> --skip-download --quiet --compact --soft-fail` ; la forme `--directory=` évite le chargement automatique de `.checkov.yaml` du projet audité (`config_utils.py` ne regarde que les arguments `-d`/`--directory` séparés) | ✅ (`docs/2.Basics/CLI Command Reference.md`, `runner_registry.py`, `config_utils.py` au tag 3.4.14) |
| gitleaks | v8.30.1 | MIT | `--report-format sarif --report-path F` | `gitleaks dir <chemin> --no-banner --redact --exit-code 0` ; natif hors ligne. ⚠️ un `.gitleaks.toml` du projet est pris en compte par gitleaks (signalé dans le rapport) | ✅ (README du tag) |
| TruffleHog | v3.100.1 | AGPL-3.0 | `--sarif` (sortie standard) | `trufflehog filesystem <chemin> --sarif --no-verification --no-update` (la vérification appelle les API des fournisseurs) | ✅ (README du tag) |
| OWASP ZAP | v2.17.1 | Apache-2.0 | `-quickout F.json` (format selon l'extension) | `zap.sh -cmd -silent -dir <temp> -quickurl URL -quickout F.json` : `-quickurl` explore puis attaque ([doc Quick Start](https://www.zaproxy.org/docs/desktop/addons/quick-start/cmdline)) ; `-silent` = aucune requête non sollicitée, dont les mises à jour (aide `-h` de ZAP, reproduite par [Kali](https://www.kali.org/tools/zaproxy)) ; options `-cmd`/`-config` ([doc ZAP](https://www.zaproxy.org/docs/desktop/cmdline/)) | ✅ ; format JSON « traditionnel » (`site[].alerts[]`, `riskcode`, `cweid`, `instances[].uri`) : lu de façon tolérante, ⚠️ à confronter à un rapport réel |
| Nuclei | v3.11.1 (templates v10.5.4) | MIT | `-se F` (SARIF) | `nuclei -u URL -t <modèles locaux> -pt http -ni -duc -silent -nc -rl 20 -etags dos -se F` : `-ni` désactive le serveur OAST externe (interactsh), `-pt http` limite au protocole HTTP, `-duc` sans vérification de mise à jour (`cmd/nuclei/main.go` au tag v3.11.1) ; l'export SARIF ne contient que le chemin (`"/" + path`) et calcule `ruleIndex` de façon non fiable (`pkg/reporting/exporters/sarif/sarif.go`) : Vigie retrouve la règle par son identifiant | ✅ ; étiquette `dos` exclue par précaution (présence dans les modèles non vérifiée) |

## LLM et MCP

| Élément | Vérification | Statut |
|---|---|---|
| `dangerouslyAllowBrowser` | Option du SDK `openai` (JS/TS), `false` par défaut ; l'activer expose la clé d'API dans le navigateur ([openai-node](https://unpkg.com/openai@4.79.0/src/index.ts), [JSR 6.49.0](https://jsr.io/@openai/openai@6.49.0/doc/~/ClientOptions.dangerouslyAllowBrowser)) | ✅ (autres SDK exposant la même option : non vérifiés, la règle ne dépend que du nom de l'option) |
| Fichiers de configuration MCP | `.mcp.json` (Claude Code / format portable, clé `mcpServers`), `.cursor/mcp.json` (`mcpServers`), `.vscode/mcp.json` (clé **`servers`**, JSON avec commentaires), `claude_desktop_config.json` (`mcpServers`) ([VS Code](https://code.visualstudio.com/docs/agents/reference/mcp-configuration), [récapitulatif](https://www.requesty.ai/blog/mcp-json-config)) | ✅ |
| Références de variables | `${env:NOM}`, `${input:id}` (VS Code/Cursor), `${NOM}` (format portable) — non signalées comme secrets en clair | ✅ |
| SDK MCP Python | `FastMCP` + décorateur `@mcp.tool()` | ✅ (exemples de la documentation FastMCP) |

## Supabase / Firebase

| Élément | Vérification | Statut |
|---|---|---|
| API REST Supabase | `GET <url>/rest/v1/<table>?select=*` avec en-têtes `apikey` et `Authorization: Bearer` ([docs Supabase](https://supabase.com/docs/guides/api/creating-routes)) ; seule la clé publishable/anon peut figurer côté client, et seulement si la RLS est active ([guide 2026](https://www.activepieces.com/blog/supabase-api-keys-limits-and-errors-2026-guide)) | ✅ |
| Nouveau format de clés | `sb_publishable_…` (publique), `sb_secret_…` (secrète, détectée comme secret) | ✅ |
| Règles Firebase | Syntaxe `allow <ops>: if <condition>;`, mode test `request.time < timestamp.date(…)` | 🔜 confrontation à la documentation Firebase lors de la revue des faux positifs |

## TLS

| Élément | Vérification | Statut |
|---|---|---|
| `ureq` 3.6, fonctionnalité `platform-verifier` | `RootCerts::PlatformVerifier` : vérificateur de la plateforme via `rustls-platform-verifier` 0.7.1 (MIT OR Apache-2.0) ; par défaut ureq utilise les racines Mozilla (`webpki-roots`), refusées par les proxys d'entreprise qui réémettent les certificats (sources `src/tls/mod.rs` de ureq 3.6.0) | ✅ testé : `vigie update` réussi derrière un proxy TLS |

## API GitHub (releases)

| Élément | Vérification | Statut |
|---|---|---|
| Téléchargement d'un asset | `GET /repos/{owner}/{repo}/releases/assets/{asset_id}` avec `Accept: application/octet-stream` ; réponse 200 ou 302 à gérer ([docs.github.com](https://Help.GitHub.com/en/rest/releases/assets)) | ✅ |
| Permissions du jeton | Fine-grained : « Contents » en lecture ([docs.github.com](https://docs.github.com/ru/rest/releases/assets)) | ✅ |
| Jeton jamais transmis au stockage après redirection | `ureq` 3.6 : `redirect_auth_headers` vaut `Never` par défaut (sources `config.rs`), fixé explicitement par Vigie | ✅ |

## Signature et publication

| Outil | Version | Licence | Usage | Statut |
|---|---|---|---|---|
| minisign | 2.0.1 | ISC | Signature des bases et de `SHA256SUMS` (`vigie bases sign-file`) ; vérification `minisign -Vm SHA256SUMS -p vigie.pub` | ✅ format vérifié via `minisign-verify` (test aller-retour) |
| cosign (Sigstore) | v3.1.6 (installé par `sigstore/cosign-installer` v4.1.4) | Apache-2.0 | `cosign sign-blob --yes --bundle SHA256SUMS.sigstore.json SHA256SUMS` ; `cosign sign --yes <image>@<digest>` ; vérification `cosign verify-blob --bundle … --certificate-identity … --certificate-oidc-issuer …` | ✅ options lues dans `doc/cosign_sign-blob.md` et `cosign_verify-blob.md` du tag v3.1.6 |
| Syft via `anchore/sbom-action` | v0.24.4 (commit `dfcb83b9…`) | Apache-2.0 | SBOM CycloneDX de Vigie (`format: cyclonedx-json`) | ✅ entrées lues dans `action.yml` du tag |
| `actions/attest` | v4.2.2 (`1e69f48a…`) | MIT | Provenance des archives (`subject-checksums`) et de l'image ; permissions `id-token`, `attestations`, `artifact-metadata` ; `attest-build-provenance` v4 n'est plus qu'une surcouche | ✅ README du tag ; disponible gratuitement sur dépôt **public** seulement (Free/Pro/Team) |
| SARIF 2.1.0 | OASIS | — | Sous-ensemble GitHub : `ruleId`/`ruleIndex`, `level`, `locations` relatives (`%SRCROOT%`), `partialFingerprints`, `properties.security-severity` (> 9 critique, 7–8.9 élevée, 4–6.9 moyenne, 0.1–3.9 faible), limites 25 000 résultats/run ([docs GitHub](https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support)) | ✅ ; traitement des `suppressions` par GitHub non vérifié |
| `github/codeql-action/upload-sarif` | v4.39.6 (`81959589…`) | MIT | Publication du SARIF de l'auto-audit (`sarif_file`, `category`) | ✅ entrées lues dans `upload-sarif/action.yml` |
| Docker : `setup-buildx` v4.4.1, `build-push` v7.4.0, `login` v4.8.0, `metadata` v6.2.0 | SHA en commentaire dans les workflows | Apache-2.0 | Image multi-architecture, `provenance: mode=max`, `sbom: true` | ✅ entrées lues dans les `action.yml` des tags |
| Images de base | `rust:1.97-slim-trixie`, `gcr.io/distroless/cc-debian13:nonroot` | — | Construction / exécution | ⚠️ étiquettes vérifiées (Docker Hub, README distroless : debian13 GA) ; **empreintes non épinglées** (registres inaccessibles depuis l'environnement de développement) — la publication les affiche dans son résumé |
| Runners | `ubuntu-24.04`, `ubuntu-24.04-arm`, `macos-15`, `windows-2025` | — | Binaires publiés | ✅ ([docs GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)) ; arm64 Linux gratuit sur dépôt public seulement |
| CycloneDX | **1.7** (21/10/2025, ECMA-424 2e édition) | Apache-2.0 | SBOM du projet audité (`--sbom`) : `bomFormat`, `specVersion` « 1.7 », `$schema` `http://cyclonedx.org/schema/bom-1.7.schema.json`, `serialNumber` URN UUID, composants `library` avec `purl`, `vulnerabilities[].affects[].ref` ([cyclonedx.org/docs/latest](https://cyclonedx.org/docs/latest), [historique](https://safeguard.sh/resources/blog/cyclonedx-versions-explained-1-0-to-1-7-and-ecma-424)) | ✅ ; document non validé contre le schéma JSON (non téléchargeable depuis l'environnement de développement) |
| Package URL (purl) | ECMA-427 | — | `pkg:npm/%40scope/nom@v`, `pkg:pypi/<nom PEP 503>@v`, `pkg:cargo`, `pkg:golang/<module>`, `pkg:composer`, `pkg:maven/<groupe>/<artefact>` ; caractères non réservés `A-Za-z0-9.-_~`, le reste encodé ([spécification ECMA-427](https://ecma-tc54.github.io/ECMA-427/multipage/purl-specification.html), [PEP 503](https://packaging.python.org/specifications/name-normalization/)) | ✅ |

## Rapports PDF (`crates/vigie-pdf`)

| Élément | Vérification | Statut |
|---|---|---|
| `krilla` 0.8.2 | MIT OR Apache-2.0, rust-version 1.92 ([dépôt](https://github.com/LaurenzV/krilla)) ; **écriture seule** de PDF, sans fonctionnalités par défaut (ni `simple-text`, qui tire `rustybuzz` 0.20 non maintenu — RUSTSEC-2026-0206 —, ni images) ; API lue dans les sources du crate (`Document`, `PageSettings::from_wh`, `Surface::draw_glyphs`, `PathBuilder`, `Metadata`) | ✅ testé : PDF valide, polices sous-ensemblées et embarquées (`pdffonts`), texte extractible (`pdftotext`), rendu relu (`pdftoppm`) |
| `skrifa` 0.42.1 | MIT OR Apache-2.0 (googlefonts/fontations) ; table de caractères (`charmap().map`) et chasses (`glyph_metrics(...).advance_width`) pour placer les glyphes et couper les lignes à la largeur réelle | ✅ même version majeure que celle utilisée par krilla |
| Remplacement de `printpdf` 0.7 | supprime `lopdf` 0.31 (RUSTSEC-2026-0187 / GHSA-6fj4-rcr3-r7rr, débordement de pile à la *lecture* de PDF imbriqués) et `ttf-parser` 0.19 du lockfile ; l'exclusion `.vigieignore` correspondante est retirée | ✅ `cargo tree` : plus de `lopdf` ni de `printpdf` |
| Police Inter 400/600 | sous-ensemble latin Fontsource, SIL OFL 1.1 (`crates/vigie-pdf/fonts/OFL.md`) | ✅ |

## Image Docker

| Élément | Vérification | Statut |
|---|---|---|
| `HEALTHCHECK NONE` | forme officielle qui désactive toute sonde héritée ; acceptée pour une image d'outil lancée puis arrêtée, qui n'est pas un service ([Xygeni, règle no_healthcheck](https://detectors.xygeni.io/xydocs/misconfigurations/detectors/no_healthcheck.html) ; API Docker : `["NONE"]` désactive la sonde, [HealthConfig v1.57](https://docs.docker.com/reference/api/engine/version/v1.57/schemas/HealthConfig/)) | ✅ |

## Dépendances signalées non maintenues (app de bureau)

| Élément | Vérification | Statut |
|---|---|---|
| `grid` 0.18 (CVE-2026-42199), `rustybuzz`, `ttf-parser`, `zbus_names`, `zvariant`, `async-std`, `paste`, `instant`, `pin-utils`, `proc-macro-error2`, `rustls-pemfile` | tous tirés par `gpui` 0.2.2 (`cargo tree -i`) ; aucun n'est utilisé directement par Vigie | ⚠️ restent visibles dans l'audit |
| `gpui` 0.3.0 + `gpui_platform` 0.3.0 | migration faite : plateforme fournie par `gpui_platform::application()`, `Window::focus(&h, cx)`, `ShapedLine::paint(…, TextAlign, None, …)`, `IntoElement` dérivé pour les `Element`, ouverture de fenêtre asynchrone, `Menu::disabled`, `ScrollEvent`. Ne tire plus `grid`, `rustybuzz`, `zbus*`, `zvariant*`, `async-std`, `paste`, `instant`, `pin-utils`, `proc-macro-error2`, `rustls-pemfile` ni `xattr` | ✅ compile aussi sous Linux sans correctif ; reste `ttf-parser` 0.25 (RUSTSEC-2026-0192, non maintenu, tiré par `gpui` et `cosmic-text`/`fontdb`) |

## Dépendances obsolètes, historique Git complet, DAST dans l'app

| Élément | Vérification | Statut |
|---|---|---|
| Dump crates.io `versions.csv` | colonnes `id`, `crate_id`, `num`, …, `yanked` (documentation de la crate `db-dump`, [versions.rs](https://docs.rs/crate/db-dump/latest/source/src/versions.rs)) ; dernière version = plus grand SemVer stable non retiré | ✅ sélection testée (pré-versions et versions retirées écartées, 1.10.0 > 1.9.0) |
| npm, PyPI | aucune source « dernière version » téléchargeable en une fois trouvée (réplication npm sans version, index simple PyPI sans version) | ⚠️ contrôle signalé partiel pour ces écosystèmes |
| `git fetch --unshallow` | « convertit un dépôt superficiel en dépôt complet » si la source est complète ([git-fetch](https://git-scm.com/docs/git-fetch.html)) | ✅ testé : clone `--depth 1` → historique complet, puis `reset --hard FETCH_HEAD` |
| DAST dans l'app | réutilise `plugins::dast::authorize` et `plugins::dast::run` (mêmes garde-fous que la CLI) ; confirmation par saisie de l'hôte | ✅ parcours testé dans l'app réelle avec un faux `nuclei` local (écrit un SARIF, aucune requête) ; vrais Nuclei/ZAP non testés ici |
