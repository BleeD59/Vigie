# État des lieux de Herald (base du fork Vigie)

- Commit audité : `e4fbcac0cec58583c0de55cb4abdd9e4f6fa8ca4` (Herald, 2026-11-28, tag le plus proche `v0.2.5`).
- Méthode : lecture du code source. Les références `fichier:ligne` renvoient à ce commit.
- Légende : ✅ confirmé · ⚠️ confirmé avec nuance · ❌ infirmé / à corriger dans le cahier des charges.

## 1. Ce que Herald fournit

| Point du cahier des charges | Verdict | Constat |
|---|---|---|
| Parsers tree-sitter, 15 langages | ⚠️ | 18 grammaires tree-sitter (`crates/herald-engine/Cargo.toml:19-36`) et 18 variantes dans `src/language.rs:6-11` : 16 langages de programmation (JS, TS, Rust, Python, Java, Go, PHP, C#, Ruby, Kotlin, C, C++, Swift, Lua, Dart, Zig) + HTML et CSS. |
| Langage de règles `.herald` | ✅ | Parseur et évaluateur dans `crates/herald-engine/src/dsl/` (grammaire : `src/dsl/README.md`). Tests inline `tests { … => fail \| pass }`. |
| Analyseurs intégrés dont taint | ✅ | `src/builtins/` (architecture, codesmell, devops, git, performance, security, testing). Taint **intra-fonction** (sources → sinks, sanitizers) : `src/builtins/security/taint.rs:1-8`. Pas d'inter-procédural. |
| Note sur 100 | ✅ | `src/score.rs` (pénalité par densité pour warnings/infos, pénalité fixe par erreur, plafond par règle `MAX_RULE_PENALTY = 15` l.22). Grade A+…F : `src/types.rs:36-59`. |
| ~130 fichiers de règles | ⚠️ | **117** fichiers `.herald` dans le moteur (security 41, codesmell 26, reliability 13, performance 11, git 8, architecture 6, php 5, testing 4, pro-pattern 3) + **15** surcharges de sécurité dans `apps/desktop/rules/security/` = 132. 97 fichiers sur 132 contiennent des tests inline. S'y ajoutent 16 règles Rust « en dur » (`src/rules.rs:40-60`). |
| CLI terminal / `--json` / code de sortie CI | ✅ | `crates/herald-cli/src/main.rs:21` (`--json`), `:44-46` (exit 1 si erreurs). Analyse de premier niveau : pas de `clap`, un seul chemin, pas de format SARIF. |
| App de bureau GPUI macOS/Windows/Linux | ✅ | `apps/desktop` (package `async-herald-desktop` 0.2.5, binaire `herald-desktop`, `gpui = 0.2.2`). Stockage SQLite local (`src/store.rs`). |

## 2. Limites annoncées : vérification

### 2.1 OSV et registres interrogés en ligne, erreurs avalées — ✅ confirmé (moteur/CLI), ⚠️ nuancé (app)

Moteur / CLI :

- `crates/herald-engine/src/dependencies/osv.rs:5` : `https://api.osv.dev/v1/query`, une requête par dépendance.
- `osv.rs:45-52` : `Err(_) => return Vec::new()` sur l'envoi **et** sur le décodage → **hors ligne, zéro vulnérabilité, aucun avertissement**.
- `dependencies/registry/{npm,cargo,pypi,go}.rs` (l.10-16) : `.ok()?` → `latest = None`, donc `is_outdated = false` silencieusement.
- `dependencies/mod.rs:99` : `tokio::time::timeout(CHECK_ALL_BUDGET, …).await.unwrap_or_default()` → si le budget de 20 s est dépassé, **toutes** les dépendances du manifeste disparaissent du rapport.
- `src/lib.rs:109-163` : ces résultats sont fusionnés sans distinguer « sain » de « non vérifié ».

App de bureau (`apps/desktop/src/engine/cve.rs`) :

- Utilise `api.osv.dev/v1/querybatch` (`cve.rs:22`, `:324-350`) ; les erreurs réseau **remontent** (`"Base OSV injoignable."`, l.342) et s'affichent dans l'onglet Dépendances (`ui/dependencies.rs:105-108`).
- Mais en mode headless l'erreur n'est qu'un `eprintln!` (`headless.rs:169-172`) et un cache de fiches OSV de 24 h (l.362-384) masque l'âge réel des données.

### 2.2 Seuls les manifestes sont lus — ⚠️ vrai pour le moteur/CLI, faux pour l'app

- Moteur : `dependencies/manifest.rs:18-26` ne connaît que `package.json`, `Cargo.toml`, `requirements.txt`, `go.mod` → pas de transitives.
- App : `apps/desktop/src/engine/lockfile.rs` (696 lignes, testé) lit déjà `package-lock.json`/`npm-shrinkwrap.json` (v1-v3), `yarn.lock` (v1 et Berry), `pnpm-lock.yaml` (v5-v9), `Cargo.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, `composer.lock`, `go.mod` (l.9-47). **`go.sum` n'est pas lu.**
- Conséquence : deux pipelines de dépendances divergents (moteur vs app). → À unifier dans `vigie-engine` (PR b) en reprenant `lockfile.rs`.

### 2.3 Paquet inexistant non signalé — ✅ confirmé

Un registre qui répond 404 donne `latest = None` (`registry/*.rs`, `.ok()?`), indiscernable d'une erreur réseau. Aucune détection de slopsquatting ni de typosquatting.

### 2.4 Secrets : regex sur les fichiers courants seulement — ⚠️ nuancé

- ✅ Pas d'historique git : `AnalyzeRequest.git` ne contient que la branche et les messages de commit (`src/lib.rs:178-193`) ; le contenu des anciens commits n'est jamais lu.
- ❌ « Pas d'entropie » est inexact : `rules/security/hardcoded_secret.herald:14` utilise déjà `entropy($VAL) > 3.5`, mais seulement sur des affectations dont le **nom** évoque un secret (JS/TS/Python).
- `leaked-secret.herald:8-12` : 5 motifs (GitHub, AWS AKIA, Slack, Stripe `sk_live_`, identifiants dans une URL). Rien pour Supabase `service_role`, OpenAI, Anthropic, GCP, Azure, Firebase, etc.
- `hardcoded-private-key.herald:8` : en-têtes PEM ; règles par chemin `committed-env-file`, `committed-secret-file`, `private-key-block` (`src/rules.rs:44-46`).
- **CLI : les dossiers cachés sont ignorés** (`crates/herald-cli/src/main.rs:56`, `:89-96`) → `.github/`, `.cursor/`, `.claude/`, `.vscode/` ne sont jamais analysés en CLI. Les fichiers non reconnus (`.env`, sourcemaps…) sont collectés avec un contenu **vide** (`main.rs:60-64`) : seules les règles par chemin s'appliquent. L'app de bureau, elle, inclut les fichiers cachés (`apps/desktop/src/engine/collect.rs:140-143`).

### 2.5 Contrôle d'accès heuristique — ✅ confirmé

- `rules/security/missing-auth-guard.herald` : mots-clés sur le texte de l'appel de route (l.52-57 JS/TS, l.61-65 Rust/axum, l.69-74 Python). Le message lui-même l'avoue : « Heuristique : ignore l'auth appliquée globalement » (l.5). Pas de `app.use(auth)`, pas de `router.use`, pas de `APIRouter(dependencies=…)`, pas de layer axum.
- Aucune référence à Supabase, Firebase, Firestore, RLS (recherche dans `crates/` et `apps/desktop/src`).

### 2.6 Pas de DAST, LLM/MCP, SARIF, ASVS/OWASP — ✅ confirmé

Aucune occurrence de `sarif`, `asvs`, `owasp`, `cwe`, `openai`, `anthropic`, `mcp` dans le code des règles et des crates. L'export SARIF figure dans les « Prochaines étapes » de `apps/desktop/README.md`. `Issue` (`src/types.rs:15-23`) n'a ni CWE, ni confiance, ni chemin de fichier (porté par `FileResult`).

## 3. Autres constats utiles pour Vigie

| Constat | Référence | Impact |
|---|---|---|
| Configuration `herald.config.json` lue depuis le **répertoire courant**, pas depuis la cible analysée | `src/config.rs:5`, `crates/herald-cli/src/main.rs:28` | `vigie scan ../projet` ignorerait la config du projet → corriger en PR (a). |
| Budget d'analyse fixe de 50 s, fichiers ignorés au-delà (rapport partiel signalé seulement sur stderr) | `src/lib.rs:32`, `:101-107` | Doit devenir un « contrôle non effectué » explicite dans le rapport. |
| `herald-engine` sans champ `license` | `crates/herald-engine/Cargo.toml:1-4` | Ajouter `AGPL-3.0-only` en PR (a). |
| Moteur et CLI non formatés par rustfmt (la CI ne vérifie que l'app) | `.github/workflows/ci.yml` (étape « Format ») | Passage à `cargo fmt --all` en PR (a), commit séparé. |
| CI : actions non épinglées par SHA, macOS uniquement | `.github/workflows/ci.yml` | Herald signalerait lui-même `workflow-unpinned-action`. Réécriture en PR (a). |
| Service herald.codes déjà neutralisé dans la version open source | `apps/desktop/src/service.rs:1-7`, `src/ui/local.rs:1-60`, `src/model/usage.rs` | Retrait = suppression du code mort (quota, signalement de faux positifs, liens), pas de dépendance réseau active. |
| Pas de mise à jour intégrée de l'app | `apps/desktop/src/ui/local.rs:1` (« ni compte, ni quota, ni mise à jour intégrée ») | La mise à jour de l'application est à créer (PR c), sur action explicite. |
| Projets distants : `git clone --depth 1` / `git pull --ff-only` avant analyse | `apps/desktop/src/engine/workspace.rs` | Réseau pendant l'analyse → à rendre explicite (action utilisateur séparée de l'analyse). |
| Dépôt de démo distant | `apps/desktop/src/engine/workspace.rs:12` | Remplacer par la fixture locale `tests/fixtures/vulnerable-app`. |
| Données de l'app : `dirs` 5, identifiant `fr.itsasync.herald.desktop` | `apps/desktop/Cargo.toml`, `src/paths.rs`, `scripts/bundle-macos.sh` | Passer à `directories` 6 + identifiant Vigie. |
| Mentions de copyright : « Its Async » | `apps/desktop/assets/windows/herald.rc:19-23` | Conservées (le binaire Windows Vigie aura ses propres métadonnées en plus). |
| Polices OFL, composant `text_input.rs` adapté de GPUI (Apache-2.0) | `apps/desktop/assets/fonts/OFL.md`, `apps/desktop/README.md` | Compatibles AGPL, à lister dans le SBOM / NOTICE. |

## 4. Conclusion

Le socle est solide (moteur DSL testé, taint, lockfiles côté app, stockage local) et le service en ligne est déjà débranché. Les défauts bloquants pour un outil d'audit hors ligne sont bien réels : **silences réseau** (`osv.rs:45-52`, `mod.rs:99`, `registry/*`), **pipeline de dépendances dupliqué**, **dossiers cachés ignorés par le CLI** et **configuration lue au mauvais endroit**. Ils sont traités en priorité par les PR (a) et (b).
