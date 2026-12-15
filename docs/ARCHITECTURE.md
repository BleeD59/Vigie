# Architecture de Vigie

> Proposition (étape 2). Les choix de composants sont justifiés dans
> [VERIFICATIONS.md](VERIFICATIONS.md) ; l'existant est décrit dans
> [AUDIT_HERALD.md](AUDIT_HERALD.md).

## 1. Principes

1. **Aucune IA, aucun LLM.** Chaque constat vient d'une règle lisible (`.herald` ou Rust) ou d'un plugin déterministe.
2. **Aucun réseau pendant `vigie scan`.** Le moteur `vigie-engine` ne dépend plus d'aucune bibliothèque HTTP. Seuls `vigie update`, `vigie bundle export`, le mode `--online` et le DAST (cible autorisée) touchent le réseau, chacun dans un module séparé.
3. **Jamais de silence.** Tout contrôle qui n'a pas pu s'exécuter produit une entrée `SkippedCheck` (raison, date de la base, action à mener), affichée dans la section « Contrôles non effectués » de chaque rapport.
4. **Lecture seule** sur le code audité : ni exécution, ni installation, ni écriture (hormis le rapport, à l'emplacement choisi).
5. **Compatibilité Herald** : format `.herald` inchangé, JSON de sortie rétrocompatible (champs ajoutés, aucun retiré), règles d'upstream reprises telles quelles.

## 2. Découpage

```
crates/
├── vigie-engine/            # bibliothèque, zéro réseau
│   ├── src/ (repris de Herald) dsl/, builtins/, semantic/, score.rs, rules.rs …
│   ├── src/collect.rs       # parcours des fichiers (repris de l'app : ignore, fichiers cachés inclus, .vigieignore)
│   ├── src/findings.rs      # Finding normalisé + SkippedCheck + mapping OWASP/CWE/ASVS
│   ├── src/kb/              # bases de connaissances locales (lecture seule)
│   │   ├── store.rs         #   répertoires (directories), manifeste des bases, fraîcheur
│   │   ├── osv.rs           #   base OSV SQLite indexée (écosystème, nom) → plages affectées
│   │   └── packages.rs      #   index des noms de paquets par registre
│   ├── src/deps/            # SCA : manifestes + lockfiles (repris de apps/desktop/src/engine/lockfile.rs), SBOM CycloneDX
│   ├── src/supply_chain/    # slopsquatting, typosquatting, scripts install, deps git/URL, lockfile absent
│   ├── src/secrets/         # détecteurs, entropie, historique git (gix), cibles .env/MCP/build/sourcemaps
│   ├── src/baas/            # Supabase (migrations SQL, RLS), Firebase (rules)
│   ├── src/map/             # phase 0 : langages, frameworks, routes, env vars, API tierces, STRIDE
│   ├── src/access/          # matrice endpoints × middlewares, auth globale
│   ├── src/llm/             # SDK LLM, outils, serveurs MCP (complète les règles .herald)
│   ├── src/asvs/            # checklist ASVS 5.0 L1/L2
│   ├── src/plugins/         # trait ExternalScanner + adaptateurs (lecture SARIF/JSON)
│   └── src/report/          # terminal, JSON, SARIF 2.1.0, HTML autonome, Markdown
├── vigie-update/            # SEUL crate avec du réseau : update, bundle, vérification minisign, rollback
├── vigie-pdf/               # rapports PDF (krilla, écriture seule ; police Inter embarquée)
├── vigie-cli/               # binaire `vigie` (clap)
apps/desktop/                # package `vigie-desktop`, app « Vigie » (GPUI)
tests/fixtures/vulnerable-app/
```

Le crate réseau est isolé pour qu'un test de compilation garantisse que `vigie-engine` n'embarque aucun client HTTP (`cargo tree -p vigie-engine` vérifié en CI).

## 3. Modèle de résultat

```rust
pub struct Finding {
    pub rule: String,            // identifiant stable (compatible Herald)
    pub engine: Engine,          // Native | Plugin { name, version }
    pub phase: Phase,            // 0..=6
    pub category: Category,      // catégories Herald conservées
    pub severity: Severity,      // Info | Warning | Error (+ Critical pour SARIF/notation sécurité)
    pub confidence: Confidence,  // High | Medium | Low
    pub location: Location,      // fichier, ligne, colonne, commit éventuel (historique git)
    pub snippet: Option<String>, // secrets toujours masqués
    pub owasp: Vec<OwaspRef>,    // A01:2025…, ASI01…
    pub cwe: Vec<u32>,
    pub asvs: Vec<String>,       // « v5.0.0-1.2.3 »
    pub remediation: String,
    pub fingerprint: String,     // déduplication, baseline, .vigieignore
}

pub struct SkippedCheck { pub check: String, pub reason: SkipReason, pub hint: String }
// SkipReason : BaseMissing | BaseStale { date } | PluginMissing | DastNotAuthorized | TimeBudget | …
```

Le JSON Herald (`files[].issues[]`, `total_issues`, `score`) reste produit tel quel ; les nouveaux champs sont ajoutés (`findings`, `skipped`, `scores`).

**Quelle note lire.** Le champ racine `score` est la note historique de Herald, conservée pour la compatibilité : elle mélange sécurité et qualité et n'applique aucun plafond. Les décisions (CI, publication) se prennent sur `vigie.security` (avec plafonds : une faille grave limite la note) et `vigie.quality`. Une famille écartée par `--phases` a `evaluated: false` et `value`/`grade` à `null` (« non évaluée ») : l'absence d'analyse n'est pas une absence de constat. Toutes les notes sont calculées en arithmétique entière, indépendante de l'ordre des règles.

## 4. Bases de connaissances et mises à jour

### Emplacement
`directories::ProjectDirs::from("fr", "Vigie", "vigie")` → `~/.local/share/vigie` (XDG), `~/Library/Application Support/fr.Vigie.vigie`, `%APPDATA%\Vigie\vigie\data`. Surcharge possible par `VIGIE_HOME` ou `vigie.toml`.

```
<data>/bases/
├── CURRENT                           # identifiant de la version active (remplacé atomiquement)
├── 2026-12-11/
│   ├── manifest.json                 # version, date, SHA-256 de chaque fichier, origine
│   ├── manifest.json.minisig         # signature minisign
│   ├── osv.sqlite
│   ├── packages-{npm,pypi,crates,go}.sqlite
│   ├── rules/*.herald
│   ├── asvs-5.0.0.json, owasp-top10-2025.json, owasp-agentic-2026.json, cwe.json
│   └── plugins/ (règles Opengrep locales, templates Nuclei, checks Trivy …)
└── 2026-12-04/                       # conservée pour rollback (3 versions)
```

### Chaîne de confiance
OSV et les registres **ne signent pas** leurs exports. Pour respecter « refus de toute mise à jour non vérifiée » :

1. Un workflow planifié de BleeD59/Vigie (`bases.yml`) télécharge les sources officielles en HTTPS, construit les bases, calcule les SHA-256, signe `manifest.json` avec la **clé minisign de Vigie** et publie le tout comme release `bases-AAAAMMJJ`.
2. `vigie update` télécharge uniquement ces releases, vérifie la signature du manifeste (`minisign-verify`, clé publique **compilée dans le binaire**, aucune surcharge possible) avant tout autre téléchargement, puis chaque SHA-256, prépare la version dans un dossier temporaire, la renomme et remplace le pointeur `CURRENT` de façon atomique. Tout échec = rien n'est modifié. Le réseau est confiné au crate `vigie-update`.
3. `vigie update --rollback` revient à la version précédente.
4. `vigie bundle export` produit une archive unique signée (bases + plugins) ; `vigie bundle import` la vérifie de la même façon sur la machine isolée.

Fraîcheur : chaque rapport indique la date de chaque base ; au-delà de `freshness_days` (défaut 7, `vigie.toml`) → avertissement ; base absente → `SkippedCheck`.

### Mise à jour de l'application
Herald open source n'en a pas. Vigie ajoute `vigie self-update` / bouton « Rechercher une mise à jour » : release GitHub signée minisign, vérification SHA-256 + signature, remplacement uniquement sur action explicite.

## 5. Plugins externes

Module `vigie-engine/src/plugins` : outils tiers **installés par l'utilisateur** (gitleaks, TruffleHog, Trivy, Checkov, Opengrep), jamais embarqués.

- Activation : `vigie scan --plugins gitleaks,trivy` ou `enabled = [...]` dans `<config>/plugins.toml` **de l'utilisateur** — jamais depuis le projet audité (un `vigie.toml` malveillant ne peut ni activer un plugin ni désigner un binaire).
- Binaire : `path` absolu dans `plugins.toml` ou recherche dans les entrées absolues du `PATH` ; tout binaire ou jeu de règles situé dans le projet audité est refusé.
- Exécution : processus séparé, dossier de travail temporaire hors du projet, options hors ligne (VERIFICATIONS.md), délai maximal (600 s par défaut), rapport SARIF importé (`plugins/sarif_import.rs`), règles préfixées par l'outil (`gitleaks:…`).
- Plugin absent, mal configuré, en échec ou interrompu → contrôle `plugin-<id>` « non effectué » avec la raison.
- `vigie plugins` : état, version, licence de chaque plugin.

### Phase 5 — DAST

`vigie scan . --dast-target URL [--dast-tools nuclei,zap] [--dast-confirm HÔTE] [--dast-idor plan.toml]`

1. Autorisation (`plugins/dast.rs::authorize`) : `http`/`https`, pas d'identifiants dans l'URL ; machine locale (`localhost`, `127.0.0.0/8`, `::1`) ou origine exacte listée dans `dast_allowed_targets` du `plugins.toml` de l'utilisateur. Sinon : refus (code 2).
2. Confirmation : saisie du nom d'hôte au terminal, ou `--dast-confirm <hôte>` en CI. Sans confirmation : refus.
3. Outils externes (Nuclei, ZAP) avec garde-fous réseau (VERIFICATIONS.md).
4. IDOR / BOLA natif en GET (`vigie-cli/src/dast_idor.rs`) : chaque ressource est demandée par son propriétaire, les autres utilisateurs et sans authentification ; une réponse 200 identique est un constat. Ressources limitées à l'origine autorisée, sans redirection, en-têtes jamais écrits dans le rapport.

## 6. Notation

- Note globale Herald conservée (`score.rs`).
- Note « qualité » (catégories non sécurité) et note « sécurité » distinctes, plus une note par phase.
- Plafonds de la note sécurité (`report/mod.rs`) : secret de production, table Supabase lisible sans RLS, règles Firebase ouvertes ou clé `service_role` exposée → ≤ 39 (F) ; dépendance avec vulnérabilité critique/élevée → ≤ 59. Non configurables pour l'instant.
- Une note est marquée **partielle** dès qu'un contrôle n'a pas été effectué ou l'a été partiellement (base absente/datée, lockfile illisible, `.vigieignore` invalide…).
- `.vigieignore` (TOML) : exclusions avec justification (≥ 10 caractères) et date d'expiration obligatoires ; une exclusion expirée ou incomplète n'est pas appliquée et le rapport le signale. Les constats exclus restent listés.
- Empreinte d'un constat : SHA-256 (règle, chemin relatif, ligne normalisée, rang parmi les doublons) — indépendante du numéro de ligne, base de la baseline et de `partialFingerprints` en SARIF.

## 7. Distributions

| Distribution | Contenu | Signature |
|---|---|---|
| Binaires `vigie` (Linux x86_64/aarch64 gnu, macOS arm64, Windows x86_64) | CLI seul | SHA256SUMS + minisign + cosign `sign-blob` (bundle Sigstore) + attestations GitHub |
| Image `ghcr.io/bleed59/vigie` | CLI seul, distroless non root, `VIGIE_HOME=/data` | cosign + provenance et SBOM BuildKit + attestation GitHub |
| Action GitHub `BleeD59/Vigie` (`action.yml`) | Télécharge le binaire publié, vérifie SHA-256 et attestation, met à jour les bases, analyse | — |
| App de bureau « Vigie » | GPUI, mêmes bases | idem (notarisation macOS hors périmètre tant qu'il n'y a pas de compte Apple Developer) |
| Image `ghcr.io/bleed59/vigie:full` (PR plugins) | CLI + plugins (Opengrep, Trivy, Checkov, gitleaks, TruffleHog, ZAP, Nuclei) + bases | cosign + SBOM attesté. Semgrep **règles exclues** (licence). |

## 8. Décisions validées (2026-12-11)

1. **Dépôt public** (depuis le 2026-12-11, initialement privé) : releases, bases et image ghcr.io sont téléchargeables sans authentification. Un jeton GitHub reste accepté (`VIGIE_GITHUB_TOKEN` ou `<data>/github-token`) pour éviter la limite de débit de l'API anonyme ; il n'est jamais écrit dans les logs ni les rapports.
2. **Clé minisign de Vigie** : Ed25519, identifiant `8E3164C640174549`, clé publique `RWRJRRdAxmQxju8q8N8ZQfmpGX8+wfZ4epA4SZgNcXimbaFJtbOACS9h` (fichier `keys/vigie.pub`, compilée dans le binaire). Clé privée chiffrée et mot de passe en secrets GitHub (`VIGIE_MINISIGN_KEY`, `VIGIE_MINISIGN_PASSWORD`). Les tests utilisent une clé de test distincte.
3. **Fusion des PR** : squash merge par l'agent quand la CI est verte.
4. **CI** : moteur et CLI sur Linux (`ubuntu-24.04`) à chaque PR ; app de bureau sur macOS seulement quand `apps/desktop/**` ou le moteur change ; image Docker construite quand `Dockerfile`/`Cargo.lock` change ; SARIF de l'auto-audit publié dans code scanning sur `main`.
