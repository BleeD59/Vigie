# Changelog

Toutes les évolutions notables de Vigie. Format inspiré de
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions
[SemVer](https://semver.org/lang/fr/). L'historique de l'app de bureau
héritée de Herald reste dans `apps/desktop/CHANGELOG.md`.

## [Non publié]

### Ajouté
- **Mise à jour signée des bases** (`vigie update`, bouton « Mettre à jour les
  bases » de l'app) : téléchargement depuis les releases `bases-AAAAMMJJ`,
  signature minisign vérifiée avec la clé de Vigie compilée dans le binaire,
  SHA-256 de chaque fichier, installation atomique (pointeur `CURRENT`),
  aucune modification en cas d'échec. Dépôt privé : jeton `VIGIE_GITHUB_TOKEN`
  ou fichier `github-token` du dossier de données.
- Retour arrière (`vigie update --rollback`), 3 versions conservées.
- Mode air-gap : `vigie bundle export` / `vigie bundle import`.
- Installation depuis un miroir local (`vigie update --from <dossier>`).
- Publication quotidienne des bases signées (workflow `bases.yml`, commande
  `vigie bases sign`).
- App : onglet « Bases & mises à jour » des réglages.
- Analyse des dépendances **hors ligne** : base OSV locale (SQLite) construite
  depuis les exports officiels `<ECOSYSTEM>/all.zip` (`vigie bases build`),
  évaluation des plages SEMVER/ECOSYSTEM, versions comparées par écosystème.
- Lockfiles lus par le moteur (repris de l'app) : package-lock, npm-shrinkwrap,
  yarn.lock, pnpm-lock, Cargo.lock, poetry.lock, uv.lock, Pipfile.lock,
  composer.lock, go.mod et désormais go.sum ; dépendances transitives
  vérifiées par le CLI comme par l'app.
- Section « Contrôles non effectués ou partiels » (champ JSON `checks`) :
  base absente, base périmée (seuil `freshness_days`), écosystème non couvert,
  lockfile illisible, budget de temps dépassé.
- `vigie status` (état et fraîcheur des bases) et `vigie scan --online`
  (API OSV, seul mode réseau, à la demande).
- Dépôt de test `tests/fixtures/vulnerable-app` et tests d'intégration
  (avec et sans base).

### Corrigé
- Hors ligne, les erreurs réseau d'OSV et des registres étaient avalées
  (zéro alerte au lieu d'un avertissement) : le moteur n'a plus de client
  réseau par défaut (vérifié en CI).
- Une contrainte partielle (`tokio = "1"`) était vérifiée comme `1.0.0`
  (faux positif critique).

### Supprimé
- Vérification « dépendance obsolète » par les registres en ligne (signalée
  comme contrôle non effectué).

### Modifié
- Renommage complet de Herald en Vigie : crates `vigie-engine` et `vigie-cli`
  (binaire `vigie`), app de bureau `vigie-desktop` (« Vigie »).
- CLI : sous-commande `vigie scan <chemin> [--json]` (clap) ; la
  configuration est lue dans le projet analysé, et non plus dans le répertoire
  courant ; code de sortie 2 pour une cible introuvable.
- Configuration : `vigie.toml` (TOML, clés `snake_case`) ; l'ancien
  `herald.config.json` reste lu s'il n'y a pas de `vigie.toml`. Nouvelle
  section `[bases] freshness_days` (7 jours par défaut).
- Répertoires de données selon les conventions de chaque système (crate
  `directories`), partagés par le CLI et l'app ; `VIGIE_HOME` les remplace.
- CI : moteur et CLI sur Linux, app de bureau sur macOS seulement si elle
  change ; actions épinglées par SHA ; auto-audit de Vigie.

### Supprimé
- Service en ligne herald.codes : compte, quota d'analyses, catalogue de
  règles distant, envoi des signalements de faux positifs (désormais
  enregistrés dans un journal local `false-positives.jsonl`).
- `git pull` implicite avant l'analyse d'un dépôt cloné : la copie locale est
  analysée sans contacter le dépôt distant.
