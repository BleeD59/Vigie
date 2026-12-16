# Changelog

Toutes les évolutions notables de Vigie. Format inspiré de
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/), versions
[SemVer](https://semver.org/lang/fr/).

## [Non publié]

## [0.1.0-beta.13] — 2026-12-16

### Ajouté
- Prompt de correction pour une IA : `vigie scan --format prompt [--prompt-max N]` et, dans
  l'app, « Prompt de correction pour une IA » (plan) et « Prompt IA » (chaque correction),
  copiés dans le presse-papiers. Vigie n'appelle aucune IA. Le prompt reprend les constats
  les plus graves avec règle, emplacement, références, explication, correction conseillée
  et extrait de code ; il demande de vérifier chaque constat avant de corriger, une
  correction minimale avec test et un diff. Secrets masqués, code délimité et présenté
  comme une donnée (consignes cachées ignorées), blocs de code impossibles à refermer.

### Corrigé
- Règle `no_unused_vars` (Rust) : une largeur ou une précision nommée dans un format
  (`{n:>width$}`) compte comme une utilisation de la variable.

## [0.1.0-beta.12] — 2026-12-16

### Modifié
- Windows : l'installeur installe Vigie dans `C:\Program Files\Vigie` pour tous les
  utilisateurs (droits administrateur demandés) ; l'installation pour l'utilisateur
  courant seul reste proposée dans l'assistant (ou `/CURRENTUSER`). Une ancienne
  installation personnelle est désinstallée automatiquement, les données
  (`%APPDATA%\Vigie`) sont conservées. L'option PATH modifie le PATH du système en
  installation pour tous.
- Les mentions du projet d'origine sont retirées du code, des rapports, de l'app, de
  l'installeur et de la documentation ; seule l'attribution du fork reste (README,
  `NOTICE`, « À propos »). Les fichiers de règles portent l'extension `.vigie` (même
  langage). Le projet de démonstration est OWASP NodeGoat. Le premier lancement ne
  propose plus de dossiers d'exemple. Paquets Linux et macOS nommés `vigie`.

## [0.1.0-beta.11] — 2026-12-15

### Ajouté
- Projets : « Tout actualiser » met à jour tous les dépôts clonés, l'un après l'autre
  (une opération réseau à la fois) ; les projets modifiés ou jamais audités sont audités
  ensuite.
- Analyse : la date de la dernière actualisation du dépôt s'affiche à côté de la date
  d'analyse (« Analysé à l'instant · dépôt actualisé il y a 2 h ») ; la date d'analyse
  est recalculée à chaque affichage.
- Vue d'ensemble : carte « Note globale » (la note de la liste des projets et du rapport,
  avec un avertissement quand la note sécurité plafonnée est plus basse) et boutons
  « Rapport HTML » et « Rapport PDF ».
- Paramètres du projet : « Effacer la copie locale » supprime le clone du dépôt fait par
  Vigie (fichier corrompu, place disque) ; la prochaine actualisation ou le prochain audit
  le reconstruit. « Supprimer le projet » le retire de la liste et supprime aussi sa copie
  locale (un dossier local de l'utilisateur n'est jamais supprimé).

### Corrigé
- Bureau : la note globale et la note qualité comptaient seulement les fichiers ayant un
  constat (le code des autres est libéré après l'analyse), d'où 91 au lieu de 97 et
  « 107 fichiers » au lieu de 357 sur Vigie lui-même. Le dénominateur est relevé avant
  la libération : même valeur que la CLI et que la carte du moteur dans le même PDF.
  Régression introduite par la PR #49.
- Cartographie : les chemins exclus en bloc par `.vigieignore` (dépôt de test
  volontairement vulnérable) ne comptent plus dans les langages, routes, frameworks et
  services (« Express » détecté à tort sur Vigie) ; Supabase n'est reconnu que sur un
  dossier de projet Supabase (`supabase/config.toml`, `migrations`, `functions`).

### Modifié
- Dette de structure du moteur, de la CLI et du PDF réduite : 14 fonctions trop longues,
  trop complexes ou à trop de paramètres découpées (secrets, inventaire des
  dépendances, test IDOR, analyseur des règles, routage des analyseurs,
  CVSS, complexité cyclomatique, mise en page PDF, boucles, paramètres inutilisés,
  fichiers de test, phases, sortie de la CLI). Comportement identique sur 6 projets
  réels ; auto-audit qualité 97 → 98.
- Auto-audit : les constats ciblés du rapport du 15/12 sont corrigés (14 avertissements
  de qualité en moins). Plus aucun `expect` dans le registre des langages (accès direct
  vérifié par un test) ni dans les détecteurs de secrets (table de motifs, motif invalide
  écarté avec un avertissement) ; atteignabilité, script OWASP Benchmark, script des
  index de paquets et collecte des fichiers du bureau découpés en fonctions simples.

### Dépendances
- tree-sitter 0.25 → 0.27, grammaires Go 0.25, Python 0.25, JavaScript 0.25, Rust 0.24,
  PHP 0.25.2, C# 0.24, Dart 0.3. La règle `defer-in-loop` suit le nouvel arbre Go
  (`block` → `statement_list`), repérée par le contrôle de compilation des règles.
  Benchmarks inchangés (Python 88,0, Java 100,0), analyse de flux identique sur
  20 projets réels.
- toml 0.8 → 1.2, sysinfo 0.31 → 0.40 (moniteur de ressources du bureau : lecture
  désactivée si la plateforme la refuse), tokio 1.54.2.

## [0.1.0-beta.10] — 2026-12-15

### Ajouté
- PHP : validateurs du projet suivis entre fonctions. Une fonction qui renvoie une
  erreur (`false`, `new WP_Error(…)`, exception, `die()`) tant que son paramètre n'est
  pas sûr est reconnue en l'exécutant avec un paramètre souillé ; l'appelant qui teste
  `is_wp_error(validate_plugin($p))`, `$ok = validate_x($p); if (is_wp_error($ok))` ou
  `if (!is_safe_name($n)) die();` voit `$p`/`$n` assainis pour les flux que la fonction
  vérifie (une simple vérification de longueur ne compte pas). Validateurs du même
  fichier connus avant les résumés du projet (WordPress : `activate_plugin` ne remonte
  plus de constat de chemin).
- Java et PHP : fonctions nommées `isValid…`, `isSafe…`, `isAllowed…` traitées comme
  des validateurs (déjà le cas en JS, Go, C#).

### Corrigé (revue externe)
- Notes calculées en arithmétique entière : la même analyse donne toujours la même
  note, quel que soit l'ordre des règles (avant, deux ordres pouvaient donner 39/F et
  40/D−). Le bureau utilise le même calcul pour le gain estimé d'une correction.
- Qualité écartée par `--phases` : « non évaluée » (JSON `value`/`grade` à `null`,
  `evaluated: false`) au lieu de 100/A+ « complète ».
- Même dénominateur dans la CLI et le bureau : les fichiers vides ou faits seulement
  d'espaces ne diluent plus la note.
- Documentation : le champ racine `score` (historique) n'est pas la note de
  décision ; lire `vigie.security` et `vigie.quality`.
- `#[cfg(not(test))]` n'est plus pris pour du code de test : la condition `cfg` est
  évaluée (`test` faux, autres options inconnues) ; seul un code forcément exclu hors
  test est écarté.
- Dépendances obsolètes : comptes séparés (comparées, absentes du registre, versions non
  comparables) au lieu d'un total qui comptait les paquets introuvables.
- Atteignabilité Go : seules les déclarations `import` comptent (plus une chaîne de
  données) ; « non importé » devient « aucun import statique reconnu ».
- Budget de temps : nombre exact de fichiers non analysés. Nouvel état « Analyse de flux
  complète » quand l'interprète (PHP, Go, C#) s'arrête faute d'étapes, avec la liste des
  fichiers : la phase 3 est alors partielle.
- Règles : une regex qui ne compile pas pour une des langues déclarées est une
  erreur (plus de couverture réduite en silence) ; test sur tout le catalogue.
- Fusion des branches de l'analyse de flux factorisée pour les six langages, chaque nom
  joint une seule fois.
- Bureau : un échec de démarrage du moteur (runtime Tokio) est une erreur affichée, plus
  une panique, et l'analyse peut être relancée.
- Notes brutes publiées à côté des notes nettes : « 97/100 · 95/100 sans les 3
  exclusion(s) » (CLI, Markdown, HTML, PDF ; JSON `value_without_exclusions` et
  `excluded`), pour mesurer le coût des exclusions `.vigieignore`.
- Bureau : une règle ne passe « À revoir » (hors note) que si sa précision est mesurée
  sur au moins 10 relevés étiquetés et que la mesure n'est pas périmée ; l'effectif est
  affiché (« À revoir · 0/10 vrais »). Les mesures des règles `taint-*` (faites sur le
  moteur d'origine) sont marquées à refaire.
- Bureau : le total de relevés compte la même population que la liste ; les relevés
  écartés sont comptés à part.
- PDF : un caractère absent de la police s'écrit `[U+XXXX]` au lieu de disparaître
  (deux noms de fichier différents restent distincts).
- Baseline format 2 (phase, règle et chemin par empreinte) : une analyse restreinte ne
  déclare plus « corrigés » les constats qu'elle n'a pas réévalués. Le rapport distingue
  « non retrouvés » (périmètre comparable) et « non réévalués ». Le format 1 reste lu.
- OWASP Benchmark : non-régression stricte en CI (tout nouveau faux négatif ou faux
  positif échoue, même à score arrondi égal), référence obligatoire, contrôle que chaque
  cas attendu a un fichier unique, précision globale et catégories sans discrimination
  (`codeinj` en Python) affichées à part. Le script a ses propres tests.
- Java : `Properties.getProperty` suit l'état de l'instance. Une instance créée et jamais
  chargée rend la valeur par défaut ; `load(…"app.properties")` lit ce fichier précis ;
  `setProperty` est pris en compte ; deux modules aux valeurs différentes donnent une
  valeur inconnue, quel que soit l'ordre des fichiers. Benchmark Java toujours à 100.

## [0.1.0-beta.9] — 2026-12-15

### Ajouté
- Dépendances vulnérables : atteignabilité au niveau de l'import. Pour une dépendance
  directe (npm, PyPI, crates.io, Go), le relevé indique si le paquet est importé par le
  code ou non (outil, reliquat, plugin : atteignabilité faible).
- Paquets malveillants (`MAL-`) : la source du rapport OpenSSF est affichée
  (`ossf-package-analysis`, `ghsa-malware`…).
- C/C++ (CWE Top 25) : `c-gets`, `c-unbounded-copy` (strcpy, strcat, sprintf…),
  `c-format-string` (format non constant), `c-command-injection` (system/popen
  construits), `c-insecure-temp-file` (tmpnam, mktemp), `c-unbounded-scanf` (`%s` sans
  largeur).
- Défauts de code : `string-reference-equality` (Java, `==` sur des chaînes),
  `is-literal` (Python, `is` avec un littéral), `mutable-default-argument` (Python),
  `defer-in-loop` (Go), `rethrow-loses-stack` (C#, `throw ex;`), `self-assignment`
  (JS/TS, Java, C#).
- Règles : dans une forme d'appel, les arguments sont comparés à leur place
  (`printf($F)` désigne le premier argument, plus n'importe lequel).
- Analyse de flux, tous langages : une méthode de lecture appelée sur un objet de
  service, de dépôt ou de cache (`repo.findById(id)`, `svc.GetUser(nom)`,
  `$this->cache->get($k)`) renvoie une donnée stockée, plus ses arguments ; une classe
  ou un paquet (`Paths.get(x)`) n'est pas concerné. JS : le corps d'une réponse
  (`await res.text()`) n'est plus une entrée de l'utilisateur. PHP : idem pour les
  fonctions `get_*`/`find_*` inconnues. Constats de flux : Gitea 33 → 25, Jellyfin
  11 → 7, wp-admin 140 → 132, sans perte sur les applications vulnérables ni sur les
  Benchmarks.
- C# : analyse de flux de données. ASP.NET Core (actions de contrôleur et pages Razor :
  paramètres liés sauf types numériques et services, `[FromQuery]`/`[FromBody]`…,
  `[BindProperty]`), API minimales (`app.MapGet(…, (string x) => …)`), `Request.Query`,
  `Request.Form`, `Request.Headers`, `HttpContext.Request`, `Request["x"]` (classique).
  Chaînes interpolées, `string.Format`, initialiseurs d'objets, `switch` d'instruction et
  d'expression, lambdas, champs de la classe. Gardes : `int.TryParse`, `Regex.IsMatch`
  ancré (champ `static readonly Regex` compris), `Contains`, `Url.IsLocalUrl`,
  `Path.GetFullPath(…).StartsWith(racine)`, validateurs `IsValid…`. Sinks : ADO.NET
  (`SqlCommand`, `CommandText`), Entity Framework (`FromSqlRaw`, `FromSql` sur une chaîne
  déjà construite), Dapper, `Process.Start`/`ProcessStartInfo` (interpréteur ou programme
  choisi), fichiers, `PhysicalFile`, `Content(…, "text/html")`, `HtmlString`, redirections
  (hors `LocalRedirect`), `HttpClient`/`WebClient`, `DirectorySearcher`, XPath,
  `BinaryFormatter`, `XmlSerializer` sur un type choisi, Json.NET avec `TypeNameHandling`,
  session ; `System.Random` vers un cookie ou une session ; `Cookies.Append` sans
  `Secure` ; `DES`, `TripleDES`, `RC2`, `CipherMode.ECB`.
- Go : analyse de flux de données. `net/http` (paramètres reconnus à leur type :
  `*http.Request`, `http.ResponseWriter`), Gin, Echo, Fiber (`c.Query`, `c.Param`,
  `c.ShouldBindJSON(&x)`…), gorilla/mux, chi. Affectations multiples, `switch` avec
  `fallthrough`, `range`, structures et maps par champ, fonctions anonymes,
  `fmt.Sprintf` vu comme une concaténation. Gardes : `regexp` ancré (même déclaré au
  niveau du paquet), `strconv.Atoi` puis `err != nil`, `_, ok := allowed[x]`,
  `strings.Contains(x, "..")`, `filepath.IsLocal`, validateurs `IsValid…`. Sinks :
  `exec.Command` (interpréteur ou programme choisi), `database/sql`, sqlx, pgx, GORM
  (texte SQL seulement, pas les structures), fichiers, `http.ServeFile`, écritures de
  la réponse (sauf JSON ou `Content-Type` non HTML), `template.HTML`, redirections,
  requêtes sortantes, LDAP, XPath, session ; aléa de `math/rand` ; cookies sans
  `Secure` ; `crypto/des`, `crypto/rc4`.
- PHP et Go : un morceau souillé placé après un `/` ou un `?` écrit dans le code
  (`base . "/users/" . $id`) ne choisit plus l'hôte d'une redirection.
- PHP : analyse de flux de données (même moteur que Python, JS et Java). Scripts
  (`$_GET`, `$_POST`, `$_COOKIE`, `$_FILES`, en-têtes de `$_SERVER`, `<?= ?>`), Laravel
  (`$request->input()`, `request()`, `DB::select`, `whereRaw`, `redirect()`), Symfony
  (`$request->query->get()`, `Process`), WordPress (`esc_*`, `sanitize_*`, `$wpdb`,
  `admin_url`, `add_query_arg`, `validate_file`). Chaînes interpolées et heredoc,
  tableaux par clé, `switch` avec chute, `match`, fonctions anonymes, `die()`/`exit`,
  gardes (`is_numeric`, `preg_match('/^…$/')`, `in_array`, `strpos(…, '..') === false`,
  `instanceof`), lectures en base d'un ORM non souillées, résumés entre fichiers.
  Sinks : commandes et `` `…` ``, `eval`/`assert`/appel de fonction variable, SQL
  (mysqli, PDO, pg, wpdb, Doctrine), `include`/fichiers, LDAP, XPath, sortie HTML,
  `header('Location: …')`, `unserialize`, session, cURL/Guzzle/`Http::`, aléa faible
  (`rand`, `mt_rand`, `uniqid`). `cookie-not-secure` (`setcookie` sans `secure`) et
  `weak-cipher` (`openssl_encrypt` en ECB, DES, RC4…) couvrent aussi PHP.
- Analyse de flux PHP : mémoïsation des fonctions analysées à l'appel et budget par
  fichier (les très gros fichiers ne bloquent plus l'analyse) ; les résumés entre
  fichiers ne prennent plus que la moitié du budget de temps de la CLI.
- Java : analyse de flux de données sur l'arbre syntaxique (même moteur que Python et
  JS). Servlets (`getParameter`, `getHeader`, cookies…), Spring et JAX-RS (paramètres
  `@RequestParam`, `@PathVariable`, `@QueryParam`… sauf types numériques), `switch`
  constant avec chute d'un `case` à l'autre, `?:` et branches mortes, `StringBuilder`,
  listes et maps, encodeurs ESAPI/OWASP Encoder/Spring/Commons, gardes de chemin
  (`normalize().startsWith(dir)`, `dir.equals(f.getParent())`), méthodes des autres
  fichiers résumées. Sinks : `Runtime.exec`/`ProcessBuilder`, JDBC/JPA/`JdbcTemplate`,
  fichiers, LDAP, XPath, sortie de la réponse, session, redirection, connexions
  sortantes, `java.util.Random` vers une session ou un cookie.
- Nouvelles règles : `weak-cipher` (DES, 3DES, RC2, RC4, Blowfish, mode ECB ou implicite)
  et `weak-hash` (MD2/MD4/MD5/SHA-1, `DigestUtils`) sur la valeur réelle de
  l'algorithme, constantes et fichiers `.properties` du projet compris ;
  `cookie-not-secure` (cookie ajouté sans `setSecure(true)`). En Java, elles remplacent
  la règle textuelle `weak_crypto`.
- Les fichiers `.properties` sont lus (valeurs de `getProperty`).
- OWASP Benchmark for Java v1.2 (2 740 cas) mesuré en CI : 6,3 → 100,0 (TPR 100 %,
  FPR 0 %). Le Benchmark ne mesure que ses propres motifs : voir
  `docs/benchmark/README.md` pour le contrôle sur des projets réels.
- JavaScript/TypeScript : l'analyse de flux de données sur l'arbre syntaxique remplace
  l'ancien suivi ligne par ligne (même moteur que Python : ordre des instructions,
  objets et tableaux suivis, déstructuration, fonctions anonymes analysées avec les
  variables capturées, `switch`/`if` constants, gardes `includes('..')`,
  `/^…$/.test(x)`, `ALLOWED.includes(x)`, `typeof`, `new URL(x).hostname`, résumés de
  fonctions entre fichiers). Express, navigateur (DOM, `location`), React
  (`dangerouslySetInnerHTML`), Prisma/Knex/Sequelize, MongoDB.
- Nouvelles règles : `taint-ssrf` (fetch/axios/got, requests/httpx/urlopen) et
  `taint-nosql-injection` (objet de la requête passé à find/findOne…). Les flux
  existants (`taint-path-traversal`, `taint-open-redirect`…) couvrent aussi JS/TS.
- Seuls les membres de la requête envoyés par le client sont des sources (corps,
  paramètres, en-têtes, cookies, adresse) ; `req.user`, `req.session`, `request.user`…
  posés par le serveur ne le sont plus.
- Python : suivi des données d'un fichier à l'autre. Chaque fonction du projet est
  résumée avant l'analyse (ce qu'elle renvoie, quels paramètres l'atteignent, quels
  flux dangereux ses paramètres atteignent à l'intérieur) ; un appel depuis un autre
  fichier utilise ce résumé. Entre homonymes, la fonction du paquet le plus proche
  l'emporte ; les noms de méthode courants (`get`, `read`…) ne sont pas résolus.
- Python : `jsonify`/`JsonResponse` ne sont plus des sorties HTML (XSS) ; validateurs
  `is_valid*` et `check_for_language` reconnus comme gardes.
- OWASP Benchmark for Python : 76,5 → 88,0 (TPR 100 %, FPR 12,0 %, aucun faux positif
  des règles de flux).
- Python : analyse de flux de données sur l'arbre syntaxique (`pyflow`). Ordre des
  instructions respecté, listes/dictionnaires/ConfigParser suivis élément par élément,
  branches mortes éliminées (`if` et `match` sur des constantes), gardes reconnues
  (`'..' in p`, `startswith`, `url_has_allowed_host_and_scheme`…), assainisseurs propres
  à chaque flux, fonctions du même fichier analysées avec leurs arguments.
- Nouvelles règles Python : `taint-path-traversal`, `taint-ldap-injection`,
  `taint-xpath-injection`, `taint-open-redirect`, `taint-deserialization`,
  `taint-trust-boundary` (session), `taint-weak-random` (module `random` vers un cookie,
  une session ou un secret) ; `taint-xss` couvre les réponses des routes Flask/Django.
- Cookies : `insecure_cookie` (Secure absent ou désactivé) est complété par
  `cookie-missing-httponly` et `cookie-missing-samesite`, chacun avec son exigence ASVS.
- XXE : parseur SAX avec `feature_external_ges`/`feature_external_pes` activé.
- OWASP Benchmark for Python : score moyen 19,1 → 76,5 (TPR 92,5 %, FPR 15,9 %).
- CI : la détection est notée à chaque PR sur l'OWASP Benchmark for Python
  (TPR, FPR et score par catégorie CWE) ; échec si une catégorie régresse.
  Référence de départ : score moyen 19,1 (`docs/benchmark/`).

### Modifié
- `sys.argv` et `input()` ne sont plus des sources de données non fiables (entrée de
  l'utilisateur qui lance le programme, pas d'un attaquant).
- Publication : l'image Docker arm64 est construite sur un runner arm64 natif
  au lieu d'être émulée par QEMU (~45 min → quelques minutes) ; les deux
  architectures sont réunies en un manifeste unique, signé (cosign) et attesté.

## [0.1.0-beta.8] — 2026-12-14

### Corrigé
- « Actualiser » (en-tête) : le bouton répond toujours. Projet local ou
  opération réseau en cours : un message dit pourquoi au lieu d'un bouton
  inerte ; pendant l'actualisation « Actualisation du dépôt… », puis « déjà à
  jour » ou « mis à jour ». Le message ne suit plus le changement de projet.

## [0.1.0-beta.7] — 2026-12-14

### Ajouté
- App de bureau : mise à jour automatique des bases signées au lancement puis
  toutes les heures (réglage, activé par défaut ; jamais pendant un audit).
- Onglet Projets : « Tout auditer » relance l'audit de tous les projets, l'un
  après l'autre (file d'attente visible sur les cartes ; un audit demandé
  pendant un autre est mis en attente au lieu d'être ignoré).
- Réglages du projet : actualisation automatique d'un dépôt cloné (désactivée,
  toutes les heures, tous les jours).
- Audit automatique après l'ajout d'un projet et après une actualisation
  (planifiée : seulement si de nouveaux commits sont arrivés) ; réglage activé
  par défaut.

## [0.1.0-beta.6] — 2026-12-14

### Modifié
- Note qualité : la CLI et l'app divisent par le même nombre de fichiers
  (fichiers dont le contenu est lu) ; la CLI ne compte plus les Markdown,
  images… parcourus mais non analysés.
- Erreurs non bloquantes journalisées (façade `log`) : `vigie.log` dans le
  dossier de données de l'app (aucune console sous Windows), sortie d'erreur
  pour la CLI. Les requêtes SQL, lectures de fichiers et JSON en échec ne
  passent plus inaperçus.
- Règles plus précises : `swallowed-error` (Rust) ne relève `unwrap_or_default()`
  que sur une opération faillible ; `no-unwrap-in-prod` reconnaît `concat!` de
  littéraux et ignore les scripts `build.rs` ; `no_debug_print` limité au code
  livré.
- Refactorisation : lignes de plus de 120 caractères découpées, fonctions
  longues ou complexes du moteur et de la CLI scindées, fichiers de plus de
  500 lignes répartis en modules (éditeur de code, magasin local, vues).
- Dépendances (app) : la colonne « Paquet » garde une largeur minimale quand
  la fenêtre est étroite.

## [0.1.0-beta.5] — 2026-12-13

### Corrigé
- `no_unused_vars` (Rust) : une variable capturée par une chaîne de format
  (`format!("{nom}")`, `{nom:?}`, `{nom:>8}`, chaînes brutes comprises) compte
  comme utilisée. Faux positifs constatés sur Relais (18 avertissements).

## [0.1.0-beta.4] — 2026-12-13

### Modifié
- App de bureau : GPUI 0.2.2 → 0.3.0 (+ `gpui_platform`). Disparaissent de
  l'audit : `grid` (CVE-2026-42199), `async-std`, `rustybuzz`, `zbus_names`,
  `zvariant`, `paste`, `instant`, `pin-utils`, `proc-macro-error2`,
  `rustls-pemfile` ; seul `ttf-parser` (non maintenu) reste. L'app compile
  désormais aussi sous Linux sans correctif.
- Rapports de l'app titrés avec le nom du projet, plus le chemin complet du
  clone.
- Lignes trop longues des workflows et d'un test raccourcies.

### Corrigé
- CI des bases : le dump crates.io est lu en flux depuis le disque (colonnes
  utiles seulement) au lieu d'être chargé deux fois en mémoire ; la lecture
  de `versions.csv` saturait le runner (perte de communication).

## [0.1.0-beta.3] — 2026-12-13

Refonte graphique « Vigie — Cyber Watch », tests dynamiques dans l'app,
contrôle des dépendances obsolètes.

### Modifié — refonte graphique « Vigie — Cyber Watch » (app de bureau)
- Nouvelle identité : phare de surveillance (SVG principal, monochrome,
  simplifié, icône d'application), PNG 16 à 1024 px, `vigie.ico` 16 à 256 px,
  `.icns` macOS et icône Linux générés depuis ces fichiers. L'ange et les
  ornements du projet d'origine sont retirés (l'attribution du fork reste).
- Design system centralisé (`theme.rs`) : bleu nuit et turquoise, thème
  sombre par défaut, thème clair conservé, gravités distinctes (faible en
  bleu, jamais en vert de réussite). Documentation : `docs/IDENTITE.md`.
- Menu latéral par groupes (espace projet, cybersécurité, configuration),
  badges réels, mode réduit, version en bas ; en-tête avec garanties (« Hors
  ligne » remplacé par « En ligne : … » pendant une opération réseau lancée
  par l'utilisateur), sélecteur de projet, « Actualiser », « Lancer un
  audit » ; barre de statut (dernier audit, fichiers, bases locales,
  export HTML).
- Tableau de bord « Vue d'ensemble » : jauges des notes sécurité et
  qualité, couverture (phases complètes, partielles, non exécutées),
  constats par gravité, phases de l'audit, constats prioritaires ouvrant la
  fiche du problème. Données issues du seul rapport du moteur, conservées
  entre deux lancements.
- Entrées Vulnérabilités, Secrets, Cartographie, Contrôle d'accès, LLM & MCP
  et OWASP / ASVS : vues dédiées de l'audit (constats par phase cliquables,
  points d'entrée, checklist ASVS distinguant écart, sans écart détecté,
  non effectué et à vérifier).
- Rapport HTML aux couleurs Cyber Watch (phare en ligne, thème clair selon
  le système, impression sur fond blanc), toujours autonome et hors ligne.

### Ajouté
- Contrôle « Dépendances obsolètes » : dépendances directes à version
  exacte comparées à la dernière version stable publiée (non retirée),
  constat `outdated-dependency` (info, OWASP A03:2025). Les bases portent
  désormais ces versions pour crates.io (dump officiel, `versions.csv`,
  option `vigie bases build --latest`) ; npm et PyPI restent signalés
  « non vérifiés » faute de source téléchargeable hors ligne.
- Tests dynamiques dans l'app de bureau (entrée « Tests dynamiques ») :
  Nuclei et/ou ZAP installés par l'utilisateur, mêmes garde-fous que
  `vigie scan --dast-target` (cible locale ou listée dans
  `dast_allowed_targets`, confirmation par saisie du nom d'hôte) ; les
  résultats entrent dans l'audit (phase 5 « exécutée » même sans constat).
- « Actualiser » : met une copie clonée par Vigie au niveau du dépôt distant
  (accès réseau sur clic, refusé hors du dossier des clones de Vigie) puis
  relance l'audit. Avant, un projet ajouté par URL restait figé à son
  clonage initial.
- Dépôts clonés avec tout leur historique (et historique complété par
  « Actualiser » pour les clones existants, `git fetch --unshallow`) : la
  recherche de secrets dans l'historique Git n'est plus « partielle ».
- Bases locales revérifiées (signature minisign, SHA-256) au démarrage et
  après chaque changement ; « vérifiées » n'est affiché qu'après succès.

### Corrigé
- Les avis de dépendances de l'app (section « Dépendances vulnérables »,
  onglet Dépendances, alertes) respectent `.vigieignore` : les jeux de test
  volontairement vulnérables n'y apparaissent plus. Un même avis publié par
  plusieurs sources n'est plus listé deux fois.

## [0.1.0-beta.2] — 2026-12-12

Corrections issues de l'auto-audit de Vigie par son app de bureau.

### Ajouté
- `vigie scan --format pdf -o rapport.pdf` : rapport PDF A4 (notes,
  contrôles non effectués, cartographie, ASVS, constats regroupés par
  règle, exclusions), produit par le nouveau crate `vigie-pdf`.
- Export PDF/Markdown de l'app de bureau : section « Audit de sécurité »
  (notes séparées, contrôles non effectués, cartographie, ASVS, exclusions
  appliquées).

### Modifié
- PDF écrit avec `krilla` 0.8 (écriture seule) au lieu de `printpdf` 0.7 :
  `lopdf` (RUSTSEC-2026-0187) disparaît des dépendances ; lignes coupées à
  la largeur réelle des glyphes, pages numérotées « n / total ».
- L'app de bureau applique `.vigieignore` à la note, à la liste des
  problèmes et aux exports (comme la CLI).
- Un contrôle partiel uniquement à cause de fichiers exclus par
  `.vigieignore` (lockfile volontairement illisible d'un jeu de test…) est
  complet sur le périmètre retenu ; la raison reste dans son détail.
- Les occurrences sans ligne (dépendances) citent le paquet et l'avis dans
  les exports, plus seulement `Cargo.lock`.
- Libellé de la cible : nom du dossier analysé plutôt que « . ».
- Textes français des règles de l'app de bureau déplacés dans
  `rule_texts.toml` (au lieu d'un `match` de 800 lignes).

### Corrigé (faux positifs)
- `insecure-temp-path` et `insecure_transport` ne sont plus relevés dans
  les blocs de test Rust inline (`#[cfg(test)]`), Python et JS.
- `insecure_transport` ignore les identifiants de schéma
  `cyclonedx.org/schema/…` et `json-schema.org/…`.
- `no-unwrap-in-prod` ignore `Regex::new("littéral").unwrap()` (motif
  vérifié à la compilation par Clippy, `invalid_regex`).
- Image Docker : `HEALTHCHECK NONE` explicite (outil, pas un service).

## [0.1.0-beta.1] — 2026-12-11

Première version bêta de Vigie.

### Ajouté
- **Installeur Windows** de l'app de bureau (`Vigie-Setup-<version>.exe`,
  Inno Setup 6.7.1) généré par la CI de publication : installation pour
  l'utilisateur courant sans droits administrateur, commande `vigie`
  incluse (ajout facultatif au PATH, retiré à la désinstallation), testé à
  chaque publication (installation silencieuse, analyse, désinstallation).
- Publication des pré-versions (`vX.Y.Z-beta.N`, marquées « pre-release »,
  image Docker sans étiquette `latest`) et répétition générale manuelle du
  workflow de publication (sans rien publier) ; publication manuelle
  depuis main (option « publier ») qui crée elle-même l'étiquette.
- **Phase 0 — cartographie** : langages, frameworks, services et SDK
  sensibles (BaaS, LLM, MCP, paiement), infrastructure, et matrice des
  points d'entrée HTTP (Express/Fastify/Hono, Next.js, Flask/FastAPI,
  Django, Spring, Laravel) avec la protection visible sur chacun ; dans le
  JSON, le HTML et le Markdown.
- **SBOM CycloneDX 1.7** du projet audité (`vigie scan --sbom FICHIER`) :
  composants avec purl, vulnérabilités connues de la base OSV locale (aucune
  section inventée sans base).
- **Phase 5 — DAST** (`--dast-target`, `--dast-tools nuclei,zap`,
  `--dast-confirm`, `--dast-idor`) : cible limitée à la machine locale ou
  aux origines autorisées par l'utilisateur, confirmation obligatoire,
  Nuclei (HTTP seul, sans OAST externe, débit limité) et ZAP (`-silent`) ;
  test IDOR / BOLA intégré en lecture seule (propriétaire, autres
  utilisateurs, accès anonyme).
- **Plugins externes optionnels** (`vigie scan --plugins …`, `vigie plugins`,
  `<config>/plugins.toml` de l'utilisateur) : gitleaks, TruffleHog, Trivy,
  Checkov, Opengrep, lancés hors ligne dans un dossier temporaire, résultats
  SARIF importés ; binaires et règles du projet audité refusés ; plugin
  absent ou en échec signalé comme contrôle non effectué.
- **Checklist OWASP ASVS 5.0.0** (`vigie scan --asvs L1|L2|L3`, entrée
  `asvs` de l'action) : 345 exigences embarquées (CSV officiel), statut par
  exigence — écart détecté, aucun écart détecté (vérification partielle),
  contrôle non effectué, à vérifier manuellement — avec les constats en
  preuve ; JSON, HTML, Markdown et résumé SARIF.
- **Phase 6 — LLM et MCP** : règles `llm-client-in-browser`,
  `llm-api-key-public-env`, `llm-system-prompt-user-input`,
  `llm-output-to-exec`, `mcp-tool-shell-exec` (JS/TS/Python) ; analyse des
  configurations MCP versionnées (`.mcp.json`, `.cursor/mcp.json`,
  `.vscode/mcp.json` en JSONC, `claude_desktop_config.json`) : serveurs non
  épinglés, accès disque complet, HTTP en clair, Docker privilégié, jetons en
  clair.
- Références **OWASP** par constat (Top 10:2025, LLM Top 10 2026, Agentic
  Top 10 2026) dans le JSON, les étiquettes SARIF et les rapports HTML/MD.
- **Rapports** : `vigie scan --format terminal|json|sarif|html|md [-o FICHIER]`.
  SARIF 2.1.0 compatible GitHub code scanning (gravité `security-severity`,
  empreintes, contrôles non effectués en notifications), HTML autonome (sans
  ressource externe ni script, CSP stricte), Markdown, JSON historique enrichi
  d'un objet `vigie`.
- **Notes séparées** sécurité / qualité, détail par phase 0–6, plafonds de la
  note sécurité (secret de production, table sans RLS, Firebase ouvert,
  `service_role` exposée → ≤ 39 ; dépendance critique → ≤ 59), note marquée
  partielle si un contrôle manque.
- **`.vigieignore`** (TOML) : exclusions justifiées et datées, refusées si
  incomplètes ou expirées, toujours listées dans le rapport.
- **CI** : `--fail-on`, `--min-security-score`, `--strict`, `--phases`,
  `--baseline` / `--write-baseline` (seuls les nouveaux constats échouent).
- **Action GitHub** `BleeD59/Vigie` (`action.yml`) et **publication**
  (`release.yml`) : binaires Linux/macOS/Windows, `SHA256SUMS` signé minisign
  et cosign, attestations de provenance, SBOM CycloneDX, image
  `ghcr.io/bleed59/vigie` (distroless, non root) signée.
- `vigie bases sign-file` : signature minisign d'un fichier de publication.
- **Supabase** : analyse des migrations (`supabase/**/*.sql`) — table
  `public` sans RLS (état final, `DISABLE` détecté), politiques `USING
  (true)` / `WITH CHECK (true)`, politiques sans `auth.uid()`, fonctions
  `SECURITY DEFINER` sans `search_path`, vues sans `security_invoker`.
  Test actif optionnel en lecture seule (`--supabase-url`,
  `--supabase-anon-key`).
- **Firebase** : `firestore.rules` / `storage.rules` (règles ouvertes, mode
  test, tout utilisateur connecté en écriture) et `database.rules.json`.
- Règles pour le code généré par IA (`rules/ai/`) :
  `supabase-service-role-public-env`, `fail-open-auth` (A10:2025),
  `client-side-authorization`, `jwt-decode-without-verify`.
- HTML brut dans les gabarits : `dangerouslySetInnerHTML`, `v-html`,
  `{@html}`, `[innerHTML]`.
- `vigie test [filtre]` et test automatique : chaque règle
  embarquée doit passer ses cas `fail`/`pass` (ils n'étaient pas exécutés).
- **Slopsquatting** : paquet direct absent de l'index local des registres
  (npm, PyPI, crates.io) → « paquet inexistant : possible hallucination »
  (avertissement seulement pour une portée privée ou un registre privé
  déclaré). Go : contrôle signalé comme non couvert.
- **Typosquatting** : nom proche d'un paquet populaire (Damerau-Levenshtein,
  séparateurs `-`/`_`/`.`, préfixes et suffixes trompeurs).
- Scripts `preinstall`/`install`/`postinstall` (projet et dépendances
  `hasInstallScript`), dépendances git/URL/fichier, lockfile absent, lockfile
  non commité.
- `vigie bases build --package-names ECO=fichier --popular ECO=fichier` et
  script `scripts/fetch-package-indexes.py` pour la publication.
- **Secrets** : détecteurs par fournisseur (AWS, GitHub, GitLab, Slack,
  Stripe, Google/Firebase, comptes de service GCP, Azure, OpenAI, Anthropic,
  Supabase `service_role` et `sb_secret_`, npm, PyPI, SendGrid, Twilio,
  Telegram, Mailgun, Shopify, clés privées, identifiants dans les URL),
  détection par entropie sur les affectations évocatrices avec liste
  d'exclusions (gabarits, UUID, empreintes d'intégrité, clés `anon`).
- Parcours de **tout l'historique git** (toutes les références, gitoxide) :
  un secret retiré du code reste signalé avec le commit et le fichier.
- Cibles : fichiers cachés (`.env*`, `.cursor/`, `.claude/`, configs MCP),
  sorties de build (`dist/`, `build/`, `.next/`), sourcemaps, Dockerfile.
- Message systématique « RÉVOQUER ET REMPLACER : la suppression du code ne
  suffit pas », secrets toujours masqués dans les rapports.
- Configuration `[secrets] history` / `history_budget_secs`.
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
- Connexions HTTPS (`vigie update`, `--online`, tests actifs) : magasin de
  certificats du système (fonctionne derrière un proxy d'entreprise) ;
  l'intégrité des bases reste garantie par leur signature minisign.
- CLI : les dossiers cachés (`.github/`…) étaient ignorés et le contenu des
  Dockerfile et workflows n'était pas lu : les règles DevOps ne s'appliquaient
  jamais. Le parcours respecte désormais `.gitignore`.
- `workflow-unpinned-action` signalait une action épinglée par SHA suivie
  d'un commentaire de version (`@<sha> # v4.2.2`).
- `sql-string-format` se déclenchait sur le mot « update » d'un message.
- Hors ligne, les erreurs réseau d'OSV et des registres étaient avalées
  (zéro alerte au lieu d'un avertissement) : le moteur n'a plus de client
  réseau par défaut (vérifié en CI).
- Une contrainte partielle (`tokio = "1"`) était vérifiée comme `1.0.0`
  (faux positif critique).

### Supprimé
- Vérification « dépendance obsolète » par les registres en ligne (signalée
  comme contrôle non effectué).

### Modifié
- Dépendances mises à jour (`cargo update`, rusqlite 0.44 / SQLite corrigé) ;
  l'auto-audit de la CI utilise désormais les bases signées et analyse tout
  le dépôt, avec des exclusions justifiées et datées (`.vigieignore`).
- README définitif : installation, mode air-gap, mise à jour des bases,
  lecture du rapport, intégration continue, crédits du projet d'origine et liste de ce
  que Vigie ne couvre pas.
- Code de sortie de `vigie scan` piloté par `--fail-on` (défaut : erreur).
- Dépôt public : jeton GitHub facultatif pour `vigie update`.
- Les releases de bases ne sont plus marquées « Latest ».
- Renommage complet de Herald en Vigie : crates `vigie-engine` et `vigie-cli`
  (binaire `vigie`), app de bureau `vigie-desktop` (« Vigie »).
- CLI : sous-commande `vigie scan <chemin> [--json]` (clap) ; la
  configuration est lue dans le projet analysé, et non plus dans le répertoire
  courant ; code de sortie 2 pour une cible introuvable.
- Configuration : `vigie.toml` (TOML, clés `snake_case`) ; l'ancien
  fichier JSON reste lu s'il n'y a pas de `vigie.toml`. Nouvelle
  section `[bases] freshness_days` (7 jours par défaut).
- Répertoires de données selon les conventions de chaque système (crate
  `directories`), partagés par le CLI et l'app ; `VIGIE_HOME` les remplace.
- CI : moteur et CLI sur Linux, app de bureau sur macOS seulement si elle
  change ; actions épinglées par SHA ; auto-audit de Vigie.

### Supprimé
- Service en ligne du projet d'origine : compte, quota d'analyses, catalogue de
  règles distant, envoi des signalements de faux positifs (désormais
  enregistrés dans un journal local `false-positives.jsonl`).
- `git pull` implicite avant l'analyse d'un dépôt cloné : la copie locale est
  analysée sans contacter le dépôt distant.
