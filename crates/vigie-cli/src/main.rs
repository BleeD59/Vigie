//! CLI Vigie : audit local de code avec le moteur `vigie-engine`, sans IA.
//!
//!   vigie scan [chemin]            analyse un fichier ou un dossier (défaut : ".")
//!   vigie scan [chemin] --json     sortie JSON (compatible Herald)
//!   vigie scan [chemin] --format sarif|html|md|json [-o FICHIER]
//!   vigie scan [chemin] --format pdf -o rapport.pdf
//!   vigie scan [chemin] --phases 1,2,4 --fail-on warning --baseline B.json
//!   vigie scan [chemin] --online   vulnérabilités via l'API OSV (réseau)
//!   vigie status                   état et fraîcheur des bases locales
//!   vigie update [--rollback]      met à jour les bases (signées) ou revient en arrière
//!   vigie bundle export|import F   bases pour une machine isolée (air-gap)
//!   vigie bases build|sign …       construction et signature (CI de publication)
//!
//! Code de sortie : 0 si aucun seuil n'est franchi (`--fail-on`, par défaut
//! une erreur ; `--min-security-score` ; `--strict`), 1 sinon, 2 en cas
//! d'usage invalide ou de cible illisible.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod dast_idor;
mod supabase_probe;

use clap::{Parser, Subcommand};

use vigie_engine::config::Config;
use vigie_engine::dependencies::manifest;
use vigie_engine::kb::{self, BaseState, Bases};
use vigie_engine::language::Language;
use vigie_engine::plugins::PluginsConfig;
use vigie_engine::report::{self, Baseline, IgnoreFile, JsonReport, Phase, Report, phases};
use vigie_engine::sca::{AdvisorySource, osv};
use vigie_engine::types::{AnalyzeRequest, CheckStatus, FileInput, Severity};
use vigie_engine::util::date;
use vigie_update::store::Store;
use vigie_update::{UpdateOutcome, github};

const WIDTH: usize = 80;

#[derive(Parser)]
#[command(
    name = "vigie",
    version,
    about = "Audit de sécurité de code, sans IA, hors ligne."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Format {
    Terminal,
    Json,
    Sarif,
    Html,
    Md,
    /// PDF A4 (exige `--output`).
    Pdf,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum FailOn {
    Error,
    Warning,
    Info,
    None,
}

struct DastOptions {
    target: String,
    tools: Vec<String>,
    confirm: Option<String>,
    idor: Option<PathBuf>,
}

/// Options de rapport et de CI de `vigie scan`.
struct ScanOptions {
    format: Format,
    output: Option<PathBuf>,
    phases: Option<Vec<Phase>>,
    asvs: Option<u8>,
    plugins: Vec<String>,
    sbom: Option<PathBuf>,
    dast: Option<DastOptions>,
    fail_on: FailOn,
    min_security_score: Option<u32>,
    strict: bool,
    baseline: Option<PathBuf>,
    write_baseline: Option<PathBuf>,
}

// Analysée une seule fois au démarrage : la taille de la variante `Scan`
// n'a pas d'importance.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Command {
    /// Analyse un fichier ou un dossier.
    Scan {
        /// Fichier ou dossier à analyser.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Sortie JSON (format Herald, enrichi) ; équivaut à `--format json`.
        #[arg(long)]
        json: bool,
        /// Format du rapport : terminal, json, sarif, html, md.
        #[arg(long, value_enum, default_value_t = Format::Terminal)]
        format: Format,
        /// Écrit le rapport dans ce fichier plutôt que sur la sortie standard.
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Phases retenues : `0-6`, `1,2,4`… (défaut : toutes, qualité comprise).
        #[arg(long)]
        phases: Option<String>,
        /// Ajoute la checklist OWASP ASVS 5.0 du niveau indiqué (L1, L2, L3).
        #[arg(long)]
        asvs: Option<String>,
        /// Écrit aussi le SBOM CycloneDX 1.7 du projet dans ce fichier.
        #[arg(long)]
        sbom: Option<PathBuf>,
        /// Plugins externes à exécuter (gitleaks, trufflehog, trivy, checkov,
        /// opengrep), en plus de ceux activés dans plugins.toml.
        #[arg(long, value_delimiter = ',')]
        plugins: Vec<String>,
        /// Gravité minimale qui fait échouer (code 1) : error, warning, info, none.
        #[arg(long, value_enum, default_value_t = FailOn::Error)]
        fail_on: FailOn,
        /// Échoue aussi si la note de sécurité est inférieure à ce seuil.
        #[arg(long, value_parser = clap::value_parser!(u32).range(0..=100))]
        min_security_score: Option<u32>,
        /// Échoue si un contrôle n'a pas pu être effectué (base absente…).
        #[arg(long)]
        strict: bool,
        /// Baseline : seuls les constats absents de ce fichier font échouer.
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Écrit la baseline des constats actuels dans ce fichier.
        #[arg(long)]
        write_baseline: Option<PathBuf>,
        /// Interroge l'API OSV en ligne pour les vulnérabilités des dépendances
        /// (seuls noms, écosystèmes et versions sont envoyés). Sans cette
        /// option, aucun accès réseau.
        #[arg(long)]
        online: bool,
        /// Phase 5 (DAST) : URL de l'application à tester. Seules la machine
        /// locale et les origines de `dast_allowed_targets` (plugins.toml)
        /// sont acceptées, après confirmation.
        #[arg(long)]
        dast_target: Option<String>,
        /// Outils DAST (nuclei, zap). Défaut : nuclei.
        #[arg(long, value_delimiter = ',', default_value = "nuclei")]
        dast_tools: Vec<String>,
        /// Confirmation non interactive : nom d'hôte de la cible (CI).
        #[arg(long)]
        dast_confirm: Option<String>,
        /// Plan de test IDOR (TOML : utilisateurs et ressources), en GET.
        #[arg(long, requires = "dast_target")]
        dast_idor: Option<PathBuf>,
        /// URL d'une instance Supabase à tester en lecture seule (HTTPS).
        #[arg(long, requires = "supabase_anon_key")]
        supabase_url: Option<String>,
        /// Clé anon (publique) de cette instance.
        #[arg(long, requires = "supabase_url")]
        supabase_anon_key: Option<String>,
    },
    /// Plugins externes : état, version, licence et configuration.
    Plugins,
    /// Exécute les cas de test (`tests { … }`) de toutes les règles `.herald`.
    Test {
        /// Ne garder que les règles dont l'identifiant contient ce texte.
        filter: Option<String>,
    },
    /// Affiche l'état et la fraîcheur des bases locales.
    Status,
    /// Met à jour les bases de connaissances (réseau, sur demande uniquement).
    /// Toute mise à jour non signée par la clé de Vigie est refusée.
    Update {
        /// Revient à la version précédente des bases.
        #[arg(long, conflicts_with = "from")]
        rollback: bool,
        /// Installe depuis un dossier local (miroir interne) au lieu de GitHub.
        #[arg(long, value_name = "DOSSIER")]
        from: Option<PathBuf>,
    },
    /// Transfert des bases vers une machine isolée.
    Bundle {
        #[command(subcommand)]
        command: BundleCommand,
    },
    /// Gestion des bases locales (construction, pour la CI de publication).
    Bases {
        #[command(subcommand)]
        command: BasesCommand,
    },
}

#[derive(Subcommand)]
enum BundleCommand {
    /// Exporte la version active des bases dans une archive signée.
    Export {
        /// Fichier à créer (`bases.vigiebundle`).
        file: PathBuf,
    },
    /// Vérifie puis installe une archive produite par `vigie bundle export`.
    Import {
        /// Archive à importer.
        file: PathBuf,
    },
}

#[derive(Subcommand)]
enum BasesCommand {
    /// Construit une base OSV et son manifeste à partir d'exports officiels
    /// `<ECOSYSTEM>/all.zip` déjà téléchargés (aucun accès réseau).
    Build {
        /// Export d'un écosystème : `npm=chemin/all.zip` (option répétable).
        #[arg(long = "osv-zip", value_name = "ECOSYSTEME=ZIP")]
        osv_zip: Vec<String>,
        /// Noms publiés d'un registre, un par ligne : `npm=noms.txt` (répétable).
        #[arg(long = "package-names", value_name = "ECOSYSTEME=FICHIER")]
        package_names: Vec<String>,
        /// Paquets populaires, du plus au moins populaire : `npm=top.txt`.
        #[arg(long = "popular", value_name = "ECOSYSTEME=FICHIER")]
        popular: Vec<String>,
        /// Dernière version stable de chaque paquet, lignes `nom<TAB>version` :
        /// `crates.io=latest.tsv` (répétable ; contrôle des dépendances obsolètes).
        #[arg(long = "latest", value_name = "ECOSYSTEME=FICHIER")]
        latest: Vec<String>,
        /// Dossier de sortie (créé) : bases SQLite + `manifest.json`.
        #[arg(long)]
        out: PathBuf,
        /// Date des données (secondes Unix) ; défaut : maintenant.
        #[arg(long)]
        date: Option<u64>,
    },
    /// Calcule les SHA-256, compresse et signe une version de bases.
    /// Clé secrète : variable VIGIE_MINISIGN_KEY (contenu du fichier `.key`),
    /// mot de passe : VIGIE_MINISIGN_PASSWORD.
    Sign {
        /// Dossier produit par `vigie bases build`.
        #[arg(long)]
        dir: PathBuf,
    },
    /// Signe un fichier quelconque (SHA256SUMS d'une version) avec la clé de
    /// publication : écrit `<fichier>.minisig`.
    SignFile {
        file: PathBuf,
        /// Commentaire de confiance signé (ex. `vigie 1.2.0`).
        #[arg(long, default_value = "vigie")]
        comment: String,
    },
}

/// Avertissements du moteur (fichier illisible, sortie de plugin…) sur la
/// sortie d'erreur, préfixés comme les autres messages de la CLI.
struct StderrLogger;

static STDERR_LOGGER: StderrLogger = StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Warn
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            use std::io::Write;
            let level = match record.level() {
                log::Level::Error => "erreur",
                _ => "avertissement",
            };
            let _ = writeln!(std::io::stderr(), "vigie: {level} : {}", record.args());
        }
    }

    fn flush(&self) {}
}

#[tokio::main]
async fn main() -> ExitCode {
    if log::set_logger(&STDERR_LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Warn);
    }
    let cli = Cli::parse();
    match cli.command {
        Command::Scan {
            path,
            json,
            format,
            output,
            phases,
            asvs,
            sbom,
            plugins,
            fail_on,
            min_security_score,
            strict,
            baseline,
            write_baseline,
            dast_target,
            dast_tools,
            dast_confirm,
            dast_idor,
            online,
            supabase_url,
            supabase_anon_key,
        } => {
            let phases = match phases.as_deref().map(phases::parse_selection) {
                None => None,
                Some(Ok(p)) => Some(p),
                Some(Err(e)) => return fail(e),
            };
            let asvs = match asvs.as_deref().map(vigie_engine::asvs::parse_level) {
                None => None,
                Some(Ok(l)) => Some(l),
                Some(Err(e)) => return fail(e),
            };
            let options = ScanOptions {
                format: if json { Format::Json } else { format },
                output,
                phases,
                asvs,
                plugins,
                sbom,
                dast: dast_target.map(|target| DastOptions {
                    target,
                    tools: dast_tools,
                    confirm: dast_confirm,
                    idor: dast_idor,
                }),
                fail_on,
                min_security_score,
                strict,
                baseline,
                write_baseline,
            };
            let probe = supabase_url.zip(supabase_anon_key);
            scan(&path, options, online, probe).await
        }
        Command::Test { filter } => rule_tests(filter.as_deref()),
        Command::Plugins => plugins_status(),
        Command::Status => status(),
        Command::Update { rollback, from } => update(rollback, from.as_deref()),
        Command::Bundle { command } => bundle(command),
        Command::Bases {
            command:
                BasesCommand::Build {
                    osv_zip,
                    package_names,
                    popular,
                    latest,
                    out,
                    date,
                },
        } => bases_build(
            &BuildLists {
                zips: osv_zip,
                names: package_names,
                popular,
                latest,
            },
            &out,
            date,
        ),
        Command::Bases {
            command: BasesCommand::SignFile { file, comment },
        } => sign_file(&file, &comment),
        Command::Bases {
            command: BasesCommand::Sign { dir },
        } => bases_sign(&dir),
    }
}

fn status() -> ExitCode {
    let config = Config::load(Path::new("."));
    let bases = Bases::installed();
    let now = date::unix_now();
    println!("Bases locales : {}", bases.dir().display());
    let state = bases.state(kb::OSV_BASE, kb::OSV_FILE, config.bases.freshness_days, now);
    let mark = match &state {
        BaseState::Missing { .. } => "x",
        BaseState::Present { stale: true, .. } => "!",
        BaseState::Present { .. } => "ok",
    };
    println!(
        "  {mark} OSV : {}",
        state.describe(config.bases.freshness_days)
    );
    if let BaseState::Present { ecosystems, .. } = &state {
        println!("       écosystèmes : {}", ecosystems.join(", "));
    }
    {
        use vigie_engine::supply_chain::{PACKAGES_BASE, PACKAGES_FILE};
        let state = bases.state(
            PACKAGES_BASE,
            PACKAGES_FILE,
            config.bases.freshness_days,
            now,
        );
        let mark = match &state {
            BaseState::Missing { .. } => "x",
            BaseState::Present { stale: true, .. } => "!",
            BaseState::Present { .. } => "ok",
        };
        println!(
            "  {mark} Index des paquets (slopsquatting) : {}",
            state.describe(config.bases.freshness_days)
        );
    }
    if let Ok(store) = Store::user() {
        let versions = store.versions();
        if !versions.is_empty() {
            println!("Versions installées (retour arrière : `vigie update --rollback`) :");
            for v in versions {
                let mark = if v.active { "*" } else { " " };
                println!(
                    "  {mark} {} (créée le {})",
                    v.id,
                    date::date_label(v.created)
                );
            }
        }
    }
    ExitCode::SUCCESS
}

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("vigie: {message}");
    ExitCode::from(2)
}

fn update(rollback: bool, from: Option<&Path>) -> ExitCode {
    let store = match Store::user() {
        Ok(store) => store,
        Err(e) => return fail(e),
    };
    if rollback {
        return match store.rollback() {
            Ok(id) => {
                println!("Bases revenues à la version {id}.");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        };
    }
    if let Some(dir) = from {
        return match vigie_update::install_from_dir(&store, dir) {
            Ok(m) => {
                println!(
                    "Bases {} installées et vérifiées (signature, SHA-256).",
                    m.version
                );
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("mise à jour refusée : {e}")),
        };
    }
    let token_file = vigie_engine::paths::data_dir().map(|d| d.join("github-token"));
    let client = github::Client::new(github::token(token_file.as_deref()));
    println!(
        "Recherche de la dernière version des bases sur {}/{}…",
        github::OWNER,
        github::REPO
    );
    match vigie_update::update_bases(&store, &client) {
        Ok(UpdateOutcome::UpToDate(id)) => {
            println!("Bases déjà à jour (version {id}).");
            ExitCode::SUCCESS
        }
        Ok(UpdateOutcome::Installed(m)) => {
            println!(
                "Bases {} installées et vérifiées (signature, SHA-256).",
                m.version
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("mise à jour impossible, bases inchangées : {e}")),
    }
}

fn bundle(command: BundleCommand) -> ExitCode {
    let store = match Store::user() {
        Ok(store) => store,
        Err(e) => return fail(e),
    };
    match command {
        BundleCommand::Export { file } => match vigie_update::bundle::export(&store, &file) {
            Ok(id) => {
                println!("Bases {id} exportées dans {}.", file.display());
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        BundleCommand::Import { file } => match vigie_update::bundle::import(&store, &file) {
            Ok(id) => {
                println!("Bases {id} importées et vérifiées (signature, SHA-256).");
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("import refusé : {e}")),
        },
    }
}

fn bases_sign(dir: &Path) -> ExitCode {
    let Ok(key) = std::env::var("VIGIE_MINISIGN_KEY") else {
        return fail("VIGIE_MINISIGN_KEY absent (contenu du fichier de clé secrète minisign)");
    };
    let password = std::env::var("VIGIE_MINISIGN_PASSWORD").ok();
    if let Err(e) = vigie_update::release::prepare(dir, true) {
        return fail(e);
    }
    match vigie_update::release::sign(dir, &key, password) {
        Ok(()) => {
            println!("Manifeste signé : {}", dir.join(kb::MANIFEST_SIG).display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn sign_file(file: &Path, comment: &str) -> ExitCode {
    let Ok(key) = std::env::var("VIGIE_MINISIGN_KEY") else {
        return fail("VIGIE_MINISIGN_KEY absent (contenu du fichier de clé secrète minisign)");
    };
    let password = std::env::var("VIGIE_MINISIGN_PASSWORD").ok();
    match vigie_update::release::sign_file(file, &key, password, comment) {
        Ok(sig) => {
            println!("Signature : {}", sig.display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `ECOSYSTEME=chemin` → (écosystème, chemin).
fn split_spec(spec: &str, option: &str) -> Result<(String, PathBuf), String> {
    spec.split_once('=')
        .map(|(eco, path)| (eco.to_owned(), PathBuf::from(path)))
        .ok_or_else(|| format!("{option} attend ECOSYSTEME=chemin, reçu « {spec} »"))
}

/// Listes d'entrée de `vigie bases build` (chacune `ECOSYSTEME=FICHIER`).
struct BuildLists {
    zips: Vec<String>,
    names: Vec<String>,
    popular: Vec<String>,
    latest: Vec<String>,
}

fn bases_build(lists: &BuildLists, out: &Path, date_arg: Option<u64>) -> ExitCode {
    match build_bases(lists, out, date_arg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

fn build_bases(lists: &BuildLists, out: &Path, date_arg: Option<u64>) -> Result<(), String> {
    let (zips, names, popular) = (&lists.zips, &lists.names, &lists.popular);
    if !lists.latest.is_empty() && names.is_empty() {
        return Err("--latest demande aussi --package-names (même index)".into());
    }
    if zips.is_empty() && names.is_empty() {
        return Err("rien à construire : --osv-zip ou --package-names requis".into());
    }
    let built_at = date_arg.unwrap_or_else(date::unix_now);
    std::fs::create_dir_all(out)
        .map_err(|e| format!("impossible de créer {} : {e}", out.display()))?;
    let mut bases = Vec::new();

    if !zips.is_empty() {
        let mut builder = osv::Builder::create(&out.join(kb::OSV_FILE))?;
        for spec in zips {
            let (ecosystem, zip) = split_spec(spec, "--osv-zip")?;
            let n = builder
                .add_zip(&ecosystem, &zip)
                .map_err(|e| format!("{} : {e}", zip.display()))?;
            eprintln!("  OSV {ecosystem} : {n} fiches");
        }
        let info = builder.finish(built_at)?;
        eprintln!(
            "Base OSV : {} fiches ({})",
            info.vulns,
            info.ecosystems.join(", ")
        );
        bases.push(kb::BaseEntry {
            name: kb::OSV_BASE.into(),
            date: built_at,
            source: "https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip".into(),
            ecosystems: info.ecosystems,
            files: vec![kb::FileEntry {
                path: kb::OSV_FILE.into(),
                ..Default::default()
            }],
        });
    }

    if !names.is_empty() {
        use vigie_engine::supply_chain::{PACKAGES_BASE, PACKAGES_FILE, index::IndexBuilder};
        let mut builder = IndexBuilder::create(&out.join(PACKAGES_FILE))?;
        for spec in names {
            let (ecosystem, list) = split_spec(spec, "--package-names")?;
            let n = builder.add_names(&ecosystem, &list)?;
            eprintln!("  noms {ecosystem} : {n}");
        }
        for spec in popular {
            let (ecosystem, list) = split_spec(spec, "--popular")?;
            let n = builder.add_popular(&ecosystem, &list, 5_000)?;
            eprintln!("  populaires {ecosystem} : {n}");
        }
        for spec in &lists.latest {
            let (ecosystem, list) = split_spec(spec, "--latest")?;
            let n = builder.add_latest(&ecosystem, &list)?;
            eprintln!("  dernières versions {ecosystem} : {n}");
        }
        let ecosystems = builder.finish(built_at)?;
        bases.push(kb::BaseEntry {
            name: PACKAGES_BASE.into(),
            date: built_at,
            source: "registres npm, PyPI, crates.io ; dernières versions : dump crates.io (voir \
                docs/VERIFICATIONS.md)"
                .into(),
            ecosystems,
            files: vec![kb::FileEntry {
                path: PACKAGES_FILE.into(),
                ..Default::default()
            }],
        });
    }

    let manifest = kb::Manifest {
        format: 1,
        version: date::iso_date(built_at),
        created: built_at,
        bases,
    };
    let text = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    std::fs::write(out.join(kb::MANIFEST), text).map_err(|e| e.to_string())?;
    vigie_update::release::prepare(out, false)?;
    Ok(())
}

fn config_dir(target: &Path) -> PathBuf {
    if target.is_dir() {
        target.to_path_buf()
    } else {
        target
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    }
}

fn plugins_status() -> ExitCode {
    let (cfg, error) = PluginsConfig::load_user();
    let path = vigie_engine::paths::config_dir()
        .map(|d| {
            d.join(vigie_engine::plugins::CONFIG_FILE)
                .display()
                .to_string()
        })
        .unwrap_or_else(|| "(indéterminé)".into());
    println!("Configuration : {path}");
    if let Some(e) = error {
        println!("  ! {e}");
    }
    if !cfg.dast_allowed_targets.is_empty() {
        println!(
            "Cibles DAST autorisées : {}",
            cfg.dast_allowed_targets.join(", ")
        );
    }
    for tool in vigie_engine::plugins::TOOLS
        .iter()
        .chain(vigie_engine::plugins::dast::TOOLS)
    {
        let enabled = if cfg.enabled.iter().any(|e| e == tool.id) {
            "activé"
        } else {
            "inactif"
        };
        let state = match vigie_engine::plugins::resolve(tool, cfg.tool(tool.id), None) {
            Ok(bin) => format!(
                "{} ({})",
                bin.display(),
                vigie_engine::plugins::version(&bin).unwrap_or_else(|| "version inconnue".into())
            ),
            Err(e) => e,
        };
        println!(
            "  {:<11} {:<8} {} — {} [{}, options vérifiées pour {}]",
            tool.id, enabled, state, tool.purpose, tool.license, tool.verified_version
        );
    }
    ExitCode::SUCCESS
}

fn rule_tests(filter: Option<&str>) -> ExitCode {
    let outcomes: Vec<_> = vigie_engine::dsl::run_examples()
        .into_iter()
        .filter(|o| filter.is_none_or(|f| o.rule.contains(f)))
        .collect();
    let failures: Vec<_> = outcomes
        .iter()
        .filter(|o| o.expected_flag != o.got_flag)
        .collect();
    for o in &failures {
        println!(
            "  x {} [{}] attendu {} : {}",
            o.rule,
            o.target,
            if o.expected_flag { "fail" } else { "pass" },
            o.value
        );
    }
    println!("{} cas, {} en échec", outcomes.len(), failures.len());
    if failures.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

async fn scan(
    target: &Path,
    options: ScanOptions,
    online: bool,
    supabase: Option<(String, String)>,
) -> ExitCode {
    if !target.exists() {
        eprintln!("vigie: cible introuvable : {}", target.display());
        return ExitCode::from(2);
    }
    let config = Config::load(&config_dir(target));
    let files = collect_files(target, &config);
    if files.is_empty() {
        eprintln!("vigie: aucun fichier supporté à : {}", target.display());
        return ExitCode::from(2);
    }

    let root = target.is_dir().then(|| target.to_path_buf());
    let request = AnalyzeRequest {
        files,
        git: None,
        root,
    };
    let advisory_source = if online {
        AdvisorySource::Online(Bases::installed())
    } else {
        AdvisorySource::Local(Bases::installed())
    };
    let mut response = vigie_engine::analyze_with(&request, &config, &advisory_source).await;
    if let Some((url, key)) = supabase {
        let tables = request
            .root
            .as_deref()
            .map(|root| {
                vigie_engine::baas::supabase::public_tables(
                    &vigie_engine::baas::supabase_migrations(root),
                )
            })
            .unwrap_or_default();
        eprintln!(
            "vigie: test actif Supabase en lecture seule sur {url} ({} table(s))",
            tables.len()
        );
        let probe = supabase_probe::run(&url, &key, &tables);
        response.checks.push(probe.check);
        if !probe.issues.is_empty() {
            response.files.push(vigie_engine::types::FileResult {
                path: "(supabase)".into(),
                issues: probe.issues,
            });
        }
        response.total_issues = response.files.iter().map(|f| f.issues.len()).sum();
        response.score = vigie_engine::score::calculate(
            response.files.iter().flat_map(|f| f.issues.iter()),
            vigie_engine::types::analyzed_files(&request.files),
        );
    }

    let (plugin_cfg, plugin_cfg_error) = PluginsConfig::load_user();
    let wanted = vigie_engine::plugins::selected(&plugin_cfg, &options.plugins);
    if let Some(e) = plugin_cfg_error {
        response.checks.push(vigie_engine::types::CheckReport::new(
            "plugins-config",
            "Configuration des plugins",
            CheckStatus::Degraded,
            e,
        ));
    }
    if !wanted.is_empty()
        && let Some(root) = request.root.as_deref()
    {
        eprintln!("vigie: plugins externes : {}", wanted.join(", "));
        let outcome = vigie_engine::plugins::run(&wanted, root, &plugin_cfg);
        response.checks.extend(outcome.checks);
        for (rel, issue) in outcome.issues {
            let path = root.join(&rel).display().to_string();
            match response.files.iter_mut().find(|f| f.path == path) {
                Some(f) => f.issues.push(issue),
                None => response.files.push(vigie_engine::types::FileResult {
                    path,
                    issues: vec![issue],
                }),
            }
        }
    }

    if let Some(dast) = &options.dast {
        match run_dast(dast, &plugin_cfg) {
            Ok((checks, issues)) => {
                response.checks.extend(checks);
                for (url, issue) in issues {
                    match response.files.iter_mut().find(|f| f.path == url) {
                        Some(f) => f.issues.push(issue),
                        None => response.files.push(vigie_engine::types::FileResult {
                            path: url,
                            issues: vec![issue],
                        }),
                    }
                }
            }
            Err(e) => return fail(e),
        }
    }

    let today = date::unix_now();
    let ignore = request
        .root
        .as_deref()
        .map(|root| IgnoreFile::load(root, today))
        .unwrap_or_default();
    let baseline = match options.baseline.as_deref().map(Baseline::load) {
        None => None,
        Some(Ok(b)) => Some(b),
        Some(Err(e)) => return fail(e),
    };
    let contents: std::collections::HashMap<&str, &str> = request
        .files
        .iter()
        .map(|f| (f.path.as_str(), f.code.as_str()))
        .collect();
    let file_source = |path: &str| -> Option<String> {
        contents
            .get(path)
            .map(|c| (*c).to_owned())
            .or_else(|| fs::read_to_string(path).ok())
    };
    let mut report = Report::build(
        &response,
        report::Options {
            root: request.root.as_deref(),
            target: target_label(target),
            generated_at: date::rfc3339(today),
            files_analyzed: vigie_engine::types::analyzed_files(&request.files),
            phases: options.phases.clone(),
            ignore: Some(&ignore),
            baseline: baseline.as_ref(),
            source: &file_source,
        },
    );

    if options
        .phases
        .as_ref()
        .is_none_or(|p| p.contains(&Phase::Cartography))
    {
        report.cartography = Some(vigie_engine::cartography::map(
            request.root.as_deref(),
            &request.files,
        ));
    }
    if let Some(path) = &options.sbom
        && let Err(e) = write_sbom(target, &request, &advisory_source, &config, path)
    {
        return fail(e);
    }

    if let Some(level) = options.asvs {
        report = report.with_asvs(level);
    }

    if let Some(path) = &options.write_baseline {
        let all = report
            .findings
            .iter()
            .chain(report.suppressed.iter().map(|s| &s.finding));
        if let Err(e) = Baseline::from_findings(all, &report.generated_at).save(path) {
            return fail(e);
        }
        eprintln!("vigie: baseline écrite : {}", path.display());
    }

    if options.format == Format::Pdf {
        let Some(path) = &options.output else {
            return fail("--format pdf exige --output FICHIER.pdf".to_owned());
        };
        let blocks = vigie_pdf::report::audit_blocks(&report, &|rule| rule.to_owned());
        let title = format!("Rapport Vigie — {}", report.target);
        let written = vigie_pdf::render(&blocks, &title)
            .and_then(|pdf| fs::write(path, pdf).map_err(|e| e.to_string()));
        if let Err(e) = written {
            return fail(format!("écriture impossible ({}) : {e}", path.display()));
        }
        eprintln!("vigie: rapport écrit : {}", path.display());
        print_summary(&report);
        return gate(&report, &options);
    }

    let rendered = match options.format {
        Format::Terminal | Format::Pdf => None,
        Format::Json => serde_json::to_string_pretty(&JsonReport::new(&report)).ok(),
        Format::Sarif => serde_json::to_string_pretty(&report::sarif::render(&report)).ok(),
        Format::Html => Some(report::html::render(&report)),
        Format::Md => Some(report::markdown::render(&report)),
    };
    match (rendered, &options.output) {
        (None, None) => print_human(&report),
        (None, Some(path)) => {
            return fail(format!(
                "--output demande un format de fichier (--format json|sarif|html|md|pdf) : {}",
                path.display()
            ));
        }
        (Some(text), None) => println!("{}", text.trim_end()),
        (Some(text), Some(path)) => {
            if let Err(e) = fs::write(path, text) {
                return fail(format!("écriture impossible ({}) : {e}", path.display()));
            }
            eprintln!("vigie: rapport écrit : {}", path.display());
            print_summary(&report);
        }
    }

    gate(&report, &options)
}

/// Libellé de la cible : le nom du dossier plutôt que « . ».
fn target_label(target: &Path) -> String {
    fs::canonicalize(target)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| target.display().to_string())
}

/// Phase 5 : autorisation de la cible, confirmation explicite, outils
/// externes puis test IDOR natif.
#[allow(clippy::type_complexity)]
fn run_dast(
    dast: &DastOptions,
    cfg: &PluginsConfig,
) -> Result<
    (
        Vec<vigie_engine::types::CheckReport>,
        Vec<(String, vigie_engine::types::Issue)>,
    ),
    String,
> {
    use std::io::{BufRead, IsTerminal, Write};
    use vigie_engine::plugins::dast;

    let target = dast::authorize(&dast.target, &cfg.dast_allowed_targets)?;
    let confirmed = match &dast.confirm {
        Some(host) => host.eq_ignore_ascii_case(&target.host),
        None if std::io::stdin().is_terminal() => {
            eprint!(
                "vigie: les tests dynamiques envoient des requêtes d'ATTAQUE à {} ({}).\n\
                 N'utilisez que sur une application de test qui vous appartient.\n\
                 Tapez le nom d'hôte « {} » pour confirmer : ",
                target.origin,
                dast.tools.join(", "),
                target.host
            );
            let _ = std::io::stderr().flush();
            let mut line = String::new();
            let _ = std::io::stdin().lock().read_line(&mut line);
            line.trim().eq_ignore_ascii_case(&target.host)
        }
        None => false,
    };
    if !confirmed {
        return Err(format!(
            "test dynamique non confirmé : relancez avec --dast-confirm {} (ou répondez à la question)",
            target.host
        ));
    }
    eprintln!(
        "vigie: tests dynamiques sur {} : {}",
        target.origin,
        dast.tools.join(", ")
    );
    let outcome = dast::run(&dast.tools, &target, cfg);
    let mut checks = outcome.checks;
    let mut issues = outcome.issues;
    if let Some(path) = &dast.idor {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("plan IDOR illisible ({}) : {e}", path.display()))?;
        let idor = dast_idor::run(&text, &target);
        checks.push(idor.check);
        issues.extend(idor.issues);
    }
    Ok((checks, issues))
}

/// SBOM CycloneDX du projet (inventaire + vulnérabilités de la base OSV).
fn write_sbom(
    target: &Path,
    request: &AnalyzeRequest,
    source: &AdvisorySource,
    config: &Config,
    path: &Path,
) -> Result<(), String> {
    let now = date::unix_now();
    let outcome = vigie_engine::sca::audit(
        request.root.as_deref(),
        &request.files,
        source,
        config.bases.freshness_days,
        now,
    );
    let have_advisories = outcome
        .checks
        .iter()
        .any(|c| c.id == "sca-osv" && c.status != CheckStatus::Skipped);
    let name = target
        .canonicalize()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| target.display().to_string());
    let doc = vigie_engine::sbom::cyclonedx(
        &name,
        &outcome.dependencies,
        have_advisories.then_some(outcome.advisories.as_slice()),
        &date::rfc3339(now),
    );
    let text = serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())?;
    fs::write(path, text + "\n")
        .map_err(|e| format!("écriture impossible ({}) : {e}", path.display()))?;
    eprintln!(
        "vigie: SBOM CycloneDX {} écrit : {} ({} composant(s){})",
        vigie_engine::sbom::SPEC_VERSION,
        path.display(),
        doc["components"].as_array().map_or(0, Vec::len),
        if have_advisories {
            ""
        } else {
            ", sans vulnérabilités : base OSV absente"
        }
    );
    Ok(())
}

/// Code de sortie de CI : 1 si un seuil est franchi.
fn gate(report: &Report, options: &ScanOptions) -> ExitCode {
    let threshold = match options.fail_on {
        FailOn::Error => Some(0),
        FailOn::Warning => Some(1),
        FailOn::Info => Some(2),
        FailOn::None => None,
    };
    let mut reasons = Vec::new();
    if let Some(t) = threshold {
        let n = report
            .gating()
            .filter(|f| report::rank(&f.severity) <= t)
            .count();
        if n > 0 {
            reasons.push(format!(
                "{n} constat(s){} au-dessus du seuil --fail-on",
                if report.baseline.is_some() {
                    " nouveau(x)"
                } else {
                    ""
                }
            ));
        }
    }
    if let Some(min) = options.min_security_score
        && report.security.value < min
    {
        reasons.push(format!(
            "note de sécurité {} < {min}",
            report.security.value
        ));
    }
    if options.strict {
        let n = report.incomplete_checks().count();
        if n > 0 {
            reasons.push(format!(
                "{n} contrôle(s) non effectué(s) ou partiel(s) (--strict)"
            ));
        }
    }
    if reasons.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("vigie: échec : {}", reasons.join(" ; "));
        ExitCode::from(1)
    }
}

/// Dossiers jamais analysés (dépendances installées, métadonnées git).
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
];

/// Fichiers du projet : respecte `.gitignore` (sorties de build ignorées),
/// inclut les fichiers cachés (`.github/`, `.cursor/`…). Les secrets sont
/// cherchés séparément dans tous les fichiers, build compris.
fn collect_files(p: &Path, config: &Config) -> Vec<FileInput> {
    if p.is_file() {
        return read_file(p).into_iter().collect();
    }
    let walker = ignore::WalkBuilder::new(p)
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .require_git(false)
        .filter_entry(|e| {
            !(e.file_type().is_some_and(|t| t.is_dir())
                && e.file_name()
                    .to_str()
                    .is_some_and(|n| SKIP_DIRS.contains(&n)))
        })
        .build();
    walker
        .flatten()
        .filter(|e| e.file_type().is_some_and(|t| t.is_file()))
        .filter(|e| !is_ignored(e.path(), &config.ignore))
        .map(|e| {
            let path = e.path();
            let display = path.display().to_string();
            let wanted = is_supported(path)
                || is_manifest(path)
                || vigie_engine::builtins::devops::is_dockerfile(&display)
                || vigie_engine::builtins::devops::is_ci_workflow(&display);
            let code = if wanted {
                vigie_engine::util::or_warn(
                    fs::read_to_string(path),
                    &format!("{display} illisible, ignoré"),
                )
            } else {
                String::new()
            };
            FileInput {
                path: display,
                code,
            }
        })
        .collect()
}

fn is_supported(p: &Path) -> bool {
    Language::from_path(&p.display().to_string()).is_some()
}

fn is_manifest(p: &Path) -> bool {
    p.to_str().is_some_and(manifest::is_manifest)
}

fn is_ignored(path: &Path, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| {
        let pat = pat.trim_matches('/');
        !pat.is_empty() && path.components().any(|c| c.as_os_str() == pat)
    })
}

fn read_file(p: &Path) -> Option<FileInput> {
    let code = fs::read_to_string(p).ok()?;
    Some(FileInput {
        path: p.display().to_string(),
        code,
    })
}

fn print_summary(report: &Report) {
    let card = |name: &str, c: &report::ScoreCard| {
        format!(
            "{name} {}/100 ({}){}",
            c.value,
            c.grade.label(),
            if c.partial { ", partielle" } else { "" }
        )
    };
    let s = &report.security;
    let marker = if s.errors > 0 {
        "x"
    } else if report.findings.is_empty() {
        "ok"
    } else {
        "!"
    };
    println!(
        "  {marker} {} constat(s)  ({} erreurs, {} avertissements, {} infos)  {}  ·  {}",
        report.findings.len(),
        s.errors + report.quality.errors,
        s.warnings + report.quality.warnings,
        s.infos + report.quality.infos,
        card("Sécurité", s),
        card("Qualité", &report.quality)
    );
    for cap in &s.caps {
        println!("    plafond : {cap}");
    }
    if let Some(b) = &report.baseline {
        println!(
            "    baseline : {} nouveau(x), {} déjà connu(s), {} corrigé(s)",
            b.new, b.known, b.fixed
        );
    }
    if let Some(a) = &report.asvs {
        println!(
            "    ASVS {} L{} : {} écart(s), {} sans écart détecté, {} non contrôlée(s), {} manuelle(s)",
            a.version, a.level, a.failed, a.no_issue_found, a.not_checked, a.manual
        );
    }
    if !report.suppressed.is_empty() {
        println!(
            "    {} constat(s) exclu(s) par .vigieignore (justifiés, datés)",
            report.suppressed.len()
        );
    }
}

fn print_human(report: &Report) {
    println!();
    for phase in report.by_phase.iter().map(|p| p.phase) {
        let items: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.phase == phase)
            .collect();
        if items.is_empty() {
            continue;
        }
        let prefix = format!("== {} ({}) ", phase.label().to_uppercase(), items.len());
        let dashes = "=".repeat(WIDTH.saturating_sub(prefix.chars().count()));
        println!("{prefix}{dashes}\n");
        for f in items {
            let icon = match f.severity {
                Severity::Error => "x",
                Severity::Warning => "!",
                Severity::Info => "i",
            };
            let new = if f.novelty == Some(report::Novelty::New) {
                " [nouveau]"
            } else {
                ""
            };
            let location = format!("{}:{}:{}", f.path, f.line, f.column);
            println!(
                "  {icon} {location:<40}  {:<40}  {}{new}",
                f.message, f.rule
            );
        }
        println!();
    }

    let incomplete: Vec<_> = report.incomplete_checks().collect();
    if !incomplete.is_empty() {
        let prefix = "== CONTRÔLES NON EFFECTUÉS OU PARTIELS ";
        println!(
            "{prefix}{}\n",
            "=".repeat(WIDTH.saturating_sub(prefix.chars().count()))
        );
        for check in incomplete {
            let mark = match check.status {
                CheckStatus::Skipped => "x non effectué",
                _ => "! partiel",
            };
            println!("  {mark} — {} : {}", check.label, check.detail);
        }
        println!();
    }
    print_summary(report);
    println!();
}
