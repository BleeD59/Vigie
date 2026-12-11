//! CLI Vigie : audit local de code avec le moteur `vigie-engine`, sans IA.
//!
//!   vigie scan [chemin]            analyse un fichier ou un dossier (défaut : ".")
//!   vigie scan [chemin] --json     sortie JSON (compatible Herald)
//!   vigie scan [chemin] --online   vulnérabilités via l'API OSV (réseau)
//!   vigie status                   état et fraîcheur des bases locales
//!   vigie update [--rollback]      met à jour les bases (signées) ou revient en arrière
//!   vigie bundle export|import F   bases pour une machine isolée (air-gap)
//!   vigie bases build|sign …       construction et signature (CI de publication)
//!
//! Code de sortie : 0 sans erreur, 1 si au moins une erreur est trouvée,
//! 2 en cas d'usage invalide ou de cible illisible.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use vigie_engine::config::Config;
use vigie_engine::dependencies::manifest;
use vigie_engine::kb::{self, BaseState, Bases};
use vigie_engine::language::Language;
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

#[derive(Subcommand)]
enum Command {
    /// Analyse un fichier ou un dossier.
    Scan {
        /// Fichier ou dossier à analyser.
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Sortie JSON (format Herald, enrichi).
        #[arg(long)]
        json: bool,
        /// Interroge l'API OSV en ligne pour les vulnérabilités des dépendances
        /// (seuls noms, écosystèmes et versions sont envoyés). Sans cette
        /// option, aucun accès réseau.
        #[arg(long)]
        online: bool,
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
        #[arg(long = "osv-zip", value_name = "ECOSYSTEME=ZIP", required = true)]
        osv_zip: Vec<String>,
        /// Dossier de sortie (créé) : `osv.sqlite` + `manifest.json`.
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
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { path, json, online } => scan(&path, json, online).await,
        Command::Status => status(),
        Command::Update { rollback, from } => update(rollback, from.as_deref()),
        Command::Bundle { command } => bundle(command),
        Command::Bases {
            command: BasesCommand::Build { osv_zip, out, date },
        } => bases_build(&osv_zip, &out, date),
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

fn bases_build(zips: &[String], out: &Path, date_arg: Option<u64>) -> ExitCode {
    let built_at = date_arg.unwrap_or_else(date::unix_now);
    if let Err(e) = std::fs::create_dir_all(out) {
        eprintln!("vigie: impossible de créer {} : {e}", out.display());
        return ExitCode::from(2);
    }
    let db_path = out.join(kb::OSV_FILE);
    let mut builder = match osv::Builder::create(&db_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("vigie: {e}");
            return ExitCode::from(2);
        }
    };
    for spec in zips {
        let Some((ecosystem, zip)) = spec.split_once('=') else {
            eprintln!("vigie: --osv-zip attend ECOSYSTEME=chemin, reçu « {spec} »");
            return ExitCode::from(2);
        };
        match builder.add_zip(ecosystem, Path::new(zip)) {
            Ok(n) => eprintln!("  {ecosystem} : {n} fiches"),
            Err(e) => {
                eprintln!("vigie: {zip} : {e}");
                return ExitCode::from(2);
            }
        }
    }
    let info = match builder.finish(built_at) {
        Ok(info) => info,
        Err(e) => {
            eprintln!("vigie: {e}");
            return ExitCode::from(2);
        }
    };
    let manifest = kb::Manifest {
        format: 1,
        version: date::iso_date(built_at),
        created: built_at,
        bases: vec![kb::BaseEntry {
            name: kb::OSV_BASE.into(),
            date: built_at,
            source: "https://osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip".into(),
            ecosystems: info.ecosystems.clone(),
            files: vec![kb::FileEntry {
                path: kb::OSV_FILE.into(),
                sha256: String::new(),
                ..Default::default()
            }],
        }],
    };
    let text = match serde_json::to_string_pretty(&manifest) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("vigie: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = std::fs::write(out.join(kb::MANIFEST), text) {
        eprintln!("vigie: {e}");
        return ExitCode::from(2);
    }
    if let Err(e) = vigie_update::release::prepare(out, false) {
        return fail(e);
    }
    eprintln!(
        "Base OSV construite : {} fiches, écosystèmes {}",
        info.vulns,
        info.ecosystems.join(", ")
    );
    ExitCode::SUCCESS
}

/// Dossier dont la configuration s'applique : la cible si c'est un dossier,
/// sinon le dossier qui contient le fichier.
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

async fn scan(target: &Path, as_json: bool, online: bool) -> ExitCode {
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
    let source = if online {
        AdvisorySource::Online(Bases::installed())
    } else {
        AdvisorySource::Local(Bases::installed())
    };
    let response = vigie_engine::analyze_with(&request, &config, &source).await;

    if as_json {
        match serde_json::to_string_pretty(&response) {
            Ok(text) => println!("{text}"),
            Err(e) => {
                eprintln!("vigie: sérialisation JSON impossible : {e}");
                return ExitCode::from(2);
            }
        }
    } else {
        print_human(&response);
    }

    if response.score.errors > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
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
                fs::read_to_string(path).unwrap_or_default()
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

fn severity_rank(s: &Severity) -> u8 {
    match s {
        Severity::Error => 0,
        Severity::Warning => 1,
        Severity::Info => 2,
    }
}

fn print_human(response: &vigie_engine::types::AnalyzeResponse) {
    use std::collections::BTreeMap;

    let mut by_category: BTreeMap<&str, Vec<(&str, &vigie_engine::types::Issue)>> = BTreeMap::new();
    for file in &response.files {
        for issue in &file.issues {
            by_category
                .entry(issue.category.name())
                .or_default()
                .push((&file.path, issue));
        }
    }

    println!();
    for (cat_name, mut items) in by_category {
        let prefix = format!("== {} ({}) ", cat_name.to_uppercase(), items.len());
        let dashes = "=".repeat(WIDTH.saturating_sub(prefix.chars().count()));
        println!("{prefix}{dashes}\n");

        items.sort_by(|a, b| {
            severity_rank(&a.1.severity)
                .cmp(&severity_rank(&b.1.severity))
                .then(a.0.cmp(b.0))
                .then(a.1.line.cmp(&b.1.line))
        });
        for (file_path, issue) in items {
            let icon = match issue.severity {
                Severity::Error => "x",
                Severity::Warning => "!",
                Severity::Info => "i",
            };
            let location = format!("{}:{}:{}", file_path, issue.line, issue.column);
            println!(
                "  {icon} {location:<40}  {:<40}  {}",
                issue.message, issue.rule
            );
        }
        println!();
    }

    let incomplete: Vec<_> = response.incomplete_checks().collect();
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

    let s = &response.score;
    let marker = if s.errors > 0 {
        "x"
    } else if response.total_issues > 0 {
        "!"
    } else {
        "ok"
    };
    println!(
        "  {marker} {} problème(s)  ({} erreurs, {} avertissements, {} infos)  Score {}/100 ({:?})",
        response.total_issues, s.errors, s.warnings, s.infos, s.value, s.grade
    );
    println!();
}
