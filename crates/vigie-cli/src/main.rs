//! CLI Vigie : audit local de code avec le moteur `vigie-engine`, sans IA.
//!
//!   vigie scan [chemin]          analyse un fichier ou un dossier (défaut : ".")
//!   vigie scan [chemin] --json   sortie JSON (compatible Herald)
//!
//! Code de sortie : 0 sans erreur, 1 si au moins une erreur est trouvée,
//! 2 en cas d'usage invalide ou de cible illisible.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use walkdir::{DirEntry, WalkDir};

use vigie_engine::config::Config;
use vigie_engine::dependencies::manifest;
use vigie_engine::language::Language;
use vigie_engine::types::{AnalyzeRequest, FileInput, Severity};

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
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Scan { path, json } => scan(&path, json).await,
    }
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

async fn scan(target: &Path, as_json: bool) -> ExitCode {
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

    let request = AnalyzeRequest { files, git: None };
    let response = vigie_engine::analyze(&request, &config).await;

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

fn collect_files(p: &Path, config: &Config) -> Vec<FileInput> {
    if p.is_file() {
        return read_file(p).into_iter().collect();
    }
    WalkDir::new(p)
        .into_iter()
        .filter_entry(|e| !is_hidden(e) && !is_ignored(e.path(), &config.ignore))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| {
            let path = e.path();
            let code = if is_supported(path) || is_manifest(path) {
                fs::read_to_string(path).unwrap_or_default()
            } else {
                String::new()
            };
            FileInput {
                path: path.display().to_string(),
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

fn is_hidden(entry: &DirEntry) -> bool {
    entry.file_type().is_dir()
        && entry
            .file_name()
            .to_str()
            .map(|s| s != "." && s.starts_with('.'))
            .unwrap_or(false)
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
