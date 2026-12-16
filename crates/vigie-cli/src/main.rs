//! CLI Vigie : audit local de code avec le moteur `vigie-engine`, sans IA.
//!
//!   vigie scan [chemin]            analyse un fichier ou un dossier (défaut : ".")
//!   vigie scan [chemin] --json     sortie JSON (format historique enrichi)
//!   vigie scan [chemin] --format sarif|html|md|json [-o FICHIER]
//!   vigie scan [chemin] --format pdf -o rapport.pdf
//!   vigie scan [chemin] --format prompt [--prompt-max 30] [-o prompt.md]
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

mod scan;
use scan::*;

mod bases;
use bases::*;

mod files;
use files::*;

mod output;
use output::*;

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
    /// Prompt Markdown à donner à une IA pour corriger les constats.
    Prompt,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum FailOn {
    Error,
    Warning,
    Info,
    None,
}

// Analysée une seule fois au démarrage : la taille de la variante `Scan`
// n'a pas d'importance.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Command {
    /// Analyse un fichier ou un dossier.
    Scan(ScanArgs),
    /// Plugins externes : état, version, licence et configuration.
    Plugins,
    /// Exécute les cas de test (`tests { … }`) de toutes les règles `.vigie`.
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

/// Arguments de `vigie scan`.
#[derive(clap::Args)]
struct ScanArgs {
    /// Fichier ou dossier à analyser.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Sortie JSON (format historique, enrichi) ; équivaut à `--format json`.
    #[arg(long)]
    json: bool,
    /// Format du rapport : terminal, json, sarif, html, md, pdf, prompt.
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
    /// `--format prompt` : constats repris au plus, les plus graves d'abord.
    #[arg(long, default_value_t = vigie_engine::prompt::DEFAULT_MAX_ITEMS as u32,
          value_parser = clap::value_parser!(u32).range(1..=500))]
    prompt_max: u32,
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
}

impl ScanArgs {
    /// Cible, options de rapport, mode en ligne et test actif Supabase.
    #[allow(clippy::type_complexity)]
    fn into_options(
        self,
    ) -> Result<(PathBuf, ScanOptions, bool, Option<(String, String)>), String> {
        let phases = self
            .phases
            .as_deref()
            .map(phases::parse_selection)
            .transpose()?;
        let asvs = self
            .asvs
            .as_deref()
            .map(vigie_engine::asvs::parse_level)
            .transpose()?;
        let options = ScanOptions {
            format: if self.json { Format::Json } else { self.format },
            output: self.output,
            phases,
            asvs,
            plugins: self.plugins,
            sbom: self.sbom,
            dast: self.dast_target.map(|target| DastOptions {
                target,
                tools: self.dast_tools,
                confirm: self.dast_confirm,
                idor: self.dast_idor,
            }),
            fail_on: self.fail_on,
            min_security_score: self.min_security_score,
            strict: self.strict,
            baseline: self.baseline,
            write_baseline: self.write_baseline,
            prompt_max: self.prompt_max as usize,
        };
        let probe = self.supabase_url.zip(self.supabase_anon_key);
        Ok((self.path, options, self.online, probe))
    }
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
        Command::Scan(args) => match args.into_options() {
            Ok((path, options, online, probe)) => scan(&path, options, online, probe).await,
            Err(e) => fail(e),
        },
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

fn fail(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("vigie: {message}");
    ExitCode::from(2)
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
