//! Plugins externes **optionnels** : outils tiers installés séparément par
//! l'utilisateur (Vigie ne les embarque pas, licences distinctes), exécutés
//! comme processus séparés, résultats importés en SARIF.
//!
//! | Plugin | Rôle | Licence | Mode hors ligne |
//! |---|---|---|---|
//! | gitleaks | secrets (fichiers) | MIT | natif |
//! | trufflehog | secrets (fichiers) | AGPL-3.0 | `--no-verification --no-update` |
//! | trivy | dépendances, IaC | Apache-2.0 | options hors ligne ci-dessous (base Trivy déjà présente) |
//! | checkov | IaC | Apache-2.0 | `--skip-download` |
//! | opengrep | SAST | LGPL-2.1 | ne contacte aucun serveur ; règles locales obligatoires |
//!
//! Options hors ligne de trivy : `--skip-db-update --skip-java-db-update
//! --skip-check-update --skip-vex-repo-update --offline-scan --skip-version-check
//! --disable-telemetry`.
//!
//! Sécurité (le dépôt audité n'est jamais exécuté) :
//! - la liste des plugins autorisés et le chemin de leurs binaires viennent
//!   uniquement de la configuration **de l'utilisateur**
//!   (`<config>/plugins.toml`) ou de la ligne de commande, jamais du projet
//!   audité ; un binaire situé dans le projet est refusé ;
//! - chaque outil s'exécute avec un dossier de travail temporaire hors du
//!   projet (ses fichiers de configuration éventuels dans le dossier courant
//!   sont ignorés) et écrit son rapport dans ce dossier ;
//! - Checkov reçoit `--directory=<chemin>` (forme à `=`) : sa recherche
//!   automatique de `.checkov.yaml` dans le dossier analysé, qui pourrait
//!   charger du code Python du projet (`external-checks-dir`), n'est alors
//!   pas déclenchée (vérifié dans `checkov/common/util/config_utils.py`,
//!   version 3.4.14) ;
//! - durée bornée (`timeout_secs`, 600 s par défaut), processus tué au-delà.

pub mod dast;
pub mod sarif_import;

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::Deserialize;

use crate::category::Category;
use crate::types::{CheckReport, CheckStatus, Issue};

pub const CONFIG_FILE: &str = "plugins.toml";
const DEFAULT_TIMEOUT_SECS: u64 = 600;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolConfig {
    /// Chemin absolu du binaire (sinon recherche dans le PATH).
    pub path: Option<PathBuf>,
    /// Opengrep : fichiers ou dossiers de règles locaux.
    pub rules: Vec<PathBuf>,
    /// Trivy : dossier de cache contenant sa base de vulnérabilités.
    pub cache_dir: Option<PathBuf>,
    /// Nuclei : dossiers ou fichiers de modèles locaux.
    pub templates: Vec<PathBuf>,
}

/// `<config>/plugins.toml` de l'utilisateur.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PluginsConfig {
    /// Plugins exécutés à chaque analyse (en plus de `--plugins`).
    pub enabled: Vec<String>,
    pub timeout_secs: Option<u64>,
    pub gitleaks: ToolConfig,
    pub trufflehog: ToolConfig,
    pub trivy: ToolConfig,
    pub checkov: ToolConfig,
    pub opengrep: ToolConfig,
    pub nuclei: ToolConfig,
    pub zap: ToolConfig,
    /// Tests dynamiques : cibles autorisées en plus de la machine locale
    /// (origines exactes, ex. `https://staging.example.com`).
    pub dast_allowed_targets: Vec<String>,
}

impl PluginsConfig {
    /// Configuration de l'utilisateur ; une erreur de lecture est rendue à
    /// part pour être signalée sans bloquer l'analyse.
    pub fn load_user() -> (Self, Option<String>) {
        let Some(path) = crate::paths::config_dir().map(|d| d.join(CONFIG_FILE)) else {
            return (Self::default(), None);
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => match toml::from_str(&text) {
                Ok(cfg) => (cfg, None),
                Err(e) => (
                    Self::default(),
                    Some(format!("{} invalide : {e}", path.display())),
                ),
            },
            Err(_) => (Self::default(), None),
        }
    }

    pub fn tool(&self, id: &str) -> Option<&ToolConfig> {
        match id {
            "gitleaks" => Some(&self.gitleaks),
            "trufflehog" => Some(&self.trufflehog),
            "trivy" => Some(&self.trivy),
            "checkov" => Some(&self.checkov),
            "opengrep" => Some(&self.opengrep),
            "nuclei" => Some(&self.nuclei),
            "zap" => Some(&self.zap),
            _ => None,
        }
    }
}

/// Description d'un outil pris en charge.
pub struct Tool {
    pub id: &'static str,
    pub binary: &'static str,
    pub purpose: &'static str,
    pub license: &'static str,
    pub verified_version: &'static str,
    pub category: Category,
}

pub const TOOLS: &[Tool] = &[
    Tool {
        id: "gitleaks",
        binary: "gitleaks",
        purpose: "secrets dans les fichiers",
        license: "MIT",
        verified_version: "8.30.1",
        category: Category::Security,
    },
    Tool {
        id: "trufflehog",
        binary: "trufflehog",
        purpose: "secrets dans les fichiers (sans vérification en ligne)",
        license: "AGPL-3.0",
        verified_version: "3.100.1",
        category: Category::Security,
    },
    Tool {
        id: "trivy",
        binary: "trivy",
        purpose: "vulnérabilités des dépendances et erreurs de configuration IaC",
        license: "Apache-2.0",
        verified_version: "0.77.0",
        category: Category::Security,
    },
    Tool {
        id: "checkov",
        binary: "checkov",
        purpose: "erreurs de configuration IaC (Terraform, Kubernetes, Docker…)",
        license: "Apache-2.0",
        verified_version: "3.4.14",
        category: Category::Devops,
    },
    Tool {
        id: "opengrep",
        binary: "opengrep",
        purpose: "analyse statique avec vos règles locales",
        license: "LGPL-2.1",
        verified_version: "2.1.0",
        category: Category::Security,
    },
];

pub fn tool(id: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.id == id)
}

/// Résultat de l'exécution des plugins.
#[derive(Debug, Default)]
pub struct Outcome {
    pub issues: Vec<(String, Issue)>,
    pub checks: Vec<CheckReport>,
}

fn is_inside(path: &Path, root: &Path) -> bool {
    let canon = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    canon(path).starts_with(canon(root))
}

/// Binaire configuré explicitement : absolu, existant, hors du projet.
fn configured_binary(path: PathBuf, root: Option<&Path>) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(format!("chemin non absolu refusé : {}", path.display()));
    }
    if !path.is_file() {
        return Err(format!("binaire introuvable : {}", path.display()));
    }
    if root.is_some_and(|r| is_inside(&path, r)) {
        return Err("binaire situé dans le projet audité : refusé".into());
    }
    Ok(path)
}

/// Binaire d'un outil : chemin configuré (absolu) ou recherche dans les
/// entrées **absolues** du PATH, jamais dans le projet audité.
pub fn resolve(
    tool: &Tool,
    cfg: Option<&ToolConfig>,
    root: Option<&Path>,
) -> Result<PathBuf, String> {
    if let Some(path) = cfg.and_then(|c| c.path.clone()) {
        return configured_binary(path, root);
    }
    let names: Vec<String> = if cfg!(windows) {
        vec![
            format!("{}.exe", tool.binary),
            format!("{}.cmd", tool.binary),
        ]
    } else {
        vec![tool.binary.to_owned()]
    };
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path_var)
        .filter(|dir| dir.is_absolute() && root.is_none_or(|r| !is_inside(dir, r)))
        .flat_map(|dir| names.iter().map(move |name| dir.join(name)))
        .find(|candidate| candidate.is_file())
        .ok_or_else(|| {
            format!(
                "`{}` introuvable dans le PATH (ou indiquez `path` dans {CONFIG_FILE})",
                tool.binary
            )
        })
}

/// Exécute `cmd` dans `workdir`, sorties redirigées vers des fichiers, tué
/// au-delà de `timeout`. Rend (code de sortie, stdout, stderr).
pub(crate) fn run_bounded(
    mut cmd: Command,
    workdir: &Path,
    timeout: Duration,
) -> Result<(Option<i32>, String, String), String> {
    let out_path = workdir.join("stdout.txt");
    let err_path = workdir.join("stderr.txt");
    let out = std::fs::File::create(&out_path).map_err(|e| e.to_string())?;
    let err = std::fs::File::create(&err_path).map_err(|e| e.to_string())?;
    let mut child = cmd
        .current_dir(workdir)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        .spawn()
        .map_err(|e| format!("lancement impossible : {e}"))?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("interrompu après {} s", timeout.as_secs()));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let read = |p: &Path| {
        crate::util::or_warn(
            std::fs::read_to_string(p),
            &format!("plugin : sortie {} illisible", p.display()),
        )
    };
    Ok((status.code(), read(&out_path), read(&err_path)))
}

/// Version déclarée par l'outil (`--version`), première ligne.
pub fn version(binary: &Path) -> Option<String> {
    let dir = temp_dir("version").ok()?;
    let mut cmd = Command::new(binary);
    cmd.arg("--version");
    let result = run_bounded(cmd, &dir, Duration::from_secs(30));
    let _ = std::fs::remove_dir_all(&dir);
    let (_, out, err) = result.ok()?;
    let text = if out.trim().is_empty() { err } else { out };
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .map(|l| l.chars().take(80).collect())
}

pub(crate) fn temp_dir(id: &str) -> Result<PathBuf, String> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir =
        std::env::temp_dir().join(format!("vigie-plugin-{id}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(dir)
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// Arguments d'un outil ; `Err` si non applicable (avec la raison). Le
/// rapport SARIF est écrit dans `out` (ou sur la sortie standard).
fn arguments(
    tool: &Tool,
    cfg: Option<&ToolConfig>,
    root: &Path,
    out: &Path,
) -> Result<(Vec<String>, SarifAt), String> {
    let root_s = root.display().to_string();
    let out_s = out.display().to_string();
    let to_file = |args| Ok((args, SarifAt::File(out.to_path_buf())));
    match tool.id {
        "gitleaks" => {
            let mut a = strings(&[
                "dir",
                &root_s,
                "--no-banner",
                "--redact",
                "--exit-code",
                "0",
            ]);
            a.extend(strings(&[
                "--report-format",
                "sarif",
                "--report-path",
                &out_s,
            ]));
            to_file(a)
        }
        "trufflehog" => Ok((
            strings(&[
                "filesystem",
                &root_s,
                "--sarif",
                "--no-verification",
                "--no-update",
            ]),
            SarifAt::Stdout,
        )),
        "trivy" => to_file(trivy_arguments(cfg, root_s, out_s)),
        "checkov" => Ok((
            checkov_arguments(&root_s, out),
            SarifAt::File(out.with_file_name("results_sarif.sarif")),
        )),
        "opengrep" => to_file(opengrep_arguments(cfg, root, root_s, out_s)?),
        other => Err(format!("plugin inconnu : {other}")),
    }
}

/// trivy hors ligne : aucune mise à jour de base ni télémétrie.
fn trivy_arguments(cfg: Option<&ToolConfig>, root_s: String, out_s: String) -> Vec<String> {
    let mut a = strings(&["fs", "--scanners", "vuln,misconfig", "--format", "sarif"]);
    a.extend(["--output".into(), out_s]);
    a.extend(strings(&[
        "--skip-db-update",
        "--skip-java-db-update",
        "--skip-check-update",
        "--skip-vex-repo-update",
        "--offline-scan",
        "--skip-version-check",
        "--disable-telemetry",
        "--no-progress",
        "--quiet",
        "--exit-code",
        "0",
    ]));
    if let Some(cache) = cfg.and_then(|c| c.cache_dir.as_ref()) {
        a.extend(["--cache-dir".into(), cache.display().to_string()]);
    }
    a.push(root_s);
    a
}

fn checkov_arguments(root_s: &str, out: &Path) -> Vec<String> {
    let dir = out.parent().unwrap_or(out).display().to_string();
    // Forme `=` : voir la note de sécurité en tête de module.
    let mut a = vec![format!("--directory={root_s}")];
    a.extend(strings(&["--output", "sarif", "--output-file-path", &dir]));
    a.extend(strings(&[
        "--skip-download",
        "--quiet",
        "--compact",
        "--soft-fail",
    ]));
    a
}

/// opengrep : règles locales obligatoires, hors du projet audité.
fn opengrep_arguments(
    cfg: Option<&ToolConfig>,
    root: &Path,
    root_s: String,
    out_s: String,
) -> Result<Vec<String>, String> {
    let rules = cfg.map(|c| c.rules.clone()).unwrap_or_default();
    if rules.is_empty() {
        return Err(
            "aucun jeu de règles local : indiquez `rules = [\"/chemin/regles\"]` dans [opengrep] \
             (les règles en ligne et `--config auto` sont refusés)"
                .into(),
        );
    }
    let mut a = vec!["scan".to_owned()];
    for r in rules {
        if !r.is_absolute() || !r.exists() {
            return Err(format!(
                "règles introuvables ou chemin relatif : {}",
                r.display()
            ));
        }
        if is_inside(&r, root) {
            return Err("règles situées dans le projet audité : refusées".into());
        }
        a.extend(["--config".into(), r.display().to_string()]);
    }
    a.extend(["--sarif-output".into(), out_s, "--quiet".into(), root_s]);
    Ok(a)
}

enum SarifAt {
    File(PathBuf),
    Stdout,
}

/// Exécute les plugins `ids` sur `root`.
pub fn run(ids: &[String], root: &Path, cfg: &PluginsConfig) -> Outcome {
    let mut out = Outcome::default();
    let timeout = Duration::from_secs(cfg.timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS));
    let root = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    for id in ids {
        let check_id = format!("plugin-{id}");
        let Some(tool) = tool(id) else {
            out.checks.push(CheckReport::new(
                &check_id,
                "Plugin externe",
                CheckStatus::Skipped,
                format!("plugin inconnu : `{id}`"),
            ));
            continue;
        };
        let label = format!("Plugin {} ({})", tool.id, tool.purpose);
        let (status, detail) = match run_tool(tool, cfg.tool(id), &root, timeout) {
            Ok((detail, issues)) => {
                out.issues.extend(issues);
                (CheckStatus::Done, detail)
            }
            Err(e) => (CheckStatus::Skipped, format!("contrôle non effectué : {e}")),
        };
        out.checks
            .push(CheckReport::new(&check_id, &label, status, detail));
    }
    out
}

/// Exécute un outil dans un dossier temporaire et importe son SARIF.
fn run_tool(
    tool: &Tool,
    tcfg: Option<&ToolConfig>,
    root: &Path,
    timeout: Duration,
) -> Result<(String, Vec<(String, Issue)>), String> {
    let binary = resolve(tool, tcfg, Some(root))?;
    let work = temp_dir(tool.id)?;
    let report_file = work.join("rapport.sarif");
    let result = arguments(tool, tcfg, root, &report_file).and_then(|(args, at)| {
        let version = version(&binary).unwrap_or_else(|| "version inconnue".into());
        let mut cmd = Command::new(&binary);
        cmd.args(&args);
        let (code, stdout, stderr) = run_bounded(cmd, &work, timeout)?;
        let sarif_text = match &at {
            SarifAt::File(p) => std::fs::read_to_string(p).ok(),
            SarifAt::Stdout => Some(stdout),
        };
        match sarif_text.and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) {
            Some(sarif) => Ok(imported(tool, root, &version, &sarif)),
            None => {
                let tail: String = stderr.lines().rev().take(3).collect::<Vec<_>>().join(" | ");
                Err(format!(
                    "{version} n'a pas produit de rapport SARIF (code {}) {tail}",
                    code.map_or("?".to_owned(), |c| c.to_string())
                ))
            }
        }
    });
    let _ = std::fs::remove_dir_all(&work);
    result
}

/// Constats d'un rapport SARIF et détail du contrôle.
fn imported(
    tool: &Tool,
    root: &Path,
    version: &str,
    sarif: &serde_json::Value,
) -> (String, Vec<(String, Issue)>) {
    let mut issues = sarif_import::import(sarif, tool.id, tool.category, root);
    if tool.id == "trivy" {
        let vulns = issues
            .iter_mut()
            .filter(|(_, issue)| is_vulnerability_id(issue.rule.trim_start_matches("trivy:")));
        for (_, issue) in vulns {
            issue.category = Category::Dependencies;
        }
    }
    let mut detail = format!("{version} : {} constat(s)", issues.len());
    if tool.id == "gitleaks" && root.join(".gitleaks.toml").exists() {
        detail.push_str(
            " ; le projet fournit son propre .gitleaks.toml (listes d'exclusion possibles)",
        );
    }
    if !tool.verified_version.is_empty() && !version.contains(tool.verified_version) {
        detail.push_str(&format!(
            " ; options vérifiées pour la version {}",
            tool.verified_version
        ));
    }
    (detail, issues)
}

fn is_vulnerability_id(id: &str) -> bool {
    [
        "CVE-", "GHSA-", "GO-", "PYSEC-", "RUSTSEC-", "OSV-", "DLA-", "DSA-",
    ]
    .iter()
    .any(|p| id.starts_with(p))
}

/// Plugins à exécuter : ceux de la configuration de l'utilisateur plus ceux
/// demandés en ligne de commande, sans doublon.
pub fn selected(cfg: &PluginsConfig, cli: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for id in cfg.enabled.iter().chain(cli) {
        let id = id.trim().to_lowercase();
        if !id.is_empty() && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

#[cfg(test)]
mod tests;
