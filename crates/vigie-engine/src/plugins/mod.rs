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

/// Binaire d'un outil : chemin configuré (absolu) ou recherche dans les
/// entrées **absolues** du PATH, jamais dans le projet audité.
pub fn resolve(
    tool: &Tool,
    cfg: Option<&ToolConfig>,
    root: Option<&Path>,
) -> Result<PathBuf, String> {
    let outside = |p: &Path| root.is_none_or(|r| !is_inside(p, r));
    if let Some(path) = cfg.and_then(|c| c.path.clone()) {
        if !path.is_absolute() {
            return Err(format!("chemin non absolu refusé : {}", path.display()));
        }
        if !path.is_file() {
            return Err(format!("binaire introuvable : {}", path.display()));
        }
        if !outside(&path) {
            return Err("binaire situé dans le projet audité : refusé".into());
        }
        return Ok(path);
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
    for dir in std::env::split_paths(&path_var) {
        if !dir.is_absolute() || !outside(&dir) {
            continue;
        }
        for name in &names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(format!(
        "`{}` introuvable dans le PATH (ou indiquez `path` dans {CONFIG_FILE})",
        tool.binary
    ))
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

/// Arguments d'un outil ; `Ok(None)` si non applicable (raison dans l'erreur
/// sinon). Le rapport SARIF est écrit dans `out` (ou sur la sortie standard).
fn arguments(
    tool: &Tool,
    cfg: Option<&ToolConfig>,
    root: &Path,
    out: &Path,
) -> Result<(Vec<String>, SarifAt), String> {
    let root_s = root.display().to_string();
    let out_s = out.display().to_string();
    let args: Vec<String> = match tool.id {
        "gitleaks" => vec![
            "dir".into(),
            root_s,
            "--no-banner".into(),
            "--redact".into(),
            "--exit-code".into(),
            "0".into(),
            "--report-format".into(),
            "sarif".into(),
            "--report-path".into(),
            out_s,
        ],
        "trufflehog" => {
            return Ok((
                vec![
                    "filesystem".into(),
                    root_s,
                    "--sarif".into(),
                    "--no-verification".into(),
                    "--no-update".into(),
                ],
                SarifAt::Stdout,
            ));
        }
        "trivy" => {
            let mut a: Vec<String> = [
                "fs",
                "--scanners",
                "vuln,misconfig",
                "--format",
                "sarif",
                "--output",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            a.push(out_s);
            for flag in [
                "--skip-db-update",
                "--skip-java-db-update",
                "--skip-check-update",
                "--skip-vex-repo-update",
                "--offline-scan",
                "--skip-version-check",
                "--disable-telemetry",
                "--no-progress",
                "--quiet",
            ] {
                a.push(flag.into());
            }
            a.extend(["--exit-code".into(), "0".into()]);
            if let Some(cache) = cfg.and_then(|c| c.cache_dir.as_ref()) {
                a.extend(["--cache-dir".into(), cache.display().to_string()]);
            }
            a.push(root_s);
            a
        }
        "checkov" => {
            let dir = out.parent().unwrap_or(out).display().to_string();
            return Ok((
                vec![
                    // Forme `=` : voir la note de sécurité en tête de module.
                    format!("--directory={root_s}"),
                    "--output".into(),
                    "sarif".into(),
                    "--output-file-path".into(),
                    dir,
                    "--skip-download".into(),
                    "--quiet".into(),
                    "--compact".into(),
                    "--soft-fail".into(),
                ],
                SarifAt::File(out.with_file_name("results_sarif.sarif")),
            ));
        }
        "opengrep" => {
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
            a
        }
        other => return Err(format!("plugin inconnu : {other}")),
    };
    Ok((args, SarifAt::File(out.to_path_buf())))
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
        let tcfg = cfg.tool(id);
        let skipped =
            |detail: String| CheckReport::new(&check_id, &label, CheckStatus::Skipped, detail);
        let binary = match resolve(tool, tcfg, Some(&root)) {
            Ok(b) => b,
            Err(e) => {
                out.checks
                    .push(skipped(format!("contrôle non effectué : {e}")));
                continue;
            }
        };
        let work = match temp_dir(id) {
            Ok(d) => d,
            Err(e) => {
                out.checks
                    .push(skipped(format!("contrôle non effectué : {e}")));
                continue;
            }
        };
        let report_file = work.join("rapport.sarif");
        let (args, at) = match arguments(tool, tcfg, &root, &report_file) {
            Ok(a) => a,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&work);
                out.checks
                    .push(skipped(format!("contrôle non effectué : {e}")));
                continue;
            }
        };
        let version = version(&binary).unwrap_or_else(|| "version inconnue".into());
        let mut cmd = Command::new(&binary);
        cmd.args(&args);
        let result = run_bounded(cmd, &work, timeout);
        let sarif_text = match (&result, &at) {
            (Ok(_), SarifAt::File(p)) => std::fs::read_to_string(p).ok(),
            (Ok((_, stdout, _)), SarifAt::Stdout) => Some(stdout.clone()),
            (Err(_), _) => None,
        };
        let parsed = sarif_text
            .as_deref()
            .and_then(|t| serde_json::from_str::<serde_json::Value>(t).ok());
        match (result, parsed) {
            (Ok(_), Some(sarif)) => {
                let mut issues = sarif_import::import(&sarif, tool.id, tool.category, &root);
                if tool.id == "trivy" {
                    for (_, issue) in &mut issues {
                        if is_vulnerability_id(issue.rule.trim_start_matches("trivy:")) {
                            issue.category = Category::Dependencies;
                        }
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
                out.checks.push(CheckReport::new(
                    &check_id,
                    &label,
                    CheckStatus::Done,
                    detail,
                ));
                out.issues.extend(issues);
            }
            (Ok((code, _, stderr)), None) => {
                let tail: String = stderr.lines().rev().take(3).collect::<Vec<_>>().join(" | ");
                out.checks.push(CheckReport::new(
                    &check_id,
                    &label,
                    CheckStatus::Skipped,
                    format!(
                        "contrôle non effectué : {version} n'a pas produit de rapport SARIF (code {}) {tail}",
                        code.map_or("?".to_owned(), |c| c.to_string())
                    ),
                ));
            }
            (Err(e), _) => out
                .checks
                .push(skipped(format!("contrôle non effectué : {e}"))),
        }
        let _ = std::fs::remove_dir_all(&work);
    }
    out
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
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("vigie-plugins-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn config_is_strict() {
        let cfg: PluginsConfig = toml::from_str(
            "enabled = [\"gitleaks\"]\n[opengrep]\nrules = [\"/r\"]\n[trivy]\ncache_dir = \"/c\"\n",
        )
        .unwrap();
        assert_eq!(cfg.enabled, vec!["gitleaks"]);
        assert!(toml::from_str::<PluginsConfig>("[gitleaks]\nargs = [\"x\"]\n").is_err());
        assert_eq!(
            selected(&cfg, &["Trivy".into(), "gitleaks".into()]),
            vec!["gitleaks", "trivy"]
        );
    }

    #[test]
    fn binary_inside_the_audited_project_is_refused() {
        let root = temp("inside");
        let bin = root.join("gitleaks");
        std::fs::write(&bin, "#!/bin/sh\n").unwrap();
        let cfg = ToolConfig {
            path: Some(bin),
            ..Default::default()
        };
        let err = resolve(tool("gitleaks").unwrap(), Some(&cfg), Some(&root)).unwrap_err();
        assert!(err.contains("projet audité"), "{err}");
        let rel = ToolConfig {
            path: Some(PathBuf::from("bin/gitleaks")),
            ..Default::default()
        };
        assert!(resolve(tool("gitleaks").unwrap(), Some(&rel), Some(&root)).is_err());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn arguments_keep_tools_offline() {
        let root = Path::new("/proj");
        let out = Path::new("/tmp/w/rapport.sarif");
        let (trivy, _) = arguments(tool("trivy").unwrap(), None, root, out).unwrap();
        for flag in ["--skip-db-update", "--offline-scan", "--disable-telemetry"] {
            assert!(trivy.iter().any(|a| a == flag), "{flag}");
        }
        let (th, at) = arguments(tool("trufflehog").unwrap(), None, root, out).unwrap();
        assert!(th.iter().any(|a| a == "--no-verification"));
        assert!(matches!(at, SarifAt::Stdout));
        let (ck, at) = arguments(tool("checkov").unwrap(), None, root, out).unwrap();
        assert!(ck.contains(&"--directory=/proj".to_owned()));
        assert!(!ck.iter().any(|a| a == "-d" || a == "--directory"));
        assert!(matches!(at, SarifAt::File(p) if p.ends_with("results_sarif.sarif")));
        assert!(arguments(tool("opengrep").unwrap(), None, root, out).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn runs_a_tool_and_imports_its_sarif() {
        use std::os::unix::fs::PermissionsExt;
        let bin_dir = temp("bin");
        let root = temp("proj");
        std::fs::write(root.join("a.js"), "x").unwrap();
        // Faux gitleaks : écrit un SARIF à l'emplacement --report-path.
        let script = "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 8.30.1; exit 0; fi\n\
            while [ $# -gt 0 ]; do if [ \"$1\" = --report-path ]; then out=$2; fi; shift; done\n\
            printf '{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"gitleaks\"}},\
                \"results\":[{\"ruleId\":\"generic-api-key\",\"level\":\"error\",\
                \"message\":{\"text\":\"secret\"},\"locations\":[{\
                \"physicalLocation\":{\"artifactLocation\":{\"uri\":\"a.js\"},\"region\":{\"startLine\":1}}}]}]}]}' > \
                \"$out\"\n";
        let bin = bin_dir.join("gitleaks");
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        let cfg = PluginsConfig {
            gitleaks: ToolConfig {
                path: Some(bin),
                ..Default::default()
            },
            ..Default::default()
        };
        let outcome = run(&["gitleaks".into(), "nope".into()], &root, &cfg);
        assert_eq!(outcome.issues.len(), 1, "{:?}", outcome.checks);
        assert_eq!(outcome.issues[0].0, "a.js");
        assert_eq!(outcome.issues[0].1.rule, "gitleaks:generic-api-key");
        assert_eq!(outcome.checks[0].status, CheckStatus::Done);
        assert_eq!(outcome.checks[1].status, CheckStatus::Skipped);
        // Aucun fichier écrit dans le projet.
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_dir_all(&bin_dir).ok();
    }
}
