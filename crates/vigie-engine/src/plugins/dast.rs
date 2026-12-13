//! Phase 5 — tests dynamiques (DAST) sur une cible **explicitement autorisée** :
//! Nuclei et OWASP ZAP, installés par l'utilisateur.
//!
//! Garde-fous (le CLI demande en plus une confirmation explicite) :
//! - cible `http`/`https` uniquement, sans identifiants dans l'URL ;
//! - autorisée seulement si elle est sur la machine locale (`localhost`,
//!   `127.0.0.0/8`, `::1`) ou si son origine exacte figure dans
//!   `dast_allowed_targets` du `plugins.toml` de l'utilisateur ;
//! - Nuclei : modèles locaux obligatoires, HTTP seulement (`-pt http`), sans
//!   serveur OAST externe (`-ni`), sans vérification de mise à jour (`-duc`),
//!   débit limité (`-rl 20`), modèles marqués `dos` exclus ;
//! - ZAP : `-cmd -silent` (aucune requête non sollicitée, dont la recherche de
//!   mises à jour), dossier de travail temporaire (`-dir`). `-quickurl`
//!   explore puis **attaque** la cible : réservé aux environnements de test.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde_json::Value;

use super::{
    PluginsConfig, Tool, ToolConfig, resolve, run_bounded, sarif_import, temp_dir, version,
};
use crate::category::Category;
use crate::types::{CheckReport, CheckStatus, Issue, Severity};

pub const TOOLS: &[super::Tool] = &[
    super::Tool {
        id: "nuclei",
        binary: "nuclei",
        purpose: "tests dynamiques par modèles (DAST)",
        license: "MIT",
        verified_version: "3.11.1",
        category: Category::Security,
    },
    super::Tool {
        id: "zap",
        binary: "zap.sh",
        purpose: "exploration et attaque active (DAST)",
        license: "Apache-2.0",
        verified_version: "2.17.1",
        category: Category::Security,
    },
];

/// Cible DAST validée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub url: String,
    /// `https://hote:port`
    pub origin: String,
    pub host: String,
}

fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.ends_with(".localhost") || host == "::1" || {
        let parts: Vec<&str> = host.split('.').collect();
        parts.len() == 4 && parts[0] == "127" && parts.iter().all(|p| p.parse::<u8>().is_ok())
    }
}

/// Analyse et autorise une cible. Erreur explicite si elle n'est pas permise.
pub fn authorize(url: &str, allowed: &[String]) -> Result<Target, String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("URL invalide : `{url}`"))?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("schéma refusé : `{scheme}` (http ou https)"));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return Err("identifiants dans l'URL refusés (utilisez un en-tête)".into());
    }
    if authority.is_empty() {
        return Err(format!("hôte absent : `{url}`"));
    }
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("").to_owned()
    } else {
        authority.split(':').next().unwrap_or("").to_owned()
    }
    .to_ascii_lowercase();
    let origin = format!("{scheme}://{}", authority.to_ascii_lowercase());
    let listed = allowed
        .iter()
        .any(|a| a.trim_end_matches('/').eq_ignore_ascii_case(&origin));
    if !is_loopback(&host) && !listed {
        return Err(format!(
            "cible non autorisée : {origin}. Seules la machine locale et les origines listées dans \
             `dast_allowed_targets` (plugins.toml de l'utilisateur) peuvent être testées"
        ));
    }
    Ok(Target {
        url: url.to_owned(),
        origin,
        host,
    })
}

pub fn tool(id: &str) -> Option<&'static super::Tool> {
    TOOLS.iter().find(|t| t.id == id)
}

/// Rapport JSON « traditionnel » de ZAP → constats.
fn import_zap(report: &Value, target: &Target) -> Vec<(String, Issue)> {
    let mut out = Vec::new();
    for site in report["site"].as_array().into_iter().flatten() {
        for alert in site["alerts"].as_array().into_iter().flatten() {
            let risk: u8 = alert["riskcode"]
                .as_str()
                .and_then(|r| r.parse().ok())
                .or_else(|| alert["riskcode"].as_u64().map(|r| r as u8))
                .unwrap_or(0);
            let severity = match risk {
                3 => Severity::Error,
                2 => Severity::Warning,
                _ => Severity::Info,
            };
            let id = alert["alertRef"]
                .as_str()
                .or_else(|| alert["pluginid"].as_str())
                .unwrap_or("alerte");
            let name = alert["alert"]
                .as_str()
                .or_else(|| alert["name"].as_str())
                .unwrap_or(id);
            let cwe = alert["cweid"]
                .as_str()
                .filter(|c| !c.is_empty() && *c != "-1" && *c != "0")
                .map(|c| format!(" (CWE-{c})"))
                .unwrap_or_default();
            let uri = alert["instances"][0]["uri"]
                .as_str()
                .unwrap_or(&target.url)
                .to_owned();
            out.push((
                uri,
                Issue {
                    rule: format!("zap:{id}"),
                    category: Category::Security,
                    severity,
                    message: format!("[zap] {name}{cwe}"),
                    line: 0,
                    column: 0,
                },
            ));
        }
    }
    out
}

/// Exécute les outils DAST `ids` sur `target`.
pub fn run(ids: &[String], target: &Target, cfg: &PluginsConfig) -> super::Outcome {
    let mut out = super::Outcome::default();
    let timeout = Duration::from_secs(cfg.timeout_secs.unwrap_or(1800));
    for id in ids {
        let check_id = format!("dast-{id}");
        let Some(tool) = tool(id) else {
            out.checks.push(CheckReport::new(
                &check_id,
                "Test dynamique",
                CheckStatus::Skipped,
                format!("outil DAST inconnu : `{id}` (nuclei, zap)"),
            ));
            continue;
        };
        let label = format!("DAST {} ({})", tool.id, target.origin);
        let (status, detail) = match run_tool(tool, cfg.tool(id), target, timeout) {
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

/// Arguments de nuclei : modèles locaux obligatoires, aucune mise à jour.
fn nuclei_arguments(
    tcfg: Option<&ToolConfig>,
    target: &Target,
    report: &Path,
) -> Result<Vec<String>, String> {
    let templates = tcfg.map(|c| c.templates.clone()).unwrap_or_default();
    if templates.is_empty() || templates.iter().any(|t| !t.is_absolute() || !t.exists()) {
        return Err("modèles locaux absents : indiquez `templates = \
                    [\"/chemin/nuclei-templates\"]` dans [nuclei]"
            .into());
    }
    let mut a = vec!["-u".to_owned(), target.url.clone()];
    for t in templates {
        a.extend(["-t".into(), t.display().to_string()]);
    }
    let flags = [
        "-pt", "http", "-ni", "-duc", "-silent", "-nc", "-rl", "20", "-etags", "dos", "-se",
    ];
    a.extend(flags.iter().map(|f| (*f).to_owned()));
    a.push(report.display().to_string());
    Ok(a)
}

/// Arguments de ZAP : analyse rapide, profil dans le dossier de travail.
fn zap_arguments(work: &Path, target: &Target, report: &Path) -> Vec<String> {
    vec![
        "-cmd".into(),
        "-silent".into(),
        "-dir".into(),
        work.join("zap-home").display().to_string(),
        "-quickurl".into(),
        target.url.clone(),
        "-quickout".into(),
        report.display().to_string(),
    ]
}

/// Constats nuclei (SARIF), rattachés à l'origine de la cible.
fn nuclei_issues(doc: &Value, target: &Target) -> Vec<(String, Issue)> {
    sarif_import::import(doc, "nuclei", Category::Security, Path::new("/"))
        .into_iter()
        .map(|(path, issue)| {
            let p = if path.starts_with("http") {
                path
            } else {
                format!("{}/{}", target.origin, path.trim_start_matches('/'))
            };
            (p, issue)
        })
        .collect()
}

/// Exécute un outil DAST dans un dossier temporaire et importe son rapport.
fn run_tool(
    tool: &Tool,
    tcfg: Option<&ToolConfig>,
    target: &Target,
    timeout: Duration,
) -> Result<(String, Vec<(String, Issue)>), String> {
    let binary = resolve(tool, tcfg, None)?;
    let work = temp_dir(tool.id)?;
    let zap = tool.id == "zap";
    let report = work.join(if zap { "rapport.json" } else { "rapport.sarif" });
    let args = if zap {
        Ok(zap_arguments(&work, target, &report))
    } else {
        nuclei_arguments(tcfg, target, &report)
    };
    let result = args.and_then(|args| {
        let version = version(&binary).unwrap_or_else(|| "version inconnue".into());
        let mut cmd = Command::new(&binary);
        cmd.args(&args);
        let (code, _, stderr) = run_bounded(cmd, &work, timeout)?;
        let parsed = std::fs::read_to_string(&report)
            .ok()
            .and_then(|t| serde_json::from_str::<Value>(&t).ok());
        match parsed {
            Some(doc) => {
                let issues = if zap {
                    import_zap(&doc, target)
                } else {
                    nuclei_issues(&doc, target)
                };
                Ok((format!("{version} : {} constat(s)", issues.len()), issues))
            }
            // Nuclei n'écrit pas de SARIF quand il ne trouve rien.
            None if !zap && code == Some(0) => Ok((format!("{version} : 0 constat"), Vec::new())),
            None => {
                let tail: String = stderr.lines().rev().take(3).collect::<Vec<_>>().join(" | ");
                Err(format!(
                    "{version} n'a pas produit de rapport (code {}) {tail}",
                    code.map_or("?".into(), |c| c.to_string())
                ))
            }
        }
    });
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_local_or_listed_targets_are_allowed() {
        assert!(authorize("http://localhost:3000/app", &[]).is_ok());
        assert!(authorize("http://127.0.0.1:8080", &[]).is_ok());
        assert!(authorize("http://[::1]:8080/", &[]).is_ok());
        let err = authorize("https://prod.example.com", &[]).unwrap_err();
        assert!(err.contains("non autorisée"), "{err}");
        let allowed = vec!["https://staging.example.com/".to_owned()];
        let t = authorize("https://Staging.example.com/login", &allowed).unwrap();
        assert_eq!(t.origin, "https://staging.example.com");
        assert!(authorize("https://staging.example.com:8443", &allowed).is_err());
        assert!(authorize("ftp://localhost", &[]).is_err());
        assert!(authorize("http://user:pw@localhost", &[]).is_err());
        assert!(authorize("http://127.evil.com", &[]).is_err());
        assert!(authorize("http://localhost.evil.com", &[]).is_err());
        assert!(authorize("http://127.0.0.evil", &[]).is_err());
    }

    #[test]
    fn zap_json_report_is_imported() {
        let t = authorize("http://localhost:3000", &[]).unwrap();
        let report = json!({"site": [{"@name": "http://localhost:3000", "alerts": [
            {"pluginid": "40012", "alertRef": "40012", "alert": "Cross Site Scripting (Reflected)", "riskcode": "3",
             "cweid": "79", "instances": [{"uri": "http://localhost:3000/search?q=x"}]},
            {"pluginid": "10021", "alert": "X-Content-Type-Options Header \
                Missing", "riskcode": "1", "cweid": "693", "instances": []}
        ]}]});
        let issues = import_zap(&report, &t);
        assert_eq!(issues.len(), 2);
        assert_eq!(issues[0].0, "http://localhost:3000/search?q=x");
        assert_eq!(issues[0].1.rule, "zap:40012");
        assert!(matches!(issues[0].1.severity, Severity::Error));
        assert!(issues[0].1.message.contains("CWE-79"));
        assert_eq!(issues[1].0, "http://localhost:3000");
    }
}
