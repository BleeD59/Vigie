//! Test d'IDOR / BOLA en lecture seule (OWASP A01:2025, ASVS V8.2.2) :
//! chaque ressource déclarée est demandée (GET) avec l'identité de son
//! propriétaire, puis avec celle des autres utilisateurs et sans identité.
//! Une réponse 200 identique à celle du propriétaire est un constat.
//!
//! Fichier TOML fourni par l'utilisateur (`--dast-idor idor.toml`) :
//!
//! ```toml
//! [[users]]
//! name = "alice"
//! headers = { Authorization = "Bearer …" }
//!
//! [[users]]
//! name = "bob"
//! headers = { Cookie = "session=…" }
//!
//! [[resources]]
//! url = "http://localhost:3000/api/factures/1"
//! owner = "alice"
//! ```
//!
//! Les en-têtes ne sont jamais écrits dans le rapport.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use vigie_engine::category::Category;
use vigie_engine::plugins::dast::Target;
use vigie_engine::types::{CheckReport, CheckStatus, Issue, Severity};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct User {
    name: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Resource {
    url: String,
    owner: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    users: Vec<User>,
    resources: Vec<Resource>,
}

pub struct Outcome {
    pub issues: Vec<(String, Issue)>,
    pub check: CheckReport,
}

const CHECK: &str = "dast-idor";
const LABEL: &str = "IDOR / BOLA (lecture seule, utilisateurs déclarés)";

fn fetch(
    agent: &ureq::Agent,
    url: &str,
    headers: &BTreeMap<String, String>,
) -> Result<(u16, Vec<u8>), String> {
    let mut req = agent.get(url);
    for (k, v) in headers {
        req = req.header(k, v);
    }
    let mut resp = req.call().map_err(|e| e.to_string())?;
    let status = resp.status().as_u16();
    let body = resp
        .body_mut()
        .with_config()
        .limit(5 * 1024 * 1024)
        .read_to_vec()
        .map_err(|e| e.to_string())?;
    Ok((status, body))
}

fn issue(rule: &str, message: String) -> Issue {
    Issue {
        rule: rule.into(),
        category: Category::Security,
        severity: Severity::Error,
        message,
        line: 0,
        column: 0,
    }
}

pub fn run(plan_text: &str, target: &Target) -> Outcome {
    let skipped = |d: String| Outcome {
        issues: Vec::new(),
        check: CheckReport::new(
            CHECK,
            LABEL,
            CheckStatus::Skipped,
            format!("contrôle non effectué : {d}"),
        ),
    };
    let plan: Plan = match toml::from_str(plan_text) {
        Ok(p) => p,
        Err(e) => return skipped(format!("fichier IDOR invalide : {e}")),
    };
    if plan.users.len() < 2 {
        return skipped("au moins deux utilisateurs sont nécessaires".into());
    }
    for r in &plan.resources {
        let same_origin = r
            .url
            .to_ascii_lowercase()
            .starts_with(&format!("{}/", target.origin))
            || r.url.eq_ignore_ascii_case(&target.origin);
        if !same_origin {
            return skipped(format!("ressource hors de la cible autorisée : {}", r.url));
        }
        if !plan.users.iter().any(|u| u.name == r.owner) {
            return skipped(format!("propriétaire inconnu : {}", r.owner));
        }
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .http_status_as_error(false)
        .max_redirects(0)
        .user_agent(concat!(
            "vigie/",
            env!("CARGO_PKG_VERSION"),
            " (test IDOR autorise)"
        ))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into();
    let mut issues = Vec::new();
    let mut errors = Vec::new();
    let mut tested = 0;
    for r in &plan.resources {
        // Propriétaire vérifié à la lecture du plan : jamais absent ici.
        let Some(owner) = plan.users.iter().find(|u| u.name == r.owner) else {
            continue;
        };
        let reference = match fetch(&agent, &r.url, &owner.headers) {
            Ok((200, body)) if !body.is_empty() => body,
            Ok((status, _)) => {
                errors.push(format!("{} : le propriétaire obtient HTTP {status}", r.url));
                continue;
            }
            Err(e) => {
                errors.push(format!("{} : {e}", r.url));
                continue;
            }
        };
        tested += 1;
        let anonymous = BTreeMap::new();
        let others = plan
            .users
            .iter()
            .filter(|u| u.name != owner.name)
            .map(|u| (u.name.as_str(), &u.headers))
            .chain([("(sans authentification)", &anonymous)]);
        for (name, headers) in others {
            match fetch(&agent, &r.url, headers) {
                Ok((200, body)) if body == reference => {
                    let (rule, msg) = if headers.is_empty() {
                        (
                            "dast-unauthenticated-access",
                            format!(
                                "Ressource de « {} » lisible sans authentification ({}) — \
                                    imposez l'authentification et vérifiez le propriétaire côté \
                                    serveur",
                                owner.name, r.url
                            ),
                        )
                    } else {
                        (
                            "dast-idor",
                            format!(
                                "IDOR : « {name} » lit la ressource de « {} » ({}) — vérifiez \
                                    que l'objet appartient à l'utilisateur authentifié [OWASP \
                                    A01:2025, ASVS V8.2.2]",
                                owner.name, r.url
                            ),
                        )
                    };
                    issues.push((r.url.clone(), issue(rule, msg)));
                }
                Ok(_) => {}
                Err(e) => errors.push(format!("{} ({name}) : {e}", r.url)),
            }
        }
    }
    let status = if errors.is_empty() {
        CheckStatus::Done
    } else {
        CheckStatus::Degraded
    };
    let mut detail = format!(
        "{tested}/{} ressource(s) testée(s) en GET, {} utilisateur(s) + accès anonyme ; écriture non testée",
        plan.resources.len(),
        plan.users.len()
    );
    if !errors.is_empty() {
        detail.push_str(&format!(" ; erreurs : {}", errors.join(", ")));
    }
    Outcome {
        issues,
        check: CheckReport::new(CHECK, LABEL, status, detail),
    }
}
