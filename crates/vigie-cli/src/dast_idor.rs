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

fn skipped(detail: String) -> Outcome {
    Outcome {
        issues: Vec::new(),
        check: CheckReport::new(
            CHECK,
            LABEL,
            CheckStatus::Skipped,
            format!("contrôle non effectué : {detail}"),
        ),
    }
}

/// Plan lu et vérifié : au moins deux utilisateurs, ressources sur la cible
/// autorisée et à un propriétaire connu.
fn checked_plan(plan_text: &str, target: &Target) -> Result<Plan, String> {
    let plan: Plan =
        toml::from_str(plan_text).map_err(|e| format!("fichier IDOR invalide : {e}"))?;
    if plan.users.len() < 2 {
        return Err("au moins deux utilisateurs sont nécessaires".into());
    }
    for r in &plan.resources {
        let url = r.url.to_ascii_lowercase();
        let same_origin = url.starts_with(&format!("{}/", target.origin))
            || r.url.eq_ignore_ascii_case(&target.origin);
        if !same_origin {
            return Err(format!("ressource hors de la cible autorisée : {}", r.url));
        }
        if !plan.users.iter().any(|u| u.name == r.owner) {
            return Err(format!("propriétaire inconnu : {}", r.owner));
        }
    }
    Ok(plan)
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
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
        .into()
}

/// Constat quand `name` (ou l'accès anonyme, sans en-têtes) lit la ressource
/// du propriétaire.
fn leak(name: &str, anonymous: bool, owner: &str, url: &str) -> Issue {
    if anonymous {
        return issue(
            "dast-unauthenticated-access",
            format!(
                "Ressource de « {owner} » lisible sans authentification ({url}) — imposez \
                 l'authentification et vérifiez le propriétaire côté serveur"
            ),
        );
    }
    issue(
        "dast-idor",
        format!(
            "IDOR : « {name} » lit la ressource de « {owner} » ({url}) — vérifiez que l'objet \
             appartient à l'utilisateur authentifié [OWASP A01:2025, ASVS V8.2.2]"
        ),
    )
}

/// Résultats accumulés du test.
#[derive(Default)]
struct Probe {
    issues: Vec<(String, Issue)>,
    errors: Vec<String>,
    tested: usize,
}

impl Probe {
    /// Une ressource : réponse de référence du propriétaire, puis chaque autre
    /// utilisateur et l'accès anonyme.
    fn resource(&mut self, agent: &ureq::Agent, plan: &Plan, r: &Resource) {
        // Propriétaire vérifié à la lecture du plan : jamais absent ici.
        let Some(owner) = plan.users.iter().find(|u| u.name == r.owner) else {
            return;
        };
        let reference = match fetch(agent, &r.url, &owner.headers) {
            Ok((200, body)) if !body.is_empty() => body,
            Ok((status, _)) => {
                self.errors
                    .push(format!("{} : le propriétaire obtient HTTP {status}", r.url));
                return;
            }
            Err(e) => {
                self.errors.push(format!("{} : {e}", r.url));
                return;
            }
        };
        self.tested += 1;
        let anonymous = BTreeMap::new();
        let others = plan
            .users
            .iter()
            .filter(|u| u.name != owner.name)
            .map(|u| (u.name.as_str(), &u.headers))
            .chain([("(sans authentification)", &anonymous)]);
        for (name, headers) in others {
            match fetch(agent, &r.url, headers) {
                Ok((200, body)) if body == reference => {
                    let found = leak(name, headers.is_empty(), &owner.name, &r.url);
                    self.issues.push((r.url.clone(), found));
                }
                Ok(_) => {}
                Err(e) => self.errors.push(format!("{} ({name}) : {e}", r.url)),
            }
        }
    }
}

pub fn run(plan_text: &str, target: &Target) -> Outcome {
    let plan = match checked_plan(plan_text, target) {
        Ok(plan) => plan,
        Err(detail) => return skipped(detail),
    };
    let agent = agent();
    let mut probe = Probe::default();
    for r in &plan.resources {
        probe.resource(&agent, &plan, r);
    }
    let status = if probe.errors.is_empty() {
        CheckStatus::Done
    } else {
        CheckStatus::Degraded
    };
    let mut detail = format!(
        "{}/{} ressource(s) testée(s) en GET, {} utilisateur(s) + accès anonyme ; écriture non testée",
        probe.tested,
        plan.resources.len(),
        plan.users.len()
    );
    if !probe.errors.is_empty() {
        detail.push_str(&format!(" ; erreurs : {}", probe.errors.join(", ")));
    }
    Outcome {
        issues: probe.issues,
        check: CheckReport::new(CHECK, LABEL, status, detail),
    }
}
