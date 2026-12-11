//! Test actif optionnel d'une instance Supabase fournie par l'utilisateur
//! (`--supabase-url`, `--supabase-anon-key`) : **lecture seule**, une requête
//! `GET /rest/v1/<table>?select=*&limit=1` par table connue, avec la clé
//! `anon` (en-têtes `apikey` et `Authorization: Bearer`, documentation
//! Supabase « Creating API Routes »). Aucune écriture n'est tentée : la
//! possibilité d'écrire n'est donc pas testée (limite signalée).

use std::time::Duration;

use vigie_engine::category::Category;
use vigie_engine::types::{CheckReport, CheckStatus, Issue, Severity};

pub struct Probe {
    pub issues: Vec<Issue>,
    pub check: CheckReport,
}

const CHECK: &str = "baas-supabase-active";
const LABEL: &str = "Supabase : test actif en lecture seule (clé anon)";

pub fn run(url: &str, anon_key: &str, tables: &[String]) -> Probe {
    let base = url.trim_end_matches('/');
    if !base.starts_with("https://") {
        return Probe {
            issues: Vec::new(),
            check: CheckReport::new(
                CHECK,
                LABEL,
                CheckStatus::Skipped,
                "contrôle non effectué : l'URL Supabase doit être en HTTPS",
            ),
        };
    }
    if tables.is_empty() {
        return Probe {
            issues: Vec::new(),
            check: CheckReport::new(
                CHECK,
                LABEL,
                CheckStatus::Skipped,
                "contrôle non effectué : aucune table connue (migrations supabase/ absentes)",
            ),
        };
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .http_status_as_error(false)
        .max_redirects(0)
        .user_agent(concat!("vigie/", env!("CARGO_PKG_VERSION")))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                // Magasin de certificats du système (proxys d'entreprise) ;
                // l'intégrité des bases repose sur leur signature minisign.
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into();
    let mut issues = Vec::new();
    let mut errors = Vec::new();
    for table in tables {
        let request = agent
            .get(format!("{base}/rest/v1/{table}?select=*&limit=1"))
            .header("apikey", anon_key)
            .header("Authorization", &format!("Bearer {anon_key}"))
            .header("Accept", "application/json");
        match request.call() {
            Ok(mut response) => {
                let status = response.status().as_u16();
                if status == 200 {
                    let rows: serde_json::Value = response
                        .body_mut()
                        .read_json()
                        .unwrap_or(serde_json::Value::Null);
                    if rows.as_array().is_some_and(|a| !a.is_empty()) {
                        issues.push(Issue {
                            rule: "supabase-table-readable-anon".into(),
                            category: Category::Security,
                            severity: Severity::Error,
                            message: format!(
                                "Instance Supabase : la table `{table}` renvoie des lignes avec la seule clé anon \
                                 (publique) — activez la RLS et restreignez les politiques"
                            ),
                            line: 0,
                            column: 0,
                        });
                    }
                } else if !matches!(status, 401 | 403 | 404) {
                    errors.push(format!("{table} : HTTP {status}"));
                }
            }
            Err(e) => errors.push(format!("{table} : {e}")),
        }
    }
    let status = if errors.is_empty() {
        CheckStatus::Done
    } else {
        CheckStatus::Degraded
    };
    let mut detail = format!(
        "{} table(s) testée(s) en lecture ; écriture non testée (aucune requête modifiante envoyée)",
        tables.len()
    );
    if !errors.is_empty() {
        detail.push_str(&format!(" ; erreurs : {}", errors.join(", ")));
    }
    Probe {
        issues,
        check: CheckReport::new(CHECK, LABEL, status, detail),
    }
}
