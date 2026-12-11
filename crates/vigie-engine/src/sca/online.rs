//! Mode `--online` : interroge l'API OSV (`/v1/querybatch`, puis
//! `/v1/vulns/{id}`) au lieu de la base locale. Compilé uniquement avec la
//! fonctionnalité `online` ; jamais utilisé sans demande explicite.
//!
//! Seuls les noms, écosystèmes et versions des dépendances sont envoyés.
//! Toute erreur est rendue à l'appelant, qui la signale dans le rapport.

use std::collections::HashMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::Dependency;
use super::osv::Vuln;

const OSV_API: &str = "https://api.osv.dev/v1";
/// OSV accepte 1 000 requêtes par lot.
const BATCH_SIZE: usize = 1_000;
const TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Serialize)]
struct BatchQuery<'a> {
    queries: Vec<Query<'a>>,
}

#[derive(Serialize)]
struct Query<'a> {
    package: QueryPackage<'a>,
    version: &'a str,
}

#[derive(Serialize)]
struct QueryPackage<'a> {
    name: &'a str,
    ecosystem: &'a str,
}

#[derive(Deserialize)]
struct BatchResponse {
    #[serde(default)]
    results: Vec<BatchResult>,
}

#[derive(Deserialize, Default)]
struct BatchResult {
    #[serde(default)]
    vulns: Vec<VulnRef>,
}

#[derive(Deserialize)]
struct VulnRef {
    id: String,
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(TIMEOUT))
        .http_status_as_error(true)
        .user_agent(concat!("vigie/", env!("CARGO_PKG_VERSION")))
        .tls_config(
            ureq::tls::TlsConfig::builder()
                // Magasin de certificats du système (proxys d'entreprise) ;
                // l'intégrité des bases repose sur leur signature minisign.
                .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                .build(),
        )
        .build()
        .into()
}

/// Avis de chaque dépendance (même ordre), depuis l'API OSV.
pub fn lookup(deps: &[Dependency]) -> Result<Vec<Vec<Vuln>>, String> {
    let agent = agent();
    let mut ids_per_dep: Vec<Vec<String>> = Vec::with_capacity(deps.len());
    for chunk in deps.chunks(BATCH_SIZE) {
        let body = BatchQuery {
            queries: chunk
                .iter()
                .map(|dep| Query {
                    package: QueryPackage {
                        name: &dep.name,
                        ecosystem: &dep.ecosystem,
                    },
                    version: &dep.version,
                })
                .collect(),
        };
        let response: BatchResponse = agent
            .post(format!("{OSV_API}/querybatch"))
            .send_json(&body)
            .map_err(|e| format!("requête OSV échouée : {e}"))?
            .into_body()
            .read_json()
            .map_err(|e| format!("réponse OSV invalide : {e}"))?;
        if response.results.len() != chunk.len() {
            return Err("réponse OSV incomplète".to_owned());
        }
        ids_per_dep.extend(
            response
                .results
                .into_iter()
                .map(|r| r.vulns.into_iter().map(|v| v.id).collect()),
        );
    }
    let mut cache: HashMap<String, Vuln> = HashMap::new();
    let mut out = Vec::with_capacity(deps.len());
    for ids in ids_per_dep {
        let mut found = Vec::new();
        for id in ids {
            if !cache.contains_key(&id) {
                let vuln: Vuln = agent
                    .get(format!("{OSV_API}/vulns/{id}"))
                    .call()
                    .map_err(|e| format!("fiche OSV {id} : {e}"))?
                    .into_body()
                    .read_json()
                    .map_err(|e| format!("fiche OSV {id} invalide : {e}"))?;
                cache.insert(id.clone(), vuln);
            }
            let vuln = &cache[&id];
            if vuln.withdrawn.is_none() {
                found.push(vuln.clone());
            }
        }
        out.push(found);
    }
    Ok(out)
}
