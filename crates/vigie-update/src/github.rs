//! Releases GitHub de BleeD59/Vigie (API REST).
//!
//! Le dépôt est privé : un jeton en lecture (« Contents: read ») est requis.
//! Téléchargement d'un asset : `GET /repos/{owner}/{repo}/releases/assets/{id}`
//! avec `Accept: application/octet-stream` ; l'API répond 200 ou redirige
//! (302) vers le stockage (documentation GitHub « REST API endpoints for
//! release assets », voir docs/VERIFICATIONS.md).

use std::path::Path;
use std::time::Duration;

use serde::Deserialize;

/// Dépôt des releases de Vigie.
pub const OWNER: &str = "BleeD59";
pub const REPO: &str = "Vigie";
const API: &str = "https://api.github.com";
const API_VERSION: &str = "2022-11-28";
/// Préfixe des tags de releases de bases.
pub const BASES_TAG_PREFIX: &str = "bases-";

#[derive(Clone, Debug, Deserialize)]
pub struct Release {
    pub tag_name: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub prerelease: bool,
    #[serde(default)]
    pub assets: Vec<Asset>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Asset {
    pub id: u64,
    pub name: String,
    #[serde(default)]
    pub size: u64,
}

/// Client de l'API GitHub, authentifié par jeton.
pub struct Client {
    agent: ureq::Agent,
    token: Option<String>,
}

impl Client {
    pub fn new(token: Option<String>) -> Self {
        let agent = ureq::Agent::config_builder()
            .timeout_connect(Some(Duration::from_secs(20)))
            .timeout_recv_body(Some(Duration::from_secs(600)))
            .http_status_as_error(false)
            // Le jeton n'est jamais transmis au stockage vers lequel GitHub redirige.
            .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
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
        Self { agent, token }
    }

    fn get(&self, url: &str, accept: &str) -> ureq::RequestBuilder<ureq::typestate::WithoutBody> {
        let mut req = self
            .agent
            .get(url)
            .header("Accept", accept)
            .header("X-GitHub-Api-Version", API_VERSION);
        if let Some(token) = &self.token {
            req = req.header("Authorization", &format!("Bearer {token}"));
        }
        req
    }

    /// Dernière release publiée dont le tag commence par `prefix`.
    pub fn latest_release(&self, prefix: &str) -> Result<Release, String> {
        let url = format!("{API}/repos/{OWNER}/{REPO}/releases?per_page=50");
        let mut response = self
            .get(&url, "application/vnd.github+json")
            .call()
            .map_err(|e| format!("GitHub injoignable : {e}"))?;
        match response.status().as_u16() {
            200 => {}
            401 | 403 | 404 if self.token.is_none() => {
                return Err(format!(
                    "accès refusé ({}) : le dépôt {OWNER}/{REPO} est privé, fournissez un jeton \
                     GitHub en lecture (VIGIE_GITHUB_TOKEN)",
                    response.status()
                ));
            }
            code => {
                return Err(format!(
                    "GitHub a répondu {code} pour la liste des releases"
                ));
            }
        }
        let releases: Vec<Release> = response
            .body_mut()
            .read_json()
            .map_err(|e| format!("réponse GitHub invalide : {e}"))?;
        releases
            .into_iter()
            .find(|r| !r.draft && !r.prerelease && r.tag_name.starts_with(prefix))
            .ok_or_else(|| format!("aucune release « {prefix}… » publiée"))
    }

    /// Télécharge un asset dans `dest` (écrasé).
    pub fn download(&self, asset: &Asset, dest: &Path) -> Result<(), String> {
        let url = format!("{API}/repos/{OWNER}/{REPO}/releases/assets/{}", asset.id);
        let mut response = self
            .get(&url, "application/octet-stream")
            .call()
            .map_err(|e| format!("téléchargement de {} impossible : {e}", asset.name))?;
        if response.status().as_u16() != 200 {
            return Err(format!(
                "téléchargement de {} : GitHub a répondu {}",
                asset.name,
                response.status()
            ));
        }
        let mut file = std::fs::File::create(dest).map_err(|e| e.to_string())?;
        let mut reader = response.body_mut().as_reader();
        std::io::copy(&mut reader, &mut file)
            .map_err(|e| format!("téléchargement de {} interrompu : {e}", asset.name))?;
        Ok(())
    }
}

/// Jeton GitHub : `VIGIE_GITHUB_TOKEN`, sinon le fichier `token_file`.
pub fn token(token_file: Option<&Path>) -> Option<String> {
    if let Some(token) = std::env::var("VIGIE_GITHUB_TOKEN")
        .ok()
        .filter(|t| !t.trim().is_empty())
    {
        return Some(token.trim().to_owned());
    }
    let text = std::fs::read_to_string(token_file?).ok()?;
    let token = text.trim();
    (!token.is_empty()).then(|| token.to_owned())
}
