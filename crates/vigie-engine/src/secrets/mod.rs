//! Détection de secrets : fichiers du projet (cachés et sorties de build
//! compris : `.env*`, configurations MCP, `dist/`, `.next/`, sourcemaps,
//! Dockerfile…) et **tout l'historique git** (`history`).
//!
//! Chaque constat rappelle qu'un secret exposé doit être révoqué : le retirer
//! du code ne suffit pas (il reste dans l'historique, les forks, les caches).

pub mod detectors;
pub mod history;

use std::collections::HashSet;
use std::path::Path;

use detectors::{
    ASSIGNMENT, DETECTORS, JWT, Level, entropy, is_placeholder, jwt_role, looks_benign, mask,
};

use crate::category::Category;
use crate::types::{FileInput, Issue, Severity};

/// Rappel systématique ajouté à chaque constat de secret.
pub const REVOKE: &str = "RÉVOQUER ET REMPLACER : la suppression du code ne suffit pas";

/// Règles (Herald et Vigie) qui signalent un secret.
pub const SECRET_RULES: &[&str] = &[
    "leaked-secret",
    "hardcoded_secret",
    "hardcoded_password",
    "hardcoded-private-key",
    "private-key-block",
    "committed-env-file",
    "committed-secret-file",
    "dockerfile-hardcoded-secret",
    "secret-detected",
    "secret-in-git-history",
];

/// Taille maximale d'un fichier analysé (les bundles de build dépassent les
/// 500 Ko des fichiers de code).
const MAX_FILE_BYTES: u64 = 5 * 1024 * 1024;

/// Dossiers jamais parcourus (dépendances installées, métadonnées git).
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
];

/// Seuil d'entropie (bits/caractère) de la détection générique.
const ENTROPY_THRESHOLD: f64 = 3.5;

/// Un secret trouvé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Identifiant du détecteur (`aws-access-key`, `entropy`…).
    pub detector: &'static str,
    pub label: &'static str,
    pub critical: bool,
    /// Ligne (1-based).
    pub line: usize,
    /// Secret en clair (jamais affiché : sert à dédoublonner).
    pub secret: String,
}

impl Found {
    /// Empreinte non réversible du secret (déduplication fichiers/historique).
    pub fn fingerprint(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        self.secret.hash(&mut h);
        h.finish()
    }
}

/// Candidat d'une ligne : (détecteur, libellé, critique, secret).
type Candidate = (&'static str, &'static str, bool, String);

/// Secrets d'un texte.
pub fn scan_text(text: &str) -> Vec<Found> {
    let mut out = Vec::new();
    let mut seen: HashSet<(usize, String)> = HashSet::new();
    for (index, line) in text.lines().enumerate() {
        let number = index + 1;
        for (detector, label, critical, secret) in line_candidates(bounded(line)) {
            if seen.insert((number, secret.clone())) {
                out.push(Found {
                    detector,
                    label,
                    critical,
                    line: number,
                    secret,
                });
            }
        }
    }
    out
}

/// Lignes minifiées géantes : bornées pour garder un temps linéaire.
fn bounded(line: &str) -> &str {
    if line.len() > 20_000 {
        &line[..line.floor_char_boundary(20_000)]
    } else {
        line
    }
}

/// Candidats d'une ligne : détecteurs de fournisseurs et JWT, sinon (aucun
/// fournisseur reconnu) détection générique par entropie.
fn line_candidates(line: &str) -> Vec<Candidate> {
    let mut candidates = provider_candidates(line);
    candidates.extend(jwt_candidates(line));
    candidates.retain(|c| !is_placeholder(&c.3));
    if candidates.is_empty() {
        candidates = entropy_candidates(line);
    }
    candidates
}

fn provider_candidates(line: &str) -> Vec<Candidate> {
    let mut out = Vec::new();
    for detector in DETECTORS.iter() {
        for caps in detector.regex.captures_iter(line) {
            let secret = caps
                .name("secret")
                .or_else(|| caps.get(0))
                .map(|m| m.as_str())
                .unwrap_or_default();
            out.push((
                detector.id,
                detector.label,
                detector.level == Level::Critical,
                secret.to_owned(),
            ));
        }
    }
    out
}

fn jwt_candidates(line: &str) -> Vec<Candidate> {
    JWT.find_iter(line)
        .filter_map(|m| match jwt_role(m.as_str()).as_deref() {
            Some("service_role") => Some((
                "supabase-service-role",
                "Clé service_role Supabase (contourne la RLS)",
                true,
                m.as_str().to_owned(),
            )),
            // Clé `anon` Supabase : publique par conception.
            Some("anon") => None,
            _ => Some(("jwt", "Jeton JWT", false, m.as_str().to_owned())),
        })
        .collect()
}

fn entropy_candidates(line: &str) -> Vec<Candidate> {
    ASSIGNMENT
        .captures_iter(line)
        .map(|caps| caps["value"].to_owned())
        .filter(|value| {
            !looks_benign(value) && !is_placeholder(value) && entropy(value) >= ENTROPY_THRESHOLD
        })
        .map(|value| {
            (
                "entropy",
                "Secret probable (valeur à forte entropie)",
                false,
                value,
            )
        })
        .collect()
}

/// Message d'un constat.
pub fn message(found: &Found, origin: Option<&str>) -> String {
    let origin = origin.map(|o| format!(" {o}")).unwrap_or_default();
    format!(
        "{}{origin} : {} — {REVOKE}, puis passez par un gestionnaire de secrets ou une variable d'environnement",
        found.label,
        mask(&found.secret)
    )
}

/// Relevé d'un secret trouvé dans `path`. Dans du code de test, d'exemple ou
/// de documentation, le secret reste signalé (il est peut-être réel) mais en
/// avertissement, avec une confiance moindre.
pub fn to_issue(found: &Found, rule: &str, path: &str, origin: Option<&str>) -> Issue {
    let non_prod = crate::prod_scope::is_non_prod_file(path);
    let mut message = message(found, origin);
    if non_prod {
        message.push_str(" (fichier de test ou d'exemple : vérifier s'il s'agit d'un vrai secret)");
    }
    Issue {
        rule: rule.to_owned(),
        category: Category::Security,
        severity: if found.critical && !non_prod {
            Severity::Error
        } else {
            Severity::Warning
        },
        message,
        line: found.line,
        column: 0,
    }
}

/// Le fichier mérite-t-il une recherche de secrets ? Texte seulement ; les
/// lockfiles (empreintes d'intégrité) sont exclus.
fn wanted(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    // Fichiers de règles `.herald` : leurs tests contiennent des exemples.
    !(name.ends_with(".herald")
        || crate::sca::lockfile::is_lockfile(name)
        || name.ends_with(".lock")
        || name == "Cargo.lock"
        || [
            ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2",
            ".ttf", ".otf", ".svg", ".wasm", ".sqlite", ".db",
        ]
        .iter()
        .any(|ext| name.to_ascii_lowercase().ends_with(ext)))
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().take(8_192).any(|&b| b == 0)
}

/// Secrets des fichiers du projet. Avec `root`, parcourt le disque (fichiers
/// cachés et sorties de build compris) ; sinon, analyse `files`.
pub fn scan_files(root: Option<&Path>, files: &[FileInput]) -> Vec<(String, Found)> {
    let mut out = Vec::new();
    let Some(root) = root else {
        for file in files {
            if wanted(&file.path) {
                out.extend(
                    scan_text(&file.code)
                        .into_iter()
                        .map(|f| (file.path.clone(), f)),
                );
            }
        }
        return out;
    };
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .ignore(false)
        .filter_entry(|entry| {
            !(entry.file_type().is_some_and(|t| t.is_dir())
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| SKIP_DIRS.contains(&name)))
        })
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Ok(relative) = entry.path().strip_prefix(root) else {
            continue;
        };
        let relative = relative.to_string_lossy().replace('\\', "/");
        if !wanted(&relative)
            || entry.metadata().map(|m| m.len()).unwrap_or(u64::MAX) > MAX_FILE_BYTES
        {
            continue;
        }
        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };
        if is_binary(&bytes) {
            continue;
        }
        let text = String::from_utf8_lossy(&bytes);
        out.extend(scan_text(&text).into_iter().map(|f| (relative.clone(), f)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assemble(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn finds_provider_tokens_supabase_service_role_and_entropy() {
        let gh = assemble(&["gh", "p_", "Zq8Lr2Vt6Wm4Kd1Ns9Hb3Jc7Fy5Gx0Pa1Bc2D"]);
        let service = assemble(&[
            "eyJhbGciOiJIUzI1NiJ9",
            ".eyJyb2xlIjoic2VydmljZV9yb2xlIiwiaXNzIjoic3VwYWJhc2UifQ",
            ".c2lnbmF0dXJlc2lnbmF0dXJl",
        ]);
        let anon = assemble(&[
            "eyJhbGciOiJIUzI1NiJ9",
            ".eyJyb2xlIjoiYW5vbiIsImlzcyI6InN1cGFiYXNlIn0",
            ".c2lnbmF0dXJlc2lnbmF0dXJl",
        ]);
        let text = format!(
            "GITHUB_TOKEN={gh}\nSUPABASE_SERVICE_ROLE_KEY={service}\nNEXT_PUBLIC_SUPABASE_ANON_KEY={anon}\napi_secret \
                = \"a8F3kZ9qLmP2xV7wQ1\"\nAPI_KEY=your-api-key-here\n"
        );
        let found = scan_text(&text);
        let ids: Vec<&str> = found.iter().map(|f| f.detector).collect();
        assert!(ids.contains(&"github-token"), "{ids:?}");
        assert!(ids.contains(&"supabase-service-role"), "{ids:?}");
        assert!(ids.contains(&"entropy"), "{ids:?}");
        assert!(
            !found.iter().any(|f| f.line == 3),
            "clé anon publique : {found:?}"
        );
        assert!(!found.iter().any(|f| f.line == 5), "gabarit : {found:?}");
        // Pas de doublon générique sur la ligne du jeton GitHub.
        assert_eq!(found.iter().filter(|f| f.line == 1).count(), 1, "{found:?}");
        let msg = message(&found[0], None);
        assert!(msg.contains(REVOKE));
        assert!(!msg.contains(&gh), "le secret n'apparaît jamais en clair");
    }

    #[test]
    fn walks_hidden_files_build_dirs_and_sourcemaps() {
        let root = std::env::temp_dir().join(format!("vigie-secrets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let key = assemble(&["AKIA", "Z7QW4ERT9YUI3OPL"]);
        for (path, text) in [
            (".env.production", format!("AWS_ACCESS_KEY_ID={key}")),
            (
                ".cursor/mcp.json",
                format!("{{\"env\":{{\"KEY\":\"{key}\"}}}}"),
            ),
            (
                "dist/app.js.map",
                format!("{{\"sourcesContent\":[\"const k='{key}'\"]}}"),
            ),
            ("node_modules/pkg/index.js", format!("const k='{key}'")),
            ("package-lock.json", format!("\"integrity\": \"{key}\"")),
        ] {
            let full = root.join(path);
            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, text).unwrap();
        }
        let found = scan_files(Some(&root), &[]);
        let mut paths: Vec<&str> = found.iter().map(|(p, _)| p.as_str()).collect();
        paths.sort();
        assert_eq!(
            paths,
            [".cursor/mcp.json", ".env.production", "dist/app.js.map"]
        );
        std::fs::remove_dir_all(&root).ok();
    }
}
