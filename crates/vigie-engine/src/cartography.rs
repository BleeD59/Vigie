//! Phase 0 — cartographie du projet : langages, frameworks et services
//! détectés dans les manifestes, infrastructure, et **matrice des points
//! d'entrée HTTP** avec la protection visible sur chacun.
//!
//! Tout est lu statiquement, sans exécuter le projet. La colonne
//! « protection » est une indication : une garde appliquée globalement
//! (middleware d'application, proxy, passerelle) peut ne pas être visible.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::language::Language;
use crate::report::IgnoreFile;
use crate::types::FileInput;

mod routes;
pub use routes::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Guard {
    /// Garde d'authentification visible sur la route ou le fichier.
    Visible,
    /// Garde globale visible dans le même fichier (`app.use(auth)`…).
    Global,
    /// Aucune garde visible.
    None,
    /// Non déterminable statiquement (Django, routes déclaratives…).
    Unknown,
}

impl Guard {
    pub const fn label(self) -> &'static str {
        match self {
            Guard::Visible => "garde visible",
            Guard::Global => "garde globale (même fichier)",
            Guard::None => "aucune garde visible",
            Guard::Unknown => "indéterminé",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Route {
    pub method: String,
    pub path: String,
    pub file: String,
    pub line: usize,
    pub framework: &'static str,
    pub guard: Guard,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Cartography {
    /// Langage → nombre de fichiers.
    pub languages: BTreeMap<String, usize>,
    pub frameworks: Vec<String>,
    /// Services tiers et SDK sensibles (BaaS, LLM, paiement, MCP…).
    pub services: Vec<String>,
    pub infrastructure: Vec<String>,
    pub routes: Vec<Route>,
}

impl Cartography {
    pub fn unguarded(&self) -> usize {
        self.routes
            .iter()
            .filter(|r| r.guard == Guard::None)
            .count()
    }
}

/// Paquet → (nom affiché, frameworks ou services).
const PACKAGES: &[(&str, &str, bool)] = &[
    // (paquet, libellé, est un framework)
    ("next", "Next.js", true),
    ("react", "React", true),
    ("vue", "Vue", true),
    ("nuxt", "Nuxt", true),
    ("svelte", "Svelte", true),
    ("@sveltejs/kit", "SvelteKit", true),
    ("@angular/core", "Angular", true),
    ("express", "Express", true),
    ("fastify", "Fastify", true),
    ("koa", "Koa", true),
    ("hono", "Hono", true),
    ("@nestjs/core", "NestJS", true),
    ("django", "Django", true),
    ("flask", "Flask", true),
    ("fastapi", "FastAPI", true),
    ("actix-web", "Actix Web", true),
    ("axum", "Axum", true),
    ("rocket", "Rocket", true),
    ("github.com/gin-gonic/gin", "Gin", true),
    ("github.com/labstack/echo/v4", "Echo", true),
    ("github.com/gofiber/fiber/v2", "Fiber", true),
    ("laravel/framework", "Laravel", true),
    ("symfony/framework-bundle", "Symfony", true),
    ("rails", "Ruby on Rails", true),
    ("@supabase/supabase-js", "Supabase", false),
    ("supabase", "Supabase", false),
    ("firebase", "Firebase", false),
    ("firebase-admin", "Firebase (admin)", false),
    ("openai", "OpenAI", false),
    ("@anthropic-ai/sdk", "Anthropic", false),
    ("anthropic", "Anthropic", false),
    ("@google/genai", "Google Gemini", false),
    ("@mistralai/mistralai", "Mistral", false),
    ("mistralai", "Mistral", false),
    ("langchain", "LangChain", false),
    ("@langchain/core", "LangChain", false),
    ("ai", "Vercel AI SDK", false),
    ("@modelcontextprotocol/sdk", "MCP (SDK)", false),
    ("mcp", "MCP (SDK)", false),
    ("fastmcp", "MCP (FastMCP)", false),
    ("stripe", "Stripe", false),
    ("@prisma/client", "Prisma", false),
    ("drizzle-orm", "Drizzle", false),
    ("mongoose", "MongoDB (Mongoose)", false),
    ("sqlalchemy", "SQLAlchemy", false),
    ("next-auth", "NextAuth", false),
    ("@clerk/nextjs", "Clerk", false),
    ("passport", "Passport", false),
];

fn manifest_packages(root: &Path, rel: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
        return Vec::new();
    };
    let name = rel.rsplit('/').next().unwrap_or(rel);
    match name {
        "package.json" | "composer.json" => crate::util::or_warn(
            serde_json::from_str::<serde_json::Value>(&text).map(|v| {
                ["dependencies", "devDependencies", "require"]
                    .iter()
                    .filter_map(|k| v[*k].as_object())
                    .flat_map(|o| o.keys().cloned())
                    .collect()
            }),
            &format!("cartographie : {rel} illisible"),
        ),
        "requirements.txt" => text
            .lines()
            .filter_map(|l| {
                let l = l.split('#').next()?.trim();
                let n: String = l
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.'))
                    .collect();
                (!n.is_empty()).then(|| n.to_lowercase())
            })
            .collect(),
        "pyproject.toml" | "Cargo.toml" | "go.mod" | "Gemfile" => {
            // Recherche simple des noms connus dans le texte du manifeste.
            PACKAGES
                .iter()
                .filter(|(pkg, _, _)| {
                    let quoted = [
                        format!("\"{pkg}"),
                        format!("'{pkg}"),
                        format!("{pkg} ="),
                        format!("{pkg} v"),
                        format!("{pkg}="),
                    ];
                    quoted.iter().any(|q| text.contains(q.as_str()))
                })
                .map(|(p, _, _)| (*p).to_owned())
                .collect()
        }
        _ => Vec::new(),
    }
}

const MANIFESTS: &[&str] = &[
    "package.json",
    "composer.json",
    "requirements.txt",
    "pyproject.toml",
    "Cargo.toml",
    "go.mod",
    "Gemfile",
];

/// Infrastructure reconnue d'après un fichier du projet.
fn infrastructure_of(path: &str, name: &str) -> Option<&'static str> {
    let yaml = name.ends_with(".yaml") || name.ends_with(".yml");
    let k8s = path.contains("k8s/") || path.contains("kubernetes/") || path.contains("helm/");
    Some(match name {
        "Dockerfile" => "Docker",
        _ if name.ends_with(".dockerfile") => "Docker",
        _ if name.starts_with("docker-compose") || name.starts_with("compose.") => "Docker Compose",
        _ if name.ends_with(".tf") => "Terraform",
        _ if path.starts_with(".github/workflows/") => "GitHub Actions",
        ".gitlab-ci.yml" => "GitLab CI",
        "vercel.json" => "Vercel",
        "netlify.toml" => "Netlify",
        _ if yaml && k8s => "Kubernetes",
        _ => return None,
    })
}

/// Service (BaaS, MCP) reconnu d'après un fichier du projet.
fn service_of(path: &str, name: &str) -> Option<&'static str> {
    // Projet Supabase : `supabase/config.toml`, `supabase/migrations/…` ou
    // `supabase/functions/…` (pas un module de code nommé supabase).
    let segments: Vec<&str> = path.split('/').collect();
    let supabase = segments.windows(2).any(|w| {
        w[0] == "supabase"
            && matches!(
                w[1],
                "config.toml" | "migrations" | "functions" | "seed.sql"
            )
    });
    if supabase {
        Some("Supabase")
    } else if name == "firestore.rules" || name == "firebase.json" {
        Some("Firebase")
    } else if crate::mcp::is_config(path) {
        Some("Configuration MCP")
    } else {
        None
    }
}

/// Frameworks, services et infrastructure d'après les fichiers du projet.
/// Les chemins exclus en bloc par `.vigieignore` (dépôt de test volontairement
/// vulnérable, exemples) ne décrivent pas le projet : ils sont ignorés.
fn detect_stack(root: &Path, c: &mut Cartography, ignore: Option<&IgnoreFile>) {
    use std::collections::BTreeSet;
    let all: Vec<String> = crate::baas::files(root)
        .into_iter()
        .filter(|f| ignore.is_none_or(|i| i.excludes_path(f).is_none()))
        .collect();
    let mut frameworks = BTreeSet::new();
    let mut services = BTreeSet::new();
    let manifests = all
        .iter()
        .filter(|f| MANIFESTS.contains(&f.rsplit('/').next().unwrap_or(f)));
    for rel in manifests {
        for pkg in manifest_packages(root, rel) {
            match PACKAGES.iter().find(|(p, _, _)| *p == pkg) {
                Some((_, label, true)) => frameworks.insert((*label).to_owned()),
                Some((_, label, false)) => services.insert((*label).to_owned()),
                None => false,
            };
        }
    }
    let mut infra = BTreeSet::new();
    for f in &all {
        let name = f.rsplit('/').next().unwrap_or(f);
        infra.extend(infrastructure_of(f, name));
        services.extend(service_of(f, name).map(str::to_owned));
    }
    c.frameworks = frameworks.into_iter().collect();
    c.services = services.into_iter().collect();
    c.infrastructure = infra.into_iter().map(str::to_owned).collect();
}

/// Cartographie du projet, hors chemins exclus en bloc par `.vigieignore`.
pub fn map(root: Option<&Path>, files: &[FileInput], ignore: Option<&IgnoreFile>) -> Cartography {
    let mut c = Cartography::default();
    let excluded = |path: &str| ignore.is_some_and(|i| i.excludes_path(path).is_some());
    for f in files {
        let rel = root
            .and_then(|r| Path::new(&f.path).strip_prefix(r).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| f.path.clone());
        if excluded(&rel) {
            continue;
        }
        if let Some(lang) = Language::from_path(&f.path) {
            *c.languages.entry(format!("{lang:?}")).or_default() += 1;
        }
        c.routes.extend(routes_of(&rel, &f.code));
    }
    if let Some(root) = root {
        detect_stack(root, &mut c, ignore);
    }
    c.routes
        .sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    c
}

#[cfg(test)]
mod tests;
