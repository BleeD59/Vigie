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
use crate::types::FileInput;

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

static AUTH_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:[a-z_]\w*Auth\w*|[Aa]uth\w*|[a-z_]\w*_auth\w*|(?i:requireUser|requireLogin|",
        r"isLoggedIn|ensureLoggedIn|verifyToken|verifyJwt|jwtRequired|jwt_required|login_r",
        r"equired|current_user|get_current_user|currentUser|getServerSession|getUser|clerk",
        r"Middleware|PreAuthorize|Secured|RolesAllowed|Security\(|middleware\(\s*['\x22]au",
        r"th|protect\w*))",
    ))
    .expect("regex")
});

static EXPRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"\b(app|router|server|api|routes?)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*"#,
        r#"['"`](/[^'"`]*)['"`]([^\n]*)"#,
    ))
    .expect("regex")
});
static EXPRESS_GLOBAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(app|router|server)\s*\.\s*use\s*\(([^\n]*)").expect("regex"));
static PY_DECORATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*@(\w+)\.(get|post|put|patch|delete|route|api_route)\(\s*['"](/[^'"]*)['"]([^\n]*)"#,
    )
    .expect("regex")
});
static PY_METHODS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"methods\s*=\s*\[([^\]]*)\]"#).expect("regex"));
static SPRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?"(/[^"]*)""#)
        .expect("regex")
});
static LARAVEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]+)['"]([^\n]*)"#)
        .expect("regex")
});
static NEXT_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
        .expect("regex")
});

fn line_of(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// Route Next.js d'après le chemin du fichier (`app/**/route.ts`,
/// `pages/api/**`).
fn next_route(path: &str) -> Option<String> {
    let p = path.replace('\\', "/");
    let strip_ext = |s: &str| {
        s.rsplit_once('.')
            .map(|(a, _)| a.to_owned())
            .unwrap_or_else(|| s.to_owned())
    };
    if let Some(i) = p.find("pages/api/") {
        let rest = strip_ext(&p[i + "pages/".len()..]);
        let rest = rest.trim_end_matches("/index");
        return Some(format!("/{rest}"));
    }
    if (p.ends_with("/route.ts") || p.ends_with("/route.js") || p.ends_with("/route.tsx"))
        && let Some(i) = p.find("app/")
    {
        let dir = &p[i + "app".len()..p.rfind('/')?];
        let segs: Vec<&str> = dir
            .split('/')
            .filter(|s| !s.is_empty() && !(s.starts_with('(') && s.ends_with(')')))
            .collect();
        return Some(format!("/{}", segs.join("/")));
    }
    None
}

/// Points d'entrée HTTP d'un fichier.
pub fn routes_of(path: &str, code: &str) -> Vec<Route> {
    match Language::from_path(path) {
        Some(Language::JavaScript | Language::TypeScript) => {
            let mut out = express_routes(path, code);
            out.extend(next_routes(path, code));
            out
        }
        Some(Language::Python) => {
            let mut out = python_routes(path, code);
            if path.ends_with("urls.py") {
                out.extend(django_routes(path, code));
            }
            out
        }
        Some(Language::Java | Language::Kotlin) => spring_routes(path, code),
        Some(Language::Php) => laravel_routes(path, code),
        _ => Vec::new(),
    }
}

fn visible_or(guarded: bool, otherwise: Guard) -> Guard {
    if guarded { Guard::Visible } else { otherwise }
}

/// Express, Fastify, Hono : `app.get('/x', …)`.
fn express_routes(path: &str, code: &str) -> Vec<Route> {
    let global = EXPRESS_GLOBAL
        .captures_iter(code)
        .any(|c| AUTH_WORD.is_match(&c[2]));
    let fallback = if global { Guard::Global } else { Guard::None };
    EXPRESS
        .captures_iter(code)
        .map(|c| Route {
            method: c[2].to_uppercase(),
            path: c[3].to_owned(),
            file: path.to_owned(),
            line: line_of(code, c.get_match().start()),
            framework: "Express/Fastify/Hono",
            guard: visible_or(AUTH_WORD.is_match(&c[4]), fallback),
        })
        .collect()
}

/// Next.js : route d'après le chemin, méthodes exportées.
fn next_routes(path: &str, code: &str) -> Vec<Route> {
    let Some(route) = next_route(path) else {
        return Vec::new();
    };
    let methods: Vec<String> = if path.contains("pages/api/") {
        vec!["ANY".into()]
    } else {
        NEXT_EXPORT
            .captures_iter(code)
            .map(|c| c[1].to_owned())
            .collect()
    };
    let guard = visible_or(AUTH_WORD.is_match(code), Guard::None);
    methods
        .into_iter()
        .map(|method| Route {
            method,
            path: route.clone(),
            file: path.to_owned(),
            line: 1,
            framework: "Next.js",
            guard,
        })
        .collect()
}

/// Méthodes d'un décorateur Flask/FastAPI (`route(..., methods=[...])`).
fn decorator_methods(verb: &str, args: &str) -> Vec<String> {
    if verb != "route" && verb != "api_route" {
        return vec![verb.to_uppercase()];
    }
    PY_METHODS
        .captures(args)
        .map(|m| {
            m[1].split(',')
                .map(|s| s.trim().trim_matches(['"', '\'']).to_uppercase())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_else(|| vec!["GET".into()])
}

/// Flask, FastAPI : décorateurs de route.
fn python_routes(path: &str, code: &str) -> Vec<Route> {
    let lines: Vec<&str> = code.lines().collect();
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(c) = PY_DECORATOR.captures(line) else {
            continue;
        };
        // Décorateurs voisins et signature de la fonction.
        let window: String = lines[i.saturating_sub(3)..(i + 6).min(lines.len())].join("\n");
        let guard = visible_or(
            AUTH_WORD.is_match(&c[4]) || AUTH_WORD.is_match(&window),
            Guard::None,
        );
        out.extend(
            decorator_methods(&c[2], &c[4])
                .into_iter()
                .map(|method| Route {
                    method,
                    path: c[3].to_owned(),
                    file: path.to_owned(),
                    line: i + 1,
                    framework: "Flask/FastAPI",
                    guard,
                }),
        );
    }
    out
}

/// Django : `path(...)` d'un `urls.py`.
fn django_routes(path: &str, code: &str) -> Vec<Route> {
    static DJANGO: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]"#).expect("regex"));
    DJANGO
        .captures_iter(code)
        .map(|c| Route {
            method: "ANY".into(),
            path: format!("/{}", c[1].trim_start_matches('^')),
            file: path.to_owned(),
            line: line_of(code, c.get_match().start()),
            framework: "Django",
            guard: Guard::Unknown,
        })
        .collect()
}

/// Spring : annotations `@GetMapping("/x")`…
fn spring_routes(path: &str, code: &str) -> Vec<Route> {
    SPRING
        .captures_iter(code)
        .map(|c| {
            let m = c.get_match();
            let start = m.start().saturating_sub(300);
            let around = &code[start..(m.end() + 300).min(code.len())];
            Route {
                method: match &c[1] {
                    "Request" => "ANY".into(),
                    v => v.to_uppercase(),
                },
                path: c[2].to_owned(),
                file: path.to_owned(),
                line: line_of(code, m.start()),
                framework: "Spring",
                guard: visible_or(AUTH_WORD.is_match(around), Guard::Unknown),
            }
        })
        .collect()
}

/// Laravel : `Route::get('/x', …)`.
fn laravel_routes(path: &str, code: &str) -> Vec<Route> {
    LARAVEL
        .captures_iter(code)
        .map(|c| Route {
            method: c[1].to_uppercase(),
            path: c[2].to_owned(),
            file: path.to_owned(),
            line: line_of(code, c.get_match().start()),
            framework: "Laravel",
            guard: visible_or(AUTH_WORD.is_match(&c[3]), Guard::Unknown),
        })
        .collect()
}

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
    if path.contains("supabase/") {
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
fn detect_stack(root: &Path, c: &mut Cartography) {
    use std::collections::BTreeSet;
    let all = crate::baas::files(root);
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

/// Cartographie du projet.
pub fn map(root: Option<&Path>, files: &[FileInput]) -> Cartography {
    let mut c = Cartography::default();
    for f in files {
        if let Some(lang) = Language::from_path(&f.path) {
            *c.languages.entry(format!("{lang:?}")).or_default() += 1;
        }
        let rel = root
            .and_then(|r| Path::new(&f.path).strip_prefix(r).ok())
            .map(|p| p.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|| f.path.clone());
        c.routes.extend(routes_of(&rel, &f.code));
    }
    if let Some(root) = root {
        detect_stack(root, &mut c);
    }
    c.routes
        .sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    c
}

#[cfg(test)]
mod tests;
