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
    let mut out = Vec::new();
    let lang = Language::from_path(path);
    let file_guard = AUTH_WORD.is_match(code);
    match lang {
        Some(Language::JavaScript | Language::TypeScript) => {
            let global = EXPRESS_GLOBAL
                .captures_iter(code)
                .any(|c| AUTH_WORD.is_match(&c[2]));
            for c in EXPRESS.captures_iter(code) {
                let m = c.get(0).expect("match");
                let guard = if AUTH_WORD.is_match(&c[4]) {
                    Guard::Visible
                } else if global {
                    Guard::Global
                } else {
                    Guard::None
                };
                out.push(Route {
                    method: c[2].to_uppercase(),
                    path: c[3].to_owned(),
                    file: path.to_owned(),
                    line: line_of(code, m.start()),
                    framework: "Express/Fastify/Hono",
                    guard,
                });
            }
            if let Some(route) = next_route(path) {
                let methods: Vec<String> = if path.contains("pages/api/") {
                    vec!["ANY".into()]
                } else {
                    NEXT_EXPORT
                        .captures_iter(code)
                        .map(|c| c[1].to_owned())
                        .collect()
                };
                for method in methods {
                    out.push(Route {
                        method,
                        path: route.clone(),
                        file: path.to_owned(),
                        line: 1,
                        framework: "Next.js",
                        guard: if file_guard {
                            Guard::Visible
                        } else {
                            Guard::None
                        },
                    });
                }
            }
        }
        Some(Language::Python) => {
            let lines: Vec<&str> = code.lines().collect();
            for (i, line) in lines.iter().enumerate() {
                let Some(c) = PY_DECORATOR.captures(line) else {
                    continue;
                };
                let verb = &c[2];
                let methods: Vec<String> = if verb == "route" || verb == "api_route" {
                    PY_METHODS
                        .captures(&c[4])
                        .map(|m| {
                            m[1].split(',')
                                .map(|s| s.trim().trim_matches(['"', '\'']).to_uppercase())
                                .filter(|s| !s.is_empty())
                                .collect()
                        })
                        .unwrap_or_else(|| vec!["GET".into()])
                } else {
                    vec![verb.to_uppercase()]
                };
                // Décorateurs voisins et signature de la fonction.
                let window: String =
                    lines[i.saturating_sub(3)..(i + 6).min(lines.len())].join("\n");
                let guard = if AUTH_WORD.is_match(&c[4]) || AUTH_WORD.is_match(&window) {
                    Guard::Visible
                } else {
                    Guard::None
                };
                for method in methods {
                    out.push(Route {
                        method,
                        path: c[3].to_owned(),
                        file: path.to_owned(),
                        line: i + 1,
                        framework: "Flask/FastAPI",
                        guard,
                    });
                }
            }
            if path.ends_with("urls.py") {
                static DJANGO: LazyLock<Regex> = LazyLock::new(|| {
                    Regex::new(r#"\b(?:re_)?path\(\s*r?['"]([^'"]*)['"]"#).expect("regex")
                });
                for c in DJANGO.captures_iter(code) {
                    let m = c.get(0).expect("match");
                    out.push(Route {
                        method: "ANY".into(),
                        path: format!("/{}", c[1].trim_start_matches('^')),
                        file: path.to_owned(),
                        line: line_of(code, m.start()),
                        framework: "Django",
                        guard: Guard::Unknown,
                    });
                }
            }
        }
        Some(Language::Java | Language::Kotlin) => {
            for c in SPRING.captures_iter(code) {
                let m = c.get(0).expect("match");
                let start = m.start().saturating_sub(300);
                let around = &code[start..(m.end() + 300).min(code.len())];
                out.push(Route {
                    method: match &c[1] {
                        "Request" => "ANY".into(),
                        v => v.to_uppercase(),
                    },
                    path: c[2].to_owned(),
                    file: path.to_owned(),
                    line: line_of(code, m.start()),
                    framework: "Spring",
                    guard: if AUTH_WORD.is_match(around) {
                        Guard::Visible
                    } else {
                        Guard::Unknown
                    },
                });
            }
        }
        Some(Language::Php) => {
            for c in LARAVEL.captures_iter(code) {
                let m = c.get(0).expect("match");
                out.push(Route {
                    method: c[1].to_uppercase(),
                    path: c[2].to_owned(),
                    file: path.to_owned(),
                    line: line_of(code, m.start()),
                    framework: "Laravel",
                    guard: if AUTH_WORD.is_match(&c[3]) {
                        Guard::Visible
                    } else {
                        Guard::Unknown
                    },
                });
            }
        }
        _ => {}
    }
    out
}

fn manifest_packages(root: &Path, rel: &str) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(root.join(rel)) else {
        return Vec::new();
    };
    let name = rel.rsplit('/').next().unwrap_or(rel);
    match name {
        "package.json" | "composer.json" => serde_json::from_str::<serde_json::Value>(&text)
            .ok()
            .map(|v| {
                ["dependencies", "devDependencies", "require"]
                    .iter()
                    .filter_map(|k| v[*k].as_object())
                    .flat_map(|o| o.keys().cloned())
                    .collect()
            })
            .unwrap_or_default(),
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
        let all = crate::baas::files(root);
        let mut frameworks = std::collections::BTreeSet::new();
        let mut services = std::collections::BTreeSet::new();
        for rel in all.iter().filter(|f| {
            matches!(
                f.rsplit('/').next().unwrap_or(f),
                "package.json"
                    | "composer.json"
                    | "requirements.txt"
                    | "pyproject.toml"
                    | "Cargo.toml"
                    | "go.mod"
                    | "Gemfile"
            )
        }) {
            for pkg in manifest_packages(root, rel) {
                if let Some((_, label, is_fw)) = PACKAGES.iter().find(|(p, _, _)| *p == pkg) {
                    if *is_fw {
                        frameworks.insert((*label).to_owned());
                    } else {
                        services.insert((*label).to_owned());
                    }
                }
            }
        }
        let mut infra = std::collections::BTreeSet::new();
        for f in &all {
            let name = f.rsplit('/').next().unwrap_or(f);
            if name == "Dockerfile" || name.ends_with(".dockerfile") {
                infra.insert("Docker");
            }
            if name.starts_with("docker-compose") || name.starts_with("compose.") {
                infra.insert("Docker Compose");
            }
            if name.ends_with(".tf") {
                infra.insert("Terraform");
            }
            if f.starts_with(".github/workflows/") {
                infra.insert("GitHub Actions");
            }
            if name == ".gitlab-ci.yml" {
                infra.insert("GitLab CI");
            }
            if f.contains("supabase/") {
                services.insert("Supabase".into());
            }
            if name == "firestore.rules" || name == "firebase.json" {
                services.insert("Firebase".into());
            }
            if crate::mcp::is_config(f) {
                services.insert("Configuration MCP".into());
            }
            if name == "vercel.json" {
                infra.insert("Vercel");
            }
            if name == "netlify.toml" {
                infra.insert("Netlify");
            }
            if (name.ends_with(".yaml") || name.ends_with(".yml"))
                && (f.contains("k8s/") || f.contains("kubernetes/") || f.contains("helm/"))
            {
                infra.insert("Kubernetes");
            }
        }
        c.frameworks = frameworks.into_iter().collect();
        c.services = services.into_iter().collect();
        c.infrastructure = infra.into_iter().map(str::to_owned).collect();
    }
    c.routes
        .sort_by(|a, b| a.file.cmp(&b.file).then(a.line.cmp(&b.line)));
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn express_routes_and_guards() {
        let code = "const app = express();\napp.get('/health', (req, res) => \
            res.send('ok'));\napp.post('/factures', requireAuth, \
            creer);\nrouter.delete(\"/factures/:id\", supprimer);\n";
        let r = routes_of("src/server.js", code);
        assert_eq!(r.len(), 3);
        assert_eq!(
            (r[0].method.as_str(), r[0].path.as_str(), r[0].guard),
            ("GET", "/health", Guard::None)
        );
        assert_eq!(r[1].guard, Guard::Visible);
        assert_eq!(r[2].line, 4);
        let global = routes_of("s.js", "app.use(authMiddleware);\napp.get('/x', h);\n");
        assert_eq!(global[0].guard, Guard::Global);
    }

    #[test]
    fn python_and_next_routes() {
        let code = "@app.post(\"/items\")\nasync def create(item: Item, \
            user=Depends(get_current_user)):\n    pass\n\n@bp.route('/admin', \
            methods=['GET', 'POST'])\ndef admin():\n    pass\n";
        let r = routes_of("api/main.py", code);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].guard, Guard::Visible);
        assert_eq!(r[1].method, "GET");
        assert_eq!(r[2].method, "POST");
        let n = routes_of(
            "web/app/api/(prive)/factures/[id]/route.ts",
            "export async function GET(req) {}\nexport async function DELETE(req) {}\n",
        );
        assert_eq!(n.len(), 2);
        assert_eq!(n[0].path, "/api/factures/[id]");
        assert_eq!(n[0].guard, Guard::None);
        let p = routes_of(
            "pages/api/users/index.ts",
            "export default function h(req, res) { const s = await getServerSession(); }",
        );
        assert_eq!(p[0].path, "/api/users");
        assert_eq!(p[0].guard, Guard::Visible);
    }

    #[test]
    fn spring_and_laravel() {
        let r = routes_of(
            "A.java",
            "@PreAuthorize(\"hasRole('ADMIN')\")\n@DeleteMapping(\"/users/{id}\")\npublic void del() {}",
        );
        assert_eq!(r[0].method, "DELETE");
        assert_eq!(r[0].guard, Guard::Visible);
        let l = routes_of(
            "routes/web.php",
            "Route::post('/pay', [Pay::class, 'go'])->middleware('auth');\nRoute::get('/', fn() => view('home'));",
        );
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].guard, Guard::Visible);
        assert_eq!(l[1].guard, Guard::Unknown);
    }
}
