//! Points d'entrée HTTP par framework (Express, Next.js, Flask, Django, Spring, Laravel).

use super::*;

pub(super) static AUTH_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:[a-z_]\w*Auth\w*|[Aa]uth\w*|[a-z_]\w*_auth\w*|(?i:requireUser|requireLogin|",
        r"isLoggedIn|ensureLoggedIn|verifyToken|verifyJwt|jwtRequired|jwt_required|login_r",
        r"equired|current_user|get_current_user|currentUser|getServerSession|getUser|clerk",
        r"Middleware|PreAuthorize|Secured|RolesAllowed|Security\(|middleware\(\s*['\x22]au",
        r"th|protect\w*))",
    ))
    .expect("regex")
});

pub(super) static EXPRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r#"\b(app|router|server|api|routes?)\s*\.\s*(get|post|put|patch|delete|all)\s*\(\s*"#,
        r#"['"`](/[^'"`]*)['"`]([^\n]*)"#,
    ))
    .expect("regex")
});

pub(super) static EXPRESS_GLOBAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(app|router|server)\s*\.\s*use\s*\(([^\n]*)").expect("regex"));

pub(super) static PY_DECORATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*@(\w+)\.(get|post|put|patch|delete|route|api_route)\(\s*['"](/[^'"]*)['"]([^\n]*)"#,
    )
    .expect("regex")
});

pub(super) static PY_METHODS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"methods\s*=\s*\[([^\]]*)\]"#).expect("regex"));

pub(super) static SPRING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?"(/[^"]*)""#)
        .expect("regex")
});

pub(super) static LARAVEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"Route::(get|post|put|patch|delete|any)\(\s*['"]([^'"]+)['"]([^\n]*)"#)
        .expect("regex")
});

pub(super) static NEXT_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"export\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
        .expect("regex")
});

pub(super) fn line_of(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// Route Next.js d'après le chemin du fichier (`app/**/route.ts`,
/// `pages/api/**`).
pub(super) fn next_route(path: &str) -> Option<String> {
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

pub(super) fn visible_or(guarded: bool, otherwise: Guard) -> Guard {
    if guarded { Guard::Visible } else { otherwise }
}

/// Express, Fastify, Hono : `app.get('/x', …)`.
pub(super) fn express_routes(path: &str, code: &str) -> Vec<Route> {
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
pub(super) fn next_routes(path: &str, code: &str) -> Vec<Route> {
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
pub(super) fn decorator_methods(verb: &str, args: &str) -> Vec<String> {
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
pub(super) fn python_routes(path: &str, code: &str) -> Vec<Route> {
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
pub(super) fn django_routes(path: &str, code: &str) -> Vec<Route> {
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
pub(super) fn spring_routes(path: &str, code: &str) -> Vec<Route> {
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
pub(super) fn laravel_routes(path: &str, code: &str) -> Vec<Route> {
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
