//! Analyse de taint intra-fonction (dataflow léger) : suit une donnée non
//! fiable (source) depuis son entrée, à travers les affectations de variables,
//! jusqu'à une opération dangereuse (sink). Couvre les flux OWASP les plus
//! importants : injection de commande, de code (eval), SQL et XSS.
//!
//! Portée : par fonction (les variables ne « fuient » pas d'une fonction à
//! l'autre). Propagation par fixpoint sur les affectations. Un appel à un
//! sanitizer connu sur la ligne neutralise le flux.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use tree_sitter::{Node, Tree};

use crate::category::Category;
use crate::language::Language;
use crate::types::{Issue, Severity};

struct LangSpec {
    sink: &'static Regex,
    source: &'static Regex,
    sani: &'static Regex,
}

struct Cfg {
    rule: &'static str,
    msg: &'static str,
    /// Le flux ne compte que s'il passe par une construction de chaîne
    /// (concat / template / format). Réservé à SQL pour écarter les requêtes
    /// paramétrées (input passé en paramètre lié, pas concaténé).
    require_concat: bool,
    js: Option<LangSpec>,
    py: Option<LangSpec>,
}

// ───────────────────────── briques communes ─────────────────────────

static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:const\s+|let\s+|var\s+)?([A-Za-z_$][\w$]*)\s*=\s*([^=].*)$").unwrap()
});
// Marqueurs de construction de chaîne (injection par concaténation).
static CONCAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\+|\$\{|\.format\s*\(|%\s|f["']"#).unwrap());

static JS_SOURCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?:req|request|ctx|context)\s*\.\s*(?:body|query|params|headers|cookies)\b|\bpro",
        r"cess\.argv\b|\blocation\.(?:search|hash|href)\b|\bdocument\.(?:URL|cookie|referr",
        r"er)\b|\bwindow\.name\b",
    ))
    .unwrap()
});
static PY_SOURCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\brequest\.(?:args|form|json|data|values|GET|POST|headers|cookies|files)\b|\bsys",
        r"\.argv\b|\binput\s*\(|\bflask\.request\b",
    ))
    .unwrap()
});
static JS_SANI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\b(?:parseInt|parseFloat|Number|encodeURIComponent|encodeURI|escapeHtml|sanitize",
        r"\w*|validator\.\w+|DOMPurify|zod\.|Joi\.|yup\.)\s*\(",
    ))
    .unwrap()
});
static PY_SANI: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:int|float|shlex\.quote|bleach\.clean|markupsafe\.escape|re\.escape)\s*\(")
        .unwrap()
});

// ───────────────────────── sinks par flux ─────────────────────────

static CMD_JS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:child_process\s*\.\s*)?(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(",
    )
    .unwrap()
});
static CMD_PY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\bos\.(?:system|popen)\s*\(|\bsubprocess\.(?:call|run|Popen|check_output|check_c",
        r"all|getoutput)\s*\(",
    ))
    .unwrap()
});
static CODE_JS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\beval\s*\(|\bnew\s+Function\s*\(").unwrap());
static CODE_PY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\beval\s*\(|\bexec\s*\(|\b__import__\s*\(").unwrap());
static XSS_JS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\.\s*innerHTML\s*=|\.\s*outerHTML\s*=|\bdocument\.write(?:ln)?\s*\(|\binsertAdja",
        r"centHTML\s*\(",
    ))
    .unwrap()
});
static SQL_JS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.\s*(?:query|execute|exec|raw)\s*\(").unwrap());
static SQL_PY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.\s*(?:execute|executemany|raw)\s*\(").unwrap());

// ───────────────────────── moteur ─────────────────────────

fn ident_refs(text: &str, set: &HashSet<String>) -> bool {
    if set.is_empty() {
        return false;
    }
    let b = text.as_bytes();
    let (n, mut i) = (b.len(), 0);
    while i < n {
        let c = b[i];
        if c.is_ascii_alphabetic() || c == b'_' || c == b'$' {
            let start = i;
            i += 1;
            while i < n && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$') {
                i += 1;
            }
            if set.contains(&text[start..i]) {
                return true;
            }
        } else {
            i += 1;
        }
    }
    false
}

fn is_fn(kind: &str, lang: Language) -> bool {
    match lang {
        Language::Python => kind == "function_definition",
        _ => matches!(
            kind,
            "function_declaration"
                | "function_expression"
                | "arrow_function"
                | "method_definition"
                | "generator_function_declaration"
                | "function"
        ),
    }
}

fn collect_fns<'a>(node: Node<'a>, lang: Language, out: &mut Vec<Node<'a>>) {
    if is_fn(node.kind(), lang) {
        out.push(node);
    }
    let mut c = node.walk();
    for child in node.children(&mut c) {
        collect_fns(child, lang, out);
    }
}

fn scan_scope(text: &str, base_row: usize, spec: &LangSpec, cfg: &Cfg, out: &mut Vec<Issue>) {
    let mut tainted: HashSet<String> = HashSet::new();
    let mut tainted_c: HashSet<String> = HashSet::new();

    // Fixpoint : propage la souillure à travers les affectations.
    loop {
        let mut changed = false;
        for line in text.lines() {
            if let Some(c) = ASSIGN.captures(line) {
                let (var, rhs) = (&c[1], &c[2]);
                if spec.sani.is_match(rhs) {
                    continue;
                }
                let src = spec.source.is_match(rhs);
                let reft = ident_refs(rhs, &tainted);
                if (src || reft) && !tainted.contains(var) {
                    tainted.insert(var.to_string());
                    changed = true;
                }
                let refc = ident_refs(rhs, &tainted_c);
                let concat_flow = (src || reft) && CONCAT.is_match(rhs);
                if (concat_flow || refc) && !tainted_c.contains(var) {
                    tainted_c.insert(var.to_string());
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let set = if cfg.require_concat {
        &tainted_c
    } else {
        &tainted
    };
    for (i, line) in text.lines().enumerate() {
        let Some(m) = spec.sink.find(line) else {
            continue;
        };
        if spec.sani.is_match(line) {
            continue;
        }
        let direct = spec.source.is_match(line) && (!cfg.require_concat || CONCAT.is_match(line));
        if direct || ident_refs(line, set) {
            out.push(Issue {
                rule: cfg.rule.to_string(),
                category: Category::Security,
                severity: Severity::Error,
                message: cfg.msg.to_string(),
                line: base_row + i + 1,
                column: m.start() + 1,
            });
        }
    }
}

fn run(code: &str, tree: Option<&Tree>, lang: Language, cfg: &Cfg) -> Vec<Issue> {
    let spec = match lang {
        Language::JavaScript | Language::TypeScript => cfg.js.as_ref(),
        Language::Python => cfg.py.as_ref(),
        _ => None,
    };
    let (Some(spec), Some(tree)) = (spec, tree) else {
        return Vec::new();
    };

    let root = tree.root_node();
    let mut fns = Vec::new();
    collect_fns(root, lang, &mut fns);

    let mut out = Vec::new();
    let bytes = code.as_bytes();
    if fns.is_empty() {
        // Pas de fonction : tout le fichier est un seul scope.
        scan_scope(code, 0, spec, cfg, &mut out);
    } else {
        for f in fns {
            let text = f.utf8_text(bytes).unwrap_or("");
            scan_scope(text, f.start_position().row, spec, cfg, &mut out);
        }
    }
    out.sort_by_key(|i| (i.line, i.column));
    out.dedup_by_key(|i| (i.line, i.column));
    out
}

// ───────────────────────── points d'entrée ─────────────────────────

pub fn check_command_injection(code: &str, tree: Option<&Tree>, lang: Language) -> Vec<Issue> {
    run(
        code,
        tree,
        lang,
        &Cfg {
            rule: "taint-command-injection",
            msg: "Injection de commande : une entrée non fiable atteint exec/spawn/os.system — \
                un attaquant peut exécuter des commandes arbitraires ; évite le shell, passe les \
                arguments en tableau et valide l'entrée",
            require_concat: false,
            js: Some(LangSpec {
                sink: &CMD_JS,
                source: &JS_SOURCE,
                sani: &JS_SANI,
            }),
            py: Some(LangSpec {
                sink: &CMD_PY,
                source: &PY_SOURCE,
                sani: &PY_SANI,
            }),
        },
    )
}

pub fn check_code_injection(code: &str, tree: Option<&Tree>, lang: Language) -> Vec<Issue> {
    run(
        code,
        tree,
        lang,
        &Cfg {
            rule: "taint-code-injection",
            msg: "Injection de code : une entrée non fiable atteint eval/Function/exec — \
                exécution de code arbitraire ; n'évalue jamais d'entrée, utilise un parseur \
                (JSON.parse) ou une table de dispatch",
            require_concat: false,
            js: Some(LangSpec {
                sink: &CODE_JS,
                source: &JS_SOURCE,
                sani: &JS_SANI,
            }),
            py: Some(LangSpec {
                sink: &CODE_PY,
                source: &PY_SOURCE,
                sani: &PY_SANI,
            }),
        },
    )
}

pub fn check_xss(code: &str, tree: Option<&Tree>, lang: Language) -> Vec<Issue> {
    run(
        code,
        tree,
        lang,
        &Cfg {
            rule: "taint-xss",
            msg: "XSS : une entrée non fiable atteint innerHTML/document.write — injection de \
                script dans la page ; utilise textContent ou échappe/assainis (DOMPurify)",
            require_concat: false,
            js: Some(LangSpec {
                sink: &XSS_JS,
                source: &JS_SOURCE,
                sani: &JS_SANI,
            }),
            py: None,
        },
    )
}

pub fn check_sql_injection(code: &str, tree: Option<&Tree>, lang: Language) -> Vec<Issue> {
    run(
        code,
        tree,
        lang,
        &Cfg {
            rule: "taint-sql-injection",
            msg: "Injection SQL : une entrée non fiable est concaténée dans une requête puis \
                exécutée — utilise des requêtes paramétrées (placeholders), jamais de \
                concaténation",
            require_concat: true,
            js: Some(LangSpec {
                sink: &SQL_JS,
                source: &JS_SOURCE,
                sani: &JS_SANI,
            }),
            py: Some(LangSpec {
                sink: &SQL_PY,
                source: &PY_SOURCE,
                sani: &PY_SANI,
            }),
        },
    )
}

#[cfg(test)]
mod tests;
