//! État de l'interprète C#, registre des méthodes et point d'entrée.

use std::collections::HashMap;

use tree_sitter::{Node, Tree};

use crate::builtins::security::flow::Found;
use crate::builtins::security::flow::summary::Context;
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val, join};

const MAX_DEPTH: usize = 4;
const MAX_STEPS: usize = 300_000;

/// Variables d'une portée, et marqueurs `@genre:variable`.
pub(super) type Env = HashMap<String, Val>;

type Memo = HashMap<(usize, String), (Option<Val>, Vec<Found>)>;

pub(super) const FUNCTION_KINDS: &[&str] = &[
    "method_declaration",
    "constructor_declaration",
    "local_function_statement",
    "lambda_expression",
    "anonymous_method_expression",
];

/// Types liés par le framework qui ne portent pas de texte libre.
const SCALAR_TYPES: &[&str] = &[
    "int",
    "long",
    "short",
    "byte",
    "uint",
    "ulong",
    "ushort",
    "sbyte",
    "double",
    "float",
    "decimal",
    "bool",
    "char",
    "Guid",
    "DateTime",
    "DateTimeOffset",
    "DateOnly",
    "TimeOnly",
    "TimeSpan",
    "CancellationToken",
    "int?",
    "long?",
    "bool?",
    "Guid?",
    "DateTime?",
    "double?",
    "decimal?",
    "ClaimsPrincipal",
    "ILogger",
];

/// Attributs qui lient un paramètre à la requête.
const BINDING_ATTRIBUTES: &[&str] = &[
    "FromQuery",
    "FromBody",
    "FromRoute",
    "FromForm",
    "FromHeader",
    "BindProperty",
];

/// Genre d'objet porté par un paramètre, d'après son type.
pub(super) fn object_kind(ty: &str) -> Option<&'static str> {
    match ty.rsplit('.').next().unwrap_or(ty) {
        "HttpRequest" => Some("req"),
        "HttpContext" => Some("ctx"),
        "HttpResponse" => Some("resp"),
        _ => None,
    }
}

pub(super) fn tag(kind: &str, var: &str) -> String {
    format!("@{kind}:{var}")
}

pub(super) struct Interp<'t> {
    pub src: &'t [u8],
    pub funcs: HashMap<String, Node<'t>>,
    pub found: Vec<Found>,
    pub stack: Vec<usize>,
    pub rets: Vec<Vec<Val>>,
    /// Passe « aléa faible » : la source est `System.Random`.
    pub weak: bool,
    pub ext: Option<Context>,
    pub steps: usize,
    /// Champs et propriétés de la classe (valeurs initiales).
    pub globals: Env,
    memo: Memo,
}

/// Une méthode et ce qui la rend joignable par le client.
pub(super) struct Param {
    pub name: String,
    pub ty: String,
    /// Paramètre lié à la requête (action de contrôleur, `[FromQuery]`…).
    pub bound: bool,
}

impl<'t> Interp<'t> {
    pub fn new(src: &'t [u8], all: &[Node<'t>], weak: bool) -> Self {
        Interp {
            src,
            funcs: by_name(all, src),
            found: Vec::new(),
            stack: Vec::new(),
            rets: vec![Vec::new()],
            weak,
            ext: None,
            steps: 0,
            globals: Env::new(),
            memo: Memo::new(),
        }
    }

    pub fn exhausted(&self) -> bool {
        self.steps > MAX_STEPS * 5
    }

    pub fn text(&self, n: Node) -> &'t str {
        n.utf8_text(self.src).unwrap_or("")
    }

    pub fn report(&mut self, kind: Kinds, at: Node) {
        let p = at.start_position();
        self.found.push(Found {
            kind,
            line: p.row + 1,
            column: p.column + 1,
        });
    }

    pub fn sink(&mut self, kind: Kinds, v: &Val, at: Node) {
        if v.hits(kind) {
            self.report(kind, at);
        }
    }

    pub fn run_function(&mut self, f: Node<'t>, args: Env) -> Option<Val> {
        if self.stack.contains(&f.id()) || self.stack.len() >= MAX_DEPTH {
            return None;
        }
        if !self.stack.is_empty() && self.steps > MAX_STEPS {
            return None;
        }
        let key = (f.id(), memo_key(&args));
        if let Some((ret, found)) = self.memo.get(&key) {
            let (ret, found) = (ret.clone(), found.clone());
            self.found.extend(found);
            return ret;
        }
        let before = self.found.len();
        let ret = self.run_body(f, args);
        let found = self.found[before..].to_vec();
        self.memo.insert(key, (ret.clone(), found));
        ret
    }

    fn run_body(&mut self, f: Node<'t>, args: Env) -> Option<Val> {
        let body = f.child_by_field_name("body")?;
        self.stack.push(f.id());
        self.rets.push(Vec::new());
        let mut env = args;
        if body.kind() == "block" {
            self.exec_block(body, &mut env);
        } else if body.kind() == "arrow_expression_clause" || f.kind() == "lambda_expression" {
            // `x => x.Trim()`, `int M() => 42;`.
            let e = if body.kind() == "arrow_expression_clause" {
                body.named_child(0).unwrap_or(body)
            } else {
                body
            };
            let v = self.eval(e, &mut env);
            if let Some(frame) = self.rets.last_mut() {
                frame.push(v);
            }
        }
        let rets = self.rets.pop().unwrap_or_default();
        self.stack.pop();
        let mut it = rets.into_iter();
        let first = it.next().unwrap_or(CLEAN);
        Some(it.fold(first, |acc, v| join(&acc, &v)))
    }

    /// Paramètres d'une méthode ou d'une lambda.
    pub fn params(&self, f: Node) -> Vec<Param> {
        let Some(ps) = f.child_by_field_name("parameters") else {
            return Vec::new();
        };
        if ps.kind() == "identifier" {
            return vec![Param {
                name: self.text(ps).to_string(),
                ty: String::new(),
                bound: false,
            }];
        }
        let mut c = ps.walk();
        ps.named_children(&mut c)
            .filter(|p| p.kind() == "parameter")
            .filter_map(|p| {
                let name = self.text(p.child_by_field_name("name")?).to_string();
                let ty = p
                    .child_by_field_name("type")
                    .map_or("", |t| self.text(t))
                    .to_string();
                let bound = self
                    .attributes(p)
                    .iter()
                    .any(|a| BINDING_ATTRIBUTES.contains(&a.as_str()));
                Some(Param { name, ty, bound })
            })
            .collect()
    }

    /// Noms des attributs d'un nœud (`[FromQuery]`, `[HttpGet("…")]`).
    pub fn attributes(&self, n: Node) -> Vec<String> {
        let mut out = Vec::new();
        let mut c = n.walk();
        for list in n
            .named_children(&mut c)
            .filter(|l| l.kind() == "attribute_list")
        {
            let mut c2 = list.walk();
            for a in list.named_children(&mut c2) {
                if let Some(name) = a.child_by_field_name("name") {
                    let t = self.text(name);
                    out.push(t.trim_end_matches("Attribute").to_string());
                }
            }
        }
        out
    }

    /// Méthode joignable par une requête : action d'un contrôleur, gestionnaire
    /// d'une page Razor, méthode annotée `[HttpGet]`…
    pub fn is_endpoint(&self, f: Node) -> bool {
        if f.kind() != "method_declaration" {
            return false;
        }
        if self
            .attributes(f)
            .iter()
            .any(|a| a.starts_with("Http") || a == "Route")
        {
            return true;
        }
        let public = {
            let mut c = f.walk();
            f.named_children(&mut c)
                .any(|m| m.kind() == "modifier" && self.text(m) == "public")
        };
        let class = f
            .parent()
            .and_then(|b| b.parent())
            .filter(|c| c.kind() == "class_declaration");
        let controller = class.is_some_and(|c| {
            let base = c
                .named_children(&mut c.walk())
                .find(|b| b.kind() == "base_list")
                .map_or("", |b| self.text(b));
            base.contains("Controller")
                || base.contains("PageModel")
                || self.attributes(c).iter().any(|a| a == "ApiController")
        });
        public && controller && !self.attributes(f).iter().any(|a| a == "NonAction")
    }

    /// Environnement d'entrée : champs de la classe, objets requête reconnus à
    /// leur type, paramètres liés à la requête.
    pub fn entry_env(&self, f: Node, endpoint: bool) -> Env {
        let mut env = self.globals.clone();
        for p in self.params(f) {
            if let Some(kind) = object_kind(&p.ty) {
                env.insert(tag(kind, &p.name), CLEAN);
                continue;
            }
            let scalar = SCALAR_TYPES.contains(&p.ty.as_str())
                || p.ty.ends_with("Service")
                || p.ty.starts_with('I') && p.ty.chars().nth(1).is_some_and(char::is_uppercase);
            if !self.weak && (p.bound || (endpoint && !scalar)) {
                env.insert(p.name, Val::source());
            }
        }
        env
    }
}

fn memo_key(args: &Env) -> String {
    let mut items: Vec<(&String, &Val)> = args.iter().collect();
    items.sort_by(|a, b| a.0.cmp(b.0));
    format!("{items:?}")
}

pub(super) fn collect_funcs<'t>(n: Node<'t>, out: &mut Vec<Node<'t>>) {
    if FUNCTION_KINDS.contains(&n.kind()) {
        out.push(n);
    }
    let mut c = n.walk();
    for child in n.named_children(&mut c) {
        collect_funcs(child, out);
    }
}

pub(super) fn function_name<'t>(f: Node<'t>, src: &'t [u8]) -> Option<&'t str> {
    f.child_by_field_name("name")?.utf8_text(src).ok()
}

fn by_name<'t>(all: &[Node<'t>], src: &'t [u8]) -> HashMap<String, Node<'t>> {
    let mut seen: HashMap<String, Option<Node<'t>>> = HashMap::new();
    for f in all {
        if let Some(name) = function_name(*f, src) {
            seen.entry(name.to_string())
                .and_modify(|e| *e = None)
                .or_insert(Some(*f));
        }
    }
    seen.into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect()
}

/// Analyse un fichier : chaque méthode prise isolément.
pub(in crate::builtins::security::flow) fn analyze(
    code: &str,
    tree: &Tree,
    ext: Option<Context>,
) -> Vec<Found> {
    let src = code.as_bytes();
    let root = tree.root_node();
    let mut all = Vec::new();
    collect_funcs(root, &mut all);
    let mut found = Vec::new();
    for weak in [false, true] {
        let mut it = Interp::new(src, &all, weak);
        it.ext = ext.clone();
        it.read_fields(root);
        // Instructions de premier niveau (`Program.cs` des API minimales).
        let mut top = it.globals.clone();
        for g in super::stmt::children(root)
            .into_iter()
            .filter(|g| g.kind() == "global_statement")
        {
            it.exec(g, &mut top);
        }
        for f in all
            .iter()
            .filter(|f| f.child_by_field_name("name").is_some())
        {
            if it.exhausted() {
                break;
            }
            let env = it.entry_env(*f, it.is_endpoint(*f));
            it.run_function(*f, env);
        }
        if it.exhausted() {
            crate::builtins::security::flow::summary::mark_truncated();
        }
        found.extend(it.found);
    }
    found.sort();
    found.dedup_by_key(|f| (f.kind, f.line));
    found
}
