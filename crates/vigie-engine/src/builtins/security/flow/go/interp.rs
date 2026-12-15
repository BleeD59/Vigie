//! État de l'interprète Go, registre des fonctions et point d'entrée.

use std::collections::HashMap;

use tree_sitter::{Node, Tree};

use crate::builtins::security::flow::Found;
use crate::builtins::security::flow::summary::Context;
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val, join};

/// Profondeur maximale d'analyse à l'appel.
const MAX_DEPTH: usize = 4;

/// Au-delà de ce nombre d'expressions évaluées dans un fichier, les appels
/// ne sont plus analysés à l'intérieur (garde-fou des gros fichiers).
const MAX_STEPS: usize = 300_000;

/// Variables d'une portée, et marqueurs `@genre:variable` (requête,
/// contexte de framework, `ResponseWriter`).
pub(super) type Env = HashMap<String, Val>;

/// Résultat mémorisé d'une fonction pour des arguments donnés.
type Memo = HashMap<(usize, String), (Option<Val>, Vec<Found>)>;

/// Nœuds qui définissent une fonction.
pub(super) const FUNCTION_KINDS: &[&str] =
    &["function_declaration", "method_declaration", "func_literal"];

/// Genre d'objet porté par un paramètre, d'après son type.
pub(super) fn object_kind(ty: &str) -> Option<&'static str> {
    let t = ty.trim_start_matches('*');
    if t.ends_with("http.Request") {
        Some("req")
    } else if t.ends_with("http.ResponseWriter") {
        Some("writer")
    } else if matches!(t, "gin.Context" | "echo.Context" | "fiber.Ctx") {
        Some("ctx")
    } else {
        None
    }
}

/// Marqueur d'objet dans l'environnement : `@req:r`, `@writer:w`…
pub(super) fn tag(kind: &str, var: &str) -> String {
    format!("@{kind}:{var}")
}

pub(super) struct Interp<'t> {
    pub src: &'t [u8],
    /// Fonctions et méthodes du fichier, par nom (noms uniques).
    pub funcs: HashMap<String, Node<'t>>,
    pub found: Vec<Found>,
    pub stack: Vec<usize>,
    pub rets: Vec<Vec<Val>>,
    /// Passe « aléa faible » : la source est `math/rand`.
    pub weak: bool,
    pub ext: Option<Context>,
    pub steps: usize,
    /// Paquets importés : nom local → chemin (`rand` → `math/rand`).
    pub imports: HashMap<String, String>,
    /// Variables et constantes du paquet (niveau fichier).
    pub globals: Env,
    memo: Memo,
}

impl<'t> Interp<'t> {
    pub fn new(src: &'t [u8], root: Node<'t>, all: &[Node<'t>], weak: bool) -> Self {
        let mut it = Interp {
            src,
            funcs: by_name(all, src),
            found: Vec::new(),
            stack: Vec::new(),
            rets: vec![Vec::new()],
            weak,
            ext: None,
            steps: 0,
            imports: HashMap::new(),
            globals: Env::new(),
            memo: Memo::new(),
        };
        it.read_imports(root);
        it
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

    /// `import cr "crypto/rand"` : nom local de chaque paquet.
    fn read_imports(&mut self, root: Node) {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if n.kind() == "import_spec" {
                let path = n.child_by_field_name("path").map_or(String::new(), |p| {
                    self.text(p).trim_matches(['"', '`']).to_string()
                });
                let local = match n.child_by_field_name("name") {
                    Some(name) => self.text(name).to_string(),
                    None => package_name(&path).to_string(),
                };
                self.imports.insert(local, path);
                continue;
            }
            if matches!(
                n.kind(),
                "source_file" | "import_declaration" | "import_spec_list"
            ) {
                let mut c = n.walk();
                stack.extend(n.named_children(&mut c));
            }
        }
    }

    /// Chemin du paquet appelé par ce nom local (s'il n'est pas masqué).
    pub fn package(&self, name: &str, env: &Env) -> Option<&str> {
        if env.contains_key(name) {
            return None;
        }
        self.imports.get(name).map(String::as_str)
    }

    /// Analyse une fonction avec des valeurs d'arguments ; renvoie la fusion
    /// de ses valeurs de retour.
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
        self.exec_block(body, &mut env);
        let rets = self.rets.pop().unwrap_or_default();
        self.stack.pop();
        let mut it = rets.into_iter();
        let first = it.next().unwrap_or(CLEAN);
        Some(it.fold(first, |acc, v| join(&acc, &v)))
    }

    /// Paramètres d'une fonction, dans l'ordre : (nom, type).
    pub fn params(&self, f: Node) -> Vec<(String, String)> {
        let Some(ps) = f.child_by_field_name("parameters") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut c = ps.walk();
        for p in ps.named_children(&mut c) {
            let ty = p
                .child_by_field_name("type")
                .map_or("", |t| self.text(t))
                .to_string();
            let mut c2 = p.walk();
            for name in p.children_by_field_name("name", &mut c2) {
                out.push((self.text(name).to_string(), ty.clone()));
            }
        }
        out
    }

    /// Environnement d'entrée : variables du paquet et objets reconnus à
    /// leur type (`r *http.Request`, `c *gin.Context`, `w http.ResponseWriter`).
    pub fn entry_env(&self, f: Node) -> Env {
        let mut env = self.globals.clone();
        for (name, ty) in self.params(f) {
            if let Some(kind) = object_kind(&ty) {
                env.insert(tag(kind, &name), CLEAN);
            }
        }
        env
    }
}

/// Nom d'un paquet d'après son chemin (`math/rand/v2` → `rand`).
fn package_name(path: &str) -> &str {
    let mut parts = path.rsplit('/');
    let last = parts.next().unwrap_or(path);
    let versioned =
        last.len() > 1 && last.starts_with('v') && last[1..].chars().all(|c| c.is_ascii_digit());
    if versioned {
        parts.next().unwrap_or(last)
    } else {
        last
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

/// Fonctions appelables par leur nom : seulement les noms uniques du fichier.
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

/// Analyse un fichier : chaque fonction et méthode prise isolément.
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
        let mut it = Interp::new(src, root, &all, weak);
        it.ext = ext.clone();
        it.read_globals(root);
        for f in all.iter().filter(|f| f.kind() != "func_literal") {
            if it.exhausted() {
                break;
            }
            let env = it.entry_env(*f);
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
