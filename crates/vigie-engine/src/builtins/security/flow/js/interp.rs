//! État de l'interprète JavaScript/TypeScript, registre des fonctions et
//! point d'entrée.

use std::collections::HashMap;

use tree_sitter::{Node, Tree};

use crate::builtins::security::flow::Found;
use crate::builtins::security::flow::summary::Context;
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val, join};

/// Profondeur maximale d'analyse à l'appel.
const MAX_DEPTH: usize = 4;

/// Variables d'une portée.
pub(super) type Env = HashMap<String, Val>;

/// Nœuds qui définissent une fonction.
pub(super) const FUNCTION_KINDS: &[&str] = &[
    "function_declaration",
    "function_expression",
    "function",
    "arrow_function",
    "method_definition",
    "generator_function_declaration",
    "generator_function",
];

pub(super) struct Interp<'t> {
    pub src: &'t [u8],
    /// Fonctions du fichier appelables par leur nom (noms uniques).
    pub funcs: HashMap<String, Node<'t>>,
    pub found: Vec<Found>,
    /// Fonctions en cours d'analyse (anti-récursion).
    pub stack: Vec<usize>,
    /// Valeurs renvoyées par la fonction en cours (une entrée par cadre).
    pub rets: Vec<Vec<Val>>,
    /// Passe « aléa faible » : la source est `Math.random()`.
    pub weak: bool,
    /// Résumés des fonctions des autres fichiers du projet.
    pub ext: Option<Context>,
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
        }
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

    /// Signale `kind` si la valeur est dangereuse pour ce flux.
    pub fn sink(&mut self, kind: Kinds, v: &Val, at: Node) {
        if v.hits(kind) {
            self.report(kind, at);
        }
    }

    /// Analyse une fonction avec des valeurs d'arguments ; renvoie la fusion
    /// de ses valeurs de retour.
    pub fn run_function(&mut self, f: Node<'t>, args: Env) -> Option<Val> {
        if self.stack.contains(&f.id()) || self.stack.len() >= MAX_DEPTH {
            return None;
        }
        let body = f.child_by_field_name("body")?;
        self.stack.push(f.id());
        self.rets.push(Vec::new());
        let mut env = args;
        if body.kind() == "statement_block" {
            self.exec_block(body, &mut env);
        } else {
            // Fonction fléchée à expression : `x => x + 1`.
            let v = self.eval(body, &mut env);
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

    /// Noms des paramètres d'une fonction, dans l'ordre (`x`, `x = 1`,
    /// `...x`, `x: T` ; les motifs déstructurés comptent pour un).
    pub fn params(&self, f: Node) -> Vec<String> {
        let ps = f
            .child_by_field_name("parameters")
            .or_else(|| f.child_by_field_name("parameter"));
        let Some(ps) = ps else {
            return Vec::new();
        };
        if ps.kind() == "identifier" {
            return vec![self.text(ps).to_string()];
        }
        let mut c = ps.walk();
        ps.named_children(&mut c)
            .map(|p| self.param_name(p).unwrap_or_default())
            .collect()
    }

    fn param_name(&self, p: Node) -> Option<String> {
        match p.kind() {
            "identifier" => Some(self.text(p).to_string()),
            "assignment_pattern" => self.param_name(p.child_by_field_name("left")?),
            "rest_pattern" => self.param_name(p.named_child(0)?),
            "required_parameter" | "optional_parameter" => {
                self.param_name(p.child_by_field_name("pattern")?)
            }
            _ => None,
        }
    }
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

/// Nom sous lequel une fonction est appelée : son nom déclaré, ou la
/// variable / propriété qui la reçoit (`const f = () => …`,
/// `exports.f = function …`).
pub(super) fn function_name<'t>(f: Node<'t>, src: &'t [u8]) -> Option<&'t str> {
    if let Some(n) = f.child_by_field_name("name") {
        return n.utf8_text(src).ok();
    }
    let parent = f.parent()?;
    let target = match parent.kind() {
        "variable_declarator" => parent.child_by_field_name("name")?,
        "assignment_expression" => {
            let left = parent.child_by_field_name("left")?;
            left.child_by_field_name("property").unwrap_or(left)
        }
        "pair" => parent.child_by_field_name("key")?,
        _ => return None,
    };
    matches!(target.kind(), "identifier" | "property_identifier")
        .then(|| target.utf8_text(src).ok())
        .flatten()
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

/// Analyse un fichier : le module, puis chaque fonction prise isolément.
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
        let mut env = Env::new();
        it.exec_block(root, &mut env);
        for f in &all {
            it.run_function(*f, Env::new());
        }
        found.extend(it.found);
    }
    found.sort();
    found.dedup_by_key(|f| (f.kind, f.line));
    found
}
