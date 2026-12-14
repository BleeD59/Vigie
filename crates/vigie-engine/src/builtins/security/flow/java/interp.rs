//! État de l'interprète Java, registre des méthodes et point d'entrée.

use std::collections::HashMap;

use tree_sitter::{Node, Tree};

use crate::builtins::security::flow::Found;
use crate::builtins::security::flow::summary::Context;
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val, join};

/// Profondeur maximale d'analyse à l'appel.
const MAX_DEPTH: usize = 4;

/// Variables d'une portée (et marqueurs `@genre:variable`).
pub(super) type Env = HashMap<String, Val>;

/// Nœuds qui définissent une méthode.
pub(super) const METHOD_KINDS: &[&str] = &[
    "method_declaration",
    "constructor_declaration",
    "lambda_expression",
];

/// Annotations qui font d'un paramètre une donnée du client (Spring, JAX-RS).
const SOURCE_ANNOTATIONS: &[&str] = &[
    "RequestParam",
    "PathVariable",
    "RequestBody",
    "RequestHeader",
    "CookieValue",
    "ModelAttribute",
    "RequestPart",
    "MatrixVariable",
    "QueryParam",
    "PathParam",
    "FormParam",
    "HeaderParam",
    "CookieParam",
];

/// Types convertis par le framework avant l'appel : la valeur reçue ne peut
/// pas contenir de texte arbitraire.
const SCALAR_TYPES: &[&str] = &[
    "int",
    "long",
    "short",
    "byte",
    "double",
    "float",
    "boolean",
    "char",
    "Integer",
    "Long",
    "Short",
    "Byte",
    "Double",
    "Float",
    "Boolean",
    "BigInteger",
    "BigDecimal",
    "UUID",
    "LocalDate",
    "LocalDateTime",
    "Instant",
];

pub(super) struct Interp<'t> {
    pub src: &'t [u8],
    /// Méthodes du fichier appelables par leur nom (noms uniques).
    pub funcs: HashMap<String, Node<'t>>,
    pub found: Vec<Found>,
    /// Méthodes en cours d'analyse (anti-récursion).
    pub stack: Vec<usize>,
    /// Valeurs renvoyées par la méthode en cours (une entrée par cadre).
    pub rets: Vec<Vec<Val>>,
    /// Passe « aléa faible » : la source est `java.util.Random`.
    pub weak: bool,
    /// Résumés des méthodes des autres fichiers du projet.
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

    /// Analyse une méthode avec des valeurs d'arguments ; renvoie la fusion
    /// de ses valeurs de retour.
    pub fn run_function(&mut self, f: Node<'t>, args: Env) -> Option<Val> {
        if self.stack.contains(&f.id()) || self.stack.len() >= MAX_DEPTH {
            return None;
        }
        let body = f.child_by_field_name("body")?;
        self.stack.push(f.id());
        self.rets.push(Vec::new());
        let mut env = args;
        if body.kind() == "block" || body.kind() == "constructor_body" {
            self.exec_block(body, &mut env);
        } else {
            // Lambda à expression : `x -> x + 1`.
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

    /// Paramètres d'une méthode, dans l'ordre : (nom, donnée du client ?).
    pub fn params(&self, f: Node) -> Vec<(String, bool)> {
        let Some(ps) = f.child_by_field_name("parameters") else {
            return Vec::new();
        };
        if ps.kind() == "identifier" {
            return vec![(self.text(ps).to_string(), false)];
        }
        let mut c = ps.walk();
        ps.named_children(&mut c)
            .filter_map(|p| {
                let name = p
                    .child_by_field_name("name")
                    .or_else(|| (p.kind() == "identifier").then_some(p))?;
                Some((self.text(name).to_string(), self.annotated_source(p)))
            })
            .collect()
    }

    /// Paramètre annoté `@RequestParam`, `@PathVariable`, `@QueryParam`…
    /// dont le type peut porter du texte (un `Long id` ne le peut pas).
    fn annotated_source(&self, p: Node) -> bool {
        let ty = p.child_by_field_name("type").map_or("", |t| self.text(t));
        if SCALAR_TYPES.contains(&ty.rsplit('.').next().unwrap_or(ty)) {
            return false;
        }
        let mut c = p.walk();
        let Some(mods) = p.named_children(&mut c).find(|m| m.kind() == "modifiers") else {
            return false;
        };
        let mut c2 = mods.walk();
        mods.named_children(&mut c2).any(|a| {
            a.child_by_field_name("name")
                .is_some_and(|n| SOURCE_ANNOTATIONS.contains(&self.text(n)))
        })
    }

    /// Environnement d'une méthode analysée seule : les paramètres annotés
    /// comme données du client sont souillés.
    fn entry_env(&self, f: Node) -> Env {
        self.params(f)
            .into_iter()
            .filter(|(_, src)| *src)
            .map(|(name, _)| (name, Val::source()))
            .collect()
    }
}

pub(super) fn collect_funcs<'t>(n: Node<'t>, out: &mut Vec<Node<'t>>) {
    if METHOD_KINDS.contains(&n.kind()) {
        out.push(n);
    }
    let mut c = n.walk();
    for child in n.named_children(&mut c) {
        collect_funcs(child, out);
    }
}

/// Nom d'une méthode (les lambdas n'en ont pas).
pub(super) fn function_name<'t>(f: Node<'t>, src: &'t [u8]) -> Option<&'t str> {
    f.child_by_field_name("name")?.utf8_text(src).ok()
}

/// Méthodes appelables par leur nom : seulement les noms uniques du fichier.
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
    let mut all = Vec::new();
    collect_funcs(tree.root_node(), &mut all);
    let mut found = Vec::new();
    for weak in [false, true] {
        let mut it = Interp::new(src, &all, weak);
        it.ext = ext.clone();
        for f in all.iter().filter(|f| f.kind() != "lambda_expression") {
            let env = if weak { Env::new() } else { it.entry_env(*f) };
            it.run_function(*f, env);
        }
        found.extend(it.found);
    }
    found.sort();
    found.dedup_by_key(|f| (f.kind, f.line));
    found
}
