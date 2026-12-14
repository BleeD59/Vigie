//! État de l'interprète, registre des fonctions et point d'entrée.

use std::collections::HashMap;

use tree_sitter::{Node, Tree};

use crate::builtins::security::flow::Found;
use crate::builtins::security::flow::summary::Context;
use crate::builtins::security::flow::value::{Kinds, Val};

/// Profondeur maximale d'analyse à l'appel (fonction appelant une fonction…).
const MAX_DEPTH: usize = 4;

/// Variables d'une portée. `None` après un `return`/`raise` : la branche est
/// morte et ne compte pas dans la fusion.
pub(super) type Env = HashMap<String, Val>;

pub(super) struct Interp<'t> {
    pub src: &'t [u8],
    /// Fonctions du fichier, par nom (les méthodes aussi).
    pub funcs: HashMap<String, Node<'t>>,
    pub found: Vec<Found>,
    /// Pile des fonctions en cours d'analyse à l'appel (anti-récursion).
    pub stack: Vec<usize>,
    /// Valeurs renvoyées par la fonction en cours (une entrée par cadre).
    pub rets: Vec<Vec<Val>>,
    /// La fonction en cours est une route HTTP (ce qu'elle renvoie part au
    /// navigateur) ; avec son chemin quand il est fixe (sans `<param>`).
    pub route: Vec<Option<Route>>,
    /// Passe « aléa faible » : la source est `random.*`, pas la requête.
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
            route: vec![None],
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

    pub fn in_route(&self) -> bool {
        !self.weak && matches!(self.route.last(), Some(Some(_)))
    }

    /// Chemin fixe de la route en cours : `request.path` vaut exactement ça.
    pub fn static_path(&self) -> Option<&str> {
        self.route.last()?.as_ref()?.path.as_deref()
    }

    /// Analyse une fonction avec des valeurs d'arguments données ; renvoie
    /// la fusion de ses valeurs de retour.
    pub fn run_function(&mut self, f: Node<'t>, args: Env) -> Option<Val> {
        if self.stack.contains(&f.id()) || self.stack.len() >= MAX_DEPTH {
            return None;
        }
        let body = f.child_by_field_name("body")?;
        self.stack.push(f.id());
        self.rets.push(Vec::new());
        self.route.push(route_of(f, self.src));
        let mut env = args;
        self.exec_block(body, &mut env);
        self.route.pop();
        let rets = self.rets.pop().unwrap_or_default();
        self.stack.pop();
        Some(
            rets.iter()
                .fold(None, |acc: Option<Val>, v| {
                    Some(match acc {
                        None => v.clone(),
                        Some(a) => crate::builtins::security::flow::value::join(&a, v),
                    })
                })
                .unwrap_or(crate::builtins::security::flow::value::CLEAN),
        )
    }

    /// Noms des paramètres d'une fonction, dans l'ordre.
    pub fn params(&self, f: Node) -> Vec<String> {
        let Some(ps) = f.child_by_field_name("parameters") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut c = ps.walk();
        for p in ps.named_children(&mut c) {
            let name = match p.kind() {
                "identifier" => Some(p),
                "default_parameter" | "typed_default_parameter" => p.child_by_field_name("name"),
                "typed_parameter" => p.named_child(0),
                _ => None,
            };
            if let Some(n) = name {
                out.push(self.text(n).to_string());
            }
        }
        out
    }
}

/// Route HTTP déclarée par décorateur.
pub(super) struct Route {
    /// Chemin quand il est fixe (aucun segment variable `<…>`).
    pub path: Option<String>,
}

/// Fonction décorée en route HTTP (`@app.route`, `@app.get`, `@bp.post`,
/// `@router.get`…).
fn route_of(f: Node, src: &[u8]) -> Option<Route> {
    let parent = f.parent().filter(|p| p.kind() == "decorated_definition")?;
    let mut c = parent.walk();
    let deco = parent.named_children(&mut c).find(|d| {
        d.kind() == "decorator"
            && d.utf8_text(src).is_ok_and(|t| {
                [".route(", ".get(", ".post(", ".put(", ".patch(", ".delete("]
                    .iter()
                    .any(|m| t.contains(m))
            })
    })?;
    let text = deco.utf8_text(src).unwrap_or("");
    let path = text
        .split_once('(')
        .map(|(_, rest)| rest.trim_start())
        .and_then(|rest| {
            let q = rest.chars().next().filter(|c| *c == '\'' || *c == '"')?;
            let body = &rest[1..];
            body.find(q).map(|end| body[..end].to_string())
        })
        .filter(|p| p.starts_with('/') && !p.contains('<'));
    Some(Route { path })
}

pub(super) fn collect_funcs<'t>(n: Node<'t>, out: &mut Vec<Node<'t>>) {
    if n.kind() == "function_definition" {
        out.push(n);
    }
    let mut c = n.walk();
    for child in n.named_children(&mut c) {
        collect_funcs(child, out);
    }
}

/// Fonctions appelables par leur nom : seulement les noms uniques du fichier
/// (deux méthodes `get` de classes différentes ne sont pas résolues).
fn by_name<'t>(all: &[Node<'t>], src: &[u8]) -> HashMap<String, Node<'t>> {
    let mut seen: HashMap<String, Option<Node<'t>>> = HashMap::new();
    for f in all {
        let Some(name) = f
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(src).ok())
        else {
            continue;
        };
        seen.entry(name.to_string())
            .and_modify(|e| *e = None)
            .or_insert(Some(*f));
    }
    seen.into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect()
}

/// Analyse un fichier Python : le module, puis chaque fonction prise
/// isolément (paramètres non souillés, sauf `request`).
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
    // Un constat par flux et par ligne (`return make_response(x)` : le sink
    // de l'appel et celui du retour sont le même problème).
    found.sort();
    found.dedup_by_key(|f| (f.kind, f.line));
    found
}
