//! État de l'interprète PHP, registre des fonctions et point d'entrée.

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

/// Résultat mémorisé d'une fonction pour des arguments donnés : valeur
/// renvoyée et constats faits à l'intérieur.
type Memo = HashMap<(usize, String), (Option<Val>, Vec<Found>)>;

/// Variables d'une portée (clés avec le `$` : `$id`, `$this->db`).
pub(super) type Env = HashMap<String, Val>;

/// Nœuds qui définissent une fonction.
pub(super) const FUNCTION_KINDS: &[&str] = &[
    "function_definition",
    "method_declaration",
    "anonymous_function",
    "arrow_function",
];

pub(super) struct Interp<'t> {
    pub src: &'t [u8],
    /// Fonctions et méthodes du fichier, par nom en minuscules (noms uniques).
    pub funcs: HashMap<String, Node<'t>>,
    pub found: Vec<Found>,
    /// Fonctions en cours d'analyse (anti-récursion).
    pub stack: Vec<usize>,
    /// Valeurs renvoyées par la fonction en cours (une entrée par cadre).
    pub rets: Vec<Vec<Val>>,
    /// Passe « aléa faible » : la source est `rand()`, `mt_rand()`…
    pub weak: bool,
    /// Résumés des fonctions des autres fichiers du projet.
    pub ext: Option<Context>,
    /// Expressions évaluées (voir `MAX_STEPS`).
    pub steps: usize,
    /// Fonction sondée comme validateur : paramètre suivi et sorties vues.
    pub exits: Option<(String, Vec<super::validators::Exit>)>,
    /// Validateurs du fichier, connus avant les résumés du projet.
    pub local_validators: HashMap<String, (Vec<Kinds>, bool)>,
    memo: Memo,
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
            exits: None,
            local_validators: HashMap::new(),
            memo: Memo::new(),
        }
    }

    /// Fichier démesuré : les fonctions restantes ne sont plus analysées.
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
        if !self.stack.is_empty() && self.steps > MAX_STEPS {
            return None;
        }
        // Même fonction, mêmes arguments : même résultat (les gros fichiers
        // appellent souvent les mêmes méthodes avec des valeurs propres).
        let key = (f.id(), memo_key(&args));
        // Sonde de validateur : chaque sortie doit être vue, pas de mémoire.
        if self.exits.is_some() && self.stack.is_empty() {
            return self.run_body(f, args);
        }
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
        if body.kind() == "compound_statement" {
            if self.exec_block(body, &mut env) {
                self.record_exit(false, &env);
            }
        } else {
            // Fonction fléchée : `fn($x) => $x . $y`.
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

    /// Noms des paramètres d'une fonction, `$` compris.
    pub fn params(&self, f: Node) -> Vec<String> {
        let Some(ps) = f.child_by_field_name("parameters") else {
            return Vec::new();
        };
        let mut c = ps.walk();
        ps.named_children(&mut c)
            .filter_map(|p| p.child_by_field_name("name"))
            .map(|n| self.text(n).to_string())
            .collect()
    }
}

/// Clé de mémoïsation des arguments (ordre stable).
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

/// Nom d'une fonction (les fonctions anonymes n'en ont pas), en minuscules :
/// PHP ne distingue pas la casse des noms de fonction.
pub(super) fn function_name(f: Node, src: &[u8]) -> Option<String> {
    let name = f.child_by_field_name("name")?.utf8_text(src).ok()?;
    Some(name.to_ascii_lowercase())
}

/// Fonctions appelables par leur nom : seulement les noms uniques du fichier.
fn by_name<'t>(all: &[Node<'t>], src: &'t [u8]) -> HashMap<String, Node<'t>> {
    let mut seen: HashMap<String, Option<Node<'t>>> = HashMap::new();
    for f in all {
        if let Some(name) = function_name(*f, src) {
            seen.entry(name)
                .and_modify(|e| *e = None)
                .or_insert(Some(*f));
        }
    }
    seen.into_iter()
        .filter_map(|(k, v)| v.map(|v| (k, v)))
        .collect()
}

/// Analyse un fichier : le script (code hors fonctions), puis chaque
/// fonction et méthode prise isolément.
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
        it.find_local_validators(&all);
        it.exec_block(tree.root_node(), &mut Env::new());
        for f in all
            .iter()
            .filter(|f| f.child_by_field_name("name").is_some())
        {
            if it.exhausted() {
                break;
            }
            it.run_function(*f, Env::new());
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
