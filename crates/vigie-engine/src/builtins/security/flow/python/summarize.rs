//! Résumés des fonctions Python (voir `flow::summary`).

use tree_sitter::Node;

use super::interp::{Env, Interp, collect_funcs};
use crate::builtins::security::flow::summary::{Ret, Summary, module_name};
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val};
use crate::language::Language;

/// Classe qui contient directement une fonction (méthode), le cas échéant.
fn class_of<'t>(f: Node<'t>, src: &'t [u8]) -> Option<&'t str> {
    let mut n = f.parent()?;
    if n.kind() == "decorated_definition" {
        n = n.parent()?;
    }
    if n.kind() == "block" {
        n = n.parent()?;
    }
    (n.kind() == "class_definition")
        .then(|| n.child_by_field_name("name"))
        .flatten()
        .and_then(|name| name.utf8_text(src).ok())
}

/// Classes du fichier : l'objet construit porte ce qu'on passe au
/// constructeur (`Wrapper(request)` garde la requête).
fn classes(root: Node, src: &[u8], module: &str) -> Vec<(String, String, Summary)> {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "class_definition"
            && let Some(name) = n
                .child_by_field_name("name")
                .and_then(|x| x.utf8_text(src).ok())
        {
            let summary = Summary {
                ret: Ret::Propagate(0),
                params: Vec::new(),
                deps: 0,
                sinks: Vec::new(),
                ctor: true,
                validates: Vec::new(),
                boolean: false,
            };
            out.push((name.to_string(), format!("{module}.{name}"), summary));
        }
        let mut c = n.walk();
        stack.extend(n.named_children(&mut c));
    }
    out
}

/// Résumés des fonctions d'un fichier.
pub(in crate::builtins::security::flow) fn summarize_file(
    path: &str,
    code: &str,
) -> Vec<(String, String, Summary)> {
    let Some(tree) = crate::parser::parse(code, Language::Python) else {
        return Vec::new();
    };
    let src = code.as_bytes();
    let module = module_name(path);
    let mut all = Vec::new();
    collect_funcs(tree.root_node(), &mut all);
    let mut it = Interp::new(src, &all, false);
    let mut out = classes(tree.root_node(), src, &module);
    for f in &all {
        let Some(name) = f
            .child_by_field_name("name")
            .and_then(|n| n.utf8_text(src).ok())
        else {
            continue;
        };
        let qualified = match class_of(*f, src) {
            Some(class) => format!("{module}.{class}.{name}"),
            None => format!("{module}.{name}"),
        };
        out.push((name.to_string(), qualified, it.summarize(*f)));
    }
    out
}

/// Au-delà, les paramètres sont sondés ensemble (résumé moins fin).
const MAX_PROBED_PARAMS: usize = 12;

impl<'t> Interp<'t> {
    /// Analyse une fonction avec les paramètres `tainted` souillés, les autres
    /// propres ; renvoie sa valeur de retour et les flux qu'elle atteint.
    fn probe(
        &mut self,
        f: Node<'t>,
        params: &[String],
        tainted: &dyn Fn(usize) -> bool,
    ) -> (Val, Kinds) {
        let mut env = Env::new();
        for (i, p) in params.iter().enumerate() {
            // Un paramètre `request` reste l'objet requête (ses membres sont
            // des sources ; le passer tel quel à une bibliothèque ne propage
            // rien).
            if p != "request" {
                env.insert(p.clone(), if tainted(i) { Val::source() } else { CLEAN });
            }
        }
        let before = self.found.len();
        let ret = self.run_function(f, env).unwrap_or(CLEAN);
        let kinds = self
            .found
            .drain(before..)
            .fold(0, |k, found| k | found.kind);
        (ret, kinds)
    }

    fn summarize(&mut self, f: Node<'t>) -> Summary {
        let params = self.params(f);
        let (clean, sinks_clean) = self.probe(f, &params, &|_| false);
        let (tainted, sinks_all) = self.probe(f, &params, &|_| true);
        let mut deps = 0u64;
        let mut sinks = vec![0; params.len()];
        if params.len() <= MAX_PROBED_PARAMS {
            for (i, slot) in sinks.iter_mut().enumerate() {
                let (ret, kinds) = self.probe(f, &params, &|j| j == i);
                if ret.is_tainted() {
                    deps |= 1 << i;
                }
                *slot = kinds & !sinks_clean;
            }
        } else if tainted.is_tainted() {
            deps = u64::MAX;
            sinks.fill(sinks_all & !sinks_clean);
        }
        let ret = match (clean.flat(), tainted.flat()) {
            (Val::Taint(m), _) => Ret::Source(m),
            (_, Val::Taint(m)) => Ret::Propagate(m),
            _ => Ret::Clean,
        };
        Summary {
            ret,
            params,
            deps,
            sinks,
            ctor: false,
            validates: Vec::new(),
            boolean: false,
        }
    }
}
