//! Résumés des fonctions et méthodes PHP (voir `flow::summary`).

use tree_sitter::Node;

use super::interp::{Env, Interp, collect_funcs, function_name};
use crate::builtins::security::flow::summary::{FileSummaries, Ret, Summary, module_name};
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val};
use crate::language::Language;

/// Au-delà, les paramètres sont sondés ensemble (résumé moins fin).
const MAX_PROBED_PARAMS: usize = 12;

/// Classe qui contient directement une méthode.
fn class_of<'t>(f: Node<'t>, src: &'t [u8]) -> Option<&'t str> {
    let body = f.parent().filter(|p| p.kind() == "declaration_list")?;
    body.parent()?
        .child_by_field_name("name")?
        .utf8_text(src)
        .ok()
}

/// Classes du fichier : l'objet construit garde ce qu'on passe au
/// constructeur.
fn classes(root: Node, src: &[u8], module: &str) -> FileSummaries {
    let mut out = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "class_declaration"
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
            out.push((
                name.to_ascii_lowercase(),
                format!("{module}.{name}"),
                summary,
            ));
        }
        let mut c = n.walk();
        stack.extend(n.named_children(&mut c));
    }
    out
}

/// Résumés des méthodes d'un fichier.
pub(in crate::builtins::security::flow) fn summarize_file(path: &str, code: &str) -> FileSummaries {
    let Some(tree) = crate::parser::parse(code, Language::Php) else {
        return Vec::new();
    };
    let src = code.as_bytes();
    let module = module_name(path);
    let mut all = Vec::new();
    collect_funcs(tree.root_node(), &mut all);
    let mut it = Interp::new(src, &all, false);
    it.find_local_validators(&all);
    let mut out = classes(tree.root_node(), src, &module);
    for f in all
        .iter()
        .filter(|f| matches!(f.kind(), "method_declaration" | "function_definition"))
    {
        if it.exhausted() {
            break;
        }
        let Some(name) = function_name(*f, src) else {
            continue;
        };
        let qualified = match class_of(*f, src) {
            Some(class) => format!("{module}.{class}.{name}"),
            None => format!("{module}.{name}"),
        };
        out.push((name, qualified, it.summarize(*f)));
    }
    out
}

impl<'t> Interp<'t> {
    /// Analyse une méthode avec les paramètres `tainted` souillés, les
    /// autres propres ; renvoie sa valeur de retour et les flux atteints.
    fn probe(
        &mut self,
        f: Node<'t>,
        params: &[String],
        tainted: &dyn Fn(usize) -> bool,
    ) -> (Val, Kinds) {
        let mut env = Env::new();
        for (i, p) in params.iter().enumerate() {
            env.insert(p.clone(), if tainted(i) { Val::source() } else { CLEAN });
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
        let params: Vec<String> = self.params(f);
        let (clean, sinks_clean) = self.probe(f, &params, &|_| false);
        let (tainted, sinks_all) = self.probe(f, &params, &|_| true);
        let mut deps = 0u64;
        let mut sinks = vec![0; params.len()];
        // Rien ne passe même quand tout est souillé : inutile de sonder chaque
        // paramètre (cas le plus courant, et le plus coûteux sur un gros projet).
        let inert = !tainted.is_tainted() && sinks_all & !sinks_clean == 0;
        if inert {
        } else if params.len() <= MAX_PROBED_PARAMS {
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
        let (validates, boolean) = function_name(f, self.src)
            .and_then(|n| self.local_validators.get(&n).cloned())
            .unwrap_or_default();
        Summary {
            ret,
            params,
            deps,
            sinks,
            ctor: false,
            validates,
            boolean,
        }
    }
}
