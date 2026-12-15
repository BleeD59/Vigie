//! Résumés des fonctions et méthodes Go (voir `flow::summary`).

use tree_sitter::Node;

use super::interp::{Env, Interp, collect_funcs, function_name, object_kind, tag};
use crate::builtins::security::flow::summary::{FileSummaries, Ret, Summary};
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val};
use crate::language::Language;

/// Au-delà, les paramètres sont sondés ensemble (résumé moins fin).
const MAX_PROBED_PARAMS: usize = 12;

/// Paquet Go d'un fichier : son dossier (`internal/store/db.go` →
/// `internal.store`), pour que `store.Find` désigne les fonctions du dossier.
fn package_of(path: &str) -> String {
    let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
    dir.trim_start_matches("./").replace('/', ".")
}

/// Résumés des méthodes d'un fichier.
pub(in crate::builtins::security::flow) fn summarize_file(path: &str, code: &str) -> FileSummaries {
    let Some(tree) = crate::parser::parse(code, Language::Go) else {
        return Vec::new();
    };
    let src = code.as_bytes();
    let module = package_of(path);
    let mut all = Vec::new();
    collect_funcs(tree.root_node(), &mut all);
    let mut it = Interp::new(src, tree.root_node(), &all, false);
    it.read_globals(tree.root_node());
    let mut out = Vec::new();
    for f in all.iter().filter(|f| f.kind() != "func_literal") {
        if it.exhausted() {
            break;
        }
        let Some(name) = function_name(*f, src) else {
            continue;
        };
        let qualified = format!("{module}.{name}");
        out.push((name.to_string(), qualified, it.summarize(*f)));
    }
    out
}

impl<'t> Interp<'t> {
    /// Analyse une méthode avec les paramètres `tainted` souillés, les
    /// autres propres ; renvoie sa valeur de retour et les flux atteints.
    fn probe(
        &mut self,
        f: Node<'t>,
        params: &[(String, String)],
        tainted: &dyn Fn(usize) -> bool,
    ) -> (Val, Kinds) {
        let mut env: Env = self.globals.clone();
        for (i, (p, ty)) in params.iter().enumerate() {
            if let Some(kind) = object_kind(ty) {
                env.insert(tag(kind, p), CLEAN);
            }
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
        let params = self.params(f);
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
        Summary {
            ret,
            params: params.into_iter().map(|(p, _)| p).collect(),
            deps,
            sinks,
            ctor: false,
            validates: Vec::new(),
            boolean: false,
        }
    }
}
