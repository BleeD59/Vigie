//! Appels Go : sinks, fonctions connues, fonctions du fichier et des autres
//! fichiers, sinon propagation.

use tree_sitter::Node;

use super::interp::{Env, Interp, object_kind, tag};
use super::stmt::children;
use crate::builtins::security::flow::summary::{Ret, Summary};
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val, join_flow};

/// Arguments évalués d'un appel.
pub(super) struct Args<'t> {
    pub pos: Vec<Val>,
    pub nodes: Vec<Node<'t>>,
}

impl Args<'_> {
    pub fn arg(&self, i: usize) -> Val {
        self.pos.get(i).cloned().unwrap_or(CLEAN)
    }

    pub fn all(&self) -> Val {
        self.pos.iter().fold(CLEAN, |acc, v| join_flow(&acc, v))
    }

    /// Arguments à partir de `i` (variadiques).
    pub fn from(&self, i: usize) -> Val {
        self.pos
            .iter()
            .skip(i)
            .fold(CLEAN, |acc, v| join_flow(&acc, v))
    }
}

/// Un appel en cours d'analyse.
pub(super) struct Call<'a, 't> {
    pub node: Node<'t>,
    /// Nom appelé (`Command`, `Query`, `Write`).
    pub method: &'a str,
    /// Paquet d'une fonction de paquet (`os/exec`, `net/http`).
    pub pkg: Option<&'a str>,
    /// Objet d'une méthode (`db`, `w`, `c`).
    pub recv_node: Option<Node<'t>>,
    pub recv: Option<&'a Val>,
    /// Texte de l'objet, en minuscules.
    pub recv_text: String,
    pub args: &'a Args<'t>,
}

/// Lectures en base d'un ORM (GORM `First`, `Find`…) : le résultat vient de
/// la base.
const LOOKUPS: &[&str] = &[
    "First", "Find", "Take", "Last", "Scan", "Count", "Pluck", "Get", "Select",
];

impl<'t> Interp<'t> {
    pub fn eval_call(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let Some(f) = n.child_by_field_name("function") else {
            return CLEAN;
        };
        let args = self.eval_args(n.child_by_field_name("arguments"), env);
        let (method, pkg, recv_node) = match f.kind() {
            "selector_expression" => {
                let obj = f.child_by_field_name("operand");
                let name = f.child_by_field_name("field").map_or("", |x| self.text(x));
                let pkg = obj
                    .filter(|o| o.kind() == "identifier")
                    .and_then(|o| self.package(self.text(o), env))
                    .map(str::to_string);
                let recv = if pkg.is_some() { None } else { obj };
                (name, pkg, recv)
            }
            "identifier" => (self.text(f), None, None),
            _ => {
                // `f()(x)`, `fns[i](x)` : appel d'une valeur.
                self.eval(f, env);
                ("", None, None)
            }
        };
        let recv = recv_node.map(|r| self.eval(r, env));
        let c = Call {
            node: n,
            method,
            pkg: pkg.as_deref(),
            recv_node,
            recv: recv.as_ref(),
            recv_text: recv_node.map_or(String::new(), |r| self.text(r).to_ascii_lowercase()),
            args: &args,
        };
        self.resolve_call(&c, env)
    }

    fn eval_args(&mut self, list: Option<Node<'t>>, env: &mut Env) -> Args<'t> {
        let mut args = Args {
            pos: Vec::new(),
            nodes: Vec::new(),
        };
        for a in list.map(children).unwrap_or_default() {
            // `f(xs...)` : l'élément variadique porte tout le tableau.
            let e = if a.kind() == "variadic_argument" {
                a.named_child(0).unwrap_or(a)
            } else {
                a
            };
            let v = self.eval(e, env);
            args.pos.push(if a.kind() == "variadic_argument" {
                v.flat()
            } else {
                v
            });
            args.nodes.push(e);
        }
        args
    }

    fn resolve_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Val {
        if self.weak {
            if let Some(v) = self.weak_call(c) {
                return v;
            }
        } else {
            self.note_content_type(c, env);
            if self.check_sinks(c, env) {
                return CLEAN;
            }
        }
        if let Some(v) = self.request_call(c, env) {
            return v;
        }
        if let Some(v) = self.builtin_result(c, env) {
            return v;
        }
        if c.recv_node.is_some() && LOOKUPS.contains(&c.method) && self.is_db(c) {
            return CLEAN;
        }
        if let Some(v) = self.local_call(c, env) {
            return v;
        }
        if let Some(v) = self.external_call(c) {
            return v;
        }
        if c.recv_node.is_some()
            && crate::builtins::security::flow::is_fetch(c.method, &c.recv_text)
        {
            return c.recv.map_or(CLEAN, Val::flat);
        }
        let v = join_flow(&c.recv.map_or(CLEAN, Val::flat), &c.args.all());
        // `json.Unmarshal(data, &x)`, `dec.Decode(&x)` : la variable passée
        // par adresse reçoit la donnée.
        if v.is_tainted() {
            self.fill_outputs(c, env, v.clone());
        }
        v
    }

    /// Fonction du fichier (`f(x)`) ou méthode appelée sur un objet (nom
    /// unique dans le fichier).
    fn local_call(&mut self, c: &Call<'_, 't>, env: &Env) -> Option<Val> {
        if c.pkg.is_some() {
            return None;
        }
        let f = *self.funcs.get(c.method)?;
        let mut callee = self.globals.clone();
        for (i, (p, ty)) in self.params(f).into_iter().enumerate() {
            let node = c.args.nodes.get(i).copied();
            // L'objet requête, l'écrivain HTTP, le contexte : passés tels quels.
            let passed = node.and_then(|a| {
                ["req", "writer", "ctx"].into_iter().find(|k| {
                    self.has_tag(a, k, env) || (*k == "req" && self.is_request_object(a, env))
                })
            });
            if let Some(kind) = passed.or_else(|| object_kind(&ty)) {
                callee.insert(tag(kind, &p), CLEAN);
            }
            callee.insert(p, c.args.arg(i));
        }
        // Le récepteur garde les champs connus de l'objet.
        if let (Some(recv), Some(r)) = (f.child_by_field_name("receiver"), c.recv) {
            for (name, _) in self.receiver(recv) {
                callee.insert(name, r.clone());
            }
        }
        self.run_function(f, callee)
    }

    fn receiver(&self, recv: Node) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for p in children(recv) {
            if let Some(n) = p.child_by_field_name("name") {
                out.push((self.text(n).to_string(), String::new()));
            }
        }
        out
    }

    /// Fonction d'un autre fichier, connue par son résumé.
    fn external_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        if self.weak || self.funcs.contains_key(c.method) {
            return None;
        }
        let ext = self.ext.as_ref()?;
        let full = match (c.pkg, &c.recv_node) {
            (Some(p), _) => format!("{}.{}", p.rsplit('/').next().unwrap_or(p), c.method),
            (None, Some(_)) => format!("{}.{}", c.recv_text, c.method),
            (None, None) => c.method.to_string(),
        };
        let summary = ext.sums.lookup("go", &full, c.method, &ext.module)?;
        let input = self.summary_input(&summary, c);
        Some(match summary.ret {
            Ret::Clean => CLEAN,
            Ret::Source(m) => Val::Taint(m),
            Ret::Propagate(m) => match input.flat() {
                Val::Taint(x) => Val::Taint(x | m),
                other => other,
            },
        })
    }

    fn summary_input(&mut self, summary: &Summary, c: &Call<'_, 't>) -> Val {
        let mut input = if summary.deps != 0 {
            c.recv.map_or(CLEAN, Val::flat)
        } else {
            CLEAN
        };
        for i in 0..summary.params.len() {
            let v = c.args.arg(i);
            let mut kinds = summary.sinks.get(i).copied().unwrap_or(0);
            // Une structure passée à une fonction qui finit en SQL : un ORM
            // (`db.Where(&User{…})`) la lie en paramètres.
            if matches!(v, Val::Dict { .. }) {
                kinds &= !crate::builtins::security::flow::value::SQL;
            }
            for kind in (0..Kinds::BITS).map(|b| 1 << b).filter(|k| kinds & k != 0) {
                if v.hits(kind) {
                    self.report(kind, c.node);
                }
            }
            if summary.deps & (1 << i.min(63)) != 0 {
                input = join_flow(&input, &v);
            }
        }
        input
    }
}
