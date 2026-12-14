//! Appels Java : sinks, méthodes connues, méthodes du fichier et des autres
//! fichiers, sinon propagation.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::summary::{Ret, Summary};
use crate::builtins::security::flow::value::{CLEAN, Kinds, REDIRECT, Val, join_flow};

/// Arguments évalués d'un appel.
pub(super) struct Args<'t> {
    pub pos: Vec<Val>,
    pub nodes: Vec<Node<'t>>,
    /// Arguments qui sont l'objet requête lui-même (`helper(request)`).
    pub request: Vec<bool>,
}

impl Args<'_> {
    pub fn arg(&self, i: usize) -> Val {
        self.pos.get(i).cloned().unwrap_or(CLEAN)
    }

    pub fn all(&self) -> Val {
        self.pos.iter().fold(CLEAN, |acc, v| join_flow(&acc, v))
    }

    /// Argument `i`, sauf l'objet requête : passé tel quel à une bibliothèque
    /// (`WebUtils.toHttp(request)`), il ne fait pas du résultat une donnée du
    /// client — seules ses méthodes de lecture en sont.
    pub fn data(&self, i: usize) -> Val {
        if self.request.get(i).copied().unwrap_or(false) {
            CLEAN
        } else {
            self.arg(i)
        }
    }

    /// Fusion des arguments, objet requête exclu.
    pub fn all_data(&self) -> Val {
        (0..self.pos.len()).fold(CLEAN, |acc, i| join_flow(&acc, &self.data(i)))
    }
}

/// Un appel en cours d'analyse (méthode ou constructeur).
pub(super) struct Call<'a, 't> {
    pub node: Node<'t>,
    /// Nom appelé complet (`ctx.search`, `java.io.File`) et dernier segment
    /// (`search`, `File`).
    pub full: &'a str,
    pub method: &'a str,
    /// Constructeur (`new X(…)`).
    pub ctor: bool,
    pub recv_node: Option<Node<'t>>,
    pub recv: Option<&'a Val>,
    pub recv_text: &'a str,
    pub args: &'a Args<'t>,
}

/// Méthodes de l'objet requête dont le résultat vient du client.
const REQUEST_SOURCES: &[&str] = &[
    "getParameter",
    "getParameterValues",
    "getParameterMap",
    "getParameterNames",
    "getHeader",
    "getHeaders",
    "getHeaderNames",
    "getCookies",
    "getQueryString",
    "getInputStream",
    "getReader",
    "getRequestURL",
    "getPathInfo",
    "getPart",
    "getParts",
    "getRemoteUser",
];

/// Valeur d'une méthode de l'objet requête : seules les données envoyées par
/// le client sont souillées ; l'adresse demandée reste sur le site.
fn request_member(method: &str) -> Val {
    match method {
        "getRequestURI" | "getServletPath" => Val::source().sanitize(REDIRECT),
        m if REQUEST_SOURCES.contains(&m) => Val::source(),
        _ => CLEAN,
    }
}

/// Nom simple d'un type (`java.util.ArrayList<String>` → `ArrayList`).
fn simple_type(t: &str) -> &str {
    let base = t.split('<').next().unwrap_or(t).trim();
    base.rsplit('.').next().unwrap_or(base)
}

impl<'t> Interp<'t> {
    pub fn eval_call(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let ctor = n.kind() == "object_creation_expression";
        let args = self.eval_args(n.child_by_field_name("arguments"), env);
        let (full, method, recv_node) = if ctor {
            let t = n.child_by_field_name("type").map_or("", |t| self.text(t));
            (t.to_string(), simple_type(t).to_string(), None)
        } else {
            let name = n.child_by_field_name("name").map_or("", |x| self.text(x));
            let obj = n.child_by_field_name("object");
            let full = obj.map_or_else(|| name.to_string(), |o| format!("{}.{name}", self.text(o)));
            (full, name.to_string(), obj)
        };
        let recv = recv_node.map(|r| self.eval(r, env));
        let recv_text = recv_node.map_or(String::new(), |r| self.text(r).to_string());
        let c = Call {
            node: n,
            full: &full,
            method: &method,
            ctor,
            recv_node,
            recv: recv.as_ref(),
            recv_text: &recv_text,
            args: &args,
        };
        self.resolve_call(&c, env)
    }

    fn eval_args(&mut self, list: Option<Node<'t>>, env: &mut Env) -> Args<'t> {
        let mut args = Args {
            pos: Vec::new(),
            nodes: Vec::new(),
            request: Vec::new(),
        };
        if let Some(list) = list {
            let mut c = list.walk();
            let parts: Vec<Node> = list
                .named_children(&mut c)
                .filter(|p| p.kind() != "comment")
                .collect();
            for p in parts {
                let v = self.eval(p, env);
                args.request.push(self.is_request_object(p, env));
                args.pos.push(v);
                args.nodes.push(p);
            }
        }
        args
    }

    /// L'objet requête lui-même (`request` non lié).
    pub(super) fn is_request_object(&self, n: Node, env: &Env) -> bool {
        n.kind() == "identifier"
            && self.is_request_name(self.text(n))
            && !env.contains_key(self.text(n))
    }

    /// Valeur d'un appel : aléa, sinks, méthodes connues, méthodes du projet,
    /// sinon propagation.
    fn resolve_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Val {
        if self.weak {
            if let Some(v) = self.weak_call(c, env) {
                return v;
            }
        } else if let Some(v) = self.config_call(c, env) {
            return v;
        } else if self.check_sinks(c, env) {
            // Résultat d'une commande, d'une requête, d'une lecture : ce
            // n'est pas l'entrée de l'utilisateur.
            return CLEAN;
        }
        if c.recv_node.is_some_and(|r| self.is_request_object(r, env)) {
            return request_member(c.method);
        }
        if let Some(v) = self.builtin_result(c, env) {
            return v;
        }
        if let Some(v) = self.local_call(c) {
            return v;
        }
        if let Some(v) = self.external_call(c) {
            return v;
        }
        // Appel inconnu : le résultat porte la souillure des arguments et de
        // l'objet appelé.
        if c.recv_node.is_some() && crate::builtins::security::flow::is_fetch(c.method, c.recv_text)
        {
            return c.recv.map_or(CLEAN, Val::flat);
        }
        join_flow(&c.recv.map_or(CLEAN, Val::flat), &c.args.all_data())
    }

    /// Méthode du fichier : appelée par son nom, sur `this`, ou sur un objet
    /// créé sur place (`new Test().doSomething(…)`).
    fn local_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        let callable = c.ctor
            || match c.recv_node {
                None => true,
                Some(r) => matches!(r.kind(), "this" | "object_creation_expression"),
            };
        if !callable {
            return None;
        }
        let f = *self.funcs.get(c.method)?;
        let mut env = Env::new();
        for (i, (p, _)) in self.params(f).iter().enumerate() {
            // `request` reste l'objet requête : ses méthodes sont des sources.
            if !self.is_request_name(p) {
                env.insert(p.clone(), c.args.arg(i));
            }
        }
        self.run_function(f, env)
    }

    /// Méthode d'un autre fichier, connue par son résumé.
    fn external_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        if self.weak || self.funcs.contains_key(c.method) {
            return None;
        }
        let ext = self.ext.as_ref()?;
        let summary = ext.sums.lookup("java", c.full, c.method, &ext.module)?;
        if summary.ctor {
            return Some(c.args.all());
        }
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

    /// Souillure qui atteint le retour d'une méthode résumée ; signale les
    /// flux que ses paramètres atteignent à l'intérieur.
    fn summary_input(&mut self, summary: &Summary, c: &Call<'_, 't>) -> Val {
        let mut input = if summary.deps != 0 {
            c.recv.map_or(CLEAN, Val::flat)
        } else {
            CLEAN
        };
        for i in 0..summary.params.len() {
            let v = c.args.data(i);
            let kinds = summary.sinks.get(i).copied().unwrap_or(0);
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
