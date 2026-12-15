//! Appels PHP : sinks, fonctions connues, fonctions du fichier et des autres
//! fichiers, sinon propagation.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::summary::{Ret, Summary};
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val, join_flow};

/// Arguments évalués d'un appel.
pub(super) struct Args<'t> {
    pub pos: Vec<Val>,
    pub nodes: Vec<Node<'t>>,
    /// Arguments qui sont l'objet requête lui-même (`helper($request)`).
    pub request: Vec<bool>,
}

impl Args<'_> {
    pub fn arg(&self, i: usize) -> Val {
        self.pos.get(i).cloned().unwrap_or(CLEAN)
    }

    pub fn all(&self) -> Val {
        self.pos.iter().fold(CLEAN, |acc, v| join_flow(&acc, v))
    }

    /// Argument `i`, sauf l'objet requête passé tel quel.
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

    /// Texte du nœud de l'argument `i` (constante `CURLOPT_URL`…).
    pub fn node(&self, i: usize) -> Option<Node<'_>> {
        self.nodes.get(i).copied()
    }
}

/// Un appel en cours d'analyse.
pub(super) struct Call<'a, 't> {
    pub node: Node<'t>,
    /// Nom appelé, en minuscules (`mysqli_query`, `query`, `select`).
    pub method: String,
    /// Classe d'un appel statique ou d'un `new` (`DB`, `Process`), telle
    /// qu'écrite (dernier segment).
    pub class: &'a str,
    pub ctor: bool,
    pub recv_node: Option<Node<'t>>,
    pub recv: Option<&'a Val>,
    /// Texte de l'objet appelé, en minuscules (`$pdo`, `$this->db`).
    pub recv_text: String,
    pub args: &'a Args<'t>,
}

impl Call<'_, '_> {
    /// Appel d'une fonction (ni méthode, ni statique, ni `new`).
    pub fn is_function(&self) -> bool {
        self.recv_node.is_none() && self.class.is_empty() && !self.ctor
    }
}

/// Méthodes de lecture en base des ORM (Eloquent, Doctrine).
fn is_lookup(method: &str) -> bool {
    method.starts_with("find")
        || matches!(
            method,
            "first"
                | "firstorfail"
                | "firstwhere"
                | "sole"
                | "paginate"
                | "simplepaginate"
                | "pluck"
                | "exists"
                | "count"
        )
}

impl<'t> Interp<'t> {
    pub fn eval_call(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let ctor = n.kind() == "object_creation_expression";
        let args_node = n.child_by_field_name("arguments").or_else(|| {
            let mut c = n.walk();
            n.named_children(&mut c).find(|k| k.kind() == "arguments")
        });
        let args = self.eval_args(args_node, env);
        let (method, class, recv_node) = self.callee(n, ctor);
        let recv = recv_node.map(|r| self.eval(r, env));
        if n.kind() == "function_call_expression"
            && let Some(f) = n.child_by_field_name("function")
            && f.kind() != "name"
            && f.kind() != "qualified_name"
        {
            // `$fn($x)` : le nom de la fonction appelée vient d'une variable.
            let target = self.eval(f, env);
            self.sink(crate::builtins::security::flow::value::CODE, &target, n);
        }
        let c = Call {
            node: n,
            method: method.to_ascii_lowercase(),
            class,
            ctor,
            recv_node,
            recv: recv.as_ref(),
            recv_text: recv_node.map_or(String::new(), |r| self.text(r).to_ascii_lowercase()),
            args: &args,
        };
        self.resolve_call(&c, env)
    }

    /// (nom appelé, classe, objet appelé).
    fn callee(&self, n: Node<'t>, ctor: bool) -> (&'t str, &'t str, Option<Node<'t>>) {
        let last = |t: &'t str| t.rsplit('\\').next().unwrap_or(t);
        if ctor {
            let mut c = n.walk();
            let ty = n
                .named_children(&mut c)
                .find(|k| matches!(k.kind(), "name" | "qualified_name"))
                .map_or("", |t| self.text(t));
            return (last(ty), last(ty), None);
        }
        match n.kind() {
            "function_call_expression" => {
                let f = n
                    .child_by_field_name("function")
                    .map_or("", |f| self.text(f));
                (last(f), "", None)
            }
            "scoped_call_expression" => {
                let name = n.child_by_field_name("name").map_or("", |x| self.text(x));
                let scope = n.child_by_field_name("scope").map_or("", |s| self.text(s));
                (name, last(scope), None)
            }
            _ => {
                let name = n.child_by_field_name("name").map_or("", |x| self.text(x));
                (name, "", n.child_by_field_name("object"))
            }
        }
    }

    fn eval_args(&mut self, list: Option<Node<'t>>, env: &mut Env) -> Args<'t> {
        let mut args = Args {
            pos: Vec::new(),
            nodes: Vec::new(),
            request: Vec::new(),
        };
        let Some(list) = list else {
            return args;
        };
        let mut c = list.walk();
        let parts: Vec<Node> = list
            .named_children(&mut c)
            .filter(|p| p.kind() == "argument")
            .collect();
        for p in parts {
            // `f(name: $v)` : la valeur est le dernier enfant.
            let Some(e) = p.named_child(p.named_child_count().saturating_sub(1) as u32) else {
                continue;
            };
            let v = self.eval(e, env);
            args.request.push(self.is_request_object(e, env));
            args.pos.push(if e.kind() == "variadic_unpacking" {
                v.flat()
            } else {
                v
            });
            args.nodes.push(e);
        }
        args
    }

    /// Valeur d'un appel : aléa, sinks, requête, fonctions connues, fonctions
    /// du projet, sinon propagation.
    fn resolve_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Val {
        if self.weak {
            if let Some(v) = self.weak_call(c) {
                return v;
            }
        } else if self.check_sinks(c, env) {
            // Résultat d'une commande, d'une requête SQL, d'une lecture :
            // ce n'est pas l'entrée de l'utilisateur.
            return CLEAN;
        }
        if let Some(v) = self
            .request_call(c, env)
            .or_else(|| self.request_function(c))
        {
            return v;
        }
        if let Some(v) = self.builtin_result(c) {
            return v;
        }
        if !c.is_function() && is_lookup(&c.method) {
            // Lecture en base (`$repo->findOne($id)`, `User::where(…)->first()`) :
            // le résultat vient de la base, pas de l'utilisateur.
            return CLEAN;
        }
        if let Some(v) = self.local_call(c) {
            return v;
        }
        if let Some(v) = self.external_call(c) {
            return v;
        }
        let fetch_fn = c.is_function()
            && ["get_", "wp_get_", "find_", "fetch_"]
                .iter()
                .any(|p| c.method.starts_with(p))
            && c.method != "get_object_vars";
        if fetch_fn
            || c.recv_node.is_some()
                && crate::builtins::security::flow::is_fetch(&c.method, &c.recv_text)
        {
            return c.recv.map_or(CLEAN, Val::flat);
        }
        join_flow(&c.recv.map_or(CLEAN, Val::flat), &c.args.all_data())
    }

    /// Fonction ou méthode du fichier : appelée par son nom, sur `$this`,
    /// `self::`/`static::`, ou un objet créé sur place.
    fn local_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        let callable = c.is_function()
            || matches!(c.recv_text.as_str(), "$this")
            || matches!(c.class, "self" | "static" | "parent")
            || c.recv_node
                .is_some_and(|r| r.kind() == "parenthesized_expression");
        if !callable {
            return None;
        }
        let name = if c.ctor {
            "__construct".to_string()
        } else {
            c.method.clone()
        };
        let f = *self.funcs.get(&name)?;
        let mut env = Env::new();
        for (i, p) in self.params(f).iter().enumerate() {
            env.insert(p.clone(), c.args.data(i));
        }
        self.run_function(f, env)
    }

    /// Fonction d'un autre fichier, connue par son résumé.
    fn external_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        if self.weak || self.funcs.contains_key(&c.method) {
            return None;
        }
        let ext = self.ext.as_ref()?;
        let full = match (c.class, &c.recv_node) {
            (class, _) if c.ctor => class.to_string(),
            ("", None) => c.method.clone(),
            ("", Some(_)) => format!("{}.{}", c.recv_text, c.method),
            (class, _) => format!("{class}.{}", c.method),
        };
        let summary = ext.sums.lookup("php", &full, &c.method, &ext.module)?;
        if summary.ctor {
            return Some(c.args.all_data());
        }
        let input = self.summary_input(&summary, c);
        // `get_terms($args)`, `find_user($id)` : une lecture renvoie une donnée
        // stockée, pas ses arguments (une source directe reste une source).
        let fetch = c.is_function()
            && ["get_", "wp_get_", "find_", "fetch_"]
                .iter()
                .any(|p| c.method.starts_with(p));
        Some(match summary.ret {
            Ret::Propagate(_) if fetch => CLEAN,
            Ret::Clean => CLEAN,
            Ret::Source(m) => Val::Taint(m),
            Ret::Propagate(m) => match input.flat() {
                Val::Taint(x) => Val::Taint(x | m),
                other => other,
            },
        })
    }

    /// Souillure qui atteint le retour d'une fonction résumée ; signale les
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
