//! Appels C# : sinks, méthodes connues, méthodes du fichier et des autres
//! fichiers, sinon propagation.

use tree_sitter::Node;

use super::interp::{Env, Interp, object_kind, tag};
use super::stmt::children;
use crate::builtins::security::flow::summary::{Ret, Summary};
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val, join_flow};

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
}

/// Un appel en cours d'analyse.
pub(super) struct Call<'a, 't> {
    pub node: Node<'t>,
    /// Méthode ou type construit (`ExecuteReader`, `SqlCommand`).
    pub method: &'a str,
    /// Type d'un appel statique (`Process`, `File`), vide sinon.
    pub class: &'a str,
    pub ctor: bool,
    pub recv_node: Option<Node<'t>>,
    pub recv: Option<&'a Val>,
    /// Texte de l'objet, en minuscules.
    pub recv_text: String,
    pub args: &'a Args<'t>,
}

/// Lectures en base d'Entity Framework : le résultat vient de la base.
const LOOKUPS: &[&str] = &[
    "Find",
    "FindAsync",
    "First",
    "FirstAsync",
    "FirstOrDefault",
    "FirstOrDefaultAsync",
    "Single",
    "SingleAsync",
    "SingleOrDefault",
    "SingleOrDefaultAsync",
    "ToList",
    "ToListAsync",
    "ToArray",
    "ToArrayAsync",
    "Count",
    "CountAsync",
    "Any",
    "AnyAsync",
];

/// Méthodes qui font entrer leur argument dans l'objet appelé.
const MUTATORS: &[&str] = &[
    "Load",
    "LoadXml",
    "Append",
    "AppendLine",
    "AppendFormat",
    "Insert",
    "Add",
    "AddRange",
    "Push",
    "Enqueue",
    "Write",
    "WriteLine",
];

impl<'t> Interp<'t> {
    pub fn eval_call(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let ctor = n.kind() != "invocation_expression";
        let args = self.eval_args(n.child_by_field_name("arguments"), env);
        let (method, class, recv_node) = if ctor {
            let ty = n.child_by_field_name("type").map_or("", |t| self.text(t));
            let simple = ty.split('<').next().unwrap_or(ty);
            let simple = simple.rsplit('.').next().unwrap_or(simple);
            (simple, simple, None)
        } else {
            self.callee(n.child_by_field_name("function"), env)
        };
        let recv = recv_node.map(|r| self.eval(r, env));
        // Texte de l'objet ou du type appelé (`htmlencoder.default`, `$db`).
        let owner = n
            .child_by_field_name("function")
            .and_then(|f| {
                f.child_by_field_name("expression")
                    .or(f.child_by_field_name("condition"))
            })
            .map_or(String::new(), |o| self.text(o).to_ascii_lowercase());
        let c = Call {
            node: n,
            method,
            class,
            ctor,
            recv_node,
            recv: recv.as_ref(),
            recv_text: owner,
            args: &args,
        };
        let v = self.resolve_call(&c, env);
        // `new T(…) { P = x }` : l'initialiseur donne les champs de l'objet.
        match n.child_by_field_name("initializer") {
            Some(init) if ctor => {
                let fields = self.eval_collection(init, env);
                if matches!(fields, Val::Dict { .. }) && !v.is_tainted() {
                    fields
                } else {
                    join_flow(&v, &fields)
                }
            }
            _ => v,
        }
    }

    /// (méthode, type statique, objet appelé).
    fn callee(&self, f: Option<Node<'t>>, env: &Env) -> (&'t str, &'t str, Option<Node<'t>>) {
        let Some(f) = f else {
            return ("", "", None);
        };
        match f.kind() {
            "member_access_expression" => {
                let obj = f.child_by_field_name("expression");
                let name = f.child_by_field_name("name").map_or("", |x| self.text(x));
                let name = name.split('<').next().unwrap_or(name);
                // `File.ReadAllText(…)`, `int.Parse(…)` : appel statique.
                let static_type = obj.filter(|o| {
                    let t = self.text(*o);
                    o.kind() == "predefined_type"
                        || (matches!(o.kind(), "identifier" | "member_access_expression")
                            && !env.contains_key(t)
                            && t.rsplit('.')
                                .next()
                                .is_some_and(|l| l.starts_with(char::is_uppercase))
                            && !self.is_request_object(*o, env)
                            && !self.is_response(*o, env)
                            && t != "Request")
                });
                match static_type {
                    Some(o) => {
                        let t = self.text(o);
                        (name, t.rsplit('.').next().unwrap_or(t), None)
                    }
                    None => (name, "", obj),
                }
            }
            "conditional_access_expression" => {
                let name = children(f)
                    .into_iter()
                    .find(|c| c.kind() == "member_binding_expression")
                    .and_then(|m| m.child_by_field_name("name"))
                    .map_or("", |x| self.text(x));
                (name, "", f.child_by_field_name("condition"))
            }
            "identifier" | "generic_name" => {
                let t = self.text(f);
                (t.split('<').next().unwrap_or(t), "", None)
            }
            _ => ("", "", None),
        }
    }

    fn eval_args(&mut self, list: Option<Node<'t>>, env: &mut Env) -> Args<'t> {
        let mut args = Args {
            pos: Vec::new(),
            nodes: Vec::new(),
        };
        for a in list.map(children).unwrap_or_default() {
            let e = children(a)
                .into_iter()
                .rfind(|c| c.kind() != "name_colon")
                .unwrap_or(a);
            let v = self.eval(e, env);
            args.pos.push(v);
            args.nodes.push(e);
        }
        args
    }

    fn resolve_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Val {
        if self.weak {
            if let Some(v) = self.weak_call(c, env) {
                return v;
            }
        } else if self.check_sinks(c, env) {
            return CLEAN;
        }
        if let Some(v) = self.request_call(c, env) {
            return v;
        }
        if let Some(v) = self.builtin_result(c, env) {
            return v;
        }
        if c.recv_node.is_some()
            && LOOKUPS.contains(&c.method)
            && !c
                .recv
                .is_some_and(|r| matches!(r, Val::Dict { .. } | Val::List { .. }))
        {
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
        // `doc.Load(flux)`, `sb.Append(x)`, `list.Add(x)` : l'objet reçoit la donnée.
        if MUTATORS.contains(&c.method)
            && c.args.all().is_tainted()
            && let Some(r) = c.recv_node.filter(|r| r.kind() == "identifier")
        {
            self.assign(r, v.clone(), env);
        }
        v
    }

    /// Méthode du fichier : appelée par son nom, sur `this`, ou constructeur.
    fn local_call(&mut self, c: &Call<'_, 't>, env: &Env) -> Option<Val> {
        let callable = c.recv_node.is_none_or(|r| r.kind() == "this_expression")
            && c.class.is_empty()
            || c.ctor;
        if !callable {
            return None;
        }
        let f = *self.funcs.get(c.method)?;
        if c.ctor && f.kind() != "constructor_declaration" {
            return None;
        }
        let mut callee = self.globals.clone();
        for (i, p) in self.params(f).into_iter().enumerate() {
            let node = c.args.nodes.get(i).copied();
            let passed = node.and_then(|a| {
                [
                    ("req", self.is_request_object(a, env)),
                    ("resp", self.is_response(a, env)),
                ]
                .into_iter()
                .find(|(_, yes)| *yes)
                .map(|(k, _)| k)
            });
            if let Some(kind) = passed.or_else(|| object_kind(&p.ty)) {
                callee.insert(tag(kind, &p.name), CLEAN);
            }
            callee.insert(p.name, c.args.arg(i));
        }
        self.run_function(f, callee)
    }

    fn external_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        if self.weak || self.funcs.contains_key(c.method) {
            return None;
        }
        let ext = self.ext.as_ref()?;
        let full = match (c.class, &c.recv_node) {
            (class, _) if !class.is_empty() && !c.ctor => format!("{class}.{}", c.method),
            (_, Some(_)) => format!("{}.{}", c.recv_text, c.method),
            _ => c.method.to_string(),
        };
        let summary = ext.sums.lookup("cs", &full, c.method, &ext.module)?;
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

    fn summary_input(&mut self, summary: &Summary, c: &Call<'_, 't>) -> Val {
        let mut input = if summary.deps != 0 {
            c.recv.map_or(CLEAN, Val::flat)
        } else {
            CLEAN
        };
        for i in 0..summary.params.len() {
            let v = c.args.arg(i);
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
