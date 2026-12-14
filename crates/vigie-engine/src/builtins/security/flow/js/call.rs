//! Appels : sinks, assainisseurs, méthodes des chaînes, tableaux et objets
//! suivis, fonctions du fichier et des autres fichiers.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::summary::{Ret, Summary};
use crate::builtins::security::flow::value::{CLEAN, Kinds, Val, WEAKRAND, join_flow};

/// Arguments évalués d'un appel.
pub(super) struct Args<'t> {
    pub pos: Vec<Val>,
    pub nodes: Vec<Node<'t>>,
    /// Souillure des arguments, sans l'objet requête passé tel quel (une
    /// bibliothèque qui reçoit `req` ne renvoie pas pour autant ses données).
    pub data: Val,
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
    pub func: Node<'t>,
    /// Nom appelé complet (`fs.readFile`) et dernier segment (`readFile`).
    pub full: &'a str,
    pub method: &'a str,
    pub recv_node: Option<Node<'t>>,
    pub recv: Option<&'a Val>,
    /// Texte de l'objet appelé (`res.status(200)`) et son identifiant de
    /// tête (`res`).
    pub recv_text: &'a str,
    pub head: &'a str,
    pub args: &'a Args<'t>,
}

/// Appels de framework dont le résultat ne porte pas les données passées.
const NO_PROPAGATION: &[&str] = &[
    "render",
    "json",
    "status",
    "sendStatus",
    "next",
    "set",
    "cookie",
    "header",
];

/// Lectures par clé : le résultat ne contient pas la clé.
const LOOKUPS: &[&str] = &[
    "get", "getItem", "has", "findById", "findByPk", "findAll", "findOne", "find",
];

/// Aléa non cryptographique.
fn is_weak_random(full: &str) -> bool {
    matches!(full, "Math.random" | "crypto.pseudoRandomBytes")
}

/// Identifiant de tête d'une chaîne d'appels (`res.status(200)` → `res`).
fn head_identifier<'t>(mut n: Node<'t>) -> Option<Node<'t>> {
    loop {
        match n.kind() {
            "identifier" | "this" => return Some(n),
            "member_expression" | "subscript_expression" => n = n.child_by_field_name("object")?,
            "call_expression" => n = n.child_by_field_name("function")?,
            "parenthesized_expression" | "await_expression" => n = n.named_child(0)?,
            _ => return None,
        }
    }
}

impl<'t> Interp<'t> {
    pub fn eval_call(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let func = n
            .child_by_field_name("function")
            .or_else(|| n.child_by_field_name("constructor"));
        let Some(func) = func else {
            return CLEAN;
        };
        // Gabarit étiqueté (`sql`…``) : la bibliothèque paramètre la requête.
        let args_node = n.child_by_field_name("arguments");
        if args_node.is_some_and(|a| a.kind() == "template_string") {
            return CLEAN;
        }
        let args = self.eval_args(args_node, env);
        let full = self.text(func).replace("?.", ".");
        let recv_node = (func.kind() == "member_expression")
            .then(|| func.child_by_field_name("object"))
            .flatten();
        let method = match recv_node {
            Some(_) => func
                .child_by_field_name("property")
                .map_or("", |p| self.text(p)),
            None => full.as_str(),
        }
        .to_string();
        let recv_text = recv_node.map_or(String::new(), |r| self.text(r).replace("?.", "."));
        let recv = recv_node.map(|r| self.eval(r, env));
        let head = recv_node
            .and_then(head_identifier)
            .map_or("", |h| self.text(h))
            .to_string();
        let c = Call {
            node: n,
            func,
            full: &full,
            method: &method,
            recv_node,
            recv: recv.as_ref(),
            recv_text: &recv_text,
            head: &head,
            args: &args,
        };
        self.resolve_call(&c, env)
    }

    /// Valeur d'un appel : sinks, fonctions connues, fonctions du projet,
    /// sinon propagation.
    fn resolve_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Val {
        if self.weak {
            if is_weak_random(c.full) {
                return Val::source();
            }
            if c.method == "cookie" && c.args.all().hits(WEAKRAND) {
                self.report(WEAKRAND, c.node);
            }
        } else if self.check_sinks(c) {
            // Le résultat d'une commande, d'une requête ou d'une lecture n'est
            // pas l'entrée de l'utilisateur.
            return CLEAN;
        }
        if let Some(v) = self.builtin_result(c, env) {
            return v;
        }
        if let Some(v) = self.local_call(c) {
            return v;
        }
        if let Some(v) = self.external_call(c, env) {
            return v;
        }
        self.unknown_call(c, env)
    }

    /// Appel inconnu : le résultat porte la souillure des arguments et de
    /// l'objet appelé (l'objet requête : selon le membre).
    fn unknown_call(&self, c: &Call<'_, 't>, env: &Env) -> Val {
        if NO_PROPAGATION.contains(&c.method) {
            return CLEAN;
        }
        // `await res.text()` : le corps d'une réponse du serveur, pas l'entrée
        // de l'utilisateur (même si l'adresse demandée en contenait).
        let request = c.recv_node.is_some_and(|r| self.is_request_object(r, env));
        if !request
            && c.args.pos.is_empty()
            && matches!(
                c.method,
                "text" | "json" | "arrayBuffer" | "blob" | "formData"
            )
        {
            return CLEAN;
        }
        let base = match c.recv_node {
            Some(r) if self.is_request_object(r, env) => super::sources::request_member(c.method),
            _ => c.recv.map_or(CLEAN, Val::flat),
        };
        // Recherche par clé (`cache.get(k)`) : on lit une donnée stockée, pas
        // la clé.
        if c.recv_node.is_some() && LOOKUPS.contains(&c.method)
            || c.recv_node
                .is_some_and(|r| crate::builtins::security::flow::is_fetch(c.method, self.text(r)))
        {
            return base;
        }
        join_flow(&base, &c.args.data)
    }

    fn eval_args(&mut self, list: Option<Node<'t>>, env: &mut Env) -> Args<'t> {
        let mut args = Args {
            pos: Vec::new(),
            nodes: Vec::new(),
            data: CLEAN,
        };
        let Some(list) = list else {
            return args;
        };
        let mut c = list.walk();
        let parts: Vec<Node> = list
            .named_children(&mut c)
            .filter(|p| p.kind() != "comment")
            .collect();
        for p in parts {
            let v = self.eval(p, env);
            if !self.is_request_object(p, env) {
                args.data = join_flow(&args.data, &v);
            }
            args.pos.push(v);
            args.nodes.push(p);
        }
        args
    }

    /// L'objet requête lui-même (`req`/`request` non liés).
    pub(super) fn is_request_object(&self, n: Node, env: &Env) -> bool {
        n.kind() == "identifier"
            && self.is_request_name(self.text(n))
            && !env.contains_key(self.text(n))
    }

    /// Fonction du fichier appelée par son nom (ou `this.méthode`).
    fn local_call(&mut self, c: &Call<'_, 't>) -> Option<Val> {
        let callable = match c.recv_node {
            None => c.func.kind() == "identifier",
            Some(r) => r.kind() == "this",
        };
        if !callable {
            return None;
        }
        let f = *self.funcs.get(c.method)?;
        let mut env = Env::new();
        for (i, p) in self.params(f).iter().enumerate() {
            // `req` reste l'objet requête : ses membres sont des sources.
            if !matches!(p.as_str(), "req" | "request" | "") {
                env.insert(p.clone(), c.args.arg(i));
            }
        }
        self.run_function(f, env)
    }

    /// Fonction d'un autre fichier, connue par son résumé.
    fn external_call(&mut self, c: &Call<'_, 't>, env: &Env) -> Option<Val> {
        if self.weak
            || self.funcs.contains_key(c.method)
            || c.recv_node.is_some_and(|r| self.is_request_object(r, env))
        {
            return None;
        }
        let ext = self.ext.as_ref()?;
        let summary = ext.sums.lookup("js", c.full, c.method, &ext.module)?;
        if summary.ctor {
            return Some(c.args.all());
        }
        let input = self.summary_input(&summary, c.recv, c.args, c.node);
        Some(match summary.ret {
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
    fn summary_input(
        &mut self,
        summary: &Summary,
        recv: Option<&Val>,
        args: &Args,
        at: Node<'t>,
    ) -> Val {
        let mut input = summary
            .deps
            .ne(&0)
            .then(|| recv.map(Val::flat))
            .flatten()
            .unwrap_or(CLEAN);
        for (i, _) in summary.params.iter().enumerate() {
            let v = args.arg(i);
            let kinds = summary.sinks.get(i).copied().unwrap_or(0);
            for kind in (0..Kinds::BITS).map(|b| 1 << b).filter(|k| kinds & k != 0) {
                if v.hits(kind) {
                    self.report(kind, at);
                }
            }
            if summary.deps & (1 << i.min(63)) != 0 {
                input = join_flow(&input, &v);
            }
        }
        input
    }
}
