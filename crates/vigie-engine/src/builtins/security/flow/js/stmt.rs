//! Instructions : déclarations, affectations (y compris déstructuration),
//! `return`, et aiguillage vers le flot de contrôle.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, Const, REDIRECT, TRUST, Val, WEAKRAND, XSS, join, join_flow,
};

/// Fusion d'environnements vivants (branches qui ne se sont pas arrêtées).
pub(super) fn merge(envs: Vec<Env>) -> Option<Env> {
    let mut it = envs.into_iter();
    let mut acc = it.next()?;
    for env in it {
        let keys: Vec<String> = acc.keys().chain(env.keys()).cloned().collect();
        for k in keys {
            let a = acc.get(&k).cloned().unwrap_or(CLEAN);
            let b = env.get(&k).cloned().unwrap_or(CLEAN);
            acc.insert(k, join(&a, &b));
        }
    }
    Some(acc)
}

/// Nom de variable ou de clé qui désigne un secret.
pub(super) fn sensitive(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "token", "secret", "otp", "passw", "nonce", "salt", "csrf", "apikey", "api_key", "session",
        "cookie", "remember",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// Propriétés dont l'affectation insère du HTML dans la page.
const HTML_PROPS: &[&str] = &["innerHTML", "outerHTML", "srcdoc"];

impl<'t> Interp<'t> {
    /// Exécute un bloc ; `false` si son exécution s'arrête (return, throw).
    pub fn exec_block(&mut self, block: Node<'t>, env: &mut Env) -> bool {
        let mut c = block.walk();
        let stmts: Vec<Node> = block.named_children(&mut c).collect();
        for s in stmts {
            if !self.exec(s, env) {
                return false;
            }
        }
        true
    }

    pub(super) fn exec(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        match s.kind() {
            "expression_statement" => {
                if let Some(e) = s.named_child(0) {
                    self.eval(e, env);
                }
                true
            }
            "lexical_declaration" | "variable_declaration" => {
                self.exec_declaration(s, env);
                true
            }
            "return_statement" | "throw_statement" => {
                self.exec_exit(s, env);
                false
            }
            "if_statement" => self.exec_if(s, env),
            "switch_statement" => self.exec_switch(s, env),
            "for_statement" | "for_in_statement" | "while_statement" | "do_statement" => {
                self.exec_loop(s, env);
                true
            }
            "try_statement" => self.exec_try(s, env),
            "statement_block" | "program" => self.exec_block(s, env),
            "labeled_statement" => s
                .child_by_field_name("body")
                .is_none_or(|b| self.exec(b, env)),
            "export_statement" => s
                .child_by_field_name("declaration")
                .is_none_or(|d| self.exec(d, env)),
            // break / continue : l'état continue après la boucle ; les
            // définitions sont analysées à part.
            _ => true,
        }
    }

    /// `return v` (valeur renvoyée) ou `throw e`.
    fn exec_exit(&mut self, s: Node<'t>, env: &mut Env) {
        let v = s.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
        if s.kind() == "return_statement"
            && let Some(frame) = self.rets.last_mut()
        {
            frame.push(v);
        }
    }

    fn exec_declaration(&mut self, s: Node<'t>, env: &mut Env) {
        let mut c = s.walk();
        let decls: Vec<Node> = s
            .named_children(&mut c)
            .filter(|d| d.kind() == "variable_declarator")
            .collect();
        for d in decls {
            let v = d
                .child_by_field_name("value")
                .map_or(CLEAN, |e| self.eval(e, env));
            if let Some(name) = d.child_by_field_name("name") {
                if let Some(value) = d.child_by_field_name("value") {
                    self.record_origin(name, value, env);
                }
                self.assign(name, v, env);
            }
        }
    }

    /// `const u = new URL(x)` : retient que `u` décrit `x` (gardes sur
    /// `u.host`).
    fn record_origin(&self, name: Node<'t>, value: Node<'t>, env: &mut Env) {
        if name.kind() != "identifier" || value.kind() != "new_expression" {
            return;
        }
        let ctor = value
            .child_by_field_name("constructor")
            .map_or("", |c| self.text(c));
        let arg = value
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
            .filter(|a| a.kind() == "identifier");
        if ctor == "URL"
            && let Some(arg) = arg
        {
            env.insert(
                super::guard::origin_key(self.text(name)),
                Val::konst(Const::Str(self.text(arg).to_string())),
            );
        }
    }

    /// Affecte une valeur à une cible (nom, membre, élément, motif).
    pub fn assign(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        match target.kind() {
            "identifier" | "shorthand_property_identifier_pattern" => {
                let name = self.text(target);
                if self.weak && v.hits(WEAKRAND) && sensitive(name) {
                    self.report(WEAKRAND, target);
                }
                env.insert(name.to_string(), v);
            }
            "member_expression" => self.assign_member(target, v, env),
            "subscript_expression" => self.assign_subscript(target, v, env),
            "parenthesized_expression" | "non_null_expression" => {
                if let Some(t) = target.named_child(0) {
                    self.assign(t, v, env);
                }
            }
            _ => self.assign_pattern(target, v, env),
        }
    }

    /// Motifs de déstructuration : `{…}`, `[…]`, `x = défaut`, `...reste`.
    fn assign_pattern(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        match target.kind() {
            "object_pattern" => self.assign_object_pattern(target, &v, env),
            "array_pattern" => {
                let mut c = target.walk();
                let parts: Vec<Node> = target.named_children(&mut c).collect();
                for (i, p) in parts.into_iter().enumerate() {
                    let item = match &v {
                        Val::List { items, rest, .. } => {
                            items.get(i).cloned().unwrap_or(*rest.clone())
                        }
                        other => other.flat(),
                    };
                    self.assign(p, item, env);
                }
            }
            "assignment_pattern" => {
                let def = target
                    .child_by_field_name("right")
                    .map_or(CLEAN, |r| self.eval(r, env));
                if let Some(l) = target.child_by_field_name("left") {
                    self.assign(l, join(&v, &def), env);
                }
            }
            "rest_pattern" => {
                if let Some(p) = target.named_child(0) {
                    self.assign(p, v.flat(), env);
                }
            }
            _ => {}
        }
    }

    /// `const { a, b: c, d = 1, ...r } = v`.
    fn assign_object_pattern(&mut self, target: Node<'t>, v: &Val, env: &mut Env) {
        let mut c = target.walk();
        let parts: Vec<Node> = target.named_children(&mut c).collect();
        for p in parts {
            match p.kind() {
                "shorthand_property_identifier_pattern" => {
                    let item = member_of(v, self.text(p));
                    self.assign(p, item, env);
                }
                "pair_pattern" => {
                    let key = p.child_by_field_name("key").map_or("", |k| self.text(k));
                    if let Some(value) = p.child_by_field_name("value") {
                        self.assign(value, member_of(v, key), env);
                    }
                }
                "object_assignment_pattern" => {
                    let def = p
                        .child_by_field_name("right")
                        .map_or(CLEAN, |r| self.eval(r, env));
                    if let Some(l) = p.child_by_field_name("left") {
                        let item = member_of(v, self.text(l));
                        self.assign(l, join(&item, &def), env);
                    }
                }
                _ => self.assign(p, v.flat(), env),
            }
        }
    }

    /// `o.p = v` : HTML de la page, redirection, session, ou suivi de `o`.
    fn assign_member(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let prop = target
            .child_by_field_name("property")
            .map_or("", |p| self.text(p));
        let obj = target.child_by_field_name("object");
        let obj_text = obj.map_or("", |o| self.text(o));
        if self.weak {
            if (obj_text.ends_with("session") || sensitive(prop)) && v.hits(WEAKRAND) {
                self.report(WEAKRAND, target);
            }
        } else if let Some(kind) = member_sink(obj_text, prop) {
            self.sink(kind, &v, target);
        }
        self.store_member(obj, prop, v, env);
    }

    fn store_member(&mut self, obj: Option<Node<'t>>, prop: &str, v: Val, env: &mut Env) {
        let Some(obj) =
            obj.filter(|o| matches!(o.kind(), "identifier" | "member_expression" | "this"))
        else {
            return;
        };
        let name = self.text(obj).to_string();
        match env.get_mut(&name) {
            Some(Val::Dict { items, .. }) => {
                items.insert(prop.to_string(), v);
            }
            _ => {
                env.insert(format!("{name}.{prop}"), v);
            }
        }
    }

    /// `o[k] = v`.
    fn assign_subscript(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let (Some(obj), Some(idx)) = (
            target.child_by_field_name("object"),
            target.child_by_field_name("index"),
        ) else {
            return;
        };
        let key = self.eval(idx, env);
        let obj_text = self.text(obj);
        if obj_text.ends_with("session") {
            let both = join_flow(&key, &v);
            if self.weak {
                if v.hits(WEAKRAND) {
                    self.report(WEAKRAND, target);
                }
            } else {
                self.sink(TRUST, &both, target);
            }
        }
        if obj.kind() != "identifier" {
            return;
        }
        let name = obj_text.to_string();
        let new = match env.get(&name).cloned() {
            Some(Val::Dict { mut items, rest }) => match key.str_const() {
                Some(k) => {
                    items.insert(k.to_string(), v);
                    Val::Dict { items, rest }
                }
                None => Val::Dict {
                    items,
                    rest: Box::new(join(&rest, &v)),
                },
            },
            Some(Val::List {
                mut items,
                rest,
                shell,
            }) => match key.int_const().and_then(|i| usize::try_from(i).ok()) {
                Some(i) if i < items.len() => {
                    items[i] = v;
                    Val::List { items, rest, shell }
                }
                _ => Val::List {
                    items,
                    rest: Box::new(join(&rest, &v)),
                    shell,
                },
            },
            Some(other) => join_flow(&other, &v),
            None => return,
        };
        env.insert(name, new);
    }
}

/// Flux d'une affectation de propriété : HTML (`el.innerHTML`, `ctx.body`),
/// navigation (`location.href`), session.
fn member_sink(obj: &str, prop: &str) -> Option<crate::builtins::security::flow::value::Kinds> {
    let location = matches!(obj, "location" | "window.location" | "document.location");
    if HTML_PROPS.contains(&prop) || (prop == "body" && obj == "ctx") {
        Some(XSS)
    } else if (location && matches!(prop, "href" | "pathname"))
        || (prop == "location" && matches!(obj, "window" | "document"))
    {
        Some(REDIRECT)
    } else {
        obj.ends_with("session").then_some(TRUST)
    }
}

/// Membre `name` d'une valeur : élément connu d'un objet, sinon la valeur
/// entière (un membre d'une donnée souillée est souillé).
pub(super) fn member_of(v: &Val, name: &str) -> Val {
    match v {
        Val::Dict { items, rest } => items.get(name).cloned().unwrap_or(*rest.clone()),
        other => other.flat(),
    }
}
