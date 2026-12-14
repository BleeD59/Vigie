//! Instructions C# : déclarations, affectations (propriétés sensibles
//! comprises), `return`/`throw`, aiguillage vers le flot de contrôle.

use std::collections::BTreeMap;

use tree_sitter::Node;

use super::interp::{Env, Interp, tag};
use crate::builtins::security::flow::value::{
    CLEAN, LDAP, SQL, TRUST, Val, WEAKCIPHER, WEAKRAND, join, join_flow,
};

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

pub(super) fn sensitive(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "token", "secret", "otp", "passw", "nonce", "salt", "csrf", "apikey", "api_key", "session",
        "cookie", "remember", "reset",
    ]
    .iter()
    .any(|k| n.contains(k))
}

pub(super) fn key_of(v: &Val) -> Option<String> {
    v.str_const()
        .map(str::to_string)
        .or(v.int_const().map(|i| i.to_string()))
}

pub(super) fn element(v: &Val, key: Option<&str>) -> Val {
    match v {
        Val::Dict { items, rest } => match key {
            Some(k) => items.get(k).cloned().unwrap_or_else(|| (**rest).clone()),
            None => v.flat(),
        },
        Val::List { items, rest, .. } => key
            .and_then(|k| k.parse::<usize>().ok())
            .and_then(|i| items.get(i).cloned())
            .unwrap_or_else(|| join_flow(rest, &v.flat())),
        other => other.flat(),
    }
}

pub(super) fn with_element(base: Option<Val>, key: Option<String>, v: Val) -> Val {
    let (mut items, rest) = match base {
        Some(Val::Dict { items, rest }) => (items, *rest),
        Some(other) => (BTreeMap::new(), other.flat()),
        None => (BTreeMap::new(), CLEAN),
    };
    match key {
        Some(k) => {
            items.insert(k, v);
            Val::Dict {
                items,
                rest: Box::new(rest),
            }
        }
        None => Val::Dict {
            items,
            rest: Box::new(join(&rest, &v)),
        },
    }
}

pub(super) fn children(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| k.kind() != "comment")
        .collect()
}

impl<'t> Interp<'t> {
    /// Champs et propriétés initialisés ; `[BindProperty]` : donnée du client.
    pub fn read_fields(&mut self, root: Node<'t>) {
        let mut env = Env::new();
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            match n.kind() {
                "field_declaration" => {
                    if let Some(d) = children(n)
                        .into_iter()
                        .find(|c| c.kind() == "variable_declaration")
                    {
                        self.exec_declaration(d, &mut env);
                    }
                }
                "property_declaration" => {
                    let bound = self
                        .attributes(n)
                        .iter()
                        .any(|a| a == "BindProperty" || a.starts_with("From"));
                    if let Some(name) = n.child_by_field_name("name") {
                        let v = if bound && !self.weak {
                            Val::source()
                        } else {
                            n.child_by_field_name("value")
                                .map_or(CLEAN, |v| self.eval(v, &mut env))
                        };
                        env.insert(self.text(name).to_string(), v);
                    }
                }
                _ => stack.extend(children(n)),
            }
        }
        self.globals.extend(env);
    }

    pub fn exec_block(&mut self, block: Node<'t>, env: &mut Env) -> bool {
        children(block)
            .into_iter()
            .all(|s| self.exhausted() || self.exec(s, env))
    }

    pub(super) fn exec(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        match s.kind() {
            "block" | "global_statement" => self.exec_block(s, env),
            "expression_statement" => {
                if let Some(e) = s.named_child(0) {
                    self.eval(e, env);
                }
                true
            }
            "return_statement" | "yield_statement" => {
                let v = s.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
                if let Some(frame) = self.rets.last_mut() {
                    frame.push(v);
                }
                s.kind() == "yield_statement"
            }
            "throw_statement" => {
                if let Some(e) = s.named_child(0) {
                    self.eval(e, env);
                }
                false
            }
            "if_statement" => self.exec_if(s, env),
            "switch_statement" => self.exec_switch(s, env),
            "for_statement" | "foreach_statement" | "while_statement" | "do_statement" => {
                self.exec_loop(s, env);
                true
            }
            "try_statement" => self.exec_try(s, env),
            "local_declaration_statement"
            | "using_statement"
            | "lock_statement"
            | "fixed_statement"
            | "checked_statement"
            | "unsafe_statement"
            | "labeled_statement" => self.exec_wrapped(s, env),
            _ => true,
        }
    }

    /// `using (…) { … }`, `lock (…) { … }`, étiquettes : la ressource puis le
    /// corps.
    fn exec_wrapped(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        children(s).into_iter().all(|c| match c.kind() {
            "variable_declaration" => {
                self.exec_declaration(c, env);
                true
            }
            k if k.ends_with("statement") || k == "block" => self.exec(c, env),
            _ => {
                self.eval(c, env);
                true
            }
        })
    }

    pub(super) fn exec_declaration(&mut self, d: Node<'t>, env: &mut Env) {
        for v in children(d)
            .into_iter()
            .filter(|c| c.kind() == "variable_declarator")
        {
            let Some(name) = v.child_by_field_name("name") else {
                continue;
            };
            let value = children(v)
                .into_iter()
                .rfind(|c| *c != name && c.kind() != "bracketed_argument_list");
            let val = value.map_or(CLEAN, |e| self.eval(e, env));
            self.assign(name, val, env);
        }
    }

    pub fn assign(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let name = self.text(target);
        if self.weak && v.hits(WEAKRAND) && sensitive(name) {
            self.report(WEAKRAND, target);
        }
        match target.kind() {
            "identifier" => {
                for kind in ["req", "ctx", "resp", "valid"] {
                    env.remove(&tag(kind, name));
                }
                env.insert(name.to_string(), v);
            }
            "member_access_expression" => self.assign_member(target, v, env),
            "element_access_expression" => self.assign_element(target, v, env),
            "declaration_expression" => {
                if let Some(n) = target.child_by_field_name("name") {
                    self.assign(n, v, env);
                }
            }
            "tuple_expression" => {
                for (i, part) in children(target).into_iter().enumerate() {
                    let t = part.named_child(0).unwrap_or(part);
                    self.assign(t, element(&v, Some(&i.to_string())), env);
                }
            }
            _ => {}
        }
    }

    /// `cmd.CommandText = sql`, `searcher.Filter = f`, `aes.Mode = ECB`,
    /// `psi.FileName = x` : propriété sensible ou champ d'un objet connu.
    fn assign_member(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let (Some(obj), Some(field)) = (
            target.child_by_field_name("expression"),
            target.child_by_field_name("name"),
        ) else {
            return;
        };
        let field = self.text(field);
        match field {
            "CommandText" => self.sink(SQL, &v, target),
            "Filter" if self.text(obj).to_lowercase().contains("search") => {
                self.sink(LDAP, &v, target)
            }
            "Mode"
                if v == Val::konst(crate::builtins::security::flow::value::Const::Str(
                    "ECB".into(),
                )) =>
            {
                self.report(WEAKCIPHER, target);
            }
            _ => {}
        }
        let obj_name = self.text(obj).to_string();
        if let Some(base @ Val::Dict { .. }) = env.get(&obj_name).cloned() {
            env.insert(
                obj_name,
                with_element(Some(base), Some(field.to_string()), v),
            );
        } else {
            env.insert(self.text(target).to_string(), v);
        }
    }

    /// `dict["k"] = v`, `Session["u"] = v`.
    fn assign_element(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let Some(base) = target.child_by_field_name("expression") else {
            return;
        };
        if self.text(base).ends_with("Session") {
            let kind = if self.weak { WEAKRAND } else { TRUST };
            self.sink(kind, &v, target);
            return;
        }
        let key = target
            .child_by_field_name("subscript")
            .and_then(|s| s.named_child(0))
            .map(|a| self.eval(a.named_child(0).unwrap_or(a), env));
        let current = self.eval(base, env);
        let updated = with_element(Some(current), key.as_ref().and_then(key_of), v);
        self.assign(base, updated, env);
    }
}
