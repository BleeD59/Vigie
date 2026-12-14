//! Instructions Go : déclarations, affectations multiples, `return`,
//! aiguillage vers le flot de contrôle.

use std::collections::BTreeMap;

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, TRUST, Val, WEAKRAND, join, join_flow};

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

/// Nom de variable qui désigne un secret.
pub(super) fn sensitive(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "token", "secret", "otp", "passw", "nonce", "salt", "csrf", "apikey", "api_key", "session",
        "cookie", "remember", "reset",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// Clé constante (`"id"`, `0`).
pub(super) fn key_of(v: &Val) -> Option<String> {
    v.str_const()
        .map(str::to_string)
        .or(v.int_const().map(|i| i.to_string()))
}

/// Élément `key` d'une valeur (clé inconnue : tous les éléments possibles).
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

/// Structure, map ou tranche `base` où la clé `key` (inconnue : `None`)
/// reçoit `v`.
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

/// Nœuds nommés d'un nœud (sans commentaires).
pub(super) fn children(n: Node) -> Vec<Node> {
    let mut c = n.walk();
    n.named_children(&mut c)
        .filter(|k| k.kind() != "comment")
        .collect()
}

impl<'t> Interp<'t> {
    /// Variables et constantes déclarées au niveau du paquet.
    pub fn read_globals(&mut self, root: Node<'t>) {
        let mut env = Env::new();
        for d in children(root) {
            if matches!(d.kind(), "var_declaration" | "const_declaration") {
                self.exec(d, &mut env);
            }
        }
        self.globals.extend(env);
    }

    /// Exécute un bloc ; `false` si son exécution s'arrête (return, panic…).
    pub fn exec_block(&mut self, block: Node<'t>, env: &mut Env) -> bool {
        children(block)
            .into_iter()
            .all(|s| self.exhausted() || self.exec(s, env))
    }

    pub(super) fn exec(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        match s.kind() {
            "block" | "statement_list" => self.exec_block(s, env),
            "expression_statement" | "go_statement" | "defer_statement" | "send_statement" => {
                let Some(e) = s.named_child(0) else {
                    return true;
                };
                self.eval(e, env);
                !self.stops(e)
            }
            "short_var_declaration" | "assignment_statement" => {
                self.exec_assignment(s, env);
                true
            }
            "var_declaration" | "const_declaration" => {
                self.exec_declaration(s, env);
                true
            }
            "return_statement" => {
                let v = s.named_child(0).map_or(CLEAN, |e| self.eval_list(e, env));
                if let Some(frame) = self.rets.last_mut() {
                    frame.push(v);
                }
                false
            }
            "if_statement" => self.exec_if(s, env),
            "for_statement" => {
                self.exec_for(s, env);
                true
            }
            "expression_switch_statement" | "type_switch_statement" | "select_statement" => {
                self.exec_switch(s, env)
            }
            "labeled_statement" => children(s)
                .into_iter()
                .all(|x| x.kind() == "label_name" || self.exec(x, env)),
            _ => true,
        }
    }

    /// `panic(…)`, `log.Fatal(…)`, `os.Exit(…)` : l'exécution s'arrête.
    fn stops(&self, e: Node) -> bool {
        if e.kind() != "call_expression" {
            return false;
        }
        let f = e
            .child_by_field_name("function")
            .map_or("", |f| self.text(f));
        matches!(f, "panic" | "os.Exit" | "runtime.Goexit")
            || f.starts_with("log.Fatal")
            || f.starts_with("log.Panic")
    }

    /// Liste d'expressions : une valeur, ou un n-uplet (`return a, b`).
    pub fn eval_list(&mut self, e: Node<'t>, env: &mut Env) -> Val {
        if e.kind() != "expression_list" {
            return self.eval(e, env);
        }
        let items: Vec<Val> = children(e).into_iter().map(|x| self.eval(x, env)).collect();
        if items.len() == 1 {
            return items.into_iter().next().unwrap_or(CLEAN);
        }
        Val::List {
            items,
            rest: Box::new(CLEAN),
            shell: false,
        }
    }

    /// `a, b := f()`, `x = y`, `x += "s"`.
    fn exec_assignment(&mut self, s: Node<'t>, env: &mut Env) {
        let (Some(left), Some(right)) = (
            s.child_by_field_name("left"),
            s.child_by_field_name("right"),
        ) else {
            return;
        };
        let targets = children(left);
        let values = children(right);
        let op = s
            .child_by_field_name("operator")
            .map_or("=", |o| self.text(o));
        if values.len() == targets.len() {
            let vals: Vec<Val> = values.iter().map(|v| self.eval(*v, env)).collect();
            for (t, v) in targets.iter().zip(vals) {
                let v = if op == "+=" {
                    self.compound(*t, &v, env)
                } else {
                    v
                };
                self.assign(*t, v, env);
            }
            self.note_validation(&targets, &values, env);
            return;
        }
        // `a, err := f()` : chaque cible reçoit sa part du n-uplet.
        let whole = values.first().map_or(CLEAN, |v| self.eval(*v, env));
        for (i, t) in targets.iter().enumerate() {
            let v = match &whole {
                Val::List { items, .. } => items.get(i).cloned().unwrap_or(CLEAN),
                _ if i > 0
                    && values
                        .first()
                        .is_some_and(|v| v.kind() == "index_expression") =>
                {
                    CLEAN
                }
                other => other.clone(),
            };
            self.assign(*t, v, env);
        }
        self.note_validation(&targets, &values, env);
    }

    /// `var a, b = 1, "x"` ; `const k = "v"`.
    fn exec_declaration(&mut self, s: Node<'t>, env: &mut Env) {
        let mut stack = children(s);
        while let Some(spec) = stack.pop() {
            if spec.kind().ends_with("_spec_list") {
                stack.extend(children(spec));
                continue;
            }
            let mut c = spec.walk();
            let names: Vec<Node> = spec.children_by_field_name("name", &mut c).collect();
            let vals: Vec<Val> = spec
                .child_by_field_name("value")
                .map(|v| children(v).into_iter().map(|x| self.eval(x, env)).collect())
                .unwrap_or_default();
            for (i, n) in names.into_iter().enumerate() {
                let v = vals
                    .get(i)
                    .cloned()
                    .or_else(|| vals.first().cloned())
                    .unwrap_or(CLEAN);
                self.assign(n, v, env);
            }
        }
    }

    /// `x += y` : concaténation de constantes, sinon propagation.
    fn compound(&mut self, target: Node<'t>, rhs: &Val, env: &mut Env) -> Val {
        let old = self.eval(target, env);
        super::expr::concat(&[old, rhs.clone()])
    }

    /// Affecte une valeur à une cible (variable, champ, élément).
    pub fn assign(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let name = self.text(target);
        if name == "_" {
            return;
        }
        if self.weak && v.hits(WEAKRAND) && sensitive(name) {
            self.report(WEAKRAND, target);
        }
        match target.kind() {
            "identifier" => {
                // Une nouvelle valeur efface le genre d'objet retenu.
                for kind in ["req", "writer", "ctx", "valid", "lookup"] {
                    env.remove(&super::interp::tag(kind, name));
                }
                env.insert(name.to_string(), v);
            }
            "selector_expression" => self.assign_field(target, v, env),
            "index_expression" => self.assign_index(target, v, env),
            "unary_expression" | "parenthesized_expression" => {
                if let Some(t) = target
                    .child_by_field_name("operand")
                    .or(target.named_child(0))
                {
                    self.assign(t, v, env);
                }
            }
            _ => {}
        }
    }

    /// `c.Secure = true`, `s.Name = x` : le champ de la structure connue.
    fn assign_field(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let (Some(obj), Some(field)) = (
            target.child_by_field_name("operand"),
            target.child_by_field_name("field"),
        ) else {
            return;
        };
        let obj_name = self.text(obj).to_string();
        let field = self.text(field).to_string();
        if let Some(base @ Val::Dict { .. }) = env.get(&obj_name).cloned() {
            env.insert(obj_name, with_element(Some(base), Some(field), v));
        } else {
            env.insert(self.text(target).to_string(), v);
        }
    }

    /// `m["k"] = v`, `session.Values["u"] = v`.
    fn assign_index(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let Some(base) = target.child_by_field_name("operand") else {
            return;
        };
        let key = target
            .child_by_field_name("index")
            .map(|i| self.eval(i, env));
        let base_text = self.text(base);
        if base_text.ends_with(".Values") && base_text.to_lowercase().contains("sess") {
            // Donnée du client rangée dans la session (gorilla/sessions).
            let kind = if self.weak { WEAKRAND } else { TRUST };
            self.sink(kind, &v, target);
            return;
        }
        let key = key.as_ref().and_then(key_of);
        let current = self.eval(base, env);
        let updated = with_element(Some(current), key, v);
        self.assign(base, updated, env);
    }
}
