//! Instructions Java : déclarations, affectations, `return`, aiguillage vers
//! le flot de contrôle.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, Const, Val, WEAKRAND, join, join_flow};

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
        "cookie", "remember",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// Marqueur d'objet dans l'environnement : `@writer:out`, `@random:r`…
pub(super) fn tag(kind: &str, var: &str) -> String {
    format!("@{kind}:{var}")
}

/// Genre d'objet créé par une expression (sortie HTTP, générateur, session,
/// processus), d'après son texte.
fn object_kind(text: &str) -> Option<&'static str> {
    if text.starts_with("new ") && text.contains("Cookie(") {
        Some("cookie")
    } else if text.contains("getWriter()") || text.contains("getOutputStream()") {
        Some("writer")
    } else if text.to_lowercase().contains("securerandom") {
        Some("securerandom")
    } else if text.contains("Random(") || text.contains("ThreadLocalRandom") {
        Some("random")
    } else if text.contains("getSession(") {
        Some("session")
    } else if text.contains("getRuntime()") {
        Some("runtime")
    } else if text.starts_with("new ") && text.contains("Properties(") {
        Some("props")
    } else {
        None
    }
}

impl<'t> Interp<'t> {
    /// Exécute un bloc ; `false` si son exécution s'arrête (return, throw).
    pub fn exec_block(&mut self, block: Node<'t>, env: &mut Env) -> bool {
        let mut c = block.walk();
        let stmts: Vec<Node> = block.named_children(&mut c).collect();
        stmts.into_iter().all(|s| self.exec(s, env))
    }

    pub(super) fn exec(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        match s.kind() {
            "expression_statement" => {
                if let Some(e) = s.named_child(0) {
                    self.eval(e, env);
                }
                true
            }
            "local_variable_declaration" => {
                self.exec_declaration(s, env);
                true
            }
            "return_statement" | "throw_statement" | "yield_statement" => {
                let v = s.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
                if s.kind() != "throw_statement"
                    && let Some(frame) = self.rets.last_mut()
                {
                    frame.push(v);
                }
                s.kind() == "yield_statement"
            }
            "if_statement" => self.exec_if(s, env),
            "switch_expression" | "switch_statement" => self.exec_switch(s, env),
            "for_statement" | "enhanced_for_statement" | "while_statement" | "do_statement" => {
                self.exec_loop(s, env);
                true
            }
            "try_statement" | "try_with_resources_statement" => self.exec_try(s, env),
            "block" | "constructor_body" => self.exec_block(s, env),
            "labeled_statement" | "synchronized_statement" => {
                let mut c = s.walk();
                let inner: Vec<Node> = s
                    .named_children(&mut c)
                    .filter(|n| n.kind() == "block" || n.kind().ends_with("statement"))
                    .collect();
                inner.into_iter().all(|b| self.exec(b, env))
            }
            // break / continue : l'état continue après la boucle ; les
            // classes et méthodes imbriquées sont analysées à part.
            _ => true,
        }
    }

    pub(super) fn exec_declaration(&mut self, s: Node<'t>, env: &mut Env) {
        let mut c = s.walk();
        let decls: Vec<Node> = s.children_by_field_name("declarator", &mut c).collect();
        for d in decls {
            let Some(name) = d.child_by_field_name("name") else {
                continue;
            };
            let v = match d.child_by_field_name("value") {
                Some(value) => {
                    self.tag_object(name, value, env);
                    self.eval(value, env)
                }
                None => CLEAN,
            };
            self.assign(name, v, env);
        }
    }

    /// Retient le genre d'objet porté par une variable (sortie HTTP,
    /// générateur aléatoire, session, `Runtime`).
    pub(super) fn tag_object(&self, name: Node<'t>, value: Node<'t>, env: &mut Env) {
        if name.kind() != "identifier" {
            return;
        }
        let var = self.text(name);
        for kind in [
            "writer",
            "random",
            "securerandom",
            "session",
            "runtime",
            "cookie",
            "props",
            "propsfile",
        ] {
            env.remove(&tag(kind, var));
        }
        if let Some(kind) = object_kind(self.text(value)) {
            env.insert(tag(kind, var), CLEAN);
        }
    }

    /// La variable porte-t-elle un objet de ce genre ?
    pub(super) fn has_tag(&self, n: Node, kind: &str, env: &Env) -> bool {
        n.kind() == "identifier" && env.contains_key(&tag(kind, self.text(n)))
    }

    /// Affecte une valeur à une cible (variable, champ, élément de tableau).
    pub fn assign(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                if self.weak && v.hits(WEAKRAND) && sensitive(name) {
                    self.report(WEAKRAND, target);
                }
                env.insert(name.to_string(), v);
            }
            "field_access" => {
                env.insert(self.text(target).to_string(), v);
            }
            "array_access" => self.assign_element(target, v, env),
            "parenthesized_expression" => {
                if let Some(t) = target.named_child(0) {
                    self.assign(t, v, env);
                }
            }
            _ => {}
        }
    }

    /// `a[i] = v`.
    fn assign_element(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let (Some(arr), Some(idx)) = (
            target.child_by_field_name("array"),
            target.child_by_field_name("index"),
        ) else {
            return;
        };
        let key = self.eval(idx, env);
        if arr.kind() != "identifier" {
            return;
        }
        let name = self.text(arr).to_string();
        let new = match env.get(&name).cloned() {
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
            None => v,
        };
        env.insert(name, new);
    }

    /// `x op= y` : concaténation de chaînes constantes, sinon propagation.
    pub(super) fn compound(&self, old: &Val, rhs: &Val) -> Val {
        match (old.str_const(), rhs.str_const()) {
            (Some(a), Some(b)) => Val::konst(Const::Str(format!("{a}{b}"))),
            _ => join_flow(old, rhs),
        }
    }
}
