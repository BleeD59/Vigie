//! Instructions : affectations, branches (avec conditions constantes),
//! boucles, `try`, `with`, `return`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, Const, TRUST, Val, WEAKRAND, XSS, join, join_flow,
};

/// Nom de variable ou de clé qui désigne un secret.
fn sensitive(name: &str) -> bool {
    let n = name.to_lowercase();
    [
        "token", "secret", "otp", "passw", "nonce", "salt", "csrf", "apikey", "api_key", "session",
        "cookie", "remember",
    ]
    .iter()
    .any(|k| n.contains(k))
}

/// Corps d'une réponse : `(corps, statut, en-têtes)` → corps (un en-tête
/// n'est pas interprété comme du HTML).
pub(super) fn response_body(v: &Val) -> Val {
    match v {
        Val::List { items, .. } if !items.is_empty() => items[0].clone(),
        other => other.clone(),
    }
}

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

impl<'t> Interp<'t> {
    /// Exécute un bloc ; `false` si son exécution s'arrête (return, raise…).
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

    fn exec(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        match s.kind() {
            "expression_statement" => {
                let mut c = s.walk();
                let parts: Vec<Node> = s.named_children(&mut c).collect();
                for e in parts {
                    self.exec_expr_stmt(e, env);
                }
                true
            }
            "return_statement" => {
                self.exec_return(s, env);
                false
            }
            "raise_statement" => false,
            // Sortie de boucle : l'état de la branche continue après la boucle.
            "break_statement" | "continue_statement" => true,
            "if_statement" => self.exec_if(s, env),
            "match_statement" => self.exec_match(s, env),
            "for_statement" | "while_statement" => {
                self.exec_loop_statement(s, env);
                true
            }
            "try_statement" => self.exec_try(s, env),
            "with_statement" => self.exec_with(s, env),
            "block" | "module" => self.exec_block(s, env),
            // Définitions : analysées à part (et à l'appel).
            _ => true,
        }
    }

    fn exec_return(&mut self, s: Node<'t>, env: &mut Env) {
        let v = s.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
        if self.in_route() {
            self.sink(XSS, &response_body(&v), s);
        }
        if let Some(frame) = self.rets.last_mut() {
            frame.push(v);
        }
    }

    /// `for x in it:` (x prend la valeur des éléments) et `while cond:`.
    fn exec_loop_statement(&mut self, s: Node<'t>, env: &mut Env) {
        if s.kind() == "for_statement" {
            let iter = s
                .child_by_field_name("right")
                .map_or(CLEAN, |r| self.eval(r, env));
            if let Some(left) = s.child_by_field_name("left") {
                self.assign(left, iter.flat(), env);
            }
        } else if let Some(cond) = s.child_by_field_name("condition")
            && self.cond(cond, env) == Some(false)
        {
            return;
        }
        self.exec_loop(s, env);
    }

    fn exec_expr_stmt(&mut self, e: Node<'t>, env: &mut Env) {
        match e.kind() {
            "assignment" => {
                self.exec_assignment(e, env);
            }
            "augmented_assignment" => {
                let (Some(left), Some(right)) = (
                    e.child_by_field_name("left"),
                    e.child_by_field_name("right"),
                ) else {
                    return;
                };
                let old = self.eval(left, env);
                let rhs = self.eval(right, env);
                let new = match (&old, &rhs) {
                    (
                        Val::List { items, rest, shell },
                        Val::List {
                            items: more,
                            rest: r2,
                            shell: s2,
                        },
                    ) => Val::List {
                        items: items.iter().chain(more).cloned().collect(),
                        rest: Box::new(join_flow(rest, r2)),
                        shell: *shell || *s2,
                    },
                    _ => match (old.str_const(), rhs.str_const()) {
                        (Some(a), Some(b)) => Val::konst(Const::Str(format!("{a}{b}"))),
                        _ => join_flow(&old, &rhs),
                    },
                };
                self.assign(left, new, env);
            }
            _ => {
                self.eval(e, env);
            }
        }
    }

    /// `a = b = valeur` : la partie droite peut être elle-même une affectation.
    fn exec_assignment(&mut self, e: Node<'t>, env: &mut Env) -> Val {
        let Some(right) = e.child_by_field_name("right") else {
            return CLEAN;
        };
        let v = if right.kind() == "assignment" {
            self.exec_assignment(right, env)
        } else {
            self.eval(right, env)
        };
        if let Some(left) = e.child_by_field_name("left") {
            self.assign(left, v.clone(), env);
            self.record_origin(left, right, env);
            if left.kind() == "identifier" {
                let key = super::call::path_key(self.text(left));
                if self.is_path_like(right, env) {
                    env.insert(key, CLEAN);
                } else {
                    env.remove(&key);
                }
            }
        }
        v
    }

    /// `u = urlparse(x)` : retient que `u` décrit `x` (gardes sur u.netloc).
    fn record_origin(&self, left: Node<'t>, right: Node<'t>, env: &mut Env) {
        if left.kind() != "identifier" || right.kind() != "call" {
            return;
        }
        let func = right
            .child_by_field_name("function")
            .map_or("", |f| self.text(f));
        if !(func.ends_with("urlparse") || func.ends_with("urlsplit")) {
            return;
        }
        let Some(arg) = right
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
            .filter(|a| a.kind() == "identifier")
        else {
            return;
        };
        env.insert(
            super::guard::origin_key(self.text(left)),
            Val::konst(Const::Str(self.text(arg).to_string())),
        );
    }

    /// Affecte une valeur à une cible (nom, élément, attribut, déstructuration).
    pub fn assign(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        match target.kind() {
            "identifier" => {
                let name = self.text(target);
                if self.weak && v.hits(WEAKRAND) && sensitive(name) {
                    self.report(WEAKRAND, target);
                }
                env.insert(name.to_string(), v);
            }
            "pattern_list" | "tuple_pattern" | "list_pattern" => {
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
            "subscript" => self.assign_subscript(target, v, env),
            "attribute" => {
                env.insert(self.text(target).to_string(), v);
            }
            _ => {}
        }
    }

    /// `d['k'] = v` (suivi par clé) ; `session[k] = v` (frontière de confiance).
    fn assign_subscript(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let (Some(base), Some(idx)) = (
            target.child_by_field_name("value"),
            target.child_by_field_name("subscript"),
        ) else {
            return;
        };
        let key = self.eval(idx, env);
        let base_name = self.text(base);
        if self.weak {
            let store = base_name.to_lowercase().contains("session")
                || key.str_const().is_some_and(sensitive);
            if store && v.hits(WEAKRAND) {
                self.report(WEAKRAND, target);
            }
        } else if matches!(base_name, "session" | "flask.session") {
            self.sink(TRUST, &join_flow(&key, &v), target);
            return;
        }
        if !matches!(base.kind(), "identifier" | "attribute") {
            return;
        }
        let name = base_name.to_string();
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
