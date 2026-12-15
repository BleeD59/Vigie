//! Instructions PHP : affectations, `echo`, `return`, aiguillage vers le flot
//! de contrôle.

use std::collections::BTreeMap;

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, TRUST, Val, WEAKRAND, XSS, join, join_flow};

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

/// Clé de tableau : texte d'une constante (`'id'`, `0`).
pub(super) fn key_of(v: &Val) -> Option<String> {
    v.str_const()
        .map(str::to_string)
        .or(v.int_const().map(|i| i.to_string()))
}

/// Prochain indice entier d'un tableau (`$a[] = …`).
fn next_index(items: &BTreeMap<String, Val>) -> String {
    let max = items.keys().filter_map(|k| k.parse::<i64>().ok()).max();
    max.map_or(0, |m| m + 1).to_string()
}

/// Tableau `base` où la clé `key` (inconnue : `None`) reçoit `v`.
pub(super) fn with_element(base: Option<Val>, key: Option<String>, append: bool, v: Val) -> Val {
    let (mut items, rest) = match base {
        Some(Val::Dict { items, rest }) => (items, *rest),
        Some(other) => (BTreeMap::new(), other.flat()),
        None => (BTreeMap::new(), CLEAN),
    };
    let key = if append {
        Some(next_index(&items))
    } else {
        key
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

impl<'t> Interp<'t> {
    /// Exécute un bloc ; `false` si son exécution s'arrête (return, exit…).
    pub fn exec_block(&mut self, block: Node<'t>, env: &mut Env) -> bool {
        let mut c = block.walk();
        let stmts: Vec<Node> = block.named_children(&mut c).collect();
        // Fichier démesuré : on arrête d'avancer (l'état reste valable).
        stmts
            .into_iter()
            .all(|s| self.exhausted() || self.exec(s, env))
    }

    pub(super) fn exec(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        match s.kind() {
            "expression_statement" => {
                let Some(e) = s.named_child(0) else {
                    return true;
                };
                let v = self.eval(e, env);
                // `<?= $x ?>` : l'expression est affichée.
                if self.after_short_echo(s) {
                    self.sink(XSS, &v, e);
                }
                let stops = self.stops(e);
                if stops {
                    self.record_exit(true, env);
                }
                !stops
            }
            "echo_statement" => {
                self.exec_echo(s, env);
                true
            }
            "return_statement" => {
                let failure = super::validators::is_failure(s.named_child(0), self.src);
                self.record_exit(failure, env);
                let v = s.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
                if let Some(frame) = self.rets.last_mut() {
                    frame.push(v);
                }
                false
            }
            "exit_statement" => {
                self.record_exit(true, env);
                if let Some(e) = s.named_child(0) {
                    let v = self.eval(e, env);
                    self.sink(XSS, &v, e);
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
            "compound_statement" | "colon_block" => self.exec_block(s, env),
            // Fonctions et classes : analysées à part ; break/continue :
            // l'état continue après la boucle.
            _ => true,
        }
    }

    /// `die()`, `exit()`, `throw`, `abort(403)`, `wp_die()` : l'exécution
    /// s'arrête.
    fn stops(&self, e: Node) -> bool {
        match e.kind() {
            "throw_expression" => true,
            "function_call_expression" => e.child_by_field_name("function").is_some_and(|f| {
                let name = self.text(f).to_ascii_lowercase();
                matches!(
                    name.as_str(),
                    "die" | "exit" | "abort" | "wp_die" | "wp_send_json_error" | "wp_send_json"
                )
            }),
            _ => false,
        }
    }

    /// L'instruction suit-elle une balise `<?=` ?
    fn after_short_echo(&self, s: Node) -> bool {
        let Some(prev) = s.prev_sibling() else {
            return false;
        };
        let tag = if prev.kind() == "text_interpolation" {
            prev.named_child(prev.named_child_count().saturating_sub(1))
        } else {
            Some(prev)
        };
        tag.is_some_and(|t| t.kind() == "php_tag" && self.text(t) == "<?=")
    }

    fn exec_echo(&mut self, s: Node<'t>, env: &mut Env) {
        let mut c = s.walk();
        let parts: Vec<Node> = s.named_children(&mut c).collect();
        for p in parts {
            let items: Vec<Node> = if p.kind() == "sequence_expression" {
                let mut c2 = p.walk();
                p.named_children(&mut c2).collect()
            } else {
                vec![p]
            };
            for e in items {
                let v = self.eval(e, env);
                self.sink(XSS, &v, e);
            }
        }
    }

    /// Affecte une valeur à une cible (variable, élément, propriété, `list`).
    pub fn assign(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        match target.kind() {
            "variable_name" => {
                let name = self.text(target);
                if self.weak && v.hits(WEAKRAND) && sensitive(name) {
                    self.report(WEAKRAND, target);
                }
                env.insert(name.to_string(), v);
            }
            "member_access_expression" | "scoped_property_access_expression" => {
                let name = self.text(target);
                if self.weak && v.hits(WEAKRAND) && sensitive(name) {
                    self.report(WEAKRAND, target);
                }
                env.insert(name.to_string(), v);
            }
            "subscript_expression" => self.assign_element(target, v, env),
            "list_literal" | "array_creation_expression" => self.assign_list(target, &v, env),
            "by_ref" | "parenthesized_expression" => {
                if let Some(t) = target.named_child(0) {
                    self.assign(t, v, env);
                }
            }
            _ => {}
        }
    }

    /// `$a['k'] = v`, `$a[] = v`, `$_SESSION['k'] = v`.
    fn assign_element(&mut self, target: Node<'t>, v: Val, env: &mut Env) {
        let Some(base) = target.named_child(0) else {
            return;
        };
        let index = target.named_child(1);
        let key = index.map(|i| self.eval(i, env));
        if self.text(base).starts_with("$_SESSION") {
            // Donnée du client rangée dans la session.
            let stored = join_flow(&key.clone().unwrap_or(CLEAN), &v);
            let kind = if self.weak { WEAKRAND } else { TRUST };
            self.sink(kind, &stored, target);
            return;
        }
        if self.weak && v.hits(WEAKRAND) && sensitive(self.text(target)) {
            self.report(WEAKRAND, target);
        }
        let key = key.as_ref().and_then(key_of);
        let append = index.is_none();
        if base.kind() == "subscript_expression" {
            // `$a['x']['y'] = v` : `$a['x']` reçoit le tableau mis à jour.
            let inner = self.eval(base, env);
            let updated = with_element(Some(inner), key, append, v);
            self.assign(base, updated, env);
            return;
        }
        let name = self.text(base).to_string();
        let new = with_element(env.get(&name).cloned(), key, append, v);
        env.insert(name, new);
    }

    /// `[$a, $b] = …`, `list('k' => $a) = …`.
    fn assign_list(&mut self, target: Node<'t>, v: &Val, env: &mut Env) {
        let mut c = target.walk();
        let parts: Vec<Node> = target.named_children(&mut c).collect();
        for (i, p) in parts.into_iter().enumerate() {
            let (key, dest) = match p.kind() {
                "array_element_initializer" if p.named_child_count() == 2 => {
                    let k = p.named_child(0).map(|k| self.eval(k, env));
                    (k.as_ref().and_then(key_of), p.named_child(1))
                }
                "array_element_initializer" => (Some(i.to_string()), p.named_child(0)),
                _ => (Some(i.to_string()), Some(p)),
            };
            let item = element(v, key.as_deref());
            if let Some(d) = dest {
                self.assign(d, item, env);
            }
        }
    }

    /// `$x .= y` : concaténation de chaînes constantes, sinon propagation.
    pub(super) fn compound(&self, old: &Val, rhs: &Val) -> Val {
        super::text::concat(&[old.clone(), rhs.clone()])
    }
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
