//! Gardes Java : une condition qui rejette les valeurs dangereuses assainit
//! la variable testée dans la branche où elle est passée.
//!
//! `if (p.contains("..")) return;` ; `if (!id.matches("\\d+")) return;` ;
//! `if (!ALLOWED.contains(x)) return;` ; `"admin".equals(role)`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, CMD, Kinds, LDAP, PATH, SQL, Val, XPATH, XSS};

/// Tout assainir (validation stricte).
const ALL: Kinds = Kinds::MAX;

/// Flux neutralisés quand la valeur ne contient pas `needle`.
fn kinds_without(needle: &str) -> Kinds {
    let mut k = 0;
    if needle.contains('\'') || needle.contains('"') {
        k |= XPATH | SQL;
    }
    if needle.contains("..") {
        k |= PATH;
    }
    if needle.contains('<') {
        k |= XSS;
    }
    if needle.contains('(') || needle.contains(')') || needle.contains('*') {
        k |= LDAP;
    }
    if needle
        .chars()
        .any(|c| matches!(c, ';' | '|' | '&' | '`' | '$'))
    {
        k |= CMD;
    }
    k
}

/// Méthodes qui ne font que normaliser un chemin.
const PATH_VIEWS: &[&str] = &[
    "normalize",
    "toAbsolutePath",
    "toRealPath",
    "getCanonicalPath",
    "getCanonicalFile",
    "getAbsolutePath",
    "getAbsoluteFile",
    "toPath",
    "getParent",
    "getParentFile",
    "toFile",
];

impl<'t> Interp<'t> {
    /// `n` est-il un appel de `method` ?
    fn calls(&self, n: Node, method: &str) -> bool {
        n.kind() == "method_invocation"
            && n.child_by_field_name("name")
                .is_some_and(|m| self.text(m) == method)
    }

    /// Variable sous les normalisations : `f.toPath().normalize()` → `f`.
    fn path_root(&self, n: Option<Node>) -> Option<String> {
        let mut n = n?;
        while n.kind() == "method_invocation" {
            let m = n.child_by_field_name("name").map_or("", |m| self.text(m));
            if !PATH_VIEWS.contains(&m) {
                return None;
            }
            n = n.child_by_field_name("object")?;
        }
        (n.kind() == "identifier").then(|| self.text(n).to_string())
    }

    fn refine_var(env: &mut Env, var: &str, kinds: Kinds) {
        if kinds == 0 {
            return;
        }
        if let Some(v) = env.get(var).cloned().filter(Val::is_tainted) {
            env.insert(
                var.to_string(),
                if kinds == ALL {
                    CLEAN
                } else {
                    v.sanitize(kinds)
                },
            );
        }
    }

    /// Applique à `env` ce que l'on sait quand `cond` vaut `truth`.
    pub fn refine(&self, cond: Node<'t>, truth: bool, env: &mut Env) {
        let mut facts = Vec::new();
        self.facts(cond, truth, &mut facts);
        for (var, kinds) in facts {
            Self::refine_var(env, &var, kinds);
        }
    }

    fn facts(&self, cond: Node<'t>, truth: bool, out: &mut Vec<(String, Kinds)>) {
        let op = cond
            .child_by_field_name("operator")
            .map_or("", |o| self.text(o));
        match (cond.kind(), op) {
            ("parenthesized_expression", _) => {
                if let Some(c) = cond.named_child(0) {
                    self.facts(c, truth, out);
                }
            }
            ("unary_expression", "!") => {
                if let Some(a) = cond.child_by_field_name("operand") {
                    self.facts(a, !truth, out);
                }
            }
            ("binary_expression", "&&") if truth => self.both_facts(cond, truth, out),
            ("binary_expression", "||") if !truth => self.both_facts(cond, truth, out),
            ("method_invocation", _) => self.call_fact(cond, truth, out),
            _ => {}
        }
    }

    /// `a && b` vrai (ou `a || b` faux) : les deux côtés le sont.
    fn both_facts(&self, cond: Node<'t>, truth: bool, out: &mut Vec<(String, Kinds)>) {
        for side in ["left", "right"] {
            if let Some(s) = cond.child_by_field_name(side) {
                self.facts(s, truth, out);
            }
        }
    }

    /// `v.contains("..")` faux ; `v.matches(motif)`, `LISTE.contains(v)`,
    /// `"x".equals(v)` vrais.
    fn call_fact(&self, cond: Node<'t>, truth: bool, out: &mut Vec<(String, Kinds)>) {
        let method = cond
            .child_by_field_name("name")
            .map_or("", |n| self.text(n));
        let obj = cond.child_by_field_name("object");
        let arg = cond
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0));
        let literal = |n: Option<Node>| {
            n.filter(|n| n.kind() == "string_literal")
                .map(|n| self.string_text(n))
        };
        let var = |n: Option<Node>| {
            n.filter(|n| n.kind() == "identifier")
                .map(|n| self.text(n).to_string())
        };
        let (target, kinds) = match (method, truth, literal(arg), literal(obj)) {
            ("contains" | "indexOf", false, Some(needle), _) => (var(obj), kinds_without(&needle)),
            ("matches", true, _, _) => (var(obj), ALL),
            ("contains" | "containsKey", true, None, _) => (var(arg), ALL),
            ("equals" | "equalsIgnoreCase", true, _, Some(_)) => (var(arg), ALL),
            ("equals" | "equalsIgnoreCase", true, Some(_), None) => (var(obj), ALL),
            ("startsWith", true, None, _) => (self.path_root(obj), PATH),
            // `if (!isValidName(name)) return;` : validateur du projet.
            (m, true, _, _) if crate::builtins::security::flow::is_validator_name(m) => {
                (var(arg), ALL)
            }
            // `dir.equals(file.getParent())` : le fichier est dans `dir`.
            ("equals", true, None, None) => (
                self.path_root(arg.filter(|a| self.calls(*a, "getParent"))),
                PATH,
            ),
            _ => return,
        };
        if let Some(t) = target {
            out.push((t, kinds));
        }
    }
}
