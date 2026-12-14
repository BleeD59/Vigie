//! Gardes JavaScript : une condition qui rejette les valeurs dangereuses
//! assainit la variable testée dans la branche où elle est passée.
//!
//! `if (p.includes('..')) return` ; `if (!/^\d+$/.test(id)) return` ;
//! `if (!ALLOWED.includes(x)) return` ; `typeof n === 'number'` ;
//! `if (new URL(x).host !== 'api.site') return` ; `validator.isUUID(id)`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Const, Kinds, LDAP, PATH, REDIRECT, SQL, SSRF, Val, XPATH, XSS,
};

/// Tout assainir (validation stricte).
const ALL: Kinds = Kinds::MAX;

/// Variable porteuse de l'origine d'un `new URL(x)` : `@origin:u` → `x`.
pub(super) fn origin_key(var: &str) -> String {
    format!("@origin:{var}")
}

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

impl<'t> Interp<'t> {
    /// Variable testée : `v`, `String(v)`, `v.toLowerCase()`, `v.trim()`…
    fn guarded_var(&self, n: Node<'t>) -> Option<String> {
        match n.kind() {
            "identifier" | "member_expression" => Some(self.text(n).to_string()),
            "parenthesized_expression" => self.guarded_var(n.named_child(0)?),
            "call_expression" => {
                let f = n.child_by_field_name("function")?;
                if f.kind() == "member_expression" {
                    return self.guarded_var(f.child_by_field_name("object")?);
                }
                self.guarded_var(n.child_by_field_name("arguments")?.named_child(0)?)
            }
            _ => None,
        }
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
        self.facts(cond, truth, env, &mut facts);
        for (var, kinds) in facts {
            Self::refine_var(env, &var, kinds);
        }
    }

    fn facts(&self, cond: Node<'t>, truth: bool, env: &Env, out: &mut Vec<(String, Kinds)>) {
        match cond.kind() {
            "parenthesized_expression" => {
                if let Some(c) = cond.named_child(0) {
                    self.facts(c, truth, env, out);
                }
            }
            "unary_expression"
                if cond
                    .child_by_field_name("operator")
                    .is_some_and(|o| self.text(o) == "!") =>
            {
                if let Some(a) = cond.child_by_field_name("argument") {
                    self.facts(a, !truth, env, out);
                }
            }
            "binary_expression" => self.binary_facts(cond, truth, env, out),
            "call_expression" if truth => self.call_facts(cond, out),
            "call_expression" => self.absence_fact(cond, out),
            // `if (!x) return` : une valeur vide ne présente aucun danger.
            "identifier" | "member_expression" if !truth => {
                out.push((self.text(cond).to_string(), ALL))
            }
            _ => {}
        }
    }

    fn binary_facts(&self, cond: Node<'t>, truth: bool, env: &Env, out: &mut Vec<(String, Kinds)>) {
        let op = cond
            .child_by_field_name("operator")
            .map_or("", |o| self.text(o));
        let (Some(l), Some(r)) = (
            cond.child_by_field_name("left"),
            cond.child_by_field_name("right"),
        ) else {
            return;
        };
        match op {
            "&&" | "||" => {
                if (op == "&&") == truth {
                    self.facts(l, truth, env, out);
                    self.facts(r, truth, env, out);
                    return;
                }
                // `a && b` faux : l'un des deux ; seul ce qui vaut des deux
                // côtés est acquis.
                let (mut left, mut right) = (Vec::new(), Vec::new());
                self.facts(l, truth, env, &mut left);
                self.facts(r, truth, env, &mut right);
                for (var, k) in &left {
                    let other = right
                        .iter()
                        .filter(|(v, _)| v == var)
                        .fold(0, |a, (_, x)| a | x);
                    if k & other != 0 {
                        out.push((var.clone(), k & other));
                    }
                }
            }
            "===" | "==" | "!==" | "!=" => {
                let equal = matches!(op, "===" | "==") == truth;
                self.equality_facts(l, r, equal, env, out);
            }
            _ => {}
        }
    }

    /// `x === 'a'` (vrai), `typeof x === 'number'`, `u.host === 'site'`.
    fn equality_facts(
        &self,
        l: Node<'t>,
        r: Node<'t>,
        equal: bool,
        env: &Env,
        out: &mut Vec<(String, Kinds)>,
    ) {
        let literal = |n: Node| matches!(n.kind(), "string" | "number" | "true" | "false");
        let (var, other) = match (literal(l), literal(r)) {
            (false, true) => (l, r),
            (true, false) => (r, l),
            _ => return,
        };
        if !equal {
            return;
        }
        if self.typeof_fact(var, other, out) || self.host_fact(var, env, out) {
            return;
        }
        if let Some(v) = self.guarded_var(var) {
            out.push((v, ALL));
        }
    }

    /// `typeof x === 'number'` : un nombre ou un booléen est sans danger.
    fn typeof_fact(&self, var: Node<'t>, other: Node<'t>, out: &mut Vec<(String, Kinds)>) -> bool {
        let is_typeof = var.kind() == "unary_expression"
            && var
                .child_by_field_name("operator")
                .is_some_and(|o| self.text(o) == "typeof");
        if !is_typeof {
            return false;
        }
        let kind = self.text(other).trim_matches(|c| c == '\'' || c == '"');
        let target = var
            .child_by_field_name("argument")
            .and_then(|a| self.guarded_var(a));
        if let (true, Some(v)) = (matches!(kind, "number" | "boolean"), target) {
            out.push((v, ALL));
        }
        true
    }

    /// `u.hostname === 'api.site'` (avec `u = new URL(x)`).
    fn host_fact(&self, var: Node<'t>, env: &Env, out: &mut Vec<(String, Kinds)>) -> bool {
        if var.kind() != "member_expression" {
            return false;
        }
        let (Some(obj), Some(prop)) = (
            var.child_by_field_name("object"),
            var.child_by_field_name("property"),
        ) else {
            return false;
        };
        if !matches!(self.text(prop), "host" | "hostname" | "origin" | "protocol") {
            return false;
        }
        let u = self.text(obj).to_string();
        if let Some(Val::Clean(Some(Const::Str(src)))) = env.get(&origin_key(&u)) {
            out.push((src.clone(), REDIRECT | SSRF));
        }
        out.push((u, REDIRECT | SSRF));
        true
    }

    /// Appel vrai : validateur, motif, liste autorisée, chemin sous la base.
    fn call_facts(&self, cond: Node<'t>, out: &mut Vec<(String, Kinds)>) {
        let Some(f) = cond.child_by_field_name("function") else {
            return;
        };
        let args = cond.child_by_field_name("arguments");
        let first = args.and_then(|a| a.named_child(0));
        let name = self.text(f);
        let method = f
            .child_by_field_name("property")
            .map_or(name, |p| self.text(p));
        let recv = f.child_by_field_name("object");
        let literal_arg = first
            .filter(|a| a.kind() == "string")
            .map(|a| self.string_text(a));
        let (target, kinds) = match method {
            // `p.includes('..')` vrai ne dit rien ; faux : traité par `!`.
            "includes" | "has" if literal_arg.is_none() => (first, ALL),
            "startsWith" if literal_arg.is_none() => (recv, PATH),
            "test" if recv.is_some_and(|r| r.kind() == "regex") => (first, ALL),
            "isInteger" | "isSafeInteger" | "isFinite" => (first, ALL),
            m if recv.is_some_and(|r| self.text(r) == "validator")
                && m.starts_with("is")
                && m != "isURL" =>
            {
                (first, ALL)
            }
            m if m.starts_with("isValid") => (first, ALL),
            _ => return,
        };
        if let Some(var) = target.and_then(|t| self.guarded_var(t)) {
            out.push((var, kinds));
        }
    }

    /// `x.includes('..')` faux : x ne contient pas la chaîne.
    fn absence_fact(&self, cond: Node<'t>, out: &mut Vec<(String, Kinds)>) {
        let Some(f) = cond.child_by_field_name("function") else {
            return;
        };
        let method = f
            .child_by_field_name("property")
            .map_or("", |p| self.text(p));
        let needle = cond
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
            .filter(|a| a.kind() == "string")
            .map(|a| self.string_text(a));
        if let (Some(needle), "includes") = (needle, method)
            && let Some(var) = f
                .child_by_field_name("object")
                .and_then(|o| self.guarded_var(o))
        {
            out.push((var, kinds_without(&needle)));
        }
    }
}
