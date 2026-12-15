//! Gardes PHP : une condition qui rejette les valeurs dangereuses assainit la
//! variable testée dans la branche où elle est passée.
//!
//! `if (!is_numeric($id)) die();` ; `preg_match('/^\w+$/', $x)` ;
//! `in_array($x, $allowed, true)` ; `$x === 'a'` ; `strpos($p, '..') === false`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::{element, with_element};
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

/// Expression régulière ancrée des deux côtés (`/^[a-z0-9_]+$/i`) : la
/// valeur entière est validée.
fn anchored(pattern: &str) -> bool {
    let Some(delim) = pattern.chars().next() else {
        return false;
    };
    let close = if delim == '(' {
        ')'
    } else if delim == '{' {
        '}'
    } else {
        delim
    };
    let Some(end) = pattern.rfind(close).filter(|e| *e > 0) else {
        return false;
    };
    let body = &pattern[delim.len_utf8()..end];
    let flags = &pattern[end + 1..];
    let ends = body.ends_with('$') && !body.ends_with("\\$")
        || body.ends_with("\\z")
        || body.ends_with("\\Z");
    // `.` sans `s` ne prend pas de retour à la ligne, mais `$` en accepte un final.
    (body.starts_with('^') || body.starts_with("\\A"))
        && ends
        && !flags.contains('m')
        && !body.contains(".*")
        && !body.contains(".+")
}

/// Fonctions de validation : vraies, la valeur est sûre.
const VALIDATORS: &[&str] = &[
    "is_numeric",
    "is_int",
    "is_integer",
    "is_float",
    "is_bool",
    "ctype_digit",
    "ctype_alnum",
    "ctype_alpha",
    "ctype_xdigit",
    "is_email",
    "wp_validate_boolean",
    "checkdate",
];

impl<'t> Interp<'t> {
    fn refine_var(env: &mut Env, var: &str, kinds: Kinds) {
        if kinds == 0 {
            return;
        }
        let clean = |v: Val| {
            if kinds == ALL {
                CLEAN
            } else {
                v.sanitize(kinds)
            }
        };
        // Élément d'un tableau : `$octet[0]` (nom et clé séparés par NUL).
        if let Some((base, key)) = var.split_once('\0') {
            let Some(arr) = env.get(base).cloned() else {
                return;
            };
            let item = element(&arr, Some(key));
            if item.is_tainted() {
                env.insert(
                    base.to_string(),
                    with_element(Some(arr), Some(key.to_string()), false, clean(item)),
                );
            }
            return;
        }
        if let Some(v) = env.get(var).cloned().filter(Val::is_tainted) {
            env.insert(var.to_string(), clean(v));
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
        let op = self.op(cond);
        match (cond.kind(), op.as_str()) {
            ("parenthesized_expression", _) => {
                if let Some(c) = cond.named_child(0) {
                    self.facts(c, truth, env, out);
                }
            }
            ("unary_op_expression", "!") => {
                if let Some(a) = cond.child_by_field_name("argument").or(cond.named_child(0)) {
                    self.facts(a, !truth, env, out);
                }
            }
            ("binary_expression", "&&" | "and") if truth => self.both_facts(cond, truth, env, out),
            ("binary_expression", "||" | "or") if !truth => self.both_facts(cond, truth, env, out),
            ("binary_expression", "||" | "or") => self.either_facts(cond, env, out),
            ("binary_expression", _) => self.compare_fact(cond, &op, truth, out),
            ("function_call_expression", _) => {
                self.call_fact(cond, truth, out);
                out.extend(self.validated_by(cond, truth, env));
            }
            ("variable_name", _) => out.extend(self.validated_by(cond, truth, env)),
            _ => {}
        }
    }

    /// `a && b` vrai (ou `a || b` faux) : les deux côtés le sont.
    fn both_facts(&self, cond: Node<'t>, truth: bool, env: &Env, out: &mut Vec<(String, Kinds)>) {
        for side in ["left", "right"] {
            if let Some(s) = cond.child_by_field_name(side) {
                self.facts(s, truth, env, out);
            }
        }
    }

    /// `a || b` vrai : ce qui est vrai des deux côtés (`$x == 'a' || $x == 'b'`).
    fn either_facts(&self, cond: Node<'t>, env: &Env, out: &mut Vec<(String, Kinds)>) {
        let (mut left, mut right) = (Vec::new(), Vec::new());
        if let (Some(l), Some(r)) = (
            cond.child_by_field_name("left"),
            cond.child_by_field_name("right"),
        ) {
            self.facts(l, true, env, &mut left);
            self.facts(r, true, env, &mut right);
        }
        for (var, k) in left {
            let common = right
                .iter()
                .filter(|(v, _)| *v == var)
                .fold(0, |acc, (_, k2)| acc | (k & k2));
            if common != 0 {
                out.push((var, common));
            }
        }
    }

    /// Variable (ou propriété) testée.
    fn var(&self, n: Option<Node>) -> Option<String> {
        let n = n?;
        // `strtolower($x) == 'jpg'` : la casse ne change rien à la validation.
        if n.kind() == "function_call_expression"
            && n.child_by_field_name("function").is_some_and(|f| {
                let f = self.text(f).to_ascii_lowercase();
                matches!(
                    f.as_str(),
                    "strtolower" | "strtoupper" | "mb_strtolower" | "mb_strtoupper" | "trim"
                )
            })
        {
            return self.var(self.arg_nodes(n).first().copied());
        }
        if n.kind() == "subscript_expression" {
            let base = n.named_child(0).filter(|b| b.kind() == "variable_name")?;
            let idx = n
                .named_child(1)
                .filter(|i| matches!(i.kind(), "integer" | "string"))?;
            let key = if idx.kind() == "integer" {
                self.text(idx).to_string()
            } else {
                self.literal(idx)
            };
            return Some(format!("{}\0{key}", self.text(base)));
        }
        matches!(n.kind(), "variable_name" | "member_access_expression")
            .then(|| self.text(n).to_string())
    }

    fn is_literal(n: Option<Node>) -> bool {
        n.is_some_and(|n| matches!(n.kind(), "string" | "encapsed_string" | "integer"))
    }

    /// `$x === 'a'`, `strpos($x, '..') === false`.
    fn compare_fact(&self, cond: Node<'t>, op: &str, truth: bool, out: &mut Vec<(String, Kinds)>) {
        let (l, r) = (
            cond.child_by_field_name("left"),
            cond.child_by_field_name("right"),
        );
        let equal = match op {
            "==" | "===" => truth,
            "!=" | "!==" | "<>" => !truth,
            // `$x instanceof Closure` : un objet, pas une chaîne de l'utilisateur.
            "instanceof" if truth => {
                out.extend(self.var(l).map(|v| (v, ALL)));
                return;
            }
            _ => return,
        };
        // Constante d'un côté, variable de l'autre.
        if equal {
            let target = if Self::is_literal(r) {
                self.var(l)
            } else if Self::is_literal(l) {
                self.var(r)
            } else {
                None
            };
            if let Some(t) = target {
                out.push((t, ALL));
                return;
            }
        }
        // `strpos($x, '..') === false` : la valeur ne contient pas '..'.
        let (call, other) = if l.is_some_and(|n| n.kind() == "function_call_expression") {
            (l, r)
        } else {
            (r, l)
        };
        let (Some(call), Some(other)) = (call, other) else {
            return;
        };
        let absent = self.text(other).eq_ignore_ascii_case("false") == equal;
        let name = call
            .child_by_field_name("function")
            .map_or(String::new(), |f| self.text(f).to_ascii_lowercase());
        if absent && matches!(name.as_str(), "strpos" | "stripos" | "strstr" | "mb_strpos") {
            let (var, needle) = self.call_args(call);
            if let (Some(v), Some(n)) = (var, needle) {
                out.push((v, kinds_without(&n)));
            }
        }
    }

    /// Variable (argument 0) et chaîne constante (argument 1) d'un appel.
    fn call_args(&self, call: Node<'t>) -> (Option<String>, Option<String>) {
        let args = self.arg_nodes(call);
        let needle = args
            .get(1)
            .filter(|n| n.kind() == "string" || n.kind() == "encapsed_string")
            .map(|n| self.literal(*n));
        (self.var(args.first().copied()), needle)
    }

    fn arg_nodes(&self, call: Node<'t>) -> Vec<Node<'t>> {
        let Some(list) = call.child_by_field_name("arguments") else {
            return Vec::new();
        };
        let mut c = list.walk();
        list.named_children(&mut c)
            .filter(|a| a.kind() == "argument")
            .filter_map(|a| a.named_child(a.named_child_count().saturating_sub(1) as u32))
            .collect()
    }

    /// `is_numeric($x)`, `preg_match('/^…$/', $x)`, `in_array($x, $liste)`,
    /// `str_contains($x, '..')` faux, `str_starts_with(realpath($p), $base)`.
    fn call_fact(&self, call: Node<'t>, truth: bool, out: &mut Vec<(String, Kinds)>) {
        let name = call
            .child_by_field_name("function")
            .map_or(String::new(), |f| self.text(f).to_ascii_lowercase());
        let args = self.arg_nodes(call);
        let first = args.first().copied();
        let fact = match (name.as_str(), truth) {
            (n, true) if VALIDATORS.contains(&n) => self.var(first).map(|v| (v, ALL)),
            ("preg_match", true) => {
                let pattern = first
                    .filter(|p| p.kind() == "string" || p.kind() == "encapsed_string")
                    .map(|p| self.literal(p));
                pattern
                    .filter(|p| anchored(p))
                    .and_then(|_| self.var(args.get(1).copied()))
                    .map(|v| (v, ALL))
            }
            ("in_array" | "array_key_exists", true) => self.var(first).map(|v| (v, ALL)),
            (n, true) if crate::builtins::security::flow::is_validator_name(n) => {
                self.var(first).map(|v| (v, ALL))
            }
            // WordPress : `validate_file($f)` vaut 0 pour un chemin sans `..`.
            ("validate_file", false) => self.var(first).map(|v| (v, PATH)),
            ("str_contains", false) => {
                let (var, needle) = self.call_args(call);
                var.zip(needle).map(|(v, n)| (v, kinds_without(&n)))
            }
            ("str_starts_with", true) => self.path_root(first).map(|v| (v, PATH)),
            ("filter_var", true) => {
                let filter = args.get(1).map_or("", |n| self.text(*n));
                let strict = ["INT", "FLOAT", "BOOL", "IP", "MAC"]
                    .iter()
                    .any(|k| filter.ends_with(k));
                if strict {
                    self.var(first).map(|v| (v, ALL))
                } else {
                    None
                }
            }
            _ => None,
        };
        out.extend(fact);
    }

    /// Variable sous `realpath(…)`.
    fn path_root(&self, n: Option<Node<'t>>) -> Option<String> {
        let n = n?;
        if n.kind() == "function_call_expression"
            && n.child_by_field_name("function")
                .is_some_and(|f| self.text(f).eq_ignore_ascii_case("realpath"))
        {
            return self.var(self.arg_nodes(n).first().copied());
        }
        self.var(Some(n))
    }
}
