//! Gardes C# : une condition qui rejette les valeurs dangereuses assainit la
//! variable testée dans la branche où elle est passée.
//!
//! `int.TryParse(x, out var n)` ; `Regex.IsMatch(x, "^…$")` ;
//! `Allowed.Contains(x)` ; `Url.IsLocalUrl(x)` ; `full.StartsWith(root)`.

use tree_sitter::Node;

use super::builtins::REGEX_PREFIX;
use super::interp::{Env, Interp};
use super::stmt::children;
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Kinds, LDAP, PATH, REDIRECT, SQL, Val, XPATH, XSS,
};

const ALL: Kinds = Kinds::MAX;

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

fn anchored(pattern: &str) -> bool {
    (pattern.starts_with('^') || pattern.starts_with("\\A"))
        && (pattern.ends_with('$') && !pattern.ends_with("\\$") || pattern.ends_with("\\z"))
        && !pattern.contains(".*")
        && !pattern.contains(".+")
}

/// Validateur du projet (`IsValidName`, `IsSafePath`).
fn is_validator(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["isvalid", "issafe", "isallowed", "validate"]
        .iter()
        .any(|p| lower.starts_with(p))
}

impl<'t> Interp<'t> {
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
            ("prefix_unary_expression", "!") => {
                if let Some(a) = cond.named_child(0) {
                    self.facts(a, !truth, env, out);
                }
            }
            ("binary_expression", "&&") if truth => self.both_facts(cond, truth, env, out),
            ("binary_expression", "||") if !truth => self.both_facts(cond, truth, env, out),
            ("binary_expression", _) => self.compare_fact(cond, &op, truth, out),
            ("invocation_expression", _) => self.call_fact(cond, truth, env, out),
            _ => {}
        }
    }

    fn both_facts(&self, cond: Node<'t>, truth: bool, env: &Env, out: &mut Vec<(String, Kinds)>) {
        for side in ["left", "right"] {
            if let Some(s) = cond.child_by_field_name(side) {
                self.facts(s, truth, env, out);
            }
        }
    }

    fn var(&self, n: Option<Node>) -> Option<String> {
        let n = n?;
        matches!(n.kind(), "identifier" | "member_access_expression")
            .then(|| self.text(n).to_string())
    }

    fn is_literal(n: Option<Node>) -> bool {
        n.is_some_and(|n| {
            matches!(
                n.kind(),
                "string_literal" | "verbatim_string_literal" | "integer_literal"
            )
        })
    }

    fn compare_fact(&self, cond: Node<'t>, op: &str, truth: bool, out: &mut Vec<(String, Kinds)>) {
        let (l, r) = (
            cond.child_by_field_name("left"),
            cond.child_by_field_name("right"),
        );
        let equal = match op {
            "==" => truth,
            "!=" => !truth,
            _ => return,
        };
        if equal {
            let target = if Self::is_literal(r) {
                self.var(l)
            } else if Self::is_literal(l) {
                self.var(r)
            } else {
                None
            };
            out.extend(target.map(|t| (t, ALL)));
        }
    }

    fn args(&self, call: Node<'t>) -> Vec<Node<'t>> {
        call.child_by_field_name("arguments")
            .map(children)
            .unwrap_or_default()
            .into_iter()
            .map(|a| {
                children(a)
                    .into_iter()
                    .rfind(|c| c.kind() != "name_colon")
                    .unwrap_or(a)
            })
            .collect()
    }

    fn literal(&self, n: Option<&Node>) -> Option<String> {
        n.filter(|n| Self::is_literal(Some(**n))).map(|n| {
            let t = self.text(*n);
            t.trim_start_matches('@').trim_matches('"').to_string()
        })
    }

    /// `int.TryParse(x, out …)`, `Regex.IsMatch(x, motif)`, `re.IsMatch(x)`,
    /// `liste.Contains(x)`, `x.Contains("..")` faux, `Url.IsLocalUrl(x)`,
    /// `Path.GetFullPath(p).StartsWith(racine)`.
    fn call_fact(&self, call: Node<'t>, truth: bool, env: &Env, out: &mut Vec<(String, Kinds)>) {
        let Some(f) = call.child_by_field_name("function") else {
            return;
        };
        let obj = f.child_by_field_name("expression");
        let name = f
            .child_by_field_name("name")
            .map_or(self.text(f), |n| self.text(n));
        let owner = obj.map_or("", |o| self.text(o));
        let args = self.args(call);
        let fact = match (name, truth) {
            ("TryParse", true) if owner != "Uri" => {
                self.var(args.first().copied()).map(|v| (v, ALL))
            }
            ("IsMatch", true) if owner == "Regex" => self
                .literal(args.get(1))
                .filter(|p| anchored(p))
                .and_then(|_| self.var(args.first().copied()))
                .map(|v| (v, ALL)),
            ("IsMatch", true) => env
                .get(owner)
                .and_then(|v| v.str_const())
                .and_then(|p| p.strip_prefix(REGEX_PREFIX))
                .filter(|p| anchored(p))
                .and_then(|_| self.var(args.first().copied()))
                .map(|v| (v, ALL)),
            ("Contains" | "ContainsKey", true) if self.literal(args.first()).is_none() => {
                self.var(args.first().copied()).map(|v| (v, ALL))
            }
            ("Contains", false) => self
                .var(obj)
                .zip(self.literal(args.first()))
                .map(|(v, n)| (v, kinds_without(&n))),
            ("IsLocalUrl", true) => self.var(args.first().copied()).map(|v| (v, REDIRECT)),
            ("StartsWith", true) => self.path_root(obj).map(|v| (v, PATH)),
            (n, true) if is_validator(n) => self.var(args.last().copied()).map(|v| (v, ALL)),
            _ => None,
        };
        out.extend(fact);
    }

    /// Variable sous `Path.GetFullPath(…)`.
    fn path_root(&self, n: Option<Node<'t>>) -> Option<String> {
        let n = n?;
        if n.kind() == "invocation_expression" {
            let f = n
                .child_by_field_name("function")
                .map_or("", |f| self.text(f));
            if f.ends_with("GetFullPath") {
                return self.var(self.args(n).first().copied());
            }
            return None;
        }
        self.var(Some(n))
    }
}
