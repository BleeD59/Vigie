//! Expressions C# : littéraux, chaînes interpolées, opérateurs, accès,
//! créations d'objets avec initialiseur, `switch` d'expression, lambdas.

use tree_sitter::Node;

use super::interp::{Env, Interp, object_kind, tag};
use super::stmt::{children, element, key_of, with_element};
use crate::builtins::security::flow::value::{
    CLEAN, Const, Kinds, REDIRECT, SSRF, Val, join, join_flow,
};

/// Interpréteurs reconnus comme programme d'une commande.
pub(super) const SHELLS: &[&str] = &[
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "sh",
    "bash",
    "/bin/sh",
    "/bin/bash",
];

pub(super) fn prefix_kinds(prefix: &str) -> Kinds {
    if let Some((_, rest)) = prefix.split_once("://") {
        return if rest.contains('/') {
            REDIRECT | SSRF
        } else {
            0
        };
    }
    if prefix.starts_with('/') && !prefix.starts_with("//") && !prefix.starts_with("/\\") {
        return REDIRECT;
    }
    0
}

/// Concaténation : constante si tout est connu ; sinon souillée, assainie
/// par un début fixe ou un `/`, `?` écrit avant la partie souillée.
pub(super) fn concat(parts: &[Val]) -> Val {
    let texts: Option<Vec<String>> = parts.iter().map(key_of).collect();
    if let Some(t) = texts {
        return Val::konst(Const::Str(t.concat()));
    }
    let mut prefix = String::new();
    let mut fixed = true;
    let mut on_site = false;
    let mut joined = CLEAN;
    for (i, p) in parts.iter().enumerate() {
        match key_of(p) {
            Some(t) => {
                if fixed {
                    prefix.push_str(&t);
                }
                let leading = i == 0 && t.starts_with("//");
                on_site |= t.contains('?') || t.contains('#') || (t.contains('/') && !leading);
            }
            None => {
                let v = if on_site {
                    p.sanitize(REDIRECT | SSRF)
                } else {
                    p.clone()
                };
                fixed = false;
                joined = join_flow(&joined, &v);
            }
        }
    }
    joined.sanitize(prefix_kinds(&prefix))
}

fn unescape(s: &str) -> String {
    match s {
        "\\\"" => "\"".into(),
        "\\'" => "'".into(),
        "\\\\" => "\\".into(),
        "\\n" => "\n".into(),
        "\\t" => "\t".into(),
        other => other.into(),
    }
}

impl<'t> Interp<'t> {
    pub fn eval(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        self.steps += 1;
        if let Some(v) = self.eval_atom(n, env) {
            return v;
        }
        match n.kind() {
            "binary_expression" => self.eval_binary(n, env),
            "prefix_unary_expression" => self.eval_unary(n, env),
            "conditional_expression" => self.eval_ternary(n, env),
            "invocation_expression"
            | "object_creation_expression"
            | "implicit_object_creation_expression" => self.eval_call(n, env),
            "member_access_expression" => self.eval_member(n, env),
            "element_access_expression" => self.eval_element(n, env),
            "assignment_expression" => self.eval_assignment(n, env),
            "switch_expression" => self.eval_switch_expression(n, env),
            "lambda_expression" | "anonymous_method_expression" => self.eval_lambda(n, env),
            "interpolated_string_expression" => self.interpolated(n, env),
            "initializer_expression"
            | "array_creation_expression"
            | "implicit_array_creation_expression"
            | "collection_expression"
            | "anonymous_object_creation_expression" => self.eval_collection(n, env),
            _ => self.eval_wrapper(n, env),
        }
    }

    /// Enveloppes d'une autre expression (`(x)`, `await x`, `(T)x`, `x?.y`) ;
    /// sinon évalue les enfants (un appel peut être un sink).
    fn eval_wrapper(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let inner = match n.kind() {
            "cast_expression" => n.child_by_field_name("value"),
            "conditional_access_expression" => n.child_by_field_name("condition"),
            "parenthesized_expression"
            | "await_expression"
            | "checked_expression"
            | "postfix_unary_expression"
            | "ref_expression" => n.named_child(0),
            _ => {
                for k in children(n) {
                    self.eval(k, env);
                }
                return CLEAN;
            }
        };
        inner.map_or(CLEAN, |e| self.eval(e, env))
    }

    fn eval_atom(&mut self, n: Node<'t>, env: &mut Env) -> Option<Val> {
        Some(match n.kind() {
            "identifier" => env.get(self.text(n)).cloned().unwrap_or(CLEAN),
            "string_literal" | "raw_string_literal" => {
                let mut out = String::new();
                for p in children(n) {
                    match p.kind() {
                        "escape_sequence" => out.push_str(&unescape(self.text(p))),
                        _ => out.push_str(self.text(p)),
                    }
                }
                Val::konst(Const::Str(out))
            }
            "verbatim_string_literal" => {
                let t = self.text(n);
                Val::konst(Const::Str(
                    t.get(2..t.len().saturating_sub(1))
                        .unwrap_or("")
                        .replace("\"\"", "\""),
                ))
            }
            "integer_literal" => self
                .text(n)
                .trim_end_matches(['L', 'l', 'U', 'u'])
                .replace('_', "")
                .parse::<i64>()
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
            "boolean_literal" => Val::konst(Const::Bool(self.text(n) == "true")),
            "null_literal" | "real_literal" | "character_literal" | "this_expression"
            | "base_expression" | "typeof_expression" | "sizeof_expression"
            | "default_expression" | "predefined_type" => CLEAN,
            "is_pattern_expression" | "is_expression" => {
                n.named_child(0).map(|e| self.eval(e, env));
                CLEAN
            }
            _ => return None,
        })
    }

    /// `$"Bonjour {nom}"`.
    fn interpolated(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut parts = Vec::new();
        for p in children(n) {
            match p.kind() {
                "string_content" => parts.push(Val::konst(Const::Str(self.text(p).to_string()))),
                "escape_sequence" => parts.push(Val::konst(Const::Str(unescape(self.text(p))))),
                "interpolation" => {
                    let e = children(p)
                        .into_iter()
                        .find(|c| !c.kind().starts_with("interpolation_"));
                    parts.push(e.map_or(CLEAN, |e| self.eval(e, env)));
                }
                _ => {}
            }
        }
        concat(&parts)
    }

    fn concat_leaves(&self, n: Node<'t>, out: &mut Vec<Node<'t>>) {
        if n.kind() == "binary_expression" && self.op(n) == "+" {
            for side in ["left", "right"] {
                if let Some(x) = n.child_by_field_name(side) {
                    self.concat_leaves(x, out);
                }
            }
        } else {
            out.push(n);
        }
    }

    fn eval_binary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let op = self.op(n);
        match op.as_str() {
            "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||" => {
                return self
                    .cond(n, env)
                    .map_or(CLEAN, |b| Val::konst(Const::Bool(b)));
            }
            "+" => {
                let mut leaves = Vec::new();
                self.concat_leaves(n, &mut leaves);
                let parts: Vec<Val> = leaves.into_iter().map(|l| self.eval(l, env)).collect();
                let numbers: Option<Vec<i64>> = parts
                    .iter()
                    .map(|v| v.int_const().filter(|_| v.str_const().is_none()))
                    .collect();
                return match numbers {
                    Some(ns) => ns
                        .into_iter()
                        .try_fold(0i64, i64::checked_add)
                        .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
                    None => concat(&parts),
                };
            }
            _ => {}
        }
        let a = n
            .child_by_field_name("left")
            .map_or(CLEAN, |l| self.eval(l, env));
        let b = n
            .child_by_field_name("right")
            .map_or(CLEAN, |r| self.eval(r, env));
        match op.as_str() {
            "??" => join(&a, &b),
            "-" | "*" => match (a.int_const(), b.int_const()) {
                (Some(x), Some(y)) if op == "-" => x
                    .checked_sub(y)
                    .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
                (Some(x), Some(y)) => x
                    .checked_mul(y)
                    .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
                _ => CLEAN,
            },
            _ => CLEAN,
        }
    }

    fn eval_unary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        match self.op(n).as_str() {
            "!" => self
                .cond(n, env)
                .map_or(CLEAN, |b| Val::konst(Const::Bool(b))),
            "-" => {
                let v = n.named_child(0).map_or(CLEAN, |a| self.eval(a, env));
                v.int_const().map_or(CLEAN, |i| Val::konst(Const::Int(-i)))
            }
            _ => {
                n.named_child(0).map(|a| self.eval(a, env));
                CLEAN
            }
        }
    }

    fn eval_ternary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let (Some(c), Some(a), Some(b)) = (
            n.child_by_field_name("condition"),
            n.child_by_field_name("consequence"),
            n.child_by_field_name("alternative"),
        ) else {
            return CLEAN;
        };
        match self.cond(c, env) {
            Some(true) => self.eval(a, env),
            Some(false) => self.eval(b, env),
            None => {
                let mut then = env.clone();
                self.refine(c, true, &mut then);
                let x = self.eval(a, &mut then);
                let mut other = env.clone();
                self.refine(c, false, &mut other);
                let y = self.eval(b, &mut other);
                join(&x, &y)
            }
        }
    }

    /// `x.P` : valeur connue, membre de la requête, champ d'un objet connu.
    fn eval_member(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let text = self.text(n);
        if let Some(v) = env.get(text) {
            return v.clone();
        }
        if text == "CipherMode.ECB" {
            return Val::konst(Const::Str("ECB".into()));
        }
        let (Some(obj), Some(name)) = (
            n.child_by_field_name("expression"),
            n.child_by_field_name("name"),
        ) else {
            return CLEAN;
        };
        let name = self.text(name);
        if matches!(
            name,
            "Length" | "Count" | "HasValue" | "IsEmpty" | "LongLength"
        ) {
            self.eval(obj, env);
            return CLEAN;
        }
        if self.is_request_object(obj, env) {
            return self.request_member(name);
        }
        // `Request.Path.Value`, `Request.Query.Keys`…
        let base = self.eval(obj, env);
        element(&base, Some(name))
    }

    fn eval_element(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let expr = n.child_by_field_name("expression");
        // `Request["x"]` (ASP.NET classique).
        if expr.is_some_and(|e| self.is_request_object(e, env)) {
            return Val::source();
        }
        let base = expr.map_or(CLEAN, |b| self.eval(b, env));
        let key = n
            .child_by_field_name("subscript")
            .and_then(|s| s.named_child(0))
            .map(|a| self.eval(a.named_child(0).unwrap_or(a), env));
        element(&base, key.as_ref().and_then(key_of).as_deref())
    }

    fn eval_assignment(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            return CLEAN;
        };
        let rhs = self.eval(r, env);
        let v = match self.op(n).as_str() {
            "+=" => {
                let old = self.eval(l, env);
                concat(&[old, rhs])
            }
            "??=" => {
                let old = self.eval(l, env);
                join(&old, &rhs)
            }
            "=" => rhs,
            _ => CLEAN,
        };
        self.assign(l, v.clone(), env);
        v
    }

    /// `x switch { "a" => …, _ => … }`.
    fn eval_switch_expression(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let parts = children(n);
        let subject = parts.first().map(|s| self.eval(*s, env));
        let known = subject.as_ref().and_then(key_of);
        let mut all = Vec::new();
        for arm in parts
            .into_iter()
            .filter(|p| p.kind() == "switch_expression_arm")
        {
            let kids = children(arm);
            let (Some(pattern), Some(value)) = (kids.first(), kids.last()) else {
                continue;
            };
            let label = match pattern.kind() {
                "constant_pattern" => pattern
                    .named_child(0)
                    .and_then(|e| key_of(&self.eval(e, env))),
                _ => None,
            };
            let v = self.eval(*value, env);
            let catch_all = pattern.kind() == "discard";
            if known.is_some() && (label == known || catch_all) {
                return v;
            }
            all.push(v);
        }
        let mut it = all.into_iter();
        let first = it.next().unwrap_or(CLEAN);
        it.fold(first, |acc, v| join(&acc, &v))
    }

    /// Lambda : analysée sur place avec la portée capturée. Celles passées à
    /// `app.MapGet(…)` reçoivent la requête.
    fn eval_lambda(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut scope = env.clone();
        let endpoint = self.is_route_handler(n);
        for p in self.params(n) {
            scope.remove(&p.name);
            if let Some(kind) = object_kind(&p.ty) {
                scope.insert(tag(kind, &p.name), CLEAN);
            }
        }
        if endpoint {
            scope.extend(self.entry_env(n, true));
        }
        self.run_function(n, scope);
        CLEAN
    }

    /// Lambda passée à `MapGet`, `MapPost`… (API minimales).
    fn is_route_handler(&self, n: Node) -> bool {
        let call = n.parent().and_then(|a| a.parent()).and_then(|l| l.parent());
        call.filter(|c| c.kind() == "invocation_expression")
            .and_then(|c| c.child_by_field_name("function"))
            .and_then(|f| f.child_by_field_name("name"))
            .is_some_and(|m| self.text(m).starts_with("Map"))
    }

    /// `new { A = x }`, `{ "a", x }`, `new[] { x }`, `new T { P = x }`.
    pub(super) fn eval_collection(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut v = Val::empty_dict();
        let items = if n.kind() == "initializer_expression" || n.kind() == "collection_expression" {
            children(n)
        } else {
            children(n)
                .into_iter()
                .flat_map(|c| {
                    if c.kind() == "initializer_expression" {
                        children(c)
                    } else {
                        vec![c]
                    }
                })
                .collect()
        };
        for (i, item) in items.into_iter().enumerate() {
            match item.kind() {
                "assignment_expression" => {
                    let key = item
                        .child_by_field_name("left")
                        .map(|l| self.text(l).to_string());
                    let val = item
                        .child_by_field_name("right")
                        .map_or(CLEAN, |r| self.eval(r, env));
                    v = with_element(Some(v), key, val);
                }
                k if k.ends_with("type") || k == "array_rank_specifier" => {}
                _ => {
                    let val = self.eval(item, env);
                    v = with_element(Some(v), Some(i.to_string()), val);
                }
            }
        }
        v
    }
}
