//! Expressions Go : littéraux, opérateurs, accès aux champs et éléments,
//! littéraux composites, fonctions anonymes (analysées sur place).

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::{children, element, key_of, with_element};
use crate::builtins::security::flow::value::{CLEAN, Const, Kinds, REDIRECT, SSRF, Val, join_flow};

/// Interpréteurs reconnus en tête d'une commande.
pub(super) const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "/bin/sh",
    "/bin/bash",
    "zsh",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

/// Types numériques : une conversion donne un nombre.
const NUMERIC_TYPES: &[&str] = &[
    "int",
    "int8",
    "int16",
    "int32",
    "int64",
    "uint",
    "uint8",
    "uint16",
    "uint32",
    "uint64",
    "float32",
    "float64",
    "bool",
    "byte",
    "rune",
    "uintptr",
    "time.Duration",
];

/// Flux neutralisés par un début de chaîne fixe : hôte écrit dans le code
/// (`https://api.site/…`) ou chemin du site (`/…`).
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
/// par un début fixe. Un morceau souillé placé après un `/` ou un `?` écrit
/// dans le code (`base + "/users/" + id`, `"?q=" + x`) ne choisit pas l'hôte.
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
                let leading_slashes = i == 0 && t.starts_with("//");
                on_site |=
                    t.contains('?') || t.contains('#') || (t.contains('/') && !leading_slashes);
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

/// Valeur d'une séquence d'échappement courante.
fn unescape(s: &str) -> String {
    match s {
        "\\\"" => "\"".into(),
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
            "unary_expression" => self.eval_unary(n, env),
            "call_expression" => self.eval_call(n, env),
            "selector_expression" => self.eval_selector(n, env),
            "index_expression"
            | "slice_expression"
            | "type_assertion_expression"
            | "type_conversion_expression"
            | "composite_literal" => self.eval_access(n, env),
            "func_literal" => {
                // Fonction anonyme : analysée sur place avec la portée capturée.
                let mut scope = env.clone();
                for (p, ty) in self.params(n) {
                    scope.remove(&p);
                    if let Some(kind) = super::interp::object_kind(&ty) {
                        scope.insert(super::interp::tag(kind, &p), CLEAN);
                    }
                }
                self.run_function(n, scope);
                CLEAN
            }
            "parenthesized_expression" => n.named_child(0).map_or(CLEAN, |e| self.eval(e, env)),
            "expression_list" => self.eval_list(n, env),
            _ => {
                for k in children(n) {
                    self.eval(k, env);
                }
                CLEAN
            }
        }
    }

    /// Éléments, tranches, assertions de type, conversions, littéraux composites.
    fn eval_access(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let operand = n.child_by_field_name("operand");
        match n.kind() {
            "index_expression" => {
                let base = operand.map_or(CLEAN, |b| self.eval(b, env));
                let key = n.child_by_field_name("index").map(|i| self.eval(i, env));
                element(&base, key.as_ref().and_then(key_of).as_deref())
            }
            "slice_expression" => operand.map_or(CLEAN, |b| self.eval(b, env).flat()),
            "type_assertion_expression" => operand.map_or(CLEAN, |b| self.eval(b, env)),
            "type_conversion_expression" => self.convert(n, env),
            "composite_literal" => self.eval_composite(n, env),
            _ => CLEAN,
        }
    }

    fn eval_atom(&mut self, n: Node<'t>, env: &mut Env) -> Option<Val> {
        Some(match n.kind() {
            "identifier" => env.get(self.text(n)).cloned().unwrap_or(CLEAN),
            "interpreted_string_literal" => {
                let mut out = String::new();
                for p in children(n) {
                    match p.kind() {
                        "escape_sequence" => out.push_str(&unescape(self.text(p))),
                        _ => out.push_str(self.text(p)),
                    }
                }
                Val::konst(Const::Str(out))
            }
            "raw_string_literal" => Val::konst(Const::Str(
                children(n).iter().map(|p| self.text(*p)).collect(),
            )),
            "int_literal" => self
                .text(n)
                .replace('_', "")
                .parse::<i64>()
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
            "true" => Val::konst(Const::Bool(true)),
            "false" => Val::konst(Const::Bool(false)),
            "nil" | "float_literal" | "imaginary_literal" | "rune_literal" | "iota" => CLEAN,
            "dot" => CLEAN,
            _ => {
                let _ = env;
                return None;
            }
        })
    }

    /// Morceaux d'une chaîne de concaténations (`a + "/x/" + b`), de gauche
    /// à droite.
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
        if op == "+" {
            let mut leaves = Vec::new();
            self.concat_leaves(n, &mut leaves);
            if leaves.len() > 2 {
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
                    _ => concat(&parts),
                };
            }
        }
        if matches!(
            op.as_str(),
            "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||"
        ) {
            return self
                .cond(n, env)
                .map_or(CLEAN, |b| Val::konst(Const::Bool(b)));
        }
        let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            return CLEAN;
        };
        let a = self.eval(l, env);
        let b = self.eval(r, env);
        match (
            op.as_str(),
            a.int_const(),
            b.int_const(),
            a.str_const(),
            b.str_const(),
        ) {
            ("+", Some(x), Some(y), None, None) => x
                .checked_add(y)
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
            ("-", Some(x), Some(y), None, None) => x
                .checked_sub(y)
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
            ("*", Some(x), Some(y), None, None) => x
                .checked_mul(y)
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
            ("+", ..) => concat(&[a, b]),
            // Autres opérateurs : un nombre.
            _ => CLEAN,
        }
    }

    fn eval_unary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let arg = n.child_by_field_name("operand");
        match self.op(n).as_str() {
            "!" => self
                .cond(n, env)
                .map_or(CLEAN, |b| Val::konst(Const::Bool(b))),
            "-" => {
                let v = arg.map_or(CLEAN, |a| self.eval(a, env));
                v.int_const().map_or(CLEAN, |i| Val::konst(Const::Int(-i)))
            }
            // `&x`, `*p` : la même donnée.
            "&" | "*" => arg.map_or(CLEAN, |a| self.eval(a, env)),
            _ => {
                arg.map(|a| self.eval(a, env));
                CLEAN
            }
        }
    }

    /// `x.f` : valeur connue, champ de la requête, champ d'une structure.
    fn eval_selector(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        if let Some(v) = env.get(self.text(n)) {
            return v.clone();
        }
        let (Some(obj), Some(field)) = (
            n.child_by_field_name("operand"),
            n.child_by_field_name("field"),
        ) else {
            return CLEAN;
        };
        let field = self.text(field);
        if self.is_request_object(obj, env) {
            return self.request_field(field);
        }
        // `r.URL.Path` : le chemin demandé, sur le site.
        if obj.kind() == "selector_expression"
            && obj
                .child_by_field_name("field")
                .is_some_and(|f| self.text(f) == "URL")
            && obj
                .child_by_field_name("operand")
                .is_some_and(|o| self.is_request_object(o, env))
        {
            return match field {
                "Path" | "RawPath" => Val::source().sanitize(REDIRECT),
                _ => Val::source(),
            };
        }
        if obj.kind() == "identifier" && self.package(self.text(obj), env).is_some() {
            return CLEAN;
        }
        let base = self.eval(obj, env);
        element(&base, Some(field))
    }

    /// `[]byte(x)`, `int(x)`, `template.HTML(x)`.
    fn convert(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let ty = n.child_by_field_name("type").map_or("", |t| self.text(t));
        let v = n
            .child_by_field_name("operand")
            .map_or(CLEAN, |o| self.eval(o, env));
        if NUMERIC_TYPES.contains(&ty) {
            CLEAN
        } else {
            v
        }
    }

    /// `T{A: x, B: y}`, `[]string{"a", x}`, `map[string]T{"k": v}`.
    fn eval_composite(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut v = Val::empty_dict();
        let Some(body) = n.child_by_field_name("body") else {
            return v;
        };
        for (i, e) in children(body).into_iter().enumerate() {
            let (key, value) = if e.kind() == "keyed_element" {
                let k = e.child_by_field_name("key").and_then(|k| k.named_child(0));
                let key = match k {
                    Some(k) if k.kind() == "identifier" && !env.contains_key(self.text(k)) => {
                        Some(self.text(k).to_string())
                    }
                    Some(k) => key_of(&self.eval(k, env)),
                    None => None,
                };
                (key, e.child_by_field_name("value"))
            } else {
                (Some(i.to_string()), Some(e))
            };
            let val = value
                .map(|x| {
                    x.named_child(0)
                        .filter(|_| x.kind() == "literal_element")
                        .unwrap_or(x)
                })
                .map_or(CLEAN, |x| self.eval(x, env));
            v = with_element(Some(v), key, val);
        }
        v
    }
}
