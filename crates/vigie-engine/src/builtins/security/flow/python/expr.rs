//! Expressions : constantes, chaînes (f-strings), opérateurs, conteneurs,
//! accès par clé ou par indice, conditions constantes.

use std::collections::BTreeMap;

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, Const, Val, join, join_flow};

/// Interpréteurs reconnus dans une liste d'arguments de commande.
const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "/bin/sh",
    "/bin/bash",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

impl<'t> Interp<'t> {
    pub fn eval(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        if let Some(v) = self.eval_atom(n, env) {
            return v;
        }
        match n.kind() {
            "binary_operator" => self.eval_binary(n, env),
            "unary_operator" => self.eval_unary(n, env),
            "comparison_operator" | "boolean_operator" | "not_operator" => {
                // Évalue les opérandes (des appels peuvent être des sinks).
                let decided = self.cond(n, env);
                decided.map_or(CLEAN, |b| Val::konst(Const::Bool(b)))
            }
            "conditional_expression" => self.eval_ternary(n, env),
            "list" | "tuple" | "set" | "expression_list" => self.eval_list(n, env),
            "dictionary" => self.eval_dict(n, env),
            "subscript" => self.eval_subscript(n, env),
            "attribute" => self.eval_attribute(n, env),
            "call" => self.eval_call(n, env),
            "list_comprehension"
            | "set_comprehension"
            | "generator_expression"
            | "dictionary_comprehension" => self.eval_comprehension(n, env),
            "assignment" | "named_expression" => self.eval_walrus(n, env),
            _ => {
                let mut c = n.walk();
                let parts: Vec<Node> = n.named_children(&mut c).collect();
                parts
                    .into_iter()
                    .fold(CLEAN, |acc, p| join_flow(&acc, &self.eval(p, env)))
            }
        }
    }

    /// Noms et littéraux.
    fn eval_atom(&mut self, n: Node<'t>, env: &mut Env) -> Option<Val> {
        Some(match n.kind() {
            "identifier" => {
                let name = self.text(n);
                match env.get(name) {
                    Some(v) => v.clone(),
                    // L'objet requête HTTP (Flask, Django) : tout ce qui en sort
                    // est contrôlé par le client.
                    None if name == "request" && !self.weak => Val::source(),
                    None => CLEAN,
                }
            }
            "string" => self.eval_string(n, env),
            "concatenated_string" => {
                let mut c = n.walk();
                let parts: Vec<Node> = n.named_children(&mut c).collect();
                let vals: Vec<Val> = parts.into_iter().map(|p| self.eval(p, env)).collect();
                concat(&vals)
            }
            "integer" => {
                let t = self.text(n).replace('_', "");
                t.parse::<i64>()
                    .map_or(CLEAN, |i| Val::konst(Const::Int(i)))
            }
            "true" => Val::konst(Const::Bool(true)),
            "false" => Val::konst(Const::Bool(false)),
            "parenthesized_expression" | "await" => {
                n.named_child(0).map_or(CLEAN, |e| self.eval(e, env))
            }
            "lambda" | "none" | "float" | "ellipsis" => CLEAN,
            _ => return None,
        })
    }

    fn eval_unary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let v = n
            .child_by_field_name("argument")
            .map_or(CLEAN, |a| self.eval(a, env));
        match (self.op(n), v.int_const()) {
            ("-", Some(i)) => Val::konst(Const::Int(-i)),
            _ => v.flat(),
        }
    }

    /// `a if cond else b` : une seule branche si la condition est constante.
    fn eval_ternary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        let [then, cond, other] = parts[..] else {
            return CLEAN;
        };
        match self.cond(cond, env) {
            Some(true) => self.eval(then, env),
            Some(false) => self.eval(other, env),
            None => {
                let a = self.eval(then, env);
                let b = self.eval(other, env);
                join(&a, &b)
            }
        }
    }

    /// `x := valeur` (et affectation imbriquée).
    fn eval_walrus(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let value = n
            .child_by_field_name("right")
            .or_else(|| n.child_by_field_name("value"));
        let v = value.map_or(CLEAN, |r| self.eval(r, env));
        if let Some(t) = n
            .child_by_field_name("left")
            .or_else(|| n.child_by_field_name("name"))
        {
            self.assign(t, v.clone(), env);
        }
        v
    }

    /// Texte de l'opérateur (enfant anonyme) d'un nœud.
    pub(super) fn op(&self, n: Node) -> &'t str {
        n.child_by_field_name("operator")
            .map(|o| self.text(o))
            .unwrap_or_default()
    }

    fn eval_string(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        let mut text = String::new();
        let mut flow = CLEAN;
        let mut constant = true;
        // Début constant de la chaîne (avant la première interpolation).
        let mut prefix: Option<String> = None;
        for p in parts {
            match p.kind() {
                "string_content" => text.push_str(&content_text(self, p)),
                "escape_sequence" => text.push_str(&unescape(self.text(p))),
                "interpolation" => {
                    prefix.get_or_insert_with(|| text.clone());
                    let v = p
                        .child_by_field_name("expression")
                        .or_else(|| p.named_child(0))
                        .map_or(CLEAN, |e| self.eval(e, env));
                    let shown = v
                        .str_const()
                        .map(str::to_string)
                        .or(v.int_const().map(|i| i.to_string()));
                    match shown {
                        Some(s) => text.push_str(&s),
                        None => {
                            constant = false;
                            flow = join_flow(&flow, &v);
                        }
                    }
                }
                _ => {}
            }
        }
        if constant {
            Val::konst(Const::Str(text))
        } else {
            fixed_target(prefix.as_deref(), flow)
        }
    }

    fn eval_binary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            return CLEAN;
        };
        let a = self.eval(l, env);
        let b = self.eval(r, env);
        let op = self.op(n);
        if let (Some(x), Some(y)) = (a.int_const(), b.int_const()) {
            let v = match op {
                "+" => x.checked_add(y),
                "-" => x.checked_sub(y),
                "*" => x.checked_mul(y),
                "//" if y != 0 => Some(x.div_euclid(y)),
                "%" if y != 0 => Some(x.rem_euclid(y)),
                "**" => u32::try_from(y).ok().and_then(|e| x.checked_pow(e)),
                _ => None,
            };
            return v.map_or(CLEAN, |i| Val::konst(Const::Int(i)));
        }
        if op == "+"
            && let (Some(x), Some(y)) = (a.str_const(), b.str_const())
        {
            return Val::konst(Const::Str(format!("{x}{y}")));
        }
        if matches!(op, "+" | "%") {
            return fixed_target(a.str_const(), join_flow(&a, &b));
        }
        join_flow(&a, &b)
    }

    fn eval_list(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        let mut items = Vec::new();
        let mut rest = CLEAN;
        let mut shell = false;
        for p in parts {
            let v = self.eval(p, env);
            if p.kind() == "list_splat" {
                rest = join_flow(&rest, &v);
                continue;
            }
            shell |= v.str_const().is_some_and(|s| SHELLS.contains(&s));
            items.push(v);
        }
        Val::List {
            items,
            rest: Box::new(rest),
            shell,
        }
    }

    fn eval_dict(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        let mut items = BTreeMap::new();
        let mut rest = CLEAN;
        for p in parts {
            if p.kind() != "pair" {
                rest = join_flow(&rest, &self.eval(p, env));
                continue;
            }
            let k = p
                .child_by_field_name("key")
                .map_or(CLEAN, |k| self.eval(k, env));
            let v = p
                .child_by_field_name("value")
                .map_or(CLEAN, |v| self.eval(v, env));
            match k.str_const() {
                Some(key) => {
                    items.insert(key.to_string(), v);
                }
                None => rest = join_flow(&join_flow(&rest, &k), &v),
            }
        }
        Val::Dict {
            items,
            rest: Box::new(rest),
        }
    }

    fn eval_subscript(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let base = n
            .child_by_field_name("value")
            .map_or(CLEAN, |b| self.eval(b, env));
        let Some(idx) = n.child_by_field_name("subscript") else {
            return base.flat();
        };
        if idx.kind() == "slice" {
            let mut c = idx.walk();
            let bounds: Vec<Node> = idx.named_children(&mut c).collect();
            let vals: Vec<Val> = bounds.into_iter().map(|b| self.eval(b, env)).collect();
            if let Some(s) = base.str_const()
                && let Some(sub) = const_slice(s, idx, &vals, self)
            {
                return Val::konst(Const::Str(sub));
            }
            return match base {
                Val::List { .. } | Val::Dict { .. } => Val::List {
                    items: Vec::new(),
                    rest: Box::new(base.flat()),
                    shell: false,
                },
                other => other.flat(),
            };
        }
        let key = self.eval(idx, env);
        match &base {
            Val::Dict { items, rest } => match key.str_const() {
                Some(k) => items.get(k).cloned().unwrap_or(*rest.clone()),
                None => base.flat(),
            },
            Val::List { items, rest, .. } => match key.int_const() {
                Some(i) => {
                    let len = i64::try_from(items.len()).unwrap_or(i64::MAX);
                    let pos = if i < 0 { len + i } else { i };
                    usize::try_from(pos)
                        .ok()
                        .and_then(|p| items.get(p).cloned())
                        .unwrap_or(*rest.clone())
                }
                None => base.flat(),
            },
            Val::Clean(Some(Const::Str(s))) => key
                .int_const()
                .and_then(|i| {
                    let chars: Vec<char> = s.chars().collect();
                    let len = i64::try_from(chars.len()).ok()?;
                    let pos = usize::try_from(if i < 0 { len + i } else { i }).ok()?;
                    chars
                        .get(pos)
                        .map(|c| Val::konst(Const::Str(c.to_string())))
                })
                .unwrap_or(CLEAN),
            other => other.flat(),
        }
    }

    fn eval_attribute(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let full = self.text(n);
        if let Some(v) = env.get(full) {
            return v.clone();
        }
        // Seule l'entrée distante compte : sys.argv et input() viennent de
        // l'utilisateur qui lance le programme, pas d'un attaquant.
        if full == "flask.request" && !self.weak {
            return Val::source();
        }
        if matches!(full, "request.path" | "flask.request.path")
            && let Some(path) = self.static_path()
        {
            return Val::konst(Const::Str(path.to_string()));
        }
        let Some(obj) = n.child_by_field_name("object") else {
            return CLEAN;
        };
        if self.is_request_object(obj, env) {
            let member = n
                .child_by_field_name("attribute")
                .map_or("", |a| self.text(a));
            return super::call::request_member(member);
        }
        // Attribut d'un objet souillé (url.path, fichier.name…) : souillé.
        self.eval(obj, env).flat()
    }

    fn eval_comprehension(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut scope = env.clone();
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        for p in &parts {
            if p.kind() == "for_in_clause"
                && let (Some(l), Some(r)) = (
                    p.child_by_field_name("left"),
                    p.child_by_field_name("right"),
                )
            {
                let v = self.eval(r, &mut scope).flat();
                self.assign(l, v, &mut scope);
            }
        }
        let body = n
            .child_by_field_name("body")
            .map_or(CLEAN, |b| self.eval(b, &mut scope));
        Val::List {
            items: Vec::new(),
            rest: Box::new(body.flat()),
            shell: false,
        }
    }
}

/// Une adresse dont le début est fixé par le code (`/compte/{id}`,
/// `https://site/x?{q}`) ne peut pas viser un autre site : assainie pour la
/// redirection. `//…` (adresse relative au protocole) ne compte pas.
fn fixed_target(prefix: Option<&str>, v: Val) -> Val {
    let fixed = prefix.is_some_and(|p| {
        (p.starts_with('/') && !p.starts_with("//") && !p.starts_with("/\\"))
            || p.split_once("://")
                .is_some_and(|(_, rest)| rest.contains('/'))
    });
    if fixed {
        v.sanitize(
            crate::builtins::security::flow::value::REDIRECT
                | crate::builtins::security::flow::value::SSRF,
        )
    } else {
        v
    }
}

/// Concaténation de valeurs (chaînes adjacentes) : constante si toutes le sont.
fn concat(vals: &[Val]) -> Val {
    let mut text = String::new();
    for v in vals {
        match v.str_const() {
            Some(s) => text.push_str(s),
            None => return vals.iter().fold(CLEAN, |acc, v| join_flow(&acc, v)),
        }
    }
    Val::konst(Const::Str(text))
}

/// `"abc"[1:]` avec des bornes constantes.
fn const_slice(s: &str, idx: Node, vals: &[Val], it: &Interp) -> Option<String> {
    let text = it.text(idx);
    if text.matches(':').count() != 1 {
        return None;
    }
    let (lo_txt, hi_txt) = text.split_once(':')?;
    let chars: Vec<char> = s.chars().collect();
    let len = i64::try_from(chars.len()).ok()?;
    let mut vals = vals.iter();
    let mut bound = |present: bool, default: i64| -> Option<i64> {
        if !present {
            return Some(default);
        }
        let i = vals.next()?.int_const()?;
        Some(if i < 0 { (len + i).max(0) } else { i.min(len) })
    };
    let lo = bound(!lo_txt.trim().is_empty(), 0)?;
    let hi = bound(!hi_txt.trim().is_empty(), len)?;
    let (lo, hi) = (usize::try_from(lo).ok()?, usize::try_from(hi).ok()?);
    Some(if lo < hi {
        chars[lo..hi].iter().collect()
    } else {
        String::new()
    })
}

/// Texte d'un `string_content`, séquences d'échappement résolues.
pub(super) fn content_text(it: &Interp, p: Node) -> String {
    let mut c = p.walk();
    let mut out = String::new();
    let mut last = p.start_byte();
    for e in p.named_children(&mut c) {
        out.push_str(&String::from_utf8_lossy(&it.src[last..e.start_byte()]));
        out.push_str(&unescape(it.text(e)));
        last = e.end_byte();
    }
    out.push_str(&String::from_utf8_lossy(&it.src[last..p.end_byte()]));
    out
}

/// Valeur d'une séquence d'échappement courante (`\'`, `\n`…).
pub(super) fn unescape(s: &str) -> String {
    match s {
        "\\'" => "'".into(),
        "\\\"" => "\"".into(),
        "\\\\" => "\\".into(),
        "\\n" => "\n".into(),
        "\\t" => "\t".into(),
        other => other.into(),
    }
}
