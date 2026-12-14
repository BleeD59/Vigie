//! Expressions : littéraux, gabarits, opérateurs, objets, tableaux, accès,
//! fonctions anonymes (analysées sur place, avec les variables capturées).

use std::collections::BTreeMap;

use tree_sitter::Node;

use super::interp::{Env, FUNCTION_KINDS, Interp};
use super::sources::{BROWSER_SOURCES, fixed_target, unescape};
use super::stmt::member_of;
use crate::builtins::security::flow::value::{CLEAN, Const, NOSQL, Val, XSS, join, join_flow};

/// Interpréteurs reconnus dans une liste d'arguments de commande.
pub(super) const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "/bin/sh",
    "/bin/bash",
    "cmd",
    "cmd.exe",
    "powershell",
];

impl<'t> Interp<'t> {
    pub fn eval(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        if let Some(v) = self.eval_atom(n, env) {
            return v;
        }
        match n.kind() {
            "template_string" => self.eval_template(n, env),
            "binary_expression" => self.eval_binary(n, env),
            "unary_expression" => self.eval_unary(n, env),
            "ternary_expression" => self.eval_ternary(n, env),
            "array" => self.eval_array(n, env),
            "object" => self.eval_object(n, env),
            "member_expression" => self.eval_member(n, env),
            "subscript_expression" => self.eval_subscript(n, env),
            "call_expression" | "new_expression" => self.eval_call(n, env),
            "assignment_expression" | "augmented_assignment_expression" | "sequence_expression" => {
                self.eval_assignment(n, env)
            }
            "jsx_element" | "jsx_self_closing_element" | "jsx_fragment" => {
                self.eval_jsx(n, env);
                CLEAN
            }
            k if FUNCTION_KINDS.contains(&k) => {
                self.run_closure(n, env);
                CLEAN
            }
            _ => {
                let mut c = n.walk();
                let parts: Vec<Node> = n.named_children(&mut c).collect();
                parts
                    .into_iter()
                    .fold(CLEAN, |acc, p| join_flow(&acc, &self.eval(p, env)))
            }
        }
    }

    /// Affectations (`=`, `+=`) et séquences (`a, b`).
    fn eval_assignment(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        match n.kind() {
            "augmented_assignment_expression" => self.eval_augmented(n, env),
            "sequence_expression" => {
                let mut c = n.walk();
                let parts: Vec<Node> = n.named_children(&mut c).collect();
                parts.into_iter().fold(CLEAN, |_, p| self.eval(p, env))
            }
            _ => {
                let v = n
                    .child_by_field_name("right")
                    .map_or(CLEAN, |r| self.eval(r, env));
                if let Some(l) = n.child_by_field_name("left") {
                    self.assign(l, v.clone(), env);
                }
                v
            }
        }
    }

    /// Noms et littéraux.
    fn eval_atom(&mut self, n: Node<'t>, env: &mut Env) -> Option<Val> {
        Some(match n.kind() {
            "identifier" | "shorthand_property_identifier" => {
                let name = self.text(n);
                match env.get(name) {
                    Some(v) => v.clone(),
                    None if self.is_request_name(name) => Val::source(),
                    None => CLEAN,
                }
            }
            "this" => env.get("this").cloned().unwrap_or(CLEAN),
            "string" => Val::konst(Const::Str(self.string_text(n))),
            "number" => self
                .text(n)
                .replace('_', "")
                .parse::<i64>()
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
            "true" => Val::konst(Const::Bool(true)),
            "false" => Val::konst(Const::Bool(false)),
            "null" | "undefined" | "regex" | "class" | "class_declaration" | "import" => CLEAN,
            "parenthesized_expression"
            | "await_expression"
            | "non_null_expression"
            | "as_expression"
            | "satisfies_expression"
            | "type_assertion"
            | "spread_element" => n.named_child(0).map_or(CLEAN, |e| self.eval(e, env)),
            "update_expression" => CLEAN,
            _ => return None,
        })
    }

    /// L'objet requête (`req`, `request`) non lié dans la portée.
    pub(super) fn is_request_name(&self, name: &str) -> bool {
        !self.weak && matches!(name, "req" | "request")
    }

    /// Texte d'un littéral de chaîne, échappements courants résolus.
    pub(super) fn string_text(&self, n: Node) -> String {
        let mut c = n.walk();
        let mut out = String::new();
        for p in n.named_children(&mut c) {
            match p.kind() {
                "string_fragment" => out.push_str(self.text(p)),
                "escape_sequence" => out.push_str(&unescape(self.text(p))),
                _ => {}
            }
        }
        out
    }

    /// Gabarit `` `a${x}b` `` : constant si toutes les parties le sont ; une
    /// chaîne n'est jamais un objet de requête NoSQL.
    fn eval_template(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        let mut text = String::new();
        let mut flow = CLEAN;
        let mut constant = true;
        let mut prefix: Option<String> = None;
        for p in parts {
            match p.kind() {
                "string_fragment" => text.push_str(self.text(p)),
                "escape_sequence" => text.push_str(&unescape(self.text(p))),
                "template_substitution" => {
                    prefix.get_or_insert_with(|| text.clone());
                    let v = p.named_child(0).map_or(CLEAN, |e| self.eval(e, env));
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
            fixed_target(prefix.as_deref(), flow.sanitize(NOSQL))
        }
    }

    fn op(&self, n: Node) -> &'t str {
        n.child_by_field_name("operator")
            .map_or("", |o| self.text(o))
    }

    fn eval_binary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let op = self.op(n);
        if matches!(
            op,
            "==" | "===" | "!=" | "!==" | "<" | ">" | "<=" | ">=" | "instanceof" | "in"
        ) {
            let decided = self.cond(n, env);
            return decided.map_or(CLEAN, |b| Val::konst(Const::Bool(b)));
        }
        let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            return CLEAN;
        };
        let a = self.eval(l, env);
        let b = self.eval(r, env);
        if matches!(op, "||" | "??" | "&&") {
            return join(&a, &b);
        }
        if let (Some(x), Some(y)) = (a.int_const(), b.int_const()) {
            let v = match op {
                "+" => x.checked_add(y),
                "-" => x.checked_sub(y),
                "*" => x.checked_mul(y),
                "%" if y != 0 => Some(x.rem_euclid(y)),
                _ => None,
            };
            return v.map_or(CLEAN, |i| Val::konst(Const::Int(i)));
        }
        if op == "+" {
            let shown = |v: &Val| {
                v.str_const()
                    .map(str::to_string)
                    .or(v.int_const().map(|i| i.to_string()))
            };
            if let (Some(x), Some(y)) = (shown(&a), shown(&b))
                && (a.str_const().is_some() || b.str_const().is_some())
            {
                return Val::konst(Const::Str(format!("{x}{y}")));
            }
            // Concaténation avec une chaîne : le résultat est une chaîne.
            if a.str_const().is_some() || b.str_const().is_some() {
                return fixed_target(a.str_const(), join_flow(&a, &b).sanitize(NOSQL));
            }
        }
        join_flow(&a, &b)
    }

    fn eval_unary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let arg = n.child_by_field_name("argument");
        match self.op(n) {
            "!" => self
                .cond(n, env)
                .map_or(CLEAN, |b| Val::konst(Const::Bool(b))),
            "-" => {
                let v = arg.map_or(CLEAN, |a| self.eval(a, env));
                v.int_const().map_or(CLEAN, |i| Val::konst(Const::Int(-i)))
            }
            _ => {
                if let Some(a) = arg {
                    self.eval(a, env);
                }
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

    fn eval_augmented(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            return CLEAN;
        };
        let old = self.eval(l, env);
        let rhs = self.eval(r, env);
        let new = match (old.str_const(), rhs.str_const()) {
            (Some(a), Some(b)) => Val::konst(Const::Str(format!("{a}{b}"))),
            _ => join_flow(&old, &rhs),
        };
        self.assign(l, new.clone(), env);
        new
    }

    fn eval_array(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        let mut items = Vec::new();
        let mut rest = CLEAN;
        let mut shell = false;
        for p in parts {
            let v = self.eval(p, env);
            if p.kind() == "spread_element" {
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

    fn eval_object(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        let mut items = BTreeMap::new();
        let mut rest = CLEAN;
        for p in parts {
            match p.kind() {
                "pair" => {
                    let v = p
                        .child_by_field_name("value")
                        .map_or(CLEAN, |v| self.eval(v, env));
                    match p
                        .child_by_field_name("key")
                        .and_then(|k| self.key_name(k, env))
                    {
                        Some(k) => {
                            items.insert(k, v);
                        }
                        None => rest = join_flow(&rest, &v),
                    }
                }
                "shorthand_property_identifier" => {
                    let v = self.eval(p, env);
                    items.insert(self.text(p).to_string(), v);
                }
                "spread_element" => match p.named_child(0).map(|e| self.eval(e, env)) {
                    Some(Val::Dict {
                        items: more,
                        rest: r,
                    }) => {
                        items.extend(more);
                        rest = join_flow(&rest, &r);
                    }
                    Some(other) => rest = join_flow(&rest, &other),
                    None => {}
                },
                _ => {}
            }
        }
        Val::Dict {
            items,
            rest: Box::new(rest),
        }
    }

    /// Clé d'une propriété d'objet littéral, quand elle est connue.
    fn key_name(&mut self, k: Node<'t>, env: &mut Env) -> Option<String> {
        match k.kind() {
            "property_identifier" | "number" => Some(self.text(k).to_string()),
            "string" => Some(self.string_text(k)),
            "computed_property_name" => {
                let v = k.named_child(0).map(|e| self.eval(e, env))?;
                v.str_const().map(str::to_string)
            }
            _ => None,
        }
    }

    fn eval_member(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let full = self.text(n);
        if let Some(v) = env.get(full) {
            return v.clone();
        }
        if !self.weak && BROWSER_SOURCES.contains(&full) {
            return Val::source();
        }
        let prop = n
            .child_by_field_name("property")
            .map_or("", |p| self.text(p));
        let Some(obj) = n.child_by_field_name("object") else {
            return CLEAN;
        };
        if obj.kind() == "identifier"
            && self.is_request_name(self.text(obj))
            && !env.contains_key(self.text(obj))
        {
            return super::sources::request_member(prop);
        }
        let base = self.eval(obj, env);
        member_of(&base, prop)
    }

    fn eval_subscript(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let base = n
            .child_by_field_name("object")
            .map_or(CLEAN, |b| self.eval(b, env));
        let key = n
            .child_by_field_name("index")
            .map_or(CLEAN, |i| self.eval(i, env));
        match &base {
            Val::Dict { items, rest } => key
                .str_const()
                .and_then(|k| items.get(k).cloned())
                .unwrap_or_else(|| join_flow(rest, &base.flat())),
            Val::List { items, rest, .. } => key
                .int_const()
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| items.get(i).cloned())
                .unwrap_or_else(|| join_flow(rest, &base.flat())),
            other => other.flat(),
        }
    }

    /// Fonction anonyme rencontrée dans une expression (rappel, gestionnaire) :
    /// analysée sur place avec les variables capturées.
    pub(super) fn run_closure(
        &mut self,
        f: Node<'t>,
        env: &Env,
    ) -> Option<crate::builtins::security::flow::value::Val> {
        let mut scope = env.clone();
        for p in self.params(f) {
            scope.remove(&p);
        }
        self.run_function(f, scope)
    }

    /// JSX : `dangerouslySetInnerHTML={{ __html: x }}`.
    fn eval_jsx(&mut self, n: Node<'t>, env: &mut Env) {
        let mut stack = vec![n];
        while let Some(node) = stack.pop() {
            if node.kind() == "jsx_attribute"
                && node
                    .named_child(0)
                    .is_some_and(|a| self.text(a) == "dangerouslySetInnerHTML")
            {
                let v = node
                    .named_child(1)
                    .and_then(|e| e.named_child(0))
                    .map_or(CLEAN, |e| self.eval(e, env));
                self.sink(XSS, &member_of(&v, "__html"), node);
            }
            let mut c = node.walk();
            stack.extend(node.named_children(&mut c));
        }
    }
}
