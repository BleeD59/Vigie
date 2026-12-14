//! Expressions Java : littéraux, opérateurs, tableaux, accès, création
//! d'objets, lambdas (analysées sur place).

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{CLEAN, Const, Val, join, join_flow};

/// Interpréteurs reconnus dans un tableau de commande.
pub(super) const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "/bin/sh",
    "/bin/bash",
    "cmd",
    "cmd.exe",
    "powershell",
];

/// Valeur d'une séquence d'échappement courante.
fn unescape(s: &str) -> String {
    match s {
        "\\'" => "'".into(),
        "\\\"" => "\"".into(),
        "\\\\" => "\\".into(),
        "\\n" => "\n".into(),
        "\\t" => "\t".into(),
        other => other.into(),
    }
}

impl<'t> Interp<'t> {
    pub fn eval(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        if let Some(v) = self.eval_atom(n, env) {
            return v;
        }
        match n.kind() {
            "binary_expression" => self.eval_binary(n, env),
            "unary_expression" => self.eval_unary(n, env),
            "ternary_expression" => self.eval_ternary(n, env),
            "array_initializer" => self.eval_array(n, env),
            "array_creation_expression" => n
                .child_by_field_name("value")
                .map_or_else(Val::empty_list, |v| self.eval(v, env)),
            "array_access" => self.eval_access(n, env),
            "field_access" => self.eval_field(n, env),
            "method_invocation" | "object_creation_expression" => self.eval_call(n, env),
            "assignment_expression" => self.eval_assignment(n, env),
            "lambda_expression" => {
                let mut scope = env.clone();
                for (p, _) in self.params(n) {
                    scope.remove(&p);
                }
                self.run_function(n, scope);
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

    /// Noms et littéraux.
    fn eval_atom(&mut self, n: Node<'t>, env: &mut Env) -> Option<Val> {
        Some(match n.kind() {
            "identifier" => {
                let name = self.text(n);
                match env.get(name) {
                    Some(v) => v.clone(),
                    None if self.is_request_name(name) => Val::source(),
                    None => CLEAN,
                }
            }
            "this" => CLEAN,
            "string_literal" | "text_block" => Val::konst(Const::Str(self.string_text(n))),
            "character_literal" => {
                let t = self.text(n);
                let inner = t.get(1..t.len().saturating_sub(1)).unwrap_or("");
                Val::konst(Const::Str(unescape(inner)))
            }
            "decimal_integer_literal" => self
                .text(n)
                .trim_end_matches(['L', 'l'])
                .replace('_', "")
                .parse::<i64>()
                .map_or(CLEAN, |i| Val::konst(Const::Int(i))),
            "true" => Val::konst(Const::Bool(true)),
            "false" => Val::konst(Const::Bool(false)),
            "null_literal"
            | "class_literal"
            | "method_reference"
            | "hex_integer_literal"
            | "decimal_floating_point_literal"
            | "update_expression"
            | "instanceof_expression" => CLEAN,
            "parenthesized_expression" => n.named_child(0).map_or(CLEAN, |e| self.eval(e, env)),
            "cast_expression" => n
                .child_by_field_name("value")
                .map_or(CLEAN, |e| self.eval(e, env)),
            _ => return None,
        })
    }

    /// L'objet requête de servlet (`request`, `req`) non lié dans la portée.
    pub(super) fn is_request_name(&self, name: &str) -> bool {
        !self.weak && matches!(name, "request" | "req" | "httpRequest" | "servletRequest")
    }

    pub(super) fn string_text(&self, n: Node) -> String {
        let mut c = n.walk();
        let mut out = String::new();
        for p in n.named_children(&mut c) {
            match p.kind() {
                "string_fragment" | "multiline_string_fragment" => out.push_str(self.text(p)),
                "escape_sequence" => out.push_str(&unescape(self.text(p))),
                _ => {}
            }
        }
        out
    }

    fn op(&self, n: Node) -> &'t str {
        n.child_by_field_name("operator")
            .map_or("", |o| self.text(o))
    }

    fn eval_binary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let op = self.op(n);
        if matches!(op, "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||") {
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
        if let (Some(x), Some(y)) = (a.int_const(), b.int_const())
            && a.str_const().is_none()
            && b.str_const().is_none()
        {
            let v = match op {
                "+" => x.checked_add(y),
                "-" => x.checked_sub(y),
                "*" => x.checked_mul(y),
                "/" if y != 0 => Some(x / y),
                "%" if y != 0 => Some(x % y),
                _ => None,
            };
            return v.map_or(CLEAN, |i| Val::konst(Const::Int(i)));
        }
        let shown = |v: &Val| {
            v.str_const()
                .map(str::to_string)
                .or(v.int_const().map(|i| i.to_string()))
        };
        if op == "+"
            && (a.str_const().is_some() || b.str_const().is_some())
            && let (Some(x), Some(y)) = (shown(&a), shown(&b))
        {
            return Val::konst(Const::Str(format!("{x}{y}")));
        }
        join_flow(&a, &b)
    }

    fn eval_unary(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let arg = n.child_by_field_name("operand");
        match self.op(n) {
            "!" => self
                .cond(n, env)
                .map_or(CLEAN, |b| Val::konst(Const::Bool(b))),
            "-" => {
                let v = arg.map_or(CLEAN, |a| self.eval(a, env));
                v.int_const().map_or(CLEAN, |i| Val::konst(Const::Int(-i)))
            }
            _ => arg.map_or(CLEAN, |a| self.eval(a, env).flat()),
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

    fn eval_array(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let mut c = n.walk();
        let parts: Vec<Node> = n.named_children(&mut c).collect();
        let items: Vec<Val> = parts.into_iter().map(|p| self.eval(p, env)).collect();
        let shell = items
            .iter()
            .any(|v| v.str_const().is_some_and(|s| SHELLS.contains(&s)));
        Val::List {
            items,
            rest: Box::new(CLEAN),
            shell,
        }
    }

    fn eval_access(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let base = n
            .child_by_field_name("array")
            .map_or(CLEAN, |b| self.eval(b, env));
        let key = n
            .child_by_field_name("index")
            .map_or(CLEAN, |i| self.eval(i, env));
        match &base {
            Val::List { items, rest, .. } => key
                .int_const()
                .and_then(|i| usize::try_from(i).ok())
                .and_then(|i| items.get(i).cloned())
                .unwrap_or_else(|| join_flow(rest, &base.flat())),
            other => other.flat(),
        }
    }

    fn eval_field(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        if let Some(v) = env.get(self.text(n)) {
            return v.clone();
        }
        n.child_by_field_name("object")
            .map_or(CLEAN, |o| self.eval(o, env).flat())
    }

    /// `x = v`, `x += v`.
    fn eval_assignment(&mut self, n: Node<'t>, env: &mut Env) -> Val {
        let (Some(l), Some(r)) = (
            n.child_by_field_name("left"),
            n.child_by_field_name("right"),
        ) else {
            return CLEAN;
        };
        let rhs = self.eval(r, env);
        let v = if self.op(n) == "=" {
            self.tag_object(l, r, env);
            rhs
        } else {
            let old = self.eval(l, env);
            self.compound(&old, &rhs)
        };
        self.assign(l, v.clone(), env);
        v
    }
}
