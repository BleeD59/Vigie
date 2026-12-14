//! Conditions décidables sans exécuter le programme (constantes).

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{Const, Val};

impl<'t> Interp<'t> {
    /// Valeur d'une condition quand elle est décidable, sinon `None`. Évalue
    /// les opérandes dans tous les cas (un appel peut être un sink).
    pub fn cond(&mut self, n: Node<'t>, env: &mut Env) -> Option<bool> {
        match n.kind() {
            "parenthesized_expression" => self.cond(n.named_child(0)?, env),
            "unary_expression" => {
                let a = n.child_by_field_name("argument")?;
                let op = n
                    .child_by_field_name("operator")
                    .map_or("", |o| self.text(o));
                if op == "!" {
                    self.cond(a, env).map(|b| !b)
                } else {
                    self.eval(a, env);
                    None
                }
            }
            "binary_expression" => self.cond_binary(n, env),
            _ => truthy(&self.eval(n, env)),
        }
    }

    fn cond_binary(&mut self, n: Node<'t>, env: &mut Env) -> Option<bool> {
        let op = n
            .child_by_field_name("operator")
            .map_or("", |o| self.text(o));
        let l = n.child_by_field_name("left")?;
        let r = n.child_by_field_name("right")?;
        if matches!(op, "&&" | "||") {
            let a = self.cond(l, env);
            let b = self.cond(r, env);
            return logical(op, a, b);
        }
        let a = self.eval(l, env);
        let b = self.eval(r, env);
        compare(op, &a, &b)
    }
}

/// `a && b`, `a || b` avec ce qui est connu de chaque côté.
fn logical(op: &str, a: Option<bool>, b: Option<bool>) -> Option<bool> {
    match (op, a, b) {
        ("&&", Some(false), _) | ("&&", _, Some(false)) => Some(false),
        ("&&", Some(true), Some(true)) => Some(true),
        ("||", Some(true), _) | ("||", _, Some(true)) => Some(true),
        ("||", Some(false), Some(false)) => Some(false),
        _ => None,
    }
}

/// Comparaison de deux constantes.
fn compare(op: &str, a: &Val, b: &Val) -> Option<bool> {
    if let (Some(x), Some(y)) = (a.int_const(), b.int_const()) {
        return Some(match op {
            "<" => x < y,
            ">" => x > y,
            "<=" => x <= y,
            ">=" => x >= y,
            "==" | "===" => x == y,
            "!=" | "!==" => x != y,
            _ => return None,
        });
    }
    match (a.str_const(), b.str_const(), op) {
        (Some(x), Some(y), "==" | "===") => Some(x == y),
        (Some(x), Some(y), "!=" | "!==") => Some(x != y),
        _ => None,
    }
}

/// Vérité JavaScript d'une constante.
fn truthy(v: &Val) -> Option<bool> {
    match v {
        Val::Clean(Some(Const::Bool(b))) => Some(*b),
        Val::Clean(Some(Const::Int(i))) => Some(*i != 0),
        Val::Clean(Some(Const::Str(s))) => Some(!s.is_empty()),
        _ => None,
    }
}
