//! Conditions décidables sans exécuter le programme (constantes).

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{Const, Val};

impl<'t> Interp<'t> {
    /// Valeur d'une condition quand elle est décidable sans exécuter le
    /// programme (constantes), sinon `None`. Évalue les opérandes dans tous
    /// les cas (un appel dans une condition peut être un sink).
    pub fn cond(&mut self, n: Node<'t>, env: &mut Env) -> Option<bool> {
        match n.kind() {
            "parenthesized_expression" => self.cond(n.named_child(0)?, env),
            "not_operator" => {
                let a = n.child_by_field_name("argument")?;
                self.cond(a, env).map(|b| !b)
            }
            "boolean_operator" => {
                let l = n.child_by_field_name("left")?;
                let r = n.child_by_field_name("right")?;
                let a = self.cond(l, env);
                let b = self.cond(r, env);
                match (self.op(n), a, b) {
                    ("and", Some(false), _) | ("and", _, Some(false)) => Some(false),
                    ("and", Some(true), Some(true)) => Some(true),
                    ("or", Some(true), _) | ("or", _, Some(true)) => Some(true),
                    ("or", Some(false), Some(false)) => Some(false),
                    _ => None,
                }
            }
            "comparison_operator" => self.compare(n, env),
            _ => {
                let v = self.eval(n, env);
                match v {
                    Val::Clean(Some(Const::Bool(b))) => Some(b),
                    Val::Clean(Some(Const::Int(i))) => Some(i != 0),
                    Val::Clean(Some(Const::Str(s))) => Some(!s.is_empty()),
                    _ => None,
                }
            }
        }
    }

    /// Opérandes et opérateur d'une comparaison (`not in`, `is not` en un).
    pub(super) fn comparison_parts(&self, n: Node<'t>) -> (Vec<Node<'t>>, String) {
        let mut c = n.walk();
        let mut operands = Vec::new();
        let mut ops = Vec::new();
        for child in n.children(&mut c) {
            if child.is_named() {
                operands.push(child);
            } else {
                ops.push(self.text(child));
            }
        }
        (operands, ops.join(" "))
    }

    fn compare(&mut self, n: Node<'t>, env: &mut Env) -> Option<bool> {
        let (operands, op) = self.comparison_parts(n);
        let vals: Vec<Val> = operands.into_iter().map(|o| self.eval(o, env)).collect();
        let [a, b] = &vals[..] else {
            return None;
        };
        if let (Some(x), Some(y)) = (a.int_const(), b.int_const()) {
            return compare_ints(&op, x, y);
        }
        match (a.str_const(), b.str_const()) {
            (Some(x), Some(y)) => compare_strs(&op, x, y),
            _ => None,
        }
    }
}

fn compare_ints(op: &str, x: i64, y: i64) -> Option<bool> {
    Some(match op {
        "<" => x < y,
        ">" => x > y,
        "<=" => x <= y,
        ">=" => x >= y,
        "==" => x == y,
        "!=" => x != y,
        _ => return None,
    })
}

fn compare_strs(op: &str, x: &str, y: &str) -> Option<bool> {
    Some(match op {
        "==" => x == y,
        "!=" => x != y,
        "in" => y.contains(x),
        "not in" => !y.contains(x),
        _ => return None,
    })
}
