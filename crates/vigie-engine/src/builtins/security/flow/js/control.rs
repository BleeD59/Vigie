//! Flot de contrôle : `if` (conditions constantes, gardes), `switch`,
//! boucles, `try`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::merge;
use crate::builtins::security::flow::value::CLEAN;

impl<'t> Interp<'t> {
    /// Remplace l'environnement par la fusion des branches vivantes.
    fn settle(&mut self, outs: Vec<Env>, env: &mut Env) -> bool {
        match merge(outs) {
            Some(m) => {
                *env = m;
                true
            }
            None => false,
        }
    }

    /// Exécute une instruction (bloc ou instruction seule) sur une copie.
    fn branch(&mut self, body: Node<'t>, mut env: Env, outs: &mut Vec<Env>) {
        if self.exec(body, &mut env) {
            outs.push(env);
        }
    }

    pub(super) fn exec_if(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let cond = s.child_by_field_name("condition");
        let decided = cond.and_then(|c| self.cond(c, env));
        let mut outs = Vec::new();
        if decided != Some(false)
            && let Some(body) = s.child_by_field_name("consequence")
        {
            let mut then = env.clone();
            if let (None, Some(c)) = (decided, cond) {
                self.refine(c, true, &mut then);
            }
            self.branch(body, then, &mut outs);
        }
        if decided != Some(true) {
            let mut other = env.clone();
            if let (None, Some(c)) = (decided, cond) {
                self.refine(c, false, &mut other);
            }
            let alt = s
                .child_by_field_name("alternative")
                .and_then(|a| a.named_child(0));
            match alt {
                Some(body) => self.branch(body, other, &mut outs),
                None => outs.push(other),
            }
        }
        self.settle(outs, env)
    }

    /// `switch` : sur une valeur constante, seul le `case` égal (et la suite
    /// jusqu'au `break`) s'exécute ; sinon tous les cas sont possibles.
    pub(super) fn exec_switch(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let subject = s
            .child_by_field_name("value")
            .map_or(CLEAN, |v| self.eval(v, env));
        let Some(body) = s.child_by_field_name("body") else {
            return true;
        };
        let mut c = body.walk();
        let cases: Vec<Node> = body.named_children(&mut c).collect();
        let known = subject.str_const().map(str::to_string);
        let mut outs = Vec::new();
        let mut fallthrough = true;
        for case in cases {
            let decided = match (case.kind(), &known) {
                ("switch_default", _) => None,
                (_, Some(k)) => case
                    .child_by_field_name("value")
                    .map(|v| self.eval(v, env))
                    .and_then(|v| v.str_const().map(|s| s == k)),
                _ => None,
            };
            if decided == Some(false) {
                continue;
            }
            let mut branch = env.clone();
            let mut c2 = case.walk();
            let stmts: Vec<Node> = case.children_by_field_name("body", &mut c2).collect();
            if stmts.into_iter().all(|st| self.exec(st, &mut branch)) {
                outs.push(branch);
            }
            if decided == Some(true) {
                fallthrough = false;
                break;
            }
        }
        if fallthrough {
            outs.push(env.clone());
        }
        self.settle(outs, env)
    }

    /// Boucles : le corps peut s'exécuter zéro, une ou plusieurs fois.
    pub(super) fn exec_loop(&mut self, s: Node<'t>, env: &mut Env) {
        if let Some(init) = s.child_by_field_name("initializer") {
            self.exec(init, env);
        }
        if s.kind() == "for_in_statement" {
            let iter = s
                .child_by_field_name("right")
                .map_or(CLEAN, |r| self.eval(r, env));
            if let Some(left) = s.child_by_field_name("left") {
                self.assign(left, iter.flat(), env);
            }
        } else if let Some(c) = s.child_by_field_name("condition")
            && s.kind() == "while_statement"
            && self.cond(c, env) == Some(false)
        {
            return;
        }
        let Some(body) = s.child_by_field_name("body") else {
            return;
        };
        let mut cur = env.clone();
        let mut outs = vec![env.clone()];
        for _ in 0..2 {
            let mut branch = cur.clone();
            self.exec(body, &mut branch);
            outs.push(branch.clone());
            cur = branch;
        }
        if let Some(m) = merge(outs) {
            *env = m;
        }
    }

    pub(super) fn exec_try(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        let entry = env.clone();
        let mut body_env = env.clone();
        let body_alive = s
            .child_by_field_name("body")
            .is_none_or(|b| self.exec(b, &mut body_env));
        let mut outs = Vec::new();
        if body_alive {
            outs.push(body_env.clone());
        }
        if let Some(handler) = s.child_by_field_name("handler") {
            // Le `catch` peut partir de n'importe quel point du corps.
            let mut h = merge(vec![entry, body_env]).unwrap_or_default();
            if let Some(p) = handler.child_by_field_name("parameter") {
                self.assign(p, CLEAN, &mut h);
            }
            if handler
                .child_by_field_name("body")
                .is_none_or(|b| self.exec(b, &mut h))
            {
                outs.push(h);
            }
        }
        let alive = self.settle(outs, env);
        match s
            .child_by_field_name("finalizer")
            .and_then(|f| f.child_by_field_name("body"))
        {
            Some(b) => self.exec(b, env) && alive,
            None => alive,
        }
    }
}
