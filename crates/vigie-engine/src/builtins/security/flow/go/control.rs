//! Flot de contrôle Go : `if` avec initialisation (conditions constantes,
//! gardes), `switch` (sans chute sauf `fallthrough`), `for`/`range`.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use super::stmt::{children, element, key_of, merge};
use crate::builtins::security::flow::value::{CLEAN, Val};

/// Un `case` (ou `default`) et ses instructions.
struct Case<'t> {
    /// `None` : `default` ; sinon les valeurs (`None` : non constante).
    labels: Option<Vec<Option<String>>>,
    stmts: Vec<Node<'t>>,
}

impl<'t> Interp<'t> {
    fn settle(&mut self, outs: Vec<Env>, env: &mut Env) -> bool {
        match merge(outs) {
            Some(m) => {
                *env = m;
                true
            }
            None => false,
        }
    }

    fn branch(&mut self, body: Node<'t>, mut env: Env, outs: &mut Vec<Env>) {
        self.steps += env.len();
        if self.exec(body, &mut env) {
            outs.push(env);
        }
    }

    /// `if init; cond { … } else if … else { … }`.
    pub(super) fn exec_if(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        if let Some(init) = s.child_by_field_name("initializer") {
            self.exec(init, env);
        }
        let Some(cond) = s.child_by_field_name("condition") else {
            return true;
        };
        let decided = self.cond(cond, env);
        let mut outs = Vec::new();
        if decided != Some(false)
            && let Some(body) = s.child_by_field_name("consequence")
        {
            let mut then = env.clone();
            if decided.is_none() {
                self.refine(cond, true, &mut then);
            }
            self.branch(body, then, &mut outs);
        }
        if decided != Some(true) {
            let mut other = env.clone();
            if decided.is_none() {
                self.refine(cond, false, &mut other);
            }
            match s.child_by_field_name("alternative") {
                Some(alt) => self.branch(alt, other, &mut outs),
                None => outs.push(other),
            }
        }
        self.settle(outs, env)
    }

    fn cases(&mut self, s: Node<'t>, env: &mut Env) -> Vec<Case<'t>> {
        let mut out = Vec::new();
        for p in children(s) {
            let labels = match p.kind() {
                "expression_case" | "type_case" | "communication_case" => {
                    let values = p
                        .child_by_field_name("value")
                        .map(children)
                        .unwrap_or_default();
                    Some(
                        values
                            .into_iter()
                            .map(|v| key_of(&self.eval(v, env)))
                            .collect(),
                    )
                }
                "default_case" => None,
                _ => continue,
            };
            let value = p
                .child_by_field_name("value")
                .or(p.child_by_field_name("type"));
            let stmts = children(p)
                .into_iter()
                .filter(|n| Some(*n) != value)
                .collect();
            out.push(Case { labels, stmts });
        }
        out
    }

    /// Exécute le cas `start`, puis les suivants tant qu'il se termine par
    /// `fallthrough` ; `None` si l'exécution s'arrête.
    fn run_from(&mut self, cases: &[Case<'t>], start: usize, mut env: Env) -> Option<Env> {
        self.steps += env.len();
        for case in &cases[start..] {
            let mut falls = false;
            for st in &case.stmts {
                falls = matches!(st.kind(), "fallthrough_statement")
                    || (st.kind() == "statement_list"
                        && children(*st)
                            .last()
                            .is_some_and(|l| l.kind() == "fallthrough_statement"));
                if !self.exec(*st, &mut env) {
                    return None;
                }
            }
            if !falls {
                break;
            }
        }
        Some(env)
    }

    /// `switch` : sur une valeur constante, seul le cas égal (ou `default`) ;
    /// sinon tous les cas sont possibles.
    pub(super) fn exec_switch(&mut self, s: Node<'t>, env: &mut Env) -> bool {
        if let Some(init) = s.child_by_field_name("initializer") {
            self.exec(init, env);
        }
        let subject = s.child_by_field_name("value").map(|v| self.eval(v, env));
        if s.kind() == "type_switch_statement"
            && let Some(alias) = s.child_by_field_name("alias")
            && let Some(name) = alias.named_child(0)
        {
            let v = subject.clone().unwrap_or(CLEAN);
            self.assign(name, v, env);
        }
        let known = subject
            .as_ref()
            .and_then(key_of)
            .filter(|_| s.kind() == "expression_switch_statement");
        let cases = self.cases(s, env);
        let unknown = cases.iter().any(|c| {
            c.labels
                .as_ref()
                .is_some_and(|l| l.iter().any(Option::is_none))
        });
        let default = cases.iter().position(|c| c.labels.is_none());
        let starts: Vec<usize> = match &known {
            Some(k) if !unknown => cases
                .iter()
                .position(|c| {
                    c.labels
                        .as_ref()
                        .is_some_and(|l| l.iter().any(|x| x.as_deref() == Some(k)))
                })
                .or(default)
                .into_iter()
                .collect(),
            _ => (0..cases.len()).collect(),
        };
        let mut outs: Vec<Env> = starts
            .iter()
            .filter_map(|i| self.run_from(&cases, *i, env.clone()))
            .collect();
        let exhaustive = (known.is_some() && !unknown && !starts.is_empty()) || default.is_some();
        if !exhaustive {
            outs.push(env.clone());
        }
        self.settle(outs, env)
    }

    /// `for init; cond; post {}`, `for k, v := range x {}`, `for cond {}` :
    /// le corps s'exécute zéro, une ou plusieurs fois.
    pub(super) fn exec_for(&mut self, s: Node<'t>, env: &mut Env) {
        let header = children(s)
            .into_iter()
            .find(|c| Some(*c) != s.child_by_field_name("body"));
        let mut update = None;
        if let Some(h) = header {
            match h.kind() {
                "for_clause" => {
                    if let Some(init) = h.child_by_field_name("initializer") {
                        self.exec(init, env);
                    }
                    update = h.child_by_field_name("update");
                }
                "range_clause" => self.bind_range(h, env),
                _ => {
                    if self.cond(h, env) == Some(false) {
                        return;
                    }
                }
            }
        }
        let Some(body) = s.child_by_field_name("body") else {
            return;
        };
        let mut cur = env.clone();
        let mut outs = vec![env.clone()];
        for _ in 0..2 {
            let mut branch = cur.clone();
            self.steps += branch.len();
            self.exec(body, &mut branch);
            if let Some(u) = update {
                self.exec(u, &mut branch);
            }
            outs.push(branch.clone());
            cur = branch;
        }
        if let Some(m) = merge(outs) {
            *env = m;
        }
    }

    /// `for k, v := range x` : `v` reçoit un élément, `k` une clé (souillée
    /// pour une map venue du client).
    fn bind_range(&mut self, h: Node<'t>, env: &mut Env) {
        let source = h
            .child_by_field_name("right")
            .map_or(CLEAN, |r| self.eval(r, env));
        let Some(left) = h.child_by_field_name("left") else {
            return;
        };
        let targets = children(left);
        let keys = match &source {
            Val::Taint(_) => source.clone(),
            _ => CLEAN,
        };
        if let Some(k) = targets.first() {
            self.assign(*k, keys, env);
        }
        if let Some(v) = targets.get(1) {
            self.assign(*v, element(&source, None), env);
        }
    }
}
