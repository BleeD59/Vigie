//! Gardes Go : une condition qui rejette les valeurs dangereuses assainit la
//! variable testée dans la branche où elle est passée.
//!
//! `if !re.MatchString(x) { return }` ; `if strings.Contains(p, "..") {…}` ;
//! `if _, ok := allowed[x]; !ok {…}` ; `n, err := strconv.Atoi(x); if err != nil {…}`.

use tree_sitter::Node;

use super::builtins::REGEX_PREFIX;
use super::interp::{Env, Interp, tag};
use super::stmt::children;
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Const, Kinds, LDAP, PATH, SQL, Val, XPATH, XSS,
};

const ALL: Kinds = Kinds::MAX;

/// Fonctions qui échouent (`err != nil`) sauf sur une valeur sûre.
const PARSERS: &[&str] = &[
    "strconv.Atoi",
    "strconv.ParseInt",
    "strconv.ParseUint",
    "strconv.ParseFloat",
    "strconv.ParseBool",
    "uuid.Parse",
    "netip.ParseAddr",
    "time.Parse",
    "mail.ParseAddress",
];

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

/// Motif ancré des deux côtés (`^[a-z0-9]+$`), sans joker qui accepte tout.
fn anchored(pattern: &str) -> bool {
    let p = pattern.trim_start_matches("(?i)");
    (p.starts_with('^') || p.starts_with("\\A"))
        && (p.ends_with('$') && !p.ends_with("\\$") || p.ends_with("\\z"))
        && !p.contains(".*")
        && !p.contains(".+")
}

/// Nom de fonction de validation (`IsValidName`, `isSafePath`, `validID`).
fn is_validator(f: &str) -> bool {
    let name = f.rsplit('.').next().unwrap_or(f);
    let lower = name.to_ascii_lowercase();
    [
        "isvalid",
        "valid",
        "issafe",
        "isallowed",
        "allowed",
        "issane",
    ]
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
            ("unary_expression", "!") => {
                if let Some(a) = cond.child_by_field_name("operand") {
                    self.facts(a, !truth, env, out);
                }
            }
            ("binary_expression", "&&") if truth => self.both_facts(cond, truth, env, out),
            ("binary_expression", "||") if !truth => self.both_facts(cond, truth, env, out),
            ("binary_expression", _) => self.compare_fact(cond, &op, truth, env, out),
            ("call_expression", _) => self.call_fact(cond, truth, env, out),
            // `if ok { … }` après `_, ok := allowed[x]`.
            ("identifier", _) if truth => {
                if let Some(Val::Clean(Some(Const::Str(var)))) =
                    env.get(&tag("lookup", self.text(cond)))
                {
                    out.push((var.clone(), ALL));
                }
            }
            // `if allowed[x] { … }`.
            ("index_expression", _) if truth => {
                out.extend(
                    self.var(cond.child_by_field_name("index"))
                        .map(|v| (v, ALL)),
                );
            }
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
        matches!(n.kind(), "identifier" | "selector_expression").then(|| self.text(n).to_string())
    }

    fn is_literal(n: Option<Node>) -> bool {
        n.is_some_and(|n| {
            matches!(
                n.kind(),
                "interpreted_string_literal" | "raw_string_literal" | "int_literal"
            )
        })
    }

    /// `x == "a"` ; `err != nil` après `strconv.Atoi(x)`.
    fn compare_fact(
        &self,
        cond: Node<'t>,
        op: &str,
        truth: bool,
        env: &Env,
        out: &mut Vec<(String, Kinds)>,
    ) {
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
        // `err == nil` (ou `err != nil` faux) : l'analyse a réussi.
        let nil = r.is_some_and(|r| r.kind() == "nil");
        if nil
            && equal
            && let Some(Val::Clean(Some(Const::Str(var)))) =
                l.and_then(|l| env.get(&tag("valid", self.text(l))))
        {
            out.push((var.clone(), ALL));
        }
    }

    fn args(&self, call: Node<'t>) -> Vec<Node<'t>> {
        call.child_by_field_name("arguments")
            .map(children)
            .unwrap_or_default()
    }

    /// `re.MatchString(x)`, `regexp.MatchString(motif, x)`,
    /// `strings.Contains(x, "..")` faux, `strings.HasPrefix(filepath.Clean(x), base)`,
    /// `filepath.IsLocal(x)`, `slices.Contains(liste, x)`.
    fn call_fact(&self, call: Node<'t>, truth: bool, env: &Env, out: &mut Vec<(String, Kinds)>) {
        let f = call
            .child_by_field_name("function")
            .map_or("", |f| self.text(f));
        let args = self.args(call);
        let literal = |n: Option<&Node>| {
            n.filter(|n| Self::is_literal(Some(**n)))
                .map(|n| self.text(*n).trim_matches(['"', '`']).to_string())
        };
        let fact = match (f, truth) {
            ("regexp.MatchString", true) => literal(args.first())
                .filter(|p| anchored(p))
                .and_then(|_| self.var(args.get(1).copied()))
                .map(|v| (v, ALL)),
            (_, true) if f.ends_with(".MatchString") => {
                let re = f.trim_end_matches(".MatchString");
                let pattern = env.get(re).and_then(|v| v.str_const().map(str::to_string));
                pattern
                    .and_then(|p| p.strip_prefix(REGEX_PREFIX).map(str::to_string))
                    .filter(|p| anchored(p))
                    .and_then(|_| self.var(args.first().copied()))
                    .map(|v| (v, ALL))
            }
            ("strings.Contains", false) => self
                .var(args.first().copied())
                .zip(literal(args.get(1)))
                .map(|(v, n)| (v, kinds_without(&n))),
            ("strings.HasPrefix", true) => self.path_root(args.first().copied()).map(|v| (v, PATH)),
            ("filepath.IsLocal", true) => self.path_root(args.first().copied()).map(|v| (v, PATH)),
            ("slices.Contains", true) => self.var(args.get(1).copied()).map(|v| (v, ALL)),
            // `if !IsValidHookName(name) { return }` : validateur du projet.
            (_, true) if is_validator(f) => self.var(args.last().copied()).map(|v| (v, ALL)),
            _ => None,
        };
        out.extend(fact);
    }

    /// Variable sous `filepath.Clean(…)`, `filepath.Abs(…)`.
    fn path_root(&self, n: Option<Node<'t>>) -> Option<String> {
        let n = n?;
        if n.kind() == "call_expression" {
            let f = n
                .child_by_field_name("function")
                .map_or("", |f| self.text(f));
            if matches!(
                f,
                "filepath.Clean" | "filepath.Abs" | "path.Clean" | "filepath.EvalSymlinks"
            ) {
                return self.var(self.args(n).first().copied());
            }
            return None;
        }
        self.var(Some(n))
    }

    /// Retient les validations différées : `n, err := strconv.Atoi(x)` (puis
    /// `if err != nil`), `_, ok := allowed[x]` (puis `if ok`).
    pub(super) fn note_validation(&self, targets: &[Node<'t>], values: &[Node<'t>], env: &mut Env) {
        let (Some(value), Some(last)) = (values.first(), targets.last()) else {
            return;
        };
        if values.len() != 1 || targets.len() < 2 {
            return;
        }
        let flag = self.text(*last).to_string();
        match value.kind() {
            "call_expression" => {
                let f = value
                    .child_by_field_name("function")
                    .map_or("", |f| self.text(f));
                if PARSERS.contains(&f)
                    && let Some(x) = self.var(self.args(*value).first().copied())
                {
                    env.insert(tag("valid", &flag), Val::konst(Const::Str(x)));
                }
            }
            "index_expression" => {
                if let Some(x) = self.var(value.child_by_field_name("index")) {
                    env.insert(tag("lookup", &flag), Val::konst(Const::Str(x)));
                }
            }
            _ => {}
        }
    }
}
