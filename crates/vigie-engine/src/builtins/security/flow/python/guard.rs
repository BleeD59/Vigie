//! Gardes : une condition qui rejette les valeurs dangereuses assainit la
//! variable testée dans la branche où elle est passée.
//!
//! `if "'" in v: return` → après le `if`, `v` ne contient pas de quote
//! (XPath, SQL) ; `if not str(p).startswith(base): return` → `p` reste sous le
//! dossier de base ; `if u.netloc not in ALLOWED: return` (avec
//! `u = urlparse(x)`) → `x` vise un domaine autorisé.

use tree_sitter::Node;

use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Const, Kinds, LDAP, PATH, REDIRECT, SQL, Val, XPATH, XSS,
};

/// Variable porteuse de l'origine d'un résultat d'urlparse : `@origin:u` → `x`.
pub(super) fn origin_key(var: &str) -> String {
    format!("@origin:{var}")
}

/// Flux neutralisés quand la valeur ne contient pas `needle`.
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

/// Tout assainir (validation stricte : chiffres seuls, motif).
const ALL: Kinds = Kinds::MAX;

/// Ce qu'une garde établit sur une variable.
#[derive(Clone, Copy, PartialEq)]
enum Fact {
    Safe(Kinds),
    /// Commence / finit par une quote, sans quote au milieu : un littéral
    /// de chaîne, sans danger pour eval.
    StartsQuote,
    EndsQuote,
    NoInnerQuote,
}

impl<'t> Interp<'t> {
    /// Variable testée : `v`, `str(v)`, `v.lower()`…
    fn guarded_var(&self, n: Node<'t>) -> Option<String> {
        match n.kind() {
            "identifier" => Some(self.text(n).to_string()),
            "parenthesized_expression" => self.guarded_var(n.named_child(0)?),
            "call" => {
                let f = n.child_by_field_name("function")?;
                if f.kind() == "attribute" {
                    return self.guarded_var(f.child_by_field_name("object")?);
                }
                let args = n.child_by_field_name("arguments")?;
                self.guarded_var(args.named_child(0)?)
            }
            _ => None,
        }
    }

    fn refine_var(env: &mut Env, var: &str, kinds: Kinds) {
        if kinds == 0 {
            return;
        }
        if let Some(v) = env.get(var).cloned() {
            let new = if kinds == ALL {
                CLEAN
            } else {
                v.sanitize(kinds)
            };
            if v.is_tainted() {
                env.insert(var.to_string(), new);
            }
        }
    }

    /// Applique à `env` ce que l'on sait quand `cond` vaut `truth`.
    pub fn refine(&self, cond: Node<'t>, truth: bool, env: &mut Env) {
        let mut facts = Vec::new();
        self.facts(cond, truth, env, &mut facts);
        let mut vars: Vec<String> = facts.iter().map(|(v, _)| v.clone()).collect();
        vars.sort();
        vars.dedup();
        for var in vars {
            let mine: Vec<Fact> = facts
                .iter()
                .filter(|(v, _)| *v == var)
                .map(|(_, f)| *f)
                .collect();
            Self::refine_var(env, &var, combined(&mine));
        }
    }

    fn facts(&self, cond: Node<'t>, truth: bool, env: &Env, out: &mut Vec<(String, Fact)>) {
        match cond.kind() {
            "parenthesized_expression" => {
                if let Some(c) = cond.named_child(0) {
                    self.facts(c, truth, env, out);
                }
            }
            "not_operator" => {
                if let Some(a) = cond.child_by_field_name("argument") {
                    self.facts(a, !truth, env, out);
                }
            }
            "boolean_operator" => self.boolean_facts(cond, truth, env, out),
            "comparison_operator" => self.comparison_facts(cond, truth, env, out),
            "call" => self.call_facts(cond, truth, out),
            // `if not v:` faux… : une valeur vide ou None est sans danger.
            "identifier" if !truth => out.push((self.text(cond).to_string(), Fact::Safe(ALL))),
            _ => {}
        }
    }

    /// `a and b` vrai : a et b vrais ; `a or b` faux : a et b faux.
    fn boolean_facts(&self, cond: Node<'t>, truth: bool, env: &Env, out: &mut Vec<(String, Fact)>) {
        let op = cond
            .child_by_field_name("operator")
            .map_or("", |o| self.text(o));
        let (Some(l), Some(r)) = (
            cond.child_by_field_name("left"),
            cond.child_by_field_name("right"),
        ) else {
            return;
        };
        if (op == "and" && truth) || (op == "or" && !truth) {
            self.facts(l, truth, env, out);
            self.facts(r, truth, env, out);
            return;
        }
        // `a and b` faux (ou `a or b` vrai) : l'un des deux ; seul ce qui vaut
        // dans les deux cas est acquis.
        let (mut left, mut right) = (Vec::new(), Vec::new());
        self.facts(l, truth, env, &mut left);
        self.facts(r, truth, env, &mut right);
        let facts_of = |all: &[(String, Fact)], var: &str| -> Vec<Fact> {
            all.iter()
                .filter(|(v, _)| v == var)
                .map(|(_, f)| *f)
                .collect()
        };
        for (var, _) in &left {
            if out.iter().any(|(v, _)| v == var) {
                continue;
            }
            let kinds = combined(&facts_of(&left, var)) & combined(&facts_of(&right, var));
            if kinds != 0 {
                out.push((var.clone(), Fact::Safe(kinds)));
            }
        }
    }

    fn comparison_facts(
        &self,
        cond: Node<'t>,
        truth: bool,
        env: &Env,
        out: &mut Vec<(String, Fact)>,
    ) {
        let (operands, op) = self.comparison_parts(cond);
        let [left, right] = operands[..] else {
            return;
        };
        if let Some(needle) = literal(self, left) {
            // `"x" in v` faux (ou `"x" not in v` vrai) : v ne contient pas "x".
            let absent = (op == "in" && !truth) || (op == "not in" && truth);
            if absent {
                self.absence_fact(&needle, right, out);
            }
        } else {
            self.host_fact(left, &op, truth, env, out);
        }
    }

    /// `needle` absent de `target` (`v`, ou `v[1:-1]` pour une quote).
    fn absence_fact(&self, needle: &str, target: Node<'t>, out: &mut Vec<(String, Fact)>) {
        let inner = target.kind() == "subscript"
            && needle.contains('\'')
            && target
                .child_by_field_name("subscript")
                .is_some_and(|s| s.kind() == "slice");
        if inner {
            let var = target
                .child_by_field_name("value")
                .and_then(|v| self.guarded_var(v));
            if let Some(var) = var {
                out.push((var, Fact::NoInnerQuote));
            }
        } else if let Some(var) = self.guarded_var(target) {
            out.push((var, Fact::Safe(kinds_without(needle))));
        }
    }

    /// `u.netloc in ALLOWED` / `u.scheme == 'https'` du côté sûr.
    fn host_fact(
        &self,
        left: Node<'t>,
        op: &str,
        truth: bool,
        env: &Env,
        out: &mut Vec<(String, Fact)>,
    ) {
        if left.kind() != "attribute" {
            return;
        }
        let (Some(obj), Some(attr)) = (
            left.child_by_field_name("object"),
            left.child_by_field_name("attribute"),
        ) else {
            return;
        };
        let safe =
            (matches!(op, "in" | "==") && truth) || (matches!(op, "not in" | "!=") && !truth);
        if !safe || !matches!(self.text(attr), "netloc" | "hostname" | "scheme") {
            return;
        }
        let u = self.text(obj).to_string();
        if let Some(Val::Clean(Some(Const::Str(src)))) = env.get(&origin_key(&u)) {
            out.push((src.clone(), Fact::Safe(REDIRECT)));
        }
        out.push((u, Fact::Safe(REDIRECT)));
    }

    fn call_facts(&self, cond: Node<'t>, truth: bool, out: &mut Vec<(String, Fact)>) {
        let Some(f) = cond.child_by_field_name("function").filter(|_| truth) else {
            return;
        };
        let name = self.text(f);
        let args = cond.child_by_field_name("arguments");
        let quote_arg = args
            .and_then(|a| a.named_child(0))
            .and_then(|a| literal(self, a))
            .is_some_and(|l| l == "'" || l == "\"");
        let Some((fact, on)) = call_fact(name, quote_arg) else {
            return;
        };
        let target = match on {
            Target::Receiver => f.child_by_field_name("object"),
            Target::SecondArg => args.and_then(|a| a.named_child(1)),
            Target::UrlArg => args.and_then(|a| url_argument(self, a)),
        };
        if let Some(var) = target.and_then(|t| self.guarded_var(t)) {
            out.push((var, fact));
        }
    }
}

/// Ce que vérifie un appel dans une condition.
enum Target {
    /// `v.isdigit()` : l'objet.
    Receiver,
    /// `re.fullmatch(motif, v)` : le second argument.
    SecondArg,
    /// `validateur(url=v)` ou `validateur(v)`.
    UrlArg,
}

/// Fait établi par un appel vrai, et sur quoi il porte.
fn call_fact(name: &str, quote_arg: bool) -> Option<(Fact, Target)> {
    let method = name.rsplit('.').next().unwrap_or(name);
    Some(match method {
        "startswith" if quote_arg => (Fact::StartsQuote, Target::Receiver),
        "endswith" if quote_arg => (Fact::EndsQuote, Target::Receiver),
        "startswith" | "is_relative_to" => (Fact::Safe(PATH), Target::Receiver),
        "isdigit" | "isnumeric" | "isdecimal" | "isalnum" | "isalpha" => {
            (Fact::Safe(ALL), Target::Receiver)
        }
        "fullmatch" | "match" if name.starts_with("re.") => (Fact::Safe(ALL), Target::SecondArg),
        "url_has_allowed_host_and_scheme" | "is_safe_url" => (Fact::Safe(REDIRECT), Target::UrlArg),
        // Validateurs explicites (`is_valid_email(x)`, `check_for_language(x)`).
        m if m.starts_with("is_valid") || m == "check_for_language" => {
            (Fact::Safe(ALL), Target::UrlArg)
        }
        _ => return None,
    })
}

/// Flux neutralisés par l'ensemble des faits établis sur une variable.
fn combined(facts: &[Fact]) -> Kinds {
    let mut kinds = facts.iter().fold(0, |k, f| match f {
        Fact::Safe(x) => k | x,
        _ => k,
    });
    let literal = [Fact::StartsQuote, Fact::EndsQuote, Fact::NoInnerQuote]
        .iter()
        .all(|f| facts.contains(f));
    if literal {
        kinds |= crate::builtins::security::flow::value::CODE | XPATH | SQL;
    }
    kinds
}

/// Argument `url=` (ou le premier) d'un validateur d'adresse.
fn url_argument<'t>(it: &Interp<'t>, args: Node<'t>) -> Option<Node<'t>> {
    let mut c = args.walk();
    let parts: Vec<Node> = args.named_children(&mut c).collect();
    parts
        .iter()
        .find(|p| {
            p.kind() == "keyword_argument"
                && p.child_by_field_name("name")
                    .is_some_and(|k| it.text(k) == "url")
        })
        .and_then(|p| p.child_by_field_name("value"))
        .or_else(|| {
            parts
                .first()
                .copied()
                .filter(|p| p.kind() != "keyword_argument")
        })
}

/// Chaîne littérale sans interpolation.
fn literal(it: &Interp, n: Node) -> Option<String> {
    if n.kind() != "string" {
        return None;
    }
    let mut c = n.walk();
    let mut out = String::new();
    for p in n.named_children(&mut c) {
        match p.kind() {
            "string_content" => out.push_str(&super::expr::content_text(it, p)),
            "escape_sequence" => out.push_str(&super::expr::unescape(it.text(p))),
            "interpolation" => return None,
            _ => {}
        }
    }
    Some(out)
}
