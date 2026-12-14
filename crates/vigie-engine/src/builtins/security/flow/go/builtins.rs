//! Fonctions Go connues : assainisseurs, conversions, fonctions au résultat
//! propre, `fmt.Sprintf`, `regexp`.

use std::collections::BTreeMap;

use super::call::Call;
use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Const, Kinds, LDAP, PATH, REDIRECT, SQL, SSRF, Val, XSS, join_flow,
};

/// Tous les flux sauf ceux qu'un encodage d'URL ne neutralise pas.
const URL_ENCODED: Kinds = Kinds::MAX & !(REDIRECT | SSRF);

/// Préfixe des expressions régulières compilées (valeur constante).
pub(super) const REGEX_PREFIX: &str = "\u{1}re:";

/// (paquet, fonction) → flux neutralisés.
fn sanitizer(pkg: &str, f: &str) -> Option<Kinds> {
    let name = pkg.rsplit('/').next().unwrap_or(pkg);
    Some(match (name, f) {
        ("html", "EscapeString")
        | ("template", "HTMLEscapeString" | "JSEscapeString" | "HTMLEscaper" | "JSEscaper") => XSS,
        ("url", "QueryEscape" | "PathEscape") => URL_ENCODED,
        ("filepath" | "path", "Base") => PATH,
        ("ldap", "EscapeFilter" | "EscapeDN") => LDAP,
        ("pq", "QuoteLiteral" | "QuoteIdentifier") | ("pgx", "Identifier") => SQL,
        ("shellescape" | "shellquote", "Quote" | "Join") => CMD,
        _ => return None,
    })
}

/// (paquet, fonction) au résultat propre : nombre, booléen, empreinte.
fn cleaner(pkg: &str, f: &str) -> bool {
    let name = pkg.rsplit('/').next().unwrap_or(pkg);
    match name {
        "strconv" => !matches!(f, "Quote" | "QuoteToASCII" | "Unquote" | "AppendQuote"),
        "strings" => matches!(
            f,
            "Contains"
                | "ContainsAny"
                | "ContainsRune"
                | "HasPrefix"
                | "HasSuffix"
                | "Index"
                | "IndexAny"
                | "IndexByte"
                | "LastIndex"
                | "Count"
                | "EqualFold"
                | "Compare"
        ),
        "uuid" => matches!(f, "Parse" | "MustParse" | "New" | "NewString" | "NewRandom"),
        "utf8" | "unicode" | "time" | "sha256" | "sha512" | "hmac" | "bcrypt" | "argon2" => true,
        "regexp" => matches!(f, "MatchString" | "Match"),
        "slices" => matches!(f, "Contains" | "Index" | "Equal"),
        _ => false,
    }
}

/// `Sprintf` dont le format n'insère que des nombres (`%d`, `%05.2f`…).
pub(super) fn numeric_format(fmt: &str) -> bool {
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        let spec = chars
            .by_ref()
            .find(|d| d.is_ascii_alphabetic() || *d == '%');
        if !matches!(
            spec,
            Some(
                'd' | 'b'
                    | 'o'
                    | 'O'
                    | 'x'
                    | 'X'
                    | 'f'
                    | 'F'
                    | 'e'
                    | 'E'
                    | 'g'
                    | 'G'
                    | 't'
                    | 'c'
                    | 'U'
                    | '%'
            )
        ) {
            return false;
        }
    }
    true
}

/// `fmt.Sprintf(format, args…)` vu comme une concaténation : les morceaux
/// fixes du format et les arguments, dans l'ordre.
fn formatted(format: &str, args: &[Val]) -> Val {
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut next = args.iter();
    let mut chars = format.chars();
    while let Some(ch) = chars.next() {
        if ch != '%' {
            text.push(ch);
            continue;
        }
        let verb = chars
            .by_ref()
            .find(|d| d.is_ascii_alphabetic() || *d == '%');
        if verb == Some('%') {
            text.push('%');
            continue;
        }
        parts.push(Val::konst(Const::Str(std::mem::take(&mut text))));
        let arg = next.next().cloned().unwrap_or(CLEAN);
        // `%d` et consorts : un nombre.
        let numeric = matches!(
            verb,
            Some('d' | 'b' | 'o' | 'x' | 'X' | 'f' | 'e' | 'g' | 't')
        );
        parts.push(if numeric { CLEAN } else { arg });
    }
    parts.push(Val::konst(Const::Str(text)));
    super::expr::concat(&parts)
}

/// Morceaux d'une chaîne : tableau dont chaque élément porte la chaîne.
fn pieces(whole: Val) -> Val {
    Val::Dict {
        items: BTreeMap::new(),
        rest: Box::new(whole.flat()),
    }
}

impl<'t> Interp<'t> {
    /// Valeur d'une fonction connue, `None` sinon.
    pub(super) fn builtin_result(&mut self, c: &Call<'_, 't>, _env: &mut Env) -> Option<Val> {
        if let Some(pkg) = c.pkg {
            return self.package_result(pkg, c);
        }
        if c.recv_node.is_none() {
            return builtin_function(c);
        }
        // bluemonday : `policy.Sanitize(x)`.
        (!self.weak && matches!(c.method, "Sanitize" | "SanitizeBytes"))
            .then(|| c.args.arg(0).sanitize(XSS))
    }

    fn package_result(&self, pkg: &str, c: &Call<'_, 't>) -> Option<Val> {
        let name = pkg.rsplit('/').next().unwrap_or(pkg);
        if !self.weak {
            if let Some(k) = sanitizer(pkg, c.method) {
                return Some(c.args.arg(0).sanitize(k));
            }
            if cleaner(pkg, c.method) {
                return Some(CLEAN);
            }
        }
        match (name, c.method) {
            ("fmt", "Sprintf" | "Errorf")
                if c.args.arg(0).str_const().is_some_and(numeric_format) =>
            {
                Some(CLEAN)
            }
            ("fmt", "Sprintf") => c
                .args
                .arg(0)
                .str_const()
                .map(|f| formatted(f, &c.args.pos[1..])),
            ("regexp", "MustCompile" | "Compile" | "MustCompilePOSIX") => {
                Some(c.args.arg(0).str_const().map_or(CLEAN, |p| {
                    Val::konst(Const::Str(format!("{REGEX_PREFIX}{p}")))
                }))
            }
            // `filepath.Clean("/" + p)` : le chemin ne remonte pas au-dessus de la racine.
            ("filepath" | "path", "Clean")
                if c.args
                    .nodes
                    .first()
                    .is_some_and(|n| self.text(*n).starts_with("\"/\"")) =>
            {
                Some(c.args.arg(0).sanitize(PATH))
            }
            ("strings", "Split" | "SplitN" | "Fields" | "SplitAfter" | "FieldsFunc") => {
                Some(pieces(c.args.arg(0)))
            }
            ("filepath" | "path", "Join") => Some(c.args.all()),
            // Du JSON commence par `{`, `[` ou `"` : servi tel quel, il n'est
            // pas reconnu comme du HTML.
            ("json", "Marshal" | "MarshalIndent") => Some(c.args.arg(0).sanitize(XSS)),
            _ => None,
        }
    }
}

/// Fonctions prédéclarées : `len`, `append`, conversions.
fn builtin_function(c: &Call<'_, '_>) -> Option<Val> {
    match c.method {
        "len" | "cap" | "int" | "int64" | "int32" | "uint" | "uint64" | "float64" | "bool"
        | "complex" | "new" | "make" => Some(CLEAN),
        "string" | "byte" | "rune" => Some(c.args.arg(0)),
        "append" => Some(join_flow(&c.args.arg(0), &c.args.from(1))),
        "min" | "max" => Some(CLEAN),
        _ => None,
    }
}
