//! Méthodes .NET connues : encodeurs, conversions, `string.Format`,
//! fonctions au résultat propre.

use std::collections::BTreeMap;

use super::call::Call;
use super::expr::concat;
use super::interp::{Env, Interp};
use crate::builtins::security::flow::value::{
    CLEAN, Const, Kinds, LDAP, PATH, REDIRECT, SSRF, Val, XPATH, XSS,
};

const URL_ENCODED: Kinds = Kinds::MAX & !(REDIRECT | SSRF);

/// Préfixe des expressions régulières construites (valeur constante).
pub(super) const REGEX_PREFIX: &str = "\u{1}re:";

/// Types dont `Parse`/`TryParse` donne une valeur sans texte libre.
const PARSED_TYPES: &[&str] = &[
    "int",
    "long",
    "short",
    "byte",
    "uint",
    "ulong",
    "decimal",
    "double",
    "float",
    "bool",
    "Int32",
    "Int64",
    "Int16",
    "Decimal",
    "Double",
    "Boolean",
    "Guid",
    "DateTime",
    "DateTimeOffset",
    "DateOnly",
    "TimeSpan",
    "Enum",
    "IPAddress",
];

/// (type, méthode) → flux neutralisés.
fn sanitizer(owner: &str, m: &str) -> Option<Kinds> {
    Some(match m {
        "HtmlEncode" | "HtmlAttributeEncode" | "JavaScriptStringEncode" => XSS,
        "Encode" if owner.contains("htmlencoder") || owner.contains("javascriptencoder") => XSS,
        "Encode" if owner.contains("urlencoder") => URL_ENCODED,
        "UrlEncode" | "EscapeDataString" | "UrlPathEncode" => URL_ENCODED,
        "GetFileName" | "GetFileNameWithoutExtension" | "GetExtension"
            if owner.ends_with("path") =>
        {
            PATH
        }
        "Escape" if owner.ends_with("securityelement") => XSS | XPATH,
        "LdapFilterEncode" | "LdapDistinguishedNameEncode" => LDAP,
        "Sanitize" if owner.contains("sanitizer") => XSS,
        _ => return None,
    })
}

/// Résultat propre : nombres, booléens, empreintes, comparaisons.
fn cleaner(class: &str, m: &str) -> bool {
    (PARSED_TYPES.contains(&class) && matches!(m, "Parse" | "TryParse" | "ParseExact"))
        || (class == "Convert" && m.starts_with("To") && m != "ToString")
        || matches!(
            m,
            "Contains"
                | "StartsWith"
                | "EndsWith"
                | "Equals"
                | "IndexOf"
                | "IsMatch"
                | "IsNullOrEmpty"
                | "IsNullOrWhiteSpace"
                | "GetHashCode"
                | "CompareTo"
                | "Exists"
                | "ContainsKey"
                | "IsLocalUrl"
                | "NewGuid"
                | "ToBase64String"
                | "ComputeHash"
                | "HashData"
                | "GetLength"
        )
}

/// `string.Format("… {0} …", a)` vu comme une concaténation.
fn formatted(format: &str, args: &[Val]) -> Val {
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut rest = format;
    while let Some(open) = rest.find('{') {
        text.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        let Some(close) = after.find('}') else {
            break;
        };
        let index = after[..close]
            .split([',', ':'])
            .next()
            .and_then(|i| i.trim().parse::<usize>().ok());
        parts.push(Val::konst(Const::Str(std::mem::take(&mut text))));
        parts.push(index.and_then(|i| args.get(i)).cloned().unwrap_or(CLEAN));
        rest = &after[close + 1..];
    }
    text.push_str(rest);
    parts.push(Val::konst(Const::Str(text)));
    concat(&parts)
}

impl<'t> Interp<'t> {
    pub(super) fn builtin_result(&mut self, c: &Call<'_, 't>, _env: &mut Env) -> Option<Val> {
        if !self.weak {
            if let Some(k) = sanitizer(&c.recv_text, c.method) {
                return Some(c.args.arg(0).sanitize(k));
            }
            if cleaner(c.class, c.method) {
                return Some(CLEAN);
            }
        }
        match (c.class, c.method) {
            ("string" | "String", "Format") => {
                let (fmt, rest) = if c.args.arg(0).str_const().is_some() {
                    (0, 1)
                } else {
                    (1, 2)
                };
                c.args
                    .arg(fmt)
                    .str_const()
                    .map(|f| formatted(f, c.args.pos.get(rest..).unwrap_or(&[])))
            }
            ("string" | "String", "Concat") => Some(concat(&c.args.pos)),
            ("Regex", _) if c.ctor => Some(c.args.arg(0).str_const().map_or(CLEAN, |p| {
                Val::konst(Const::Str(format!("{REGEX_PREFIX}{p}")))
            })),
            ("Path", "Combine" | "Join") => Some(c.args.all()),
            (_, "Split") if c.recv.is_some() => Some(Val::Dict {
                items: BTreeMap::new(),
                rest: Box::new(c.recv.map_or(CLEAN, Val::flat)),
            }),
            _ => None,
        }
    }
}
