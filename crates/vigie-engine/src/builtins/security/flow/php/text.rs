//! Chaînes PHP : séquences d'échappement, concaténations et début fixe
//! d'une adresse.

use super::stmt::key_of;
use crate::builtins::security::flow::value::{CLEAN, Const, Kinds, REDIRECT, SSRF, Val, join_flow};

/// Valeur d'une séquence d'échappement courante.
pub(super) fn unescape(s: &str) -> String {
    match s {
        "\\'" => "'".into(),
        "\\\"" => "\"".into(),
        "\\\\" => "\\".into(),
        "\\$" => "$".into(),
        "\\n" => "\n".into(),
        "\\t" => "\t".into(),
        other => other.into(),
    }
}

/// Flux neutralisés par un début de chaîne fixe : une adresse dont l'hôte
/// est écrit dans le code (`https://api.site/…`) ou un chemin du site (`/…`).
pub(super) fn prefix_kinds(prefix: &str) -> Kinds {
    let p = prefix.trim_start();
    let p = p
        .get(..9)
        .filter(|h| h.eq_ignore_ascii_case("location:"))
        .map_or(p, |_| p[9..].trim_start());
    if let Some((_, rest)) = p.split_once("://") {
        return if rest.contains('/') {
            REDIRECT | SSRF
        } else {
            0
        };
    }
    if p.starts_with('/') && !p.starts_with("//") && !p.starts_with("/\\") {
        return REDIRECT;
    }
    0
}

/// Concaténation : constante si tout est connu ; sinon souillée, assainie
/// par un début fixe. Un morceau souillé placé après un `/` ou un `?` écrit
/// dans le code (`base + "/users/" + id`, `"?q=" + x`) ne choisit pas l'hôte.
pub(super) fn concat(parts: &[Val]) -> Val {
    let texts: Option<Vec<String>> = parts.iter().map(key_of).collect();
    if let Some(t) = texts {
        return Val::konst(Const::Str(t.concat()));
    }
    let mut prefix = String::new();
    let mut fixed = true;
    let mut on_site = false;
    let mut joined = CLEAN;
    for (i, p) in parts.iter().enumerate() {
        match key_of(p) {
            Some(t) => {
                if fixed {
                    prefix.push_str(&t);
                }
                let leading_slashes = i == 0 && t.starts_with("//");
                on_site |=
                    t.contains('?') || t.contains('#') || (t.contains('/') && !leading_slashes);
            }
            None => {
                let v = if on_site {
                    p.sanitize(REDIRECT | SSRF)
                } else {
                    p.clone()
                };
                fixed = false;
                joined = join_flow(&joined, &v);
            }
        }
    }
    joined.sanitize(prefix_kinds(&prefix))
}
