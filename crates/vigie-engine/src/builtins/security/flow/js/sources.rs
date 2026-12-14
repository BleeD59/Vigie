//! Sources (requête, navigateur) et adresses fixées par le code.

use crate::builtins::security::flow::value::{CLEAN, NOSQL, REDIRECT, SSRF, Val};

/// Données du navigateur que l'attaquant contrôle (adresse, référent…).
pub(super) const BROWSER_SOURCES: &[&str] = &[
    "location.search",
    "location.hash",
    "location.href",
    "location.pathname",
    "window.location.search",
    "window.location.hash",
    "window.location.href",
    "document.location.search",
    "document.location.hash",
    "document.location.href",
    "document.URL",
    "document.documentURI",
    "document.baseURI",
    "document.referrer",
    "window.name",
];

/// Membre de l'objet requête : seules les données envoyées par le client sont
/// souillées (corps, paramètres, en-têtes, cookies, adresse) ; les membres
/// posés par le serveur (`req.user`, `req.session`, `req.config`…) ne le sont
/// pas. Le chemin demandé reste sur le site (sans danger pour une
/// redirection) ; un paramètre de route est toujours une chaîne.
pub(super) fn request_member(member: &str) -> Val {
    match member {
        "path" | "originalUrl" | "url" | "baseUrl" => Val::source().sanitize(REDIRECT),
        "params" => Val::source().sanitize(NOSQL),
        "body" | "query" | "cookies" | "signedCookies" | "headers" | "header" | "get" | "files"
        | "file" | "hostname" | "host" | "subdomains" | "rawBody" | "fields" | "searchParams"
        | "formData" | "json" | "text" => Val::source(),
        _ => CLEAN,
    }
}

/// Une adresse dont le début est fixé par le code (`/compte/${id}`,
/// `https://api.site/x?${q}`) ne peut viser un autre site.
pub(super) fn fixed_target(prefix: Option<&str>, v: Val) -> Val {
    let fixed = prefix.is_some_and(|p| {
        (p.starts_with('/') && !p.starts_with("//") && !p.starts_with("/\\"))
            || p.split_once("://")
                .is_some_and(|(_, rest)| rest.contains('/'))
    });
    if fixed {
        v.sanitize(REDIRECT | SSRF)
    } else {
        v
    }
}

/// Valeur d'une séquence d'échappement courante.
pub(super) fn unescape(s: &str) -> String {
    match s {
        "\\'" => "'".into(),
        "\\\"" => "\"".into(),
        "\\\\" => "\\".into(),
        "\\n" => "\n".into(),
        "\\t" => "\t".into(),
        "\\`" => "`".into(),
        other => other.into(),
    }
}
