//! Données du client en C# : `Request` (ASP.NET Core et classique),
//! `HttpContext.Request`, `RouteData`.

use tree_sitter::Node;

use super::call::Call;
use super::interp::{Env, Interp, tag};
use crate::builtins::security::flow::value::{CLEAN, REDIRECT, Val};

/// Membres de la requête envoyés par le client.
const REQUEST_MEMBERS: &[&str] = &[
    "Query",
    "QueryString",
    "Form",
    "Headers",
    "Cookies",
    "Body",
    "BodyReader",
    "RouteValues",
    "Params",
    "RawUrl",
    "Url",
    "UrlReferrer",
    "UserAgent",
    "Host",
    "Files",
    "InputStream",
    "ServerVariables",
    "Item",
];

/// Méthodes de la requête qui lisent une donnée du client.
const REQUEST_METHODS: &[&str] = &[
    "ReadFormAsync",
    "ReadFromJsonAsync",
    "GetDisplayUrl",
    "GetEncodedUrl",
    "GetTypedHeaders",
];

impl<'t> Interp<'t> {
    pub(super) fn has_tag(&self, n: Node, kind: &str, env: &Env) -> bool {
        n.kind() == "identifier" && env.contains_key(&tag(kind, self.text(n)))
    }

    /// `Request` (propriété du contrôleur), `HttpContext.Request`,
    /// `ctx.Request`, paramètre `HttpRequest`.
    pub(super) fn is_request_object(&self, n: Node, env: &Env) -> bool {
        if self.weak {
            return false;
        }
        match n.kind() {
            "identifier" => {
                let t = self.text(n);
                (t == "Request" && !env.contains_key(t)) || self.has_tag(n, "req", env)
            }
            "member_access_expression" => n
                .child_by_field_name("name")
                .is_some_and(|m| self.text(m) == "Request"),
            _ => false,
        }
    }

    /// `Response`, `HttpContext.Response`, paramètre `HttpResponse`.
    pub(super) fn is_response(&self, n: Node, env: &Env) -> bool {
        match n.kind() {
            "identifier" => {
                let t = self.text(n);
                (t == "Response" && !env.contains_key(t)) || self.has_tag(n, "resp", env)
            }
            "member_access_expression" => n
                .child_by_field_name("name")
                .is_some_and(|m| self.text(m) == "Response"),
            _ => false,
        }
    }

    /// `Request.Membre`.
    pub(super) fn request_member(&self, name: &str) -> Val {
        match name {
            "Path" | "PathBase" => Val::source().sanitize(REDIRECT),
            m if REQUEST_MEMBERS.contains(&m) => Val::source(),
            _ => CLEAN,
        }
    }

    /// Appels qui lisent la requête : `Request.ReadFormAsync()`,
    /// `Request["x"]` (classique), `RouteData.Values`.
    pub(super) fn request_call(&self, c: &Call<'_, 't>, env: &Env) -> Option<Val> {
        let r = c.recv_node?;
        if self.is_request_object(r, env) {
            return Some(if REQUEST_METHODS.contains(&c.method) {
                Val::source()
            } else {
                CLEAN
            });
        }
        None
    }
}
