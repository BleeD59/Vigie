//! Données du client en Go : `*http.Request`, contextes Gin, Echo et Fiber,
//! routeurs (gorilla/mux, chi).

use tree_sitter::Node;

use super::call::Call;
use super::interp::{Env, Interp, tag};
use crate::builtins::security::flow::value::{CLEAN, REDIRECT, Val};

/// Champs de `http.Request` envoyés par le client.
const REQUEST_FIELDS: &[&str] = &[
    "URL",
    "Form",
    "PostForm",
    "MultipartForm",
    "Header",
    "Body",
    "Trailer",
    "RequestURI",
    "Host",
    "Cookies",
    "GetBody",
];

/// Méthodes de `http.Request` qui renvoient une donnée du client.
const REQUEST_METHODS: &[&str] = &[
    "FormValue",
    "PostFormValue",
    "Cookie",
    "Cookies",
    "Referer",
    "UserAgent",
    "PathValue",
    "FormFile",
    "MultipartReader",
    "BasicAuth",
    "CookiesNamed",
];

/// Méthodes des contextes Gin, Echo et Fiber qui renvoient une donnée du
/// client.
const CONTEXT_METHODS: &[&str] = &[
    // Gin
    "Query",
    "DefaultQuery",
    "GetQuery",
    "QueryArray",
    "GetQueryArray",
    "QueryMap",
    "GetQueryMap",
    "Param",
    "PostForm",
    "DefaultPostForm",
    "GetPostForm",
    "PostFormArray",
    "GetPostFormArray",
    "PostFormMap",
    "GetHeader",
    "Cookie",
    "GetRawData",
    "FormFile",
    "MultipartForm",
    "FullPath",
    // Echo
    "QueryParam",
    "QueryParams",
    "QueryString",
    "FormValue",
    "FormParams",
    "ParamValues",
    // Fiber
    "Params",
    "Queries",
    "Body",
    "BodyRaw",
    "OriginalURL",
    "Hostname",
    "Path",
    "Cookies",
];

/// Méthodes des contextes qui remplissent la variable passée par adresse.
const BINDERS: &[&str] = &[
    "Bind",
    "BindJSON",
    "BindQuery",
    "BindUri",
    "BindHeader",
    "BindXML",
    "BindYAML",
    "ShouldBind",
    "ShouldBindJSON",
    "ShouldBindQuery",
    "ShouldBindUri",
    "ShouldBindHeader",
    "ShouldBindXML",
    "ShouldBindYAML",
    "ShouldBindWith",
    "ShouldBindBodyWith",
    "BodyParser",
    "QueryParser",
    "ParamsParser",
    "ReqHeaderParser",
    "BindWith",
    "MustBindWith",
];

impl<'t> Interp<'t> {
    /// L'objet requête : `r` de type `*http.Request`, ou `c.Request` d'un
    /// contexte Gin.
    pub(super) fn is_request_object(&self, n: Node, env: &Env) -> bool {
        if self.weak {
            return false;
        }
        match n.kind() {
            "identifier" => env.contains_key(&tag("req", self.text(n))),
            "selector_expression" => {
                n.child_by_field_name("field")
                    .is_some_and(|f| self.text(f) == "Request")
                    && n.child_by_field_name("operand")
                        .is_some_and(|o| self.has_tag(o, "ctx", env))
            }
            "parenthesized_expression" | "unary_expression" => n
                .child_by_field_name("operand")
                .or(n.named_child(0))
                .is_some_and(|o| self.is_request_object(o, env)),
            _ => false,
        }
    }

    /// La variable porte-t-elle un objet de ce genre ?
    pub(super) fn has_tag(&self, n: Node, kind: &str, env: &Env) -> bool {
        n.kind() == "identifier" && env.contains_key(&tag(kind, self.text(n)))
    }

    /// `w` de type `http.ResponseWriter`, ou `c.Writer` d'un contexte Gin.
    pub(super) fn is_writer(&self, n: Node, env: &Env) -> bool {
        match n.kind() {
            "identifier" => self.has_tag(n, "writer", env),
            "selector_expression" => {
                n.child_by_field_name("field")
                    .is_some_and(|f| self.text(f) == "Writer")
                    && n.child_by_field_name("operand")
                        .is_some_and(|o| self.has_tag(o, "ctx", env))
            }
            _ => false,
        }
    }

    /// `r.Champ`.
    pub(super) fn request_field(&self, field: &str) -> Val {
        if REQUEST_FIELDS.contains(&field) {
            Val::source()
        } else {
            CLEAN
        }
    }

    /// Appels qui lisent la requête : méthodes de `r` et des contextes,
    /// `mux.Vars(r)`, `chi.URLParam(r, "id")`. Remplit aussi la variable
    /// passée à `c.ShouldBindJSON(&x)`.
    pub(super) fn request_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        if self.weak {
            return None;
        }
        if let Some(r) = c.recv_node {
            if self.is_request_object(r, env) {
                return Some(match c.method {
                    m if REQUEST_METHODS.contains(&m) => Val::source(),
                    "ParseForm" | "ParseMultipartForm" | "Context" | "WithContext" | "Clone" => {
                        CLEAN
                    }
                    _ => CLEAN,
                });
            }
            if self.has_tag(r, "ctx", env) {
                return Some(self.context_call(c, env));
            }
        }
        let from_request = c
            .args
            .nodes
            .first()
            .is_some_and(|a| self.is_request_object(*a, env));
        match (c.pkg, c.method) {
            (Some(p), "Vars") if p.ends_with("gorilla/mux") && from_request => Some(Val::source()),
            (Some(p), "URLParam" | "URLParamFromCtx") if p.contains("go-chi/chi") => {
                Some(Val::source())
            }
            _ => None,
        }
    }

    /// Méthode d'un contexte Gin, Echo ou Fiber.
    fn context_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Val {
        if BINDERS.contains(&c.method) {
            self.fill_outputs(c, env, Val::source());
            return CLEAN;
        }
        match c.method {
            "Path" | "FullPath" => Val::source().sanitize(REDIRECT),
            m if CONTEXT_METHODS.contains(&m) => Val::source(),
            _ => CLEAN,
        }
    }

    /// Variables passées par adresse (`&x`) : elles reçoivent `v`.
    pub(super) fn fill_outputs(&mut self, c: &Call<'_, 't>, env: &mut Env, v: Val) {
        for a in c.args.nodes.clone() {
            if a.kind() == "unary_expression"
                && a.child_by_field_name("operator")
                    .is_some_and(|o| self.text(o) == "&")
                && let Some(target) = a.child_by_field_name("operand")
            {
                self.assign(target, v.clone(), env);
            }
        }
    }
}
