//! Fonctions PHP connues : assainisseurs, fonctions au résultat propre,
//! `filter_var`, `sprintf`, tableaux.

use super::call::Call;
use super::interp::Interp;
use super::stmt::element;
use crate::builtins::security::flow::value::{
    CLEAN, CMD, Kinds, LDAP, PATH, REDIRECT, SQL, SSRF, Val, XSS, join_flow,
};

/// Tous les flux sauf ceux qu'un encodage d'URL ne neutralise pas.
const URL_ENCODED: Kinds = Kinds::MAX & !(REDIRECT | SSRF);

/// Flux neutralisés par un assainisseur (fonction ou méthode).
fn sanitizer(name: &str) -> Option<Kinds> {
    Some(match name {
        "htmlspecialchars"
        | "htmlentities"
        | "strip_tags"
        | "esc_html"
        | "esc_attr"
        | "esc_textarea"
        | "e"
        | "wp_kses"
        | "wp_kses_post"
        | "wp_kses_data"
        | "sanitize_text_field"
        | "escape"
        | "escapehtml" => XSS,
        "esc_url" | "esc_url_raw" => XSS | SQL,
        "escapeshellarg" | "escapeshellcmd" => CMD,
        "mysqli_real_escape_string"
        | "mysql_real_escape_string"
        | "mysql_escape_string"
        | "real_escape_string"
        | "escape_string"
        | "addslashes"
        | "pg_escape_string"
        | "pg_escape_literal"
        | "pg_escape_identifier"
        | "sqlite_escape_string"
        | "esc_sql"
        | "quote"
        | "quoteidentifier"
        | "db2_escape_string" => SQL,
        "basename" | "sanitize_file_name" => PATH,
        "wp_validate_redirect" | "wp_sanitize_redirect" => REDIRECT | SSRF,
        "ldap_escape" => LDAP,
        "urlencode" | "rawurlencode" | "http_build_query" => URL_ENCODED,
        "sanitize_key" | "sanitize_title" | "sanitize_email" | "sanitize_user" => URL_ENCODED | XSS,
        _ => return None,
    })
}

/// Fonctions dont le résultat ne porte pas la donnée (nombre, booléen,
/// empreinte, encodage sûr).
const CLEANERS: &[&str] = &[
    "intval",
    "floatval",
    "doubleval",
    "boolval",
    "abs",
    "round",
    "floor",
    "ceil",
    "max",
    "min",
    "count",
    "sizeof",
    "strlen",
    "mb_strlen",
    "md5",
    "sha1",
    "hash",
    "hash_hmac",
    "crc32",
    "md5_file",
    "sha1_file",
    "base64_encode",
    "bin2hex",
    "password_hash",
    "password_verify",
    "is_numeric",
    "is_int",
    "is_string",
    "is_array",
    "isset",
    "empty",
    "in_array",
    "array_key_exists",
    "strpos",
    "stripos",
    "strrpos",
    "strcmp",
    "strcasecmp",
    "str_contains",
    "str_starts_with",
    "str_ends_with",
    "preg_match",
    "preg_match_all",
    "ctype_digit",
    "ctype_alnum",
    "ctype_alpha",
    "time",
    "date",
    "mktime",
    "strtotime",
    "number_format",
    "random_int",
    "random_bytes",
    "uniqid",
    "absint",
    "wp_create_nonce",
    "wp_verify_nonce",
    "check_admin_referer",
    "current_user_can",
    "is_user_logged_in",
    "count_chars",
    "ord",
    "file_exists",
    "is_file",
    "is_dir",
    "array_search",
    "json_last_error",
    "spl_object_hash",
    "uuid",
    "gettype",
    "get_class",
    "checkdate",
    "levenshtein",
    "similar_text",
];

/// Filtres de `filter_var`/`filter_input` et ce qu'ils neutralisent
/// (`None` : le résultat est propre).
fn filter_kinds(filter: &str) -> Option<Option<Kinds>> {
    Some(match filter {
        "FILTER_VALIDATE_INT"
        | "FILTER_VALIDATE_FLOAT"
        | "FILTER_VALIDATE_BOOLEAN"
        | "FILTER_VALIDATE_BOOL"
        | "FILTER_VALIDATE_IP"
        | "FILTER_VALIDATE_MAC"
        | "FILTER_SANITIZE_NUMBER_INT"
        | "FILTER_SANITIZE_NUMBER_FLOAT" => None,
        "FILTER_VALIDATE_EMAIL" | "FILTER_SANITIZE_EMAIL" => Some(PATH | CMD | XSS),
        "FILTER_SANITIZE_SPECIAL_CHARS"
        | "FILTER_SANITIZE_FULL_SPECIAL_CHARS"
        | "FILTER_SANITIZE_STRING"
        | "FILTER_SANITIZE_STRIPPED" => Some(XSS),
        "FILTER_SANITIZE_ENCODED" => Some(URL_ENCODED),
        "FILTER_SANITIZE_ADD_SLASHES" => Some(SQL),
        _ => return None,
    })
}

/// `sprintf` dont le format n'insère que des nombres (`%d`, `%05.2f`…).
pub(super) fn numeric_format(fmt: &str) -> bool {
    let mut chars = fmt.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            continue;
        }
        // Drapeaux, largeur, précision, position (`%1$s`), puis le type.
        let mut spec = None;
        for d in chars.by_ref() {
            if d.is_ascii_alphabetic() || d == '%' {
                spec = Some(d);
                break;
            }
        }
        if !matches!(
            spec,
            Some('d' | 'u' | 'f' | 'F' | 'e' | 'E' | 'g' | 'G' | 'x' | 'X' | 'o' | 'b' | '%')
        ) {
            return false;
        }
    }
    true
}

/// Fonctions WordPress qui renvoient une adresse du site : le chemin passé
/// ne change pas l'hôte.
const SITE_URLS: &[&str] = &[
    "admin_url",
    "home_url",
    "site_url",
    "network_admin_url",
    "network_home_url",
    "network_site_url",
    "self_admin_url",
    "user_admin_url",
    "get_admin_url",
    "get_home_url",
    "get_site_url",
    "content_url",
    "plugins_url",
    "includes_url",
    "rest_url",
    "get_rest_url",
    "wp_login_url",
    "wp_logout_url",
    "url",
    "route",
    "action",
    "asset",
];

impl<'t> Interp<'t> {
    /// Adresses construites : `admin_url($chemin)`, `add_query_arg(…, $url)`,
    /// `json_encode($x, JSON_HEX_TAG)`.
    fn url_builder(&self, c: &Call<'_, 't>) -> Option<Val> {
        let m = c.method.as_str();
        if SITE_URLS.contains(&m) {
            return Some(c.args.all().sanitize(REDIRECT | SSRF));
        }
        if matches!(m, "add_query_arg" | "remove_query_arg") {
            // L'hôte vient de l'adresse passée en dernier (absente : la page
            // courante) ; les paramètres ajoutés ne le changent pas.
            let url_at = match (&c.args.arg(0), m) {
                (Val::Dict { .. }, _) | (_, "remove_query_arg") => 1,
                _ => 2,
            };
            let params = (0..url_at).fold(CLEAN, |acc, i| join_flow(&acc, &c.args.arg(i)));
            return Some(join_flow(
                &params.sanitize(REDIRECT | SSRF),
                &c.args.arg(url_at),
            ));
        }
        let hex_tag = c
            .args
            .node(1)
            .is_some_and(|n| self.text(n).contains("JSON_HEX_TAG"));
        (matches!(m, "json_encode" | "wp_json_encode") && hex_tag)
            .then(|| c.args.arg(0).sanitize(XSS))
    }

    /// `filter_var($x, FILTRE)` (`filter_at` = 1) ou `filter_input(TYPE,
    /// 'nom', FILTRE)` (`filter_at` = 2).
    pub(super) fn filtered(&self, c: &Call<'_, 't>, filter_at: usize) -> Val {
        let base = if filter_at == 1 {
            c.args.arg(0)
        } else {
            Val::source()
        };
        let filter = c.args.node(filter_at).map_or("", |n| self.text(n));
        let filter = filter.rsplit('\\').next().unwrap_or(filter);
        match filter_kinds(filter) {
            Some(None) => CLEAN,
            Some(Some(k)) => base.sanitize(k),
            None => base,
        }
    }

    /// Valeur d'une fonction connue, `None` sinon.
    pub(super) fn builtin_result(&self, c: &Call<'_, 't>) -> Option<Val> {
        if let Some(v) = self.sanitized(c) {
            return Some(v);
        }
        if !c.is_function() {
            return None;
        }
        if let Some(v) = self.url_builder(c) {
            return Some(v);
        }
        data_function(c)
    }

    /// Assainisseurs, fonctions au résultat propre, `filter_var`.
    fn sanitized(&self, c: &Call<'_, 't>) -> Option<Val> {
        let m = c.method.as_str();
        if self.weak {
            return None;
        }
        if let Some(kind) = sanitizer(m).filter(|_| c.recv_node.is_none() || m != "e") {
            let at = usize::from(
                matches!(
                    m,
                    "mysqli_real_escape_string" | "pg_escape_string" | "pg_escape_literal"
                ) && c.args.pos.len() > 1,
            );
            return Some(c.args.arg(at).sanitize(kind));
        }
        if c.is_function() && CLEANERS.contains(&m) {
            return Some(CLEAN);
        }
        if c.is_function() && m == "filter_var" {
            return Some(self.filtered(c, 1));
        }
        None
    }
}

/// Fonctions de chaînes et de tableaux dont le résultat dépend d'une partie
/// des arguments.
fn data_function(c: &Call<'_, '_>) -> Option<Val> {
    let m = c.method.as_str();
    match m {
        "sprintf" | "vsprintf" | "printf"
            if c.args.arg(0).str_const().is_some_and(numeric_format) =>
        {
            Some(CLEAN)
        }
        // Élément d'un tableau : un élément quelconque.
        "current" | "reset" | "end" | "array_pop" | "array_shift" | "next" | "prev" => {
            Some(element(&c.args.arg(0), None))
        }
        "array_keys" | "array_flip" => Some(c.args.arg(0).flat()),
        // Morceaux d'une chaîne : tableau dont chaque élément porte la chaîne.
        "explode" | "str_split" | "preg_split" | "str_getcsv" => {
            let whole = c
                .args
                .arg(if m == "explode" || m == "preg_split" {
                    1
                } else {
                    0
                })
                .flat();
            Some(Val::Dict {
                items: std::collections::BTreeMap::new(),
                rest: Box::new(whole),
            })
        }
        // `str_replace($cherche, $remplace, $sujet)` : le résultat vient du
        // remplacement et du sujet.
        "str_replace" | "str_ireplace" | "preg_replace" => {
            Some(join_flow(&c.args.arg(1), &c.args.arg(2)))
        }
        "array_map" => Some(c.args.arg(1)),
        _ => None,
    }
}
