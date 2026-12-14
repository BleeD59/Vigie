//! Configuration de sécurité Java : algorithmes de chiffrement et de hachage
//! faibles, cookies sans `Secure`, valeurs lues dans les `.properties`.
//!
//! Ce ne sont pas des flux de souillure : la valeur décisive est une
//! constante (nom d'algorithme, booléen) que l'interprète connaît après
//! propagation des constantes, branches mortes comprises.

use tree_sitter::Node;

use super::call::Call;
use super::interp::{Env, Interp};
use super::stmt::tag;
use crate::builtins::security::flow::value::{COOKIE, Const, Val, WEAKCIPHER, WEAKHASH};

/// Chiffrements cassés ou trop courts, quel que soit le mode.
const WEAK_CIPHERS: &[&str] = &[
    "DES",
    "DESEDE",
    "TRIPLEDES",
    "3DES",
    "RC2",
    "RC4",
    "ARCFOUR",
    "BLOWFISH",
];

/// Chiffrements par bloc dont le mode ECB (implicite sans mode) est faible.
const BLOCK_CIPHERS: &[&str] = &["AES", "AES_128", "AES_192", "AES_256"];

/// Condensats exposés aux collisions (`SHA` est l'alias JCA de SHA-1).
const WEAK_HASHES: &[&str] = &["MD2", "MD4", "MD5", "SHA", "SHA1"];

/// Transformation JCA faible (`DES/CBC/…`, `AES/ECB/…`, `AES`) ? `with_mode` :
/// la chaîne vient de `Cipher.getInstance` (le mode par défaut est ECB).
pub(super) fn weak_cipher(alg: &str, with_mode: bool) -> bool {
    let up = alg.trim().to_ascii_uppercase();
    let mut parts = up.split('/');
    let name = parts.next().unwrap_or_default();
    if WEAK_CIPHERS.contains(&name) || name.starts_with("PBEWITHMD5") || name.contains("ANDDES") {
        return true;
    }
    with_mode && BLOCK_CIPHERS.contains(&name) && parts.next().is_none_or(|mode| mode == "ECB")
}

/// Nom d'algorithme de condensat faible (`MD5`, `SHA-1`, `sha1`…) ?
pub(super) fn weak_hash(alg: &str) -> bool {
    let up = alg.trim().to_ascii_uppercase().replace('-', "");
    WEAK_HASHES.contains(&up.as_str())
}

/// `DigestUtils.md5Hex(…)`, `DigestUtils.sha1(…)` (Apache Commons Codec),
/// `DigestUtils.md5DigestAsHex(…)` (Spring). `Sha512DigestUtils` n'en est pas.
fn weak_digest_utils(c: &Call<'_, '_>) -> bool {
    let class = c.recv_text.rsplit('.').next().unwrap_or(c.recv_text);
    class == "DigestUtils"
        && (["md2", "md5", "sha1"]
            .iter()
            .any(|p| c.method.starts_with(p))
            || matches!(c.method, "sha" | "shaHex"))
}

impl<'t> Interp<'t> {
    /// Appels de configuration ; `Some` quand la valeur de l'appel est connue.
    pub(super) fn config_call(&mut self, c: &Call<'_, 't>, env: &mut Env) -> Option<Val> {
        let alg = c.args.arg(0);
        let alg = alg.str_const();
        match (
            c.recv_text.rsplit('.').next().unwrap_or(c.recv_text),
            c.method,
        ) {
            ("Cipher", "getInstance") if alg.is_some_and(|a| weak_cipher(a, true)) => {
                self.report(WEAKCIPHER, c.node);
            }
            ("KeyGenerator" | "SecretKeyFactory", "getInstance")
                if alg.is_some_and(|a| weak_cipher(a, false)) =>
            {
                self.report(WEAKCIPHER, c.node);
            }
            ("MessageDigest", "getInstance") if alg.is_some_and(weak_hash) => {
                self.report(WEAKHASH, c.node);
            }
            (_, "getProperty") if !c.recv_text.ends_with("System") => return self.property(c),
            (_, "setSecure") => self.cookie_secure(c, env),
            (_, "addCookie") => self.cookie_added(c, env),
            _ if weak_digest_utils(c) => self.report(WEAKHASH, c.node),
            _ => {}
        }
        None
    }

    /// `props.getProperty("clé", "défaut")` : valeur du `.properties` du
    /// projet, sinon la valeur par défaut constante.
    fn property(&self, c: &Call<'_, 't>) -> Option<Val> {
        let key = c.args.arg(0);
        let key = key.str_const()?;
        let configured = self
            .ext
            .as_ref()
            .and_then(|ctx| ctx.sums.property(key).map(str::to_string));
        match configured {
            Some(v) => Some(Val::konst(Const::Str(v))),
            None => c
                .args
                .pos
                .get(1)
                .filter(|v| v.str_const().is_some())
                .cloned(),
        }
    }

    /// `cookie.setSecure(b)` : retient si le cookie est protégé. Une valeur
    /// inconnue (`request.isSecure()`) compte comme protégée.
    fn cookie_secure(&self, c: &Call<'_, 't>, env: &mut Env) {
        let Some(r) = c.recv_node.filter(|r| self.has_tag(*r, "cookie", env)) else {
            return;
        };
        let secure = !matches!(c.args.arg(0), Val::Clean(Some(Const::Bool(false))));
        env.insert(tag("cookie", self.text(r)), Val::konst(Const::Bool(secure)));
    }

    /// `response.addCookie(x)` : constat si `x` n'a pas reçu `setSecure(true)`.
    fn cookie_added(&mut self, c: &Call<'_, 't>, env: &Env) {
        let Some(arg) = c.args.nodes.first().copied() else {
            return;
        };
        if self.insecure_cookie(arg, env) {
            self.report(COOKIE, c.node);
        }
    }

    fn insecure_cookie(&self, arg: Node<'t>, env: &Env) -> bool {
        match arg.kind() {
            "identifier" => env
                .get(&tag("cookie", self.text(arg)))
                .is_some_and(|v| *v != Val::konst(Const::Bool(true))),
            "object_creation_expression" => self.text(arg).contains("Cookie("),
            _ => false,
        }
    }
}
