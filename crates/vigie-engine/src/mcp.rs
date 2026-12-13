//! Configurations de serveurs MCP versionnées dans le projet : `.mcp.json`
//! (Claude Code, format portable), `.cursor/mcp.json`, `.vscode/mcp.json`
//! (clé `servers`, JSON avec commentaires), `claude_desktop_config.json`,
//! `mcp-config.json`.
//!
//! Contrôles (OWASP Top 10 for Agentic Applications 2026, LLM Top 10 2026) :
//! - `mcp-server-unpinned` : serveur lancé par `npx`/`uvx`/`bunx`/`pnpm dlx`/
//!   `docker` sans version exacte — la prochaine version publiée s'exécute
//!   avec vos droits (ASI04) ;
//! - `mcp-remote-plaintext` : serveur distant en `http://` hors machine
//!   locale (jetons et réponses en clair) ;
//! - `mcp-filesystem-broad` : serveur de fichiers ouvert sur `/` ou le
//!   dossier personnel (LLM03:2026 Excessive Agency, ASI02) ;
//! - `mcp-docker-privileged` : conteneur privilégié ou socket Docker monté
//!   (ASI05, ASI03) ;
//! - `mcp-env-literal-secret` : jeton écrit en clair dans `env`/`headers`
//!   au lieu d'une référence (`${env:…}`, `${input:…}`).

use std::path::Path;

use regex::Regex;
use serde_json::Value;

use crate::category::Category;
use crate::secrets::detectors::is_placeholder;
use crate::types::{CheckReport, CheckStatus, Issue, Severity};

pub const CHECK: &str = "llm-mcp-config";
const LABEL: &str = "Configurations MCP (serveurs d'outils des agents)";

#[derive(Debug, Default)]
pub struct Outcome {
    pub issues: Vec<(String, Issue)>,
    pub checks: Vec<CheckReport>,
}

/// Fichier de configuration MCP reconnu ?
pub fn is_config(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(
        name,
        ".mcp.json" | "claude_desktop_config.json" | "mcp-config.json"
    ) || (name == "mcp.json"
        && (path.ends_with(".cursor/mcp.json")
            || path.ends_with(".vscode/mcp.json")
            || path == "mcp.json"
            || path.ends_with("/mcp.json")))
}

/// Retire les commentaires `//` et `/* */` et les virgules finales (JSONC de
/// VS Code), sans toucher au contenu des chaînes. Les sauts de ligne sont
/// conservés pour garder les numéros de ligne.
pub fn strip_jsonc(text: &str) -> String {
    trailing_commas(&comments(text))
}

/// Retire les commentaires hors des chaînes JSON.
fn comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut in_str) = (0, false);
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            in_str = c != '"';
            i += 1;
            continue;
        }
        match (c, chars.get(i + 1)) {
            ('/', Some('/')) => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            ('/', Some('*')) => {
                i += 2;
                while i < chars.len() && !(chars[i] == '*' && chars.get(i + 1) == Some(&'/')) {
                    if chars[i] == '\n' {
                        out.push('\n');
                    }
                    i += 1;
                }
                i += 2;
            }
            _ => {
                in_str = c == '"';
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn trailing_commas(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let (mut i, mut in_str) = (0, false);
    while i < chars.len() {
        let c = chars[i];
        if in_str {
            out.push(c);
            if c == '\\' && i + 1 < chars.len() {
                out.push(chars[i + 1]);
                i += 2;
                continue;
            }
            in_str = c != '"';
            i += 1;
            continue;
        }
        if c == ',' {
            let next = chars[i + 1..].iter().find(|ch| !ch.is_whitespace());
            if matches!(next, Some('}') | Some(']')) {
                i += 1;
                continue;
            }
        }
        in_str = c == '"';
        out.push(c);
        i += 1;
    }
    out
}

fn line_of(text: &str, needle: &str) -> usize {
    text.find(needle)
        .map(|at| text[..at].matches('\n').count() + 1)
        .unwrap_or(1)
}

fn issue(rule: &str, severity: Severity, message: String, line: usize) -> Issue {
    Issue {
        rule: rule.to_owned(),
        category: Category::Security,
        severity,
        message,
        line,
        column: 0,
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Version exacte d'un paquet npm (`nom@1.2.3`, `@scope/nom@1.2.3`) ou
/// Python (`nom==1.2.3`, `nom@1.2.3`).
fn pinned(spec: &str) -> bool {
    static EXACT: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(@|==)v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$").expect("regex")
    });
    EXACT.is_match(spec)
}

fn is_local(spec: &str) -> bool {
    spec.starts_with('.')
        || spec.starts_with('/')
        || spec.starts_with('~')
        || spec.starts_with("${")
        || spec.starts_with("file:")
        || spec.contains(":\\")
}

/// Paquet lancé par un exécuteur de paquets (`npx`, `uvx`…), s'il y en a un.
fn launched_package(command: &str, args: &[String]) -> Option<String> {
    let cmd = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let cmd = cmd.trim_end_matches(".cmd").trim_end_matches(".exe");
    let mut rest: &[String] = args;
    match cmd {
        "npx" | "bunx" | "uvx" | "pipx" => {}
        "pnpm" | "yarn" | "bun" | "uv" => {
            let sub = rest.first()?.as_str();
            if !matches!(sub, "dlx" | "x" | "tool") {
                return None;
            }
            rest = &rest[1..];
            if cmd == "uv" && rest.first().map(String::as_str) == Some("run") {
                rest = &rest[1..];
            }
        }
        _ => return None,
    }
    if cmd == "pipx" {
        if rest.first().map(String::as_str) != Some("run") {
            return None;
        }
        rest = &rest[1..];
    }
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if let Some(v) = a
            .strip_prefix("--package=")
            .or_else(|| a.strip_prefix("--from="))
            .or_else(|| a.strip_prefix("--spec="))
        {
            return Some(v.to_owned());
        }
        if matches!(a, "-p" | "--package" | "--from" | "--spec") {
            return rest.get(i + 1).cloned();
        }
        if a.starts_with('-') {
            i += 1;
            continue;
        }
        return Some(a.to_owned());
    }
    None
}

fn docker_image(args: &[String]) -> Option<String> {
    let run = args.iter().position(|a| a == "run")?;
    let mut i = run + 1;
    while i < args.len() {
        let a = args[i].as_str();
        if a.starts_with('-') {
            // Options à valeur séparée les plus courantes.
            if matches!(
                a,
                "-e" | "--env"
                    | "-v"
                    | "--volume"
                    | "--name"
                    | "--network"
                    | "--mount"
                    | "-w"
                    | "--workdir"
                    | "-u"
                    | "--user"
                    | "--entrypoint"
                    | "--env-file"
                    | "-p"
                    | "--publish"
                    | "--platform"
                    | "--label"
                    | "-l"
            ) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        return Some(a.to_owned());
    }
    None
}

fn is_local_host(url: &str) -> bool {
    let host = url
        .trim_start_matches("http://")
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host = host.rsplit_once('@').map_or(host, |(_, h)| h);
    let host = if host.starts_with('[') {
        host.split(']').next().map(|h| &h[1..]).unwrap_or(host)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    matches!(host, "localhost" | "127.0.0.1" | "::1" | "0.0.0.0") || host.ends_with(".localhost")
}

fn is_reference(value: &str) -> bool {
    value.is_empty()
        || value.starts_with("${")
        || value.starts_with('$')
        || value.starts_with('<')
        || value.contains("${")
}

const BROAD_ROOTS: &[&str] = &[
    "/",
    "~",
    "~/",
    "$HOME",
    "${HOME}",
    "${env:HOME}",
    "${env:USERPROFILE}",
    "${userHome}",
    "C:\\",
    "C:/",
    "/Users",
    "/home",
];

/// Analyse une configuration MCP (texte JSON/JSONC) : constats (ligne
/// approximative : celle du nom du serveur).
pub fn analyze(text: &str) -> Result<Vec<Issue>, String> {
    let json: Value =
        serde_json::from_str(&strip_jsonc(text)).map_err(|e| format!("JSON invalide : {e}"))?;
    let servers = json
        .get("mcpServers")
        .or_else(|| json.get("servers"))
        .or_else(|| json.get("mcp").and_then(|m| m.get("servers")))
        .and_then(Value::as_object);
    let Some(servers) = servers else {
        return Ok(Vec::new());
    };
    let secret_key =
        Regex::new(r"(?i)(key|token|secret|password|passwd|pat|credential|auth)").expect("regex");
    let mut out = Vec::new();
    for (name, server) in servers {
        let line = line_of(text, &format!("\"{name}\""));
        let command = server.get("command").and_then(Value::as_str).unwrap_or("");
        let args = strings(server.get("args"));

        if let Some(pkg) = launched_package(command, &args)
            && !is_local(&pkg)
            && !pinned(&pkg)
        {
            out.push(issue(
                "mcp-server-unpinned",
                Severity::Warning,
                format!(
                    "Serveur MCP « {name} » lancé via `{command} {pkg}` sans version exacte : la \
                        prochaine version publiée \
                     (ou un paquet compromis) s'exécutera avec vos droits — épinglez \
                         `{pkg}@x.y.z` / `=={{x.y.z}}` [OWASP ASI04]"
                ),
                line,
            ));
        }

        let cmd_name = command.rsplit(['/', '\\']).next().unwrap_or(command);
        if matches!(cmd_name, "docker" | "podman" | "docker.exe" | "podman.exe") {
            if let Some(image) = docker_image(&args)
                && !image.contains("@sha256:")
            {
                out.push(issue(
                    "mcp-server-unpinned",
                    Severity::Warning,
                    format!(
                        "Serveur MCP « {name} » : image `{image}` sans empreinte (`@sha256:…`) — \
                            son contenu peut changer \
                         sans que la configuration change [OWASP ASI04]"
                    ),
                    line,
                ));
            }
            let joined = args.join(" ");
            if joined.contains("--privileged")
                || joined.contains("/var/run/docker.sock")
                || args
                    .iter()
                    .any(|a| a.starts_with("/:/") || a == "--pid=host")
                || joined.contains("--cap-add=ALL")
                || joined.contains("--cap-add ALL")
            {
                out.push(issue(
                    "mcp-docker-privileged",
                    Severity::Error,
                    format!(
                        "Serveur MCP « {name} » : conteneur privilégié ou socket Docker / racine \
                            de l'hôte monté — un outil \
                         détourné prend le contrôle de la machine [OWASP ASI05, ASI03]"
                    ),
                    line,
                ));
            }
        }

        let is_fs = command.contains("server-filesystem")
            || args.iter().any(|a| a.contains("server-filesystem"));
        if is_fs {
            let broad: Vec<&String> = args
                .iter()
                .filter(|a| {
                    BROAD_ROOTS.contains(&a.trim_end_matches(['/', '\\']).trim())
                        || BROAD_ROOTS.contains(&a.as_str())
                })
                .collect();
            if let Some(root) = broad.first() {
                out.push(issue(
                    "mcp-filesystem-broad",
                    Severity::Warning,
                    format!(
                        "Serveur MCP de fichiers « {name} » ouvert sur `{root}` : l'agent peut \
                            lire et modifier tout le \
                         disque ou le dossier personnel (clés SSH, jetons) — limitez-le au dossier du projet \
                         [OWASP LLM03:2026, ASI02]"
                    ),
                    line,
                ));
            }
        }

        let mut urls: Vec<String> = ["url", "serverUrl", "endpoint"]
            .iter()
            .filter_map(|k| server.get(*k).and_then(Value::as_str).map(str::to_owned))
            .collect();
        urls.extend(args.iter().filter(|a| a.starts_with("http://")).cloned());
        for url in urls {
            if url.starts_with("http://") && !is_local_host(&url) {
                out.push(issue(
                    "mcp-remote-plaintext",
                    Severity::Error,
                    format!(
                        "Serveur MCP distant « {name} » en HTTP non chiffré ({url}) : jetons, requêtes et réponses \
                         interceptables et modifiables — utilisez HTTPS"
                    ),
                    line,
                ));
            }
        }

        for field in ["env", "headers"] {
            let Some(map) = server.get(field).and_then(Value::as_object) else {
                continue;
            };
            for (key, value) in map {
                let Some(value) = value.as_str() else {
                    continue;
                };
                let bearer = value
                    .strip_prefix("Bearer ")
                    .or_else(|| value.strip_prefix("bearer "));
                let candidate = bearer.unwrap_or(value).trim();
                let sensitive = secret_key.is_match(key) || bearer.is_some();
                if sensitive
                    && candidate.len() >= 8
                    && !is_reference(candidate)
                    && !is_placeholder(candidate)
                {
                    out.push(issue(
                        "mcp-env-literal-secret",
                        Severity::Error,
                        format!(
                            "Serveur MCP « {name} » : `{field}.{key}` contient une valeur en \
                                clair dans un fichier versionné — \
                             utilisez une référence (`${{env:{key}}}`, `${{input:…}}`) ; {}",
                            crate::secrets::REVOKE
                        ),
                        line_of(text, &format!("\"{key}\"")),
                    ));
                }
            }
        }
    }
    Ok(out)
}

/// Configurations MCP sous `root`.
pub fn audit(root: Option<&Path>) -> Outcome {
    let mut out = Outcome::default();
    let Some(root) = root else {
        out.checks.push(CheckReport::new(
            CHECK,
            LABEL,
            CheckStatus::Skipped,
            "aucune racine de projet fournie",
        ));
        return out;
    };
    let configs: Vec<String> = crate::baas::files(root)
        .into_iter()
        .filter(|f| is_config(f))
        .collect();
    let mut errors = Vec::new();
    for path in &configs {
        let Ok(text) = std::fs::read_to_string(root.join(path)) else {
            errors.push(format!("{path} illisible"));
            continue;
        };
        match analyze(&text) {
            Ok(issues) => out
                .issues
                .extend(issues.into_iter().map(|i| (path.clone(), i))),
            Err(e) => errors.push(format!("{path} : {e}")),
        }
    }
    let (status, detail) = match (configs.len(), errors.is_empty()) {
        (0, _) => (
            CheckStatus::Done,
            "aucune configuration MCP versionnée dans le projet".to_owned(),
        ),
        (n, true) => (
            CheckStatus::Done,
            format!(
                "{n} configuration(s) analysée(s), {} constat(s)",
                out.issues.len()
            ),
        ),
        (n, false) => (
            CheckStatus::Degraded,
            format!(
                "{n} configuration(s), non analysées : {}",
                errors.join(" ; ")
            ),
        ),
    };
    out.checks
        .push(CheckReport::new(CHECK, LABEL, status, detail));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(text: &str) -> Vec<String> {
        analyze(text).unwrap().into_iter().map(|i| i.rule).collect()
    }

    #[test]
    fn recognizes_config_files() {
        for p in [
            ".mcp.json",
            ".cursor/mcp.json",
            ".vscode/mcp.json",
            "claude_desktop_config.json",
            "tools/mcp.json",
        ] {
            assert!(is_config(p), "{p}");
        }
        assert!(!is_config("package.json"));
        assert!(!is_config("src/notmcp.json"));
    }

    #[test]
    fn jsonc_comments_and_trailing_commas() {
        let text = "{\n // c\n \"servers\": { \"a\": { \"url\": \"https://x//y\", /* b */ }, },\n}";
        let v: Value = serde_json::from_str(&strip_jsonc(text)).unwrap();
        assert_eq!(v["servers"]["a"]["url"], "https://x//y");
    }

    #[test]
    fn unpinned_and_pinned_packages() {
        let r = rules(
            r#"{"mcpServers":{
              "a":{"command":"npx","args":["-y","@modelcontextprotocol/server-github"]},
              "b":{"command":"npx","args":["-y","@modelcontextprotocol/server-github@2025.4.8"]},
              "c":{"command":"uvx","args":["mcp-server-fetch"]},
              "d":{"command":"uvx","args":["mcp-server-fetch==2025.4.7"]},
              "e":{"command":"npx","args":["-y","some-mcp@latest"]},
              "f":{"command":"node","args":["./server.js"]},
              "g":{"command":"docker","args":["run","-i","--rm","-e","TOKEN","ghcr.io/github/github-mcp-server"]},
              "h":{"command":"docker","args":["run","-i","--rm","ghcr.io/x/y@sha256:abc"]}
            }}"#,
        );
        assert_eq!(
            r.iter().filter(|r| *r == "mcp-server-unpinned").count(),
            4,
            "{r:?}"
        );
    }

    #[test]
    fn broad_filesystem_plaintext_privileged_and_literal_secrets() {
        let text = r#"{
          "servers": {
            "fs": {"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem@2025.8.21","/"]},
            "fs-ok": {"command":"npx",
                      "args":["-y","@modelcontextprotocol/server-filesystem@2025.8.21","${workspaceFolder}"]},
            "remote": {"type":"http","url":"http://mcp.example.com/mcp","headers":{"Authorization":"Bearer 7Hq2mZ9xLp4Rt8Vw"}},
            "local": {"type":"http","url":"http://localhost:3000/mcp"},
            "dock": {"command":"docker",
                     "args":["run","--privileged","-v","/var/run/docker.sock:/var/run/docker.sock","img@sha256:1"]},
            "env": {"command":"node","args":["s.js"],
                    "env":{"API_KEY":"FAUX_JETON","OTHER":"${env:API_KEY}","DEBUG":"true"}}
          }
        }"#
        // Jeton factice assemblé à l'exécution (pas de littéral à forte entropie
        // dans les sources, que l'auto-audit signalerait).
        .replace("FAUX_JETON", &["kQ9f", "8e7Zd6", "c5b4aW"].concat());
        let r = rules(&text);
        for rule in [
            "mcp-filesystem-broad",
            "mcp-remote-plaintext",
            "mcp-docker-privileged",
        ] {
            assert_eq!(r.iter().filter(|x| *x == rule).count(), 1, "{rule} {r:?}");
        }
        assert_eq!(
            r.iter().filter(|x| *x == "mcp-env-literal-secret").count(),
            2,
            "{r:?}"
        );
    }

    #[test]
    fn invalid_json_is_reported() {
        assert!(analyze("{ nope").is_err());
        assert!(analyze("{}").unwrap().is_empty());
    }
}
