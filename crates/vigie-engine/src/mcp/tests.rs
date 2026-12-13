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
