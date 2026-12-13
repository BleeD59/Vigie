//! Correspondance règles Vigie → référentiels OWASP :
//! Top 10:2025 (applications web), Top 10 for LLM Applications 2026,
//! Top 10 for Agentic Applications 2026 (ASI). Sources : docs/VERIFICATIONS.md.

/// Références OWASP d'une règle (vide si aucune correspondance établie).
pub fn refs(rule: &str) -> &'static [&'static str] {
    match rule {
        "llm-client-in-browser" | "llm-api-key-public-env" => &["LLM02:2026"],
        "llm-output-to-exec" => &["LLM10:2026", "ASI05"],
        "llm-system-prompt-user-input" => &["LLM01:2026", "ASI01"],
        "mcp-tool-shell-exec" => &["ASI05", "ASI02"],
        "mcp-server-unpinned" => &["ASI04", "LLM04:2026"],
        "mcp-filesystem-broad" => &["LLM03:2026", "ASI02"],
        "mcp-docker-privileged" => &["ASI05", "ASI03"],
        "mcp-env-literal-secret" => &["ASI03"],
        "fail-open-auth" => &["A10:2025", "A01:2025"],
        "client-side-authorization" | "jwt-decode-without-verify" => &["A01:2025"],
        r if r.starts_with("supabase-") || r.starts_with("firebase-") => &["A01:2025"],
        "hallucinated-package"
        | "typosquatted-package"
        | "install-script"
        | "dependency-from-url"
        | "missing-lockfile"
        | "uncommitted-lockfile"
        | "vulnerable-dependency"
        | "outdated-dependency" => &["A03:2025"],
        _ => &[],
    }
}

/// Étiquette SARIF/filtre : `LLM01:2026` → `owasp-llm01-2026`.
pub fn tag(reference: &str) -> String {
    format!("owasp-{}", reference.to_lowercase().replace(':', "-"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mapping_and_tags() {
        assert_eq!(refs("llm-output-to-exec"), &["LLM10:2026", "ASI05"]);
        assert!(refs("long-line").is_empty());
        assert_eq!(tag("LLM01:2026"), "owasp-llm01-2026");
        assert_eq!(tag("ASI05"), "owasp-asi05");
    }
}
