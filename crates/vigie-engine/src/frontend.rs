//! Gabarits front-end qui injectent du HTML brut (`dangerouslySetInnerHTML`,
//! `v-html`, `{@html}`, `[innerHTML]`) : XSS dès que le contenu vient de
//! l'utilisateur ou d'un LLM. Analyse textuelle, car `.vue` / `.svelte` et le
//! JSX dans `.tsx` n'ont pas de grammaire tree-sitter dans le moteur.

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::category::Category;
use crate::types::{FileInput, Issue, Severity};

const EXTENSIONS: &[&str] = &[
    ".jsx", ".tsx", ".js", ".ts", ".vue", ".svelte", ".html", ".astro",
];
const SKIP: &[&str] = &[
    "node_modules",
    ".git",
    "target",
    "vendor",
    "dist",
    "build",
    ".next",
    ".nuxt",
    ".svelte-kit",
];

struct Pattern {
    rule: &'static str,
    regex: Regex,
    message: &'static str,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    vec![
        Pattern {
            rule: "dangerously-set-inner-html",
            regex: Regex::new(r"dangerouslySetInnerHTML\s*=").unwrap(),
            message: "dangerouslySetInnerHTML : HTML injecté sans échappement (XSS si le contenu \
                vient d'un utilisateur ou d'un LLM) — assainissez-le (DOMPurify) ou rendez du \
                texte",
        },
        Pattern {
            rule: "vue-v-html",
            regex: Regex::new(r#"\bv-html\s*=\s*["']"#).unwrap(),
            message: "v-html : HTML injecté sans échappement (XSS) — préférez l'interpolation {{ \
                }} ou assainissez le contenu (DOMPurify)",
        },
        Pattern {
            rule: "svelte-raw-html",
            regex: Regex::new(r"\{@html\s").unwrap(),
            message: "{@html …} : HTML injecté sans échappement (XSS) — assainissez le contenu \
                (DOMPurify) ou rendez du texte",
        },
        Pattern {
            rule: "angular-inner-html",
            regex: Regex::new(r#"\[innerHTML\]\s*=\s*["']"#).unwrap(),
            message: "[innerHTML] : le contenu n'est assaini que partiellement par Angular ; \
                évitez-le pour des données non fiables",
        },
    ]
});

/// Assainissement visible sur la ligne : on n'alerte pas.
static SANITIZED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)dompurify|sanitize|xss\(|escapeHtml").unwrap());

fn scan_text(text: &str) -> Vec<Issue> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if SANITIZED.is_match(line) {
            continue;
        }
        for p in PATTERNS.iter() {
            if p.regex.is_match(line) {
                out.push(Issue {
                    rule: p.rule.to_owned(),
                    category: Category::Security,
                    severity: Severity::Warning,
                    message: p.message.to_owned(),
                    line: i + 1,
                    column: 0,
                });
            }
        }
    }
    out
}

fn wanted(path: &str) -> bool {
    EXTENSIONS.iter().any(|e| path.ends_with(e)) && !path.ends_with(".min.js")
}

/// Relevés par fichier (chemin relatif à `root`, ou chemin de `files`).
pub fn scan(root: Option<&Path>, files: &[FileInput]) -> Vec<(String, Issue)> {
    let mut out = Vec::new();
    let Some(root) = root else {
        for f in files.iter().filter(|f| wanted(&f.path)) {
            out.extend(scan_text(&f.code).into_iter().map(|i| (f.path.clone(), i)));
        }
        return out;
    };
    let walker = ignore::WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .require_git(false)
        .filter_entry(|e| {
            !(e.file_type().is_some_and(|t| t.is_dir())
                && e.file_name().to_str().is_some_and(|n| SKIP.contains(&n)))
        })
        .build();
    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(root) else {
            continue;
        };
        let rel = rel.to_string_lossy().replace('\\', "/");
        if !wanted(&rel) || entry.metadata().map(|m| m.len()).unwrap_or(u64::MAX) > 1_000_000 {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(entry.path()) {
            out.extend(scan_text(&text).into_iter().map(|i| (rel.clone(), i)));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_html_sinks() {
        let rules =
            |text: &str| -> Vec<String> { scan_text(text).into_iter().map(|i| i.rule).collect() };
        assert_eq!(
            rules("<div dangerouslySetInnerHTML={{ __html: answer }} />"),
            ["dangerously-set-inner-html"]
        );
        assert!(
            rules("<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(answer) }} />")
                .is_empty()
        );
        assert_eq!(rules("<p v-html=\"message\"></p>"), ["vue-v-html"]);
        assert_eq!(rules("{@html post.body}"), ["svelte-raw-html"]);
        assert_eq!(
            rules("<div [innerHTML]=\"html\"></div>"),
            ["angular-inner-html"]
        );
        assert!(rules("<p>{{ message }}</p>").is_empty());
    }
}
