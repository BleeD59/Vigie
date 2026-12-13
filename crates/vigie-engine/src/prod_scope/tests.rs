use super::*;
use crate::parser;
use crate::types::Severity;

fn issue(line: usize, rule: &str) -> Issue {
    issue_in(line, rule, Category::Quality)
}

fn issue_in(line: usize, rule: &str, category: Category) -> Issue {
    Issue {
        rule: rule.into(),
        category,
        severity: Severity::Error,
        message: String::new(),
        line,
        column: 1,
    }
}

#[test]
fn detects_non_prod_files() {
    assert!(is_non_prod_file("tests/streaming_test.rs"));
    assert!(is_non_prod_file("benches/database.rs"));
    assert!(is_non_prod_file("apps/desktop/build.rs"));
    assert!(!is_non_prod_file("src/builder.rs"));
    assert!(is_non_prod_file("examples/demo.rs"));
    assert!(is_non_prod_file("src/foo/__tests__/bar.js"));
    assert!(is_non_prod_file("db_test.rs"));
    assert!(is_non_prod_file("src/api.test.ts"));
    assert!(is_non_prod_file("src/api.spec.ts"));
    // Prod bien réel — ne doit PAS matcher.
    assert!(!is_non_prod_file("src/main.rs"));
    assert!(!is_non_prod_file("src/database.rs"));
    assert!(!is_non_prod_file("crates/vigie-engine/src/lib.rs"));
    assert!(!is_non_prod_file("src/testable.rs")); // "test" n'est pas un segment entier
}

#[test]
fn detects_more_test_file_conventions() {
    assert!(is_non_prod_file("app/tests.py")); // Django
    assert!(is_non_prod_file("scripts/test.js"));
    assert!(is_non_prod_file("conftest.py")); // pytest
    assert!(is_non_prod_file("spec/models/user_spec.rb")); // RSpec
    assert!(is_non_prod_file("lib/user_spec.rb"));
    assert!(is_non_prod_file("src/main/java/UserServiceTest.java"));
    assert!(is_non_prod_file("Api.Tests/OrderTests.cs"));
    assert!(is_non_prod_file("src/OrderIT.java"));
    assert!(is_non_prod_file("web/login.e2e.ts"));
    assert!(is_non_prod_file("web/login.cy.ts"));
    assert!(is_non_prod_file("src/test-utils/render.tsx"));
    assert!(is_non_prod_file("cypress/support/commands.js"));
    // Prod — ne doit PAS matcher (casse et mots qui finissent par « test »).
    assert!(!is_non_prod_file("src/latest.rs"));
    assert!(!is_non_prod_file("src/contest.py"));
    assert!(!is_non_prod_file("src/Contest.java"));
    assert!(!is_non_prod_file("src/attest.ts"));
    assert!(!is_non_prod_file("src/Testimonial.tsx"));
    assert!(!is_non_prod_file("src/AUDIT.java"));
    assert!(!is_non_prod_file("src/EDIT.java"));
}

#[test]
fn drops_token_secrets_in_inline_rust_test_but_not_in_prod() {
    let code = "\
const PROD: &str = \"ghp_real\";

#[cfg(test)]
mod tests {
    #[test]
    fn t() { let t = \"ghp_fake\"; }
}
";
    let tree = parser::parse(code, Language::Rust);
    let mut issues = vec![
        issue_in(1, "leaked-secret", Category::Security),
        issue_in(6, "leaked-secret", Category::Security),
        issue_in(6, "hardcoded_secret", Category::Security),
        issue_in(6, "private-key-block", Category::Security),
    ];
    retain_prod(
        &mut issues,
        "src/client.rs",
        tree.as_ref(),
        code,
        Some(Language::Rust),
    );
    let kept: Vec<(usize, &str)> = issues.iter().map(|i| (i.line, i.rule.as_str())).collect();
    // Le secret de prod reste ; le jeton factice du test part ; la clé
    // privée (format sûr) reste même dans un test.
    assert!(kept.contains(&(1, "leaked-secret")), "kept={kept:?}");
    assert!(!kept.contains(&(6, "leaked-secret")), "kept={kept:?}");
    assert!(!kept.contains(&(6, "hardcoded_secret")), "kept={kept:?}");
    assert!(kept.contains(&(6, "private-key-block")), "kept={kept:?}");
}

#[test]
fn drops_token_secrets_in_python_test_function() {
    let code = "\
API = 'ghp_real'

def test_client():
    token = 'ghp_fake'
    assert token

class TestAuth:
    def test_login(self):
        key = 'AKIAFAKE'
";
    let tree = parser::parse(code, Language::Python);
    let mut issues = vec![
        issue_in(1, "leaked-secret", Category::Security),
        issue_in(4, "leaked-secret", Category::Security),
        issue_in(9, "leaked-secret", Category::Security),
    ];
    retain_prod(
        &mut issues,
        "app/client.py",
        tree.as_ref(),
        code,
        Some(Language::Python),
    );
    let lines: Vec<usize> = issues.iter().map(|i| i.line).collect();
    assert_eq!(lines, vec![1], "issues={lines:?}");
}

#[test]
fn drops_token_secrets_in_zig_test_blocks() {
    let code = "\
const token = \"ghp_real\";

test \"client\" {
    const t = \"ghp_fake\";
    _ = t;
}
";
    let tree = parser::parse(code, Language::Zig);
    let mut issues = vec![
        issue_in(1, "leaked-secret", Category::Security),
        issue_in(4, "leaked-secret", Category::Security),
    ];
    retain_prod(
        &mut issues,
        "src/client.zig",
        tree.as_ref(),
        code,
        Some(Language::Zig),
    );
    let lines: Vec<usize> = issues.iter().map(|i| i.line).collect();
    assert_eq!(lines, vec![1], "issues={lines:?}");
}

#[test]
fn drops_token_secrets_in_js_test_blocks() {
    let code = "\
export const API = 'ghp_real';

describe('client', () => {
  it('auth', () => {
    const t = 'ghp_fake';
  });
});

if (import.meta.vitest) {
  const k = 'ghp_fake2';
}
";
    let tree = parser::parse(code, Language::TypeScript);
    let mut issues = vec![
        issue_in(1, "leaked-secret", Category::Security),
        issue_in(5, "leaked-secret", Category::Security),
        issue_in(10, "leaked-secret", Category::Security),
    ];
    retain_prod(
        &mut issues,
        "src/client.ts",
        tree.as_ref(),
        code,
        Some(Language::TypeScript),
    );
    let lines: Vec<usize> = issues.iter().map(|i| i.line).collect();
    assert_eq!(lines, vec![1], "issues={lines:?}");
}

#[test]
fn drops_literal_heuristics_in_inline_rust_tests_only() {
    let code = "\
const URL: &str = \"http://api.acme.io\";
const TMP: &str = \"/tmp/app.lock\";

#[cfg(test)]
mod tests {
    #[test]
    fn t() { f(\"http://a.io\", \"/tmp/demo\"); }
}
";
    let tree = parser::parse(code, Language::Rust);
    let mut issues = vec![
        issue_in(1, "insecure_transport", Category::Security),
        issue_in(2, "insecure-temp-path", Category::Security),
        issue_in(7, "insecure_transport", Category::Security),
        issue_in(7, "insecure-temp-path", Category::Security),
    ];
    retain_prod(
        &mut issues,
        "src/lib.rs",
        tree.as_ref(),
        code,
        Some(Language::Rust),
    );
    let lines: Vec<usize> = issues.iter().map(|i| i.line).collect();
    assert_eq!(lines, vec![1, 2], "issues={lines:?}");
}

fn ranges(code: &str) -> Vec<(usize, usize)> {
    let tree = parser::parse(code, Language::Rust).unwrap();
    test_line_ranges_rust(&tree, code)
}

#[test]
fn finds_cfg_test_module_range() {
    let code = "\
fn prod() { x.unwrap(); }

#[cfg(test)]
mod tests {
    #[test]
    fn t() { y.unwrap(); }
}
";
    let r = ranges(code);
    // Une plage couvrant le module de test (lignes 3..7 environ).
    assert!(r.iter().any(|&(a, b)| a <= 4 && b >= 6), "ranges={r:?}");
    // La ligne 1 (prod) n'est dans aucune plage.
    assert!(!in_any_range(1, &r));
    // La ligne 6 (unwrap de test) est couverte.
    assert!(in_any_range(6, &r));
}

#[test]
fn retain_drops_test_unwrap_keeps_prod() {
    let code = "\
fn prod() { x.unwrap(); }

#[cfg(test)]
mod tests {
    fn t() { y.unwrap(); }
}
";
    let tree = parser::parse(code, Language::Rust);
    let mut issues = vec![
        issue(1, "no-unwrap-in-prod"), // prod → gardé
        issue(5, "no-unwrap-in-prod"), // dans cfg(test) → retiré
    ];
    retain_prod(
        &mut issues,
        "src/lib.rs",
        tree.as_ref(),
        code,
        Some(Language::Rust),
    );
    assert_eq!(issues.len(), 1);
    assert_eq!(issues[0].line, 1);
}

#[test]
fn retain_leaves_non_prod_only_untouched_in_prod_file() {
    // Fichier de PROD (pas de segment/nom de test) : sans portée de test
    // inline détectée, les règles qui ne sont pas prod-only ne bougent pas.
    let mut issues = vec![issue(10, "sql-injection"), issue(20, "long-line")];
    let before = issues.len();
    retain_prod(
        &mut issues,
        "src/database.rs",
        None,
        "",
        Some(Language::Rust),
    );
    assert_eq!(issues.len(), before);
}

#[test]
fn retain_keeps_only_testing_category_and_hard_secrets_in_test_file() {
    let mut issues = vec![
        issue_in(1, "import-cycle", Category::Pattern),
        issue_in(2, "hardcoded-password", Category::Security), // heuristique → retiré
        issue_in(3, "sql-injection", Category::Security),      // heuristique → retiré
        issue_in(4, "long-line", Category::Quality),
        issue_in(5, "committed-secret-file", Category::Security), // format reconnu → gardé
        issue_in(6, "private-key-block", Category::Security),     // format reconnu → gardé
        issue_in(7, "flaky-test", Category::Testing),             // catégorie Tests → gardé
    ];
    retain_prod(&mut issues, "src/api.test.ts", None, "", None);
    let kept: Vec<&str> = issues.iter().map(|i| i.rule.as_str()).collect();
    assert_eq!(
        kept,
        vec!["committed-secret-file", "private-key-block", "flaky-test"]
    );
}

#[test]
fn retain_treats_whole_non_prod_dirs_the_same_way() {
    let mut issues = vec![issue(10, "no-unwrap-in-prod"), issue(20, "swallowed-error")];
    retain_prod(
        &mut issues,
        "benches/database.rs",
        None,
        "",
        Some(Language::Rust),
    );
    assert!(issues.is_empty());
}
