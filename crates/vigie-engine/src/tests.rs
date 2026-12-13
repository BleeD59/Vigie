use super::*;
use crate::config::Config;
use crate::types::{FileInput, GitContext};

fn git_issues(response: &AnalyzeResponse) -> Vec<&Issue> {
    response
        .files
        .iter()
        .find(|f| f.path == "(git)")
        .map(|f| f.issues.iter().collect())
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn repeated_wip_commits_flag_the_rule_only_once() {
    let req = AnalyzeRequest {
        files: vec![FileInput {
            path: "a.js".into(),
            code: "const x = 1;".into(),
        }],
        git: Some(GitContext {
            branch: None,
            commits: vec!["wip".into(), "wip: more".into(), "fixup! oops".into()],
        }),
        root: None,
    };
    let res = analyze(&req, &Config::default()).await;
    let wip_hits = git_issues(&res)
        .iter()
        .filter(|i| i.rule == "no-wip-commit")
        .count();
    assert_eq!(
        wip_hits, 1,
        "20 wip-ish commits should not multiply the same rule's penalty"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn branch_and_commit_rules_both_run_from_git_context() {
    let req = AnalyzeRequest {
        files: vec![FileInput {
            path: "a.js".into(),
            code: "const x = 1;".into(),
        }],
        git: Some(GitContext {
            branch: Some("johns-random-branch".into()),
            commits: vec!["feat: add login".into()],
        }),
        root: None,
    };
    let res = analyze(&req, &Config::default()).await;
    let rules: Vec<&str> = git_issues(&res).iter().map(|i| i.rule.as_str()).collect();
    assert!(
        rules.contains(&"branch-naming"),
        "non-conventional branch should be flagged"
    );
    assert!(
        !rules.contains(&"conventional-commit"),
        "conventional commit message should not be flagged"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_git_context_means_no_git_metadata_issues() {
    let req = AnalyzeRequest {
        files: vec![FileInput {
            path: "a.js".into(),
            code: "const x = 1;".into(),
        }],
        git: None,
        root: None,
    };
    let res = analyze(&req, &Config::default()).await;
    assert!(res.files.iter().all(|f| f.path != "(git)"));
}
