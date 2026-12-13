use super::{FalsePositivePayload, excerpt_from};

/// Le format attendu par le service pour un signalement de faux positif.
#[test]
fn the_payload_matches_the_api() {
    let payload = FalsePositivePayload {
        rule: "placeholder-assertion".into(),
        rule_title: "Vérification qui ne teste rien".into(),
        severity: "warning",
        file: "src/app.test.ts".into(),
        line: Some(12),
        comment: "Voulu".into(),
        excerpt: None,
        excerpt_start_line: None,
        app_version: "0.2.2",
    };
    assert_eq!(
        serde_json::to_value(&payload).unwrap(),
        serde_json::json!({
            "rule": "placeholder-assertion",
            "ruleTitle": "Vérification qui ne teste rien",
            "severity": "warning",
            "file": "src/app.test.ts",
            "line": 12,
            "comment": "Voulu",
            "excerpt": null,
            "excerptStartLine": null,
            "appVersion": "0.2.2"
        })
    );
}

#[test]
fn the_excerpt_surrounds_the_reported_line() {
    let text = (1..=20)
        .map(|n| format!("ligne {n}"))
        .collect::<Vec<_>>()
        .join("\n");
    let excerpt = excerpt_from(&text, 10).unwrap();
    let numbers: Vec<u32> = excerpt.lines.iter().map(|(n, _)| *n).collect();
    assert_eq!(numbers, vec![7, 8, 9, 10, 11, 12, 13]);
    assert_eq!(excerpt.lines[3].1, "ligne 10");
}

#[test]
fn the_excerpt_is_clipped_at_the_edges_of_the_file() {
    let excerpt = excerpt_from("a\nb\nc", 1).unwrap();
    let numbers: Vec<u32> = excerpt.lines.iter().map(|(n, _)| *n).collect();
    assert_eq!(numbers, vec![1, 2, 3]);
}

#[test]
fn a_line_past_the_end_of_the_file_gives_no_excerpt() {
    assert!(excerpt_from("a\nb", 9).is_none());
}
