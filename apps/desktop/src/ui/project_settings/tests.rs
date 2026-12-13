use super::*;

#[test]
fn adds_ignore_rule_and_threshold_to_the_template() {
    let text = add_setting(TEMPLATE, Adding::Ignore, "src/legacy/**").unwrap();
    let text = add_setting(&text, Adding::Rule, "console-log").unwrap();
    let text = add_setting(&text, Adding::Threshold(Some("maxFileLines")), "800").unwrap();
    let value: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(value["ignore"][0], "src/legacy/**");
    assert_eq!(value["rules"]["disable"][0], "console-log");
    assert_eq!(value["thresholds"]["maxFileLines"], 800);
    // Le moteur relit bien le fichier écrit.
    let config: vigie_engine::config::Config = serde_json::from_str(&text).unwrap();
    assert_eq!(config.thresholds.max_file_lines, 800);
    assert_eq!(config.rules.disable, vec!["console-log"]);
}

#[test]
fn refuses_duplicates_bad_numbers_and_invalid_files() {
    let text = add_setting(TEMPLATE, Adding::Rule, "todo-comment").unwrap();
    assert!(add_setting(&text, Adding::Rule, "todo-comment").is_err());
    assert!(add_setting(TEMPLATE, Adding::Threshold(Some("maxParams")), "beaucoup").is_err());
    assert!(add_setting("{ oups", Adding::Ignore, "dist/").is_err());
    assert!(add_setting(TEMPLATE, Adding::Ignore, "").is_err());
}

#[test]
fn suggests_known_rules_best_match_first() {
    let known: Vec<String> = [
        "console-log",
        "todo-comment",
        "leaked-secret",
        "hardcoded-secret",
    ]
    .map(String::from)
    .to_vec();
    assert_eq!(suggest_rules(&known, "console-log", &[]), ["console-log"]);
    assert_eq!(
        suggest_rules(&known, "secret", &[]),
        ["hardcoded-secret", "leaked-secret"]
    );
    assert_eq!(
        suggest_rules(&known, "le", &[]),
        ["leaked-secret", "console-log"]
    );
    // Déjà désactivée : plus proposée.
    assert!(suggest_rules(&known, "todo", &["todo-comment".into()]).is_empty());
    assert!(suggest_rules(&known, "", &[]).is_empty());
    assert!(suggest_rules(&known, "zzz", &[]).is_empty());
}

#[test]
fn removes_settings() {
    let text = add_setting(TEMPLATE, Adding::Ignore, "dist").unwrap();
    let text = add_setting(&text, Adding::Rule, "console-log").unwrap();
    let text = add_setting(&text, Adding::Threshold(Some("maxParams")), "6").unwrap();
    let text = remove_setting(&text, &Removing::Ignore("dist".into())).unwrap();
    let text = remove_setting(&text, &Removing::Rule("console-log".into())).unwrap();
    let text = remove_setting(&text, &Removing::Threshold("maxParams")).unwrap();
    let config: vigie_engine::config::Config = serde_json::from_str(&text).unwrap();
    assert!(config.ignore.is_empty());
    assert!(config.rules.disable.is_empty());
    assert_eq!(config.thresholds.max_params, 0);
}

#[test]
fn colors_keys_strings_and_numbers() {
    let spans = json_spans(r#"  "maxFileLines": 800,"#);
    assert!(spans.contains(&(r#""maxFileLines""#, Span::Key)));
    assert!(spans.contains(&("800", Span::Num)));
    let spans = json_spans(r#"  "ignore": ["dist/"],"#);
    assert!(spans.contains(&(r#""dist/""#, Span::Str)));
}

#[test]
fn notes_known_settings() {
    assert_eq!(
        line_note(r#"    "maxFileLines": 800,"#).as_deref(),
        Some("← lignes max par fichier (500 par défaut)")
    );
    assert!(line_note(r#"  "ignore": [],"#).is_some());
    assert!(line_note("{").is_none());
}
