use super::*;

#[test]
fn builds_a_sorted_tree_with_folders_first() {
    let tree = build_tree(&[
        "src/main.rs".to_owned(),
        "README.md".to_owned(),
        "src/ui/app.rs".to_owned(),
        "Cargo.toml".to_owned(),
    ]);
    let names: Vec<&str> = tree.iter().map(|n| n.name.as_str()).collect();
    assert_eq!(names, ["src", "Cargo.toml", "README.md"]);
    let src = &tree[0];
    assert_eq!(src.children[0].path, "src/ui");
    assert_eq!(src.children[1].path, "src/main.rs");
    assert!(tree_contains_dir(&tree, "src/ui"));
    assert!(!tree_contains_dir(&tree, "src/main.rs"));
}

fn labels(rows: &[ExplorerRow]) -> Vec<(String, usize)> {
    rows.iter().map(|r| (r.label.clone(), r.depth)).collect()
}

#[test]
fn single_child_folders_are_compacted() {
    let tree = build_tree(&[
        "src/main/java/App.java".to_owned(),
        "src/main/java/Util.java".to_owned(),
        "pom.xml".to_owned(),
    ]);
    let closed = explorer_rows(&tree, &HashSet::new(), &HashMap::new(), false);
    assert_eq!(
        labels(&closed),
        [("src/main/java".to_owned(), 0), ("pom.xml".to_owned(), 0)]
    );
    // Ouvrir la chaîne, c'est ouvrir son dossier le plus profond.
    assert_eq!(closed[0].path, "src/main/java");
    let open: HashSet<String> = ["src/main/java".to_owned()].into();
    let rows = explorer_rows(&tree, &open, &HashMap::new(), false);
    assert_eq!(
        labels(&rows),
        [
            ("src/main/java".to_owned(), 0),
            ("App.java".to_owned(), 1),
            ("Util.java".to_owned(), 1),
            ("pom.xml".to_owned(), 0),
        ]
    );
}

#[test]
fn problems_filter_keeps_only_files_with_issues() {
    let tree = build_tree(&[
        "src/a.rs".to_owned(),
        "src/b.rs".to_owned(),
        "lib/c.rs".to_owned(),
    ]);
    let counts: HashMap<String, (usize, Severity)> = [
        ("src".to_owned(), (2, Severity::Critical)),
        ("src/a.rs".to_owned(), (2, Severity::Critical)),
    ]
    .into();
    let open: HashSet<String> = ["src".to_owned(), "lib".to_owned()].into();
    let rows = explorer_rows(&tree, &open, &counts, true);
    assert_eq!(
        labels(&rows),
        [("src".to_owned(), 0), ("a.rs".to_owned(), 1)]
    );
    assert_eq!(rows[1].count, Some((2, Severity::Critical)));
}
