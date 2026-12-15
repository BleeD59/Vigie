use super::*;

fn files(paths: &[&str]) -> Vec<(String, u64)> {
    paths.iter().map(|path| (path.to_string(), 10)).collect()
}

#[test]
fn everything_is_kept_when_it_fits() {
    let chosen = select_fairly(files(&["b.rs", "a/x.rs", "a/y.rs"]), 10, 1_000);
    assert_eq!(chosen, vec!["a/x.rs", "a/y.rs", "b.rs"]);
}

#[test]
fn over_the_limit_every_top_folder_gets_its_turn() {
    // Par ordre alphabétique, `apps/` aurait tout pris.
    let candidates = files(&[
        "apps/a1.ts",
        "apps/a2.ts",
        "apps/a3.ts",
        "apps/a4.ts",
        "packages/p1.ts",
        "packages/p2.ts",
        "services/s1.go",
    ]);
    let chosen = select_fairly(candidates, 4, u64::MAX);
    assert_eq!(
        chosen,
        vec![
            "apps/a1.ts",
            "apps/a2.ts",
            "packages/p1.ts",
            "services/s1.go"
        ]
    );
}

#[test]
fn the_byte_budget_bounds_memory() {
    let candidates = vec![
        ("a/big.ts".to_string(), 900),
        ("a/small.ts".to_string(), 50),
        ("b/small.ts".to_string(), 50),
    ];
    // 960 octets : le gros fichier et un petit tiennent, pas le troisième.
    let chosen = select_fairly(candidates, 10, 960);
    assert_eq!(chosen, vec!["a/big.ts", "b/small.ts"]);
}

#[test]
fn keeps_code_and_drops_noise_like_the_backend() {
    assert!(keep("src/main.rs", 100));
    assert!(keep("package.json", 100));
    assert!(keep(".env", 10));
    assert!(keep("index.html", 10));
    assert!(keep("src/main/resources/app.properties", 10));
    assert!(keep(".github/workflows/ci.yml", 10));
    assert!(!keep(".github/ISSUE_TEMPLATE/bug.md", 10));
    assert!(!keep("node_modules/pkg/index.js", 10));
    assert!(!keep("dist/app.min.js", 10));
    assert!(!keep("src/types.d.ts", 10));
    assert!(!keep("README.md", 10));
    assert!(!keep("src/huge.rs", MAX_FILE_BYTES + 1));
}

#[test]
fn local_walk_skips_ignored_and_generated_folders() {
    let root = std::env::temp_dir().join(format!("vigie-walk-test-{}", std::process::id()));
    fs::remove_dir_all(&root).ok();
    let files = [
        "src/app.js",
        ".env",
        ".gitlab-ci.yml",
        ".github/workflows/ci.yml",
        "ios/.gitignore",
        "ios/App/AppDelegate.swift",
        // Ignoré par ios/.gitignore.
        "ios/DerivedData/Build/x.js",
        "ios/logs/run.js",
        // Dossier caché d'outil.
        ".utmp/session.js",
        // Environnement Python et cache marqués.
        "env/pyvenv.cfg",
        "env/lib/site.py",
        "cache/CACHEDIR.TAG",
        "cache/a.js",
        // Paquet compilé.
        "ios/Capacitor.framework/Headers/x.js",
        "Pods/Lib/y.swift",
    ];
    for file in files {
        let path = root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "x").unwrap();
    }
    fs::write(root.join("ios/.gitignore"), "DerivedData\nlogs/\n").unwrap();

    let listed = project_files(&root);
    let analyzed: Vec<String> = collect_files(&root, DEFAULT_MAX_FILES, |_, _| {})
        .files
        .into_iter()
        .map(|f| f.path)
        .collect();
    fs::remove_dir_all(&root).ok();

    assert_eq!(
        listed,
        [
            ".env",
            ".github/workflows/ci.yml",
            ".gitlab-ci.yml",
            "ios/.gitignore",
            "ios/App/AppDelegate.swift",
            "src/app.js",
        ]
    );
    assert!(analyzed.contains(&"src/app.js".to_owned()));
    assert!(analyzed.contains(&".github/workflows/ci.yml".to_owned()));
    assert!(!analyzed.iter().any(|path| path.contains("DerivedData")));
}
