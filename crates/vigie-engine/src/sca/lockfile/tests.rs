use super::*;

fn versions(found: &[Locked]) -> Vec<(String, String, Option<bool>)> {
    found
        .iter()
        .map(|l| (l.name.clone(), l.version.clone(), l.direct))
        .collect()
}

#[test]
fn package_lock_v3_gives_installed_versions_and_direct_flag() {
    let lock = r#"{
          "lockfileVersion": 3,
          "packages": {
            "": { "dependencies": { "express": "^4.18.0" }, "devDependencies": { "@types/node": "^20" } },
            "node_modules/express": { "version": "4.21.1" },
            "node_modules/@types/node": { "version": "20.11.5", "dev": true },
            "node_modules/qs": { "version": "6.13.0" },
            "node_modules/express/node_modules/debug": { "version": "2.6.9" },
            "node_modules/my-alias": { "name": "lodash", "version": "4.17.21" },
            "node_modules/local": { "resolved": "packages/local", "link": true },
            "packages/local": { "version": "0.0.0" }
          }
        }"#;
    assert_eq!(
        versions(&npm_lock(lock)),
        vec![
            ("@types/node".into(), "20.11.5".into(), Some(true)),
            ("express".into(), "4.21.1".into(), Some(true)),
            ("debug".into(), "2.6.9".into(), Some(false)),
            ("lodash".into(), "4.17.21".into(), Some(false)),
            ("qs".into(), "6.13.0".into(), Some(false)),
        ]
    );
}

#[test]
fn package_lock_v1_walks_nested_dependencies() {
    let lock = r#"{"lockfileVersion":1,"dependencies":{
            "a":{"version":"1.0.0","dependencies":{"b":{"version":"2.0.0"}}},
            "gitdep":{"version":"github:user/repo#abc"}}}"#;
    assert_eq!(
        versions(&npm_lock(lock)),
        vec![
            ("a".into(), "1.0.0".into(), None),
            ("b".into(), "2.0.0".into(), Some(false)),
        ]
    );
}

#[test]
fn yarn_v1_and_berry() {
    let v1 = "# yarn lockfile v1\n\n\"@babel/core@^7.0.0\", \"@babel/core@^7.1.0\":\n  version \"7.23.2\"\n  resolved \"https://…\"\n\nlodash@^4.17.15:\n  version \"4.17.21\"\n";
    assert_eq!(
        versions(&yarn_lock(v1)),
        vec![
            ("@babel/core".into(), "7.23.2".into(), None),
            ("lodash".into(), "4.17.21".into(), None),
        ]
    );
    let berry = "__metadata:\n  version: 8\n\n\"lodash@npm:^4.17.15\":\n  version: \
            4.17.21\n\n\"app@workspace:.\":\n  version: 0.0.0-use.local\n";
    assert_eq!(
        versions(&yarn_lock(berry)),
        vec![("lodash".into(), "4.17.21".into(), None)]
    );
}

#[test]
fn pnpm_v5_v6_and_v9_keys() {
    let lock = "lockfileVersion: '9.0'\n\nimporters:\n  .:\n    dependencies:\n      lodash:\n        version: \
            4.17.21\n\npackages:\n\n  lodash@4.17.21:\n    resolution: {integrity: \
            sha512-x}\n\n  '@babel/core@7.23.2':\n    resolution: {integrity: \
            sha512-y}\n\n  /react-dom@18.2.0(react@18.2.0):\n    resolution: {integrity: \
            sha512-z}\n\n  /@scope/old/1.0.0_peer@2.0.0:\n    resolution: {integrity: \
            sha512-w}\n\nsnapshots:\n\n  ignored@9.9.9:\n    dependencies: {}\n";
    assert_eq!(
        versions(&pnpm_lock(lock)),
        vec![
            ("lodash".into(), "4.17.21".into(), None),
            ("@babel/core".into(), "7.23.2".into(), None),
            ("react-dom".into(), "18.2.0".into(), None),
            ("@scope/old".into(), "1.0.0".into(), None),
        ]
    );
}

#[test]
fn cargo_lock_skips_workspace_and_git_crates() {
    let lock = r#"
version = 3

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "forked"
version = "0.3.0"
source = "git+https://github.com/x/forked#abc"
"#;
    assert_eq!(
        versions(&cargo_lock(lock)),
        vec![("serde".into(), "1.0.200".into(), None)]
    );
}

#[test]
fn python_locks() {
    let poetry = "[[package]]\nname = \"requests\"\nversion = \
            \"2.31.0\"\n\n[[package]]\nname = \"mine\"\nversion = \
            \"0.1.0\"\n[package.source]\ntype = \"directory\"\nurl = \"../mine\"\n";
    assert_eq!(
        versions(&python_toml_lock(poetry)),
        vec![("requests".into(), "2.31.0".into(), None)]
    );
    let uv = "version = 1\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { editable = \".\" }\n\n[[package]]\nname = \"jinja2\"\nversion = \"3.1.2\"\nsource = { registry = \"https://pypi.org/simple\" }\n";
    assert_eq!(
        versions(&python_toml_lock(uv)),
        vec![("jinja2".into(), "3.1.2".into(), None)]
    );
    let pipfile = r#"{"default":{"django":{"version":"==4.2.1"}},"develop":{"pytest":{"version":"==7.4.0"}}}"#;
    assert_eq!(
        versions(&pipfile_lock(pipfile)),
        vec![
            ("django".into(), "4.2.1".into(), None),
            ("pytest".into(), "7.4.0".into(), None),
        ]
    );
}

#[test]
fn composer_and_go() {
    let composer = concat!(
        r#"{"packages":[{"name":"symfony/http-kernel","version":"v6.4.1"},{"name":"acme/dev"#,
        r#"","version":"dev-main"}],"packages-dev":[]}"#,
    );
    assert_eq!(
        versions(&composer_lock(composer)),
        vec![("symfony/http-kernel".into(), "6.4.1".into(), None)]
    );
    let go = "module x\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin \
            v1.9.1\n\tgolang.org/x/net v0.17.0 // indirect\n)\n\nrequire github.com/google/uuid \
            v1.6.0\n";
    assert_eq!(
        versions(&go_mod(go)),
        vec![
            (
                "github.com/gin-gonic/gin".into(),
                "1.9.1".into(),
                Some(true)
            ),
            ("golang.org/x/net".into(), "0.17.0".into(), Some(false)),
            ("github.com/google/uuid".into(), "1.6.0".into(), Some(true)),
        ]
    );
}

#[test]
fn declared_names_from_pyproject_and_composer() {
    let pyproject = "[project]\ndependencies = [\"Requests>=2\", \
            \"jinja2[i18n]==3.1\"]\n\n[tool.poetry.dependencies]\npython = \"^3.11\"\nflask = \
            \"^3\"\n";
    let names: Vec<String> = declared_names("pyproject.toml", pyproject)
        .into_iter()
        .map(|(_, name)| name)
        .collect();
    assert_eq!(names, vec!["Requests", "jinja2", "flask"]);
    let composer = r#"{"require":{"php":">=8.1","ext-json":"*","symfony/console":"^6"}}"#;
    assert_eq!(
        declared_names("composer.json", composer),
        vec![("Packagist", "symfony/console".to_owned())]
    );
    assert_eq!(normalized("PyPI", "Jinja2__Ext.x"), "jinja2-ext-x");
}

#[test]
fn go_sum_keeps_downloaded_modules_highest_version() {
    let text = "golang.org/x/net v0.17.0 h1:abc=\n\
                    golang.org/x/net v0.17.0/go.mod h1:def=\n\
                    golang.org/x/net v0.23.0 h1:ghi=\n\
                    golang.org/x/text v0.3.0/go.mod h1:jkl=\n";
    let found = parse("go.sum", text).unwrap();
    assert_eq!(
        versions(&found),
        [("golang.org/x/net".into(), "0.23.0".into(), None)]
    );
}

#[test]
fn syntax_errors_are_reported_for_structured_lockfiles() {
    assert!(syntax_error("package-lock.json", "{ oups").is_some());
    assert!(syntax_error("Cargo.lock", "[[package]\nname=").is_some());
    assert!(syntax_error("package-lock.json", "{}").is_none());
    assert!(syntax_error("yarn.lock", "n'importe quoi").is_none());
}
