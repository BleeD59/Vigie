use super::*;

#[test]
fn express_routes_and_guards() {
    let code = "const app = express();\napp.get('/health', (req, res) => \
            res.send('ok'));\napp.post('/factures', requireAuth, \
            creer);\nrouter.delete(\"/factures/:id\", supprimer);\n";
    let r = routes_of("src/server.js", code);
    assert_eq!(r.len(), 3);
    assert_eq!(
        (r[0].method.as_str(), r[0].path.as_str(), r[0].guard),
        ("GET", "/health", Guard::None)
    );
    assert_eq!(r[1].guard, Guard::Visible);
    assert_eq!(r[2].line, 4);
    let global = routes_of("s.js", "app.use(authMiddleware);\napp.get('/x', h);\n");
    assert_eq!(global[0].guard, Guard::Global);
}

#[test]
fn python_and_next_routes() {
    let code = "@app.post(\"/items\")\nasync def create(item: Item, \
            user=Depends(get_current_user)):\n    pass\n\n@bp.route('/admin', \
            methods=['GET', 'POST'])\ndef admin():\n    pass\n";
    let r = routes_of("api/main.py", code);
    assert_eq!(r.len(), 3);
    assert_eq!(r[0].guard, Guard::Visible);
    assert_eq!(r[1].method, "GET");
    assert_eq!(r[2].method, "POST");
    let n = routes_of(
        "web/app/api/(prive)/factures/[id]/route.ts",
        "export async function GET(req) {}\nexport async function DELETE(req) {}\n",
    );
    assert_eq!(n.len(), 2);
    assert_eq!(n[0].path, "/api/factures/[id]");
    assert_eq!(n[0].guard, Guard::None);
    let p = routes_of(
        "pages/api/users/index.ts",
        "export default function h(req, res) { const s = await getServerSession(); }",
    );
    assert_eq!(p[0].path, "/api/users");
    assert_eq!(p[0].guard, Guard::Visible);
}

#[test]
fn spring_and_laravel() {
    let r = routes_of(
        "A.java",
        "@PreAuthorize(\"hasRole('ADMIN')\")\n@DeleteMapping(\"/users/{id}\")\npublic void del() {}",
    );
    assert_eq!(r[0].method, "DELETE");
    assert_eq!(r[0].guard, Guard::Visible);
    let l = routes_of(
        "routes/web.php",
        "Route::post('/pay', [Pay::class, 'go'])->middleware('auth');\nRoute::get('/', fn() => view('home'));",
    );
    assert_eq!(l.len(), 2);
    assert_eq!(l[0].guard, Guard::Visible);
    assert_eq!(l[1].guard, Guard::Unknown);
}

#[test]
fn excluded_fixtures_do_not_describe_the_project() {
    // Rapport du 15/12 : « Frameworks : Express » venait du dépôt de test
    // volontairement vulnérable, exclu par `.vigieignore`.
    let root = std::env::temp_dir().join(format!("vigie-carto-{}", std::process::id()));
    let web = root.join("tests/fixtures/app");
    std::fs::create_dir_all(&web).unwrap();
    std::fs::write(
        web.join("package.json"),
        r#"{"dependencies":{"express":"4"}}"#,
    )
    .unwrap();
    std::fs::write(web.join("server.js"), "app.get('/x', h);\n").unwrap();
    let files = vec![FileInput {
        path: "tests/fixtures/app/server.js".into(),
        code: "app.get('/x', h);\n".into(),
    }];
    let ignore = IgnoreFile::parse(
        "[[ignore]]\nrule = \"*\"\npath = \"tests/fixtures/**\"\nreason = \"dépôt de test vulnérable\"\nexpires = \"2099-12-31\"\n",
        0,
    );
    let all = map(Some(&root), &files, None);
    assert_eq!(all.frameworks, vec!["Express".to_owned()]);
    assert_eq!(all.routes.len(), 1);
    let kept = map(Some(&root), &files, Some(&ignore));
    std::fs::remove_dir_all(&root).ok();
    assert!(kept.frameworks.is_empty());
    assert!(kept.routes.is_empty());
    assert!(kept.languages.is_empty());
}

#[test]
fn supabase_needs_a_supabase_project_folder() {
    assert_eq!(
        service_of("supabase/migrations/1_init.sql", "1_init.sql"),
        Some("Supabase")
    );
    assert_eq!(
        service_of("app/supabase/config.toml", "config.toml"),
        Some("Supabase")
    );
    // Module de code nommé supabase : pas un projet Supabase.
    assert_eq!(
        service_of("crates/x/src/baas/supabase/tests.rs", "tests.rs"),
        None
    );
}
