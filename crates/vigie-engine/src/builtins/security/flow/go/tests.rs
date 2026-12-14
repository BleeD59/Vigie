use crate::builtins::security::flow::*;
use crate::language::Language;
use crate::types::FileInput;

fn found(code: &str, flow: &Flow) -> usize {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&Language::Go.tree_sitter()).unwrap();
    let t = p.parse(code, None).unwrap();
    check(code, Some(&t), Language::Go, flow).len()
}

const IMPORTS: &str = "package main\n\nimport (\n\t\"encoding/json\"\n\t\"fmt\"\n\t\"math/rand\"\n\t\"net/http\"\n\t\"os\"\n\t\"os/exec\"\n\t\"path/filepath\"\n\t\"regexp\"\n\t\"strconv\"\n\t\"strings\"\n\t\"github.com/gin-gonic/gin\"\n)\n\nvar safe = regexp.MustCompile(`^[a-z0-9]+$`)\n";

/// Gestionnaire `net/http` autour du corps donné.
fn handler(body: &str) -> String {
    format!("{IMPORTS}\nfunc h(w http.ResponseWriter, r *http.Request) {{\n{body}\n}}\n")
}

fn gin(body: &str) -> String {
    format!("{IMPORTS}\nfunc h(c *gin.Context) {{\n{body}\n}}\n")
}

#[test]
fn sql_injection_and_placeholders() {
    let bad = handler(
        "id := r.URL.Query().Get(\"id\")\ndb.Query(\"SELECT * FROM t WHERE id = '\" + id + \"'\")",
    );
    assert_eq!(found(&bad, &SQL_INJECTION), 1);
    let bound = handler("db.Query(\"SELECT * FROM t WHERE id = $1\", r.FormValue(\"id\"))");
    assert_eq!(found(&bound, &SQL_INJECTION), 0);
    let ctx = handler(
        "db.QueryContext(ctx, fmt.Sprintf(\"SELECT * FROM t WHERE n = '%s'\", r.FormValue(\"n\")))",
    );
    assert_eq!(found(&ctx, &SQL_INJECTION), 1);
    let number =
        handler("db.Exec(fmt.Sprintf(\"DELETE FROM t WHERE id = %d\", r.FormValue(\"n\")))");
    assert_eq!(found(&number, &SQL_INJECTION), 0);
    let stmt = handler("stmt.QueryRow(r.FormValue(\"u\"))");
    assert_eq!(found(&stmt, &SQL_INJECTION), 0);
    let gorm = handler(
        "db.Where(&User{Name: r.FormValue(\"u\")}).First(&u)\ndb.Where(\"name = ?\", r.FormValue(\"u\")).First(&u)",
    );
    assert_eq!(found(&gorm, &SQL_INJECTION), 0);
    let gorm_raw = handler("db.Where(\"name = '\" + r.FormValue(\"u\") + \"'\").First(&u)");
    assert_eq!(found(&gorm_raw, &SQL_INJECTION), 1);
}

#[test]
fn parsed_numbers_are_safe() {
    let code = handler(
        "n, err := strconv.Atoi(r.FormValue(\"n\"))\nif err != nil {\n\treturn\n}\ndb.Exec(\"DELETE FROM t WHERE id = \" + strconv.Itoa(n))",
    );
    assert_eq!(found(&code, &SQL_INJECTION), 0);
    let checked = handler(
        "id := r.FormValue(\"id\")\nif _, err := strconv.Atoi(id); err != nil {\n\treturn\n}\nexec.Command(\"sh\", \"-c\", \"kill \"+id).Run()",
    );
    // `err` est déclaré dans l'initialisation du `if` : la garde porte sur `id`.
    assert_eq!(found(&checked, &COMMAND), 0);
}

#[test]
fn commands_need_a_shell_or_a_chosen_program() {
    let shell = handler("exec.Command(\"sh\", \"-c\", \"ping \"+r.FormValue(\"h\")).Run()");
    assert_eq!(found(&shell, &COMMAND), 1);
    let args = handler("exec.Command(\"ping\", \"-c\", \"1\", r.FormValue(\"h\")).Run()");
    assert_eq!(found(&args, &COMMAND), 0);
    let program = handler("exec.Command(r.FormValue(\"p\")).Run()");
    assert_eq!(found(&program, &COMMAND), 1);
}

#[test]
fn path_guards() {
    let open = handler("os.Open(r.FormValue(\"f\"))");
    assert_eq!(found(&open, &PATH_TRAVERSAL), 1);
    let base = handler("os.Open(filepath.Join(\"/data\", filepath.Base(r.FormValue(\"f\"))))");
    assert_eq!(found(&base, &PATH_TRAVERSAL), 0);
    let regex = handler(
        "f := r.FormValue(\"f\")\nif !safe.MatchString(f) {\n\treturn\n}\nos.ReadFile(\"/data/\" + f)",
    );
    assert_eq!(found(&regex, &PATH_TRAVERSAL), 0);
    let dots = handler(
        "f := r.FormValue(\"f\")\nif strings.Contains(f, \"..\") {\n\treturn\n}\nos.ReadFile(\"/data/\" + f)",
    );
    assert_eq!(found(&dots, &PATH_TRAVERSAL), 0);
    let local =
        handler("f := r.FormValue(\"f\")\nif !filepath.IsLocal(f) {\n\treturn\n}\nos.ReadFile(f)");
    assert_eq!(found(&local, &PATH_TRAVERSAL), 0);
    let served = handler("http.ServeFile(w, r, r.URL.Query().Get(\"f\"))");
    assert_eq!(found(&served, &PATH_TRAVERSAL), 1);
}

#[test]
fn response_writes() {
    assert_eq!(
        found(
            &handler("fmt.Fprintf(w, \"<p>%s</p>\", r.FormValue(\"q\"))"),
            &XSS_FLOW
        ),
        1
    );
    assert_eq!(
        found(&handler("w.Write([]byte(r.Header.Get(\"X\")))"), &XSS_FLOW),
        1
    );
    assert_eq!(
        found(
            &handler("fmt.Fprintf(w, \"%d\", r.FormValue(\"q\"))"),
            &XSS_FLOW
        ),
        0
    );
    let json = handler("b, _ := json.Marshal(r.FormValue(\"q\"))\nw.Write(b)");
    assert_eq!(found(&json, &XSS_FLOW), 0);
    let typed = handler(
        "w.Header().Set(\"Content-Type\", \"text/plain\")\nw.Write([]byte(r.FormValue(\"q\")))",
    );
    assert_eq!(found(&typed, &XSS_FLOW), 0);
    let helper = format!(
        "{}\nfunc show(out http.ResponseWriter, s string) {{\n\tfmt.Fprintln(out, s)\n}}\n",
        handler("show(w, r.FormValue(\"q\"))")
    );
    assert_eq!(found(&helper, &XSS_FLOW), 1);
}

#[test]
fn redirects_and_outbound_requests() {
    assert_eq!(
        found(
            &handler("http.Redirect(w, r, r.FormValue(\"next\"), 302)"),
            &OPEN_REDIRECT
        ),
        1
    );
    assert_eq!(
        found(
            &handler("http.Redirect(w, r, \"/home?x=\"+r.FormValue(\"next\"), 302)"),
            &OPEN_REDIRECT
        ),
        0
    );
    let site = handler("http.Redirect(w, r, base+\"/users/\"+r.FormValue(\"id\"), 302)");
    assert_eq!(found(&site, &OPEN_REDIRECT), 0);
    assert_eq!(
        found(
            &handler("http.Redirect(w, r, r.URL.Path, 302)"),
            &OPEN_REDIRECT
        ),
        0
    );
    assert_eq!(
        found(&handler("http.Get(r.FormValue(\"url\"))"), &SSRF_FLOW),
        1
    );
    let fixed = handler("http.Get(fmt.Sprintf(\"https://api.site/v1/%s\", r.FormValue(\"id\")))");
    assert_eq!(found(&fixed, &SSRF_FLOW), 0);
}

#[test]
fn gin_context_and_binding() {
    assert_eq!(
        found(
            &gin("db.Query(\"SELECT \" + c.Query(\"q\"))"),
            &SQL_INJECTION
        ),
        1
    );
    let bound =
        gin("var req struct{ Name string }\nc.ShouldBindJSON(&req)\nexec.Command(req.Name).Run()");
    assert_eq!(found(&bound, &COMMAND), 1);
    assert_eq!(
        found(&gin("c.Redirect(302, c.Query(\"to\"))"), &OPEN_REDIRECT),
        1
    );
    // `c.Get` lit une valeur posée par le serveur (middleware).
    assert_eq!(
        found(
            &gin("u, _ := c.Get(\"user\")\nexec.Command(u.(string)).Run()"),
            &COMMAND
        ),
        0
    );
    assert_eq!(
        found(
            &gin("c.SetCookie(\"s\", v, 3600, \"/\", \"\", false, true)"),
            &COOKIE_NOT_SECURE
        ),
        1
    );
    assert_eq!(
        found(
            &gin("c.SetCookie(\"s\", v, 3600, \"/\", \"\", true, true)"),
            &COOKIE_NOT_SECURE
        ),
        0
    );
}

#[test]
fn constant_switch_and_branches() {
    let sw = handler(
        "p := r.FormValue(\"p\")\nx := \"ok\"\nswitch \"b\" {\ncase \"a\":\n\tx = p\ncase \"b\":\n\tx = \"fine\"\n}\nexec.Command(x).Run()",
    );
    assert_eq!(found(&sw, &COMMAND), 0);
    let fall = handler(
        "p := r.FormValue(\"p\")\nx := \"ok\"\nswitch \"a\" {\ncase \"a\":\n\tfallthrough\ncase \"b\":\n\tx = p\n}\nexec.Command(x).Run()",
    );
    assert_eq!(found(&fall, &COMMAND), 1);
    let dead = handler(
        "p := r.FormValue(\"p\")\nx := \"ok\"\nif 2 > 3 {\n\tx = p\n}\nexec.Command(x).Run()",
    );
    assert_eq!(found(&dead, &COMMAND), 0);
    let allow = handler(
        "p := r.FormValue(\"p\")\nif _, ok := allowed[p]; !ok {\n\treturn\n}\nexec.Command(p).Run()",
    );
    assert_eq!(found(&allow, &COMMAND), 0);
}

#[test]
fn weak_random_cookies_and_ciphers() {
    let weak = handler(
        "token := fmt.Sprint(rand.Int())\nhttp.SetCookie(w, &http.Cookie{Name: \"t\", Value: token, Secure: true})",
    );
    assert!(found(&weak, &WEAK_RANDOM) >= 1);
    let crypto = "package main\nimport (\n\t\"crypto/rand\"\n\t\"net/http\"\n)\nfunc h(w http.ResponseWriter) {\n\tb := make([]byte, 16)\n\trand.Read(b)\n\ttoken := string(b)\n\t_ = token\n}\n";
    assert_eq!(found(crypto, &WEAK_RANDOM), 0);
    assert_eq!(
        found(
            &handler("http.SetCookie(w, &http.Cookie{Name: \"s\", Value: v})"),
            &COOKIE_NOT_SECURE
        ),
        1
    );
    let set_later = handler(
        "ck := http.Cookie{Name: \"s\", Value: v}\nck.Secure = true\nhttp.SetCookie(w, &ck)",
    );
    assert_eq!(found(&set_later, &COOKIE_NOT_SECURE), 0);
    let des = "package main\nimport \"crypto/des\"\nfunc f(k []byte) { des.NewCipher(k) }\n";
    assert_eq!(found(des, &WEAK_CIPHER), 1);
}

#[test]
fn cross_file_summaries() {
    let store = "package store\n\nfunc FindByName(db *sql.DB, name string) {\n\tdb.Query(\"SELECT * FROM u WHERE name = '\" + name + \"'\")\n}\n";
    let app = handler("store.FindByName(db, r.FormValue(\"n\"))");
    let files = vec![
        FileInput {
            path: "internal/store/user.go".into(),
            code: store.into(),
        },
        FileInput {
            path: "cmd/app/main.go".into(),
            code: app.clone(),
        },
    ];
    let sums = summarize(&files);
    let n = with_summaries(sums, "cmd/app/main.go", || found(&app, &SQL_INJECTION));
    assert_eq!(n, 1);
}
