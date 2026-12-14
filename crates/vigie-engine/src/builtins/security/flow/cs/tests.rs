use crate::builtins::security::flow::*;
use crate::language::Language;
use crate::types::FileInput;

fn found(code: &str, flow: &Flow) -> usize {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&Language::CSharp.tree_sitter()).unwrap();
    let t = p.parse(code, None).unwrap();
    check(code, Some(&t), Language::CSharp, flow).len()
}

/// Action de contrôleur `string q` autour du corps donné.
fn action(body: &str) -> String {
    format!(
        "public class HomeController : Controller {{\n  private static readonly Regex Safe = new Regex(\"^[a-z0-9]+$\");\n  \
         public IActionResult Index(string q, int id) {{\n{body}\n    return Ok();\n  }}\n}}\n"
    )
}

#[test]
fn sql_ado_ef_and_dapper() {
    assert_eq!(
        found(
            &action("var c = new SqlCommand(\"SELECT * FROM t WHERE n = '\" + q + \"'\", conn);"),
            &SQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &action("var c = new SqlCommand(\"SELECT * FROM t WHERE id = \" + id, conn);"),
            &SQL_INJECTION
        ),
        0
    );
    assert_eq!(
        found(
            &action("cmd.CommandText = $\"DELETE FROM t WHERE n = '{q}'\";"),
            &SQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &action("_db.Users.FromSqlRaw(\"SELECT * FROM u WHERE n = '\" + q + \"'\");"),
            &SQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &action("_db.Users.FromSql($\"SELECT * FROM u WHERE n = {q}\");"),
            &SQL_INJECTION
        ),
        0
    );
    assert_eq!(
        found(
            &action("var s = $\"SELECT * FROM u WHERE n = '{q}'\";\n_db.Users.FromSql(s);"),
            &SQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &action("conn.Query<User>(\"SELECT * FROM u WHERE n = @n\", new { n = q });"),
            &SQL_INJECTION
        ),
        0
    );
    assert_eq!(
        found(
            &action("conn.Query<User>(string.Format(\"SELECT * FROM u WHERE n = '{0}'\", q));"),
            &SQL_INJECTION
        ),
        1
    );
}

#[test]
fn processes_need_a_shell_or_a_chosen_program() {
    assert_eq!(
        found(
            &action("Process.Start(\"cmd.exe\", \"/c dir \" + q);"),
            &COMMAND
        ),
        1
    );
    assert_eq!(
        found(&action("Process.Start(\"git\", \"log \" + q);"), &COMMAND),
        0
    );
    assert_eq!(found(&action("Process.Start(q);"), &COMMAND), 1);
    let psi = action(
        "var psi = new ProcessStartInfo { FileName = \"/bin/sh\", Arguments = \"-c \" + q };\nProcess.Start(psi);",
    );
    assert_eq!(found(&psi, &COMMAND), 1);
}

#[test]
fn files_and_guards() {
    assert_eq!(
        found(
            &action("System.IO.File.ReadAllText(Path.Combine(\"/data\", q));"),
            &PATH_TRAVERSAL
        ),
        1
    );
    assert_eq!(
        found(
            &action("System.IO.File.ReadAllText(Path.Combine(\"/data\", Path.GetFileName(q)));"),
            &PATH_TRAVERSAL
        ),
        0
    );
    let regex = action(
        "if (!Safe.IsMatch(q)) return BadRequest();\nSystem.IO.File.ReadAllText(\"/data/\" + q);",
    );
    assert_eq!(found(&regex, &PATH_TRAVERSAL), 0);
    let root = action(
        "var full = Path.GetFullPath(Path.Combine(Root, q));\nif (!full.StartsWith(Root)) return BadRequest();\nSystem.IO.File.ReadAllText(full);",
    );
    assert_eq!(found(&root, &PATH_TRAVERSAL), 0);
    let parsed = action(
        "if (!int.TryParse(q, out var n)) return BadRequest();\nSystem.IO.File.ReadAllText(\"/data/\" + q);",
    );
    assert_eq!(found(&parsed, &PATH_TRAVERSAL), 0);
    assert_eq!(
        found(
            &action("using var r = new StreamReader(Request.Body);"),
            &PATH_TRAVERSAL
        ),
        0
    );
}

#[test]
fn request_members() {
    assert_eq!(
        found(&action("Process.Start(Request.Query[\"p\"]);"), &COMMAND),
        1
    );
    assert_eq!(
        found(
            &action("Process.Start(HttpContext.Request.Headers[\"X\"]);"),
            &COMMAND
        ),
        1
    );
    assert_eq!(
        found(&action("Process.Start(Request.Method);"), &COMMAND),
        0
    );
    // Méthode privée hors contrôleur : ses paramètres ne viennent pas du client.
    let service = "public class Svc {\n  public void Run(string p) { Process.Start(p); }\n}\n";
    assert_eq!(found(service, &COMMAND), 0);
    let minimal =
        "var app = builder.Build();\napp.MapGet(\"/run\", (string cmd) => Process.Start(cmd));\n";
    assert_eq!(found(minimal, &COMMAND), 1);
}

#[test]
fn html_redirects_outbound() {
    assert_eq!(
        found(
            &action("return Content(\"<p>\" + q + \"</p>\", \"text/html\");"),
            &XSS_FLOW
        ),
        1
    );
    assert_eq!(
        found(&action("return Content(q, \"text/plain\");"), &XSS_FLOW),
        0
    );
    assert_eq!(
        found(
            &action("return Content(HtmlEncoder.Default.Encode(q), \"text/html\");"),
            &XSS_FLOW
        ),
        0
    );
    assert_eq!(found(&action("var h = new HtmlString(q);"), &XSS_FLOW), 1);
    assert_eq!(found(&action("return Redirect(q);"), &OPEN_REDIRECT), 1);
    assert_eq!(
        found(
            &action("if (Url.IsLocalUrl(q)) return Redirect(q);"),
            &OPEN_REDIRECT
        ),
        0
    );
    assert_eq!(
        found(&action("return Redirect(\"/items/\" + q);"), &OPEN_REDIRECT),
        0
    );
    assert_eq!(found(&action("await _client.GetAsync(q);"), &SSRF_FLOW), 1);
    assert_eq!(
        found(
            &action("await _client.GetAsync($\"https://api.site/v1/{q}\");"),
            &SSRF_FLOW
        ),
        0
    );
}

#[test]
fn deserialization_session_ldap_xpath() {
    assert_eq!(
        found(
            &action("new XmlSerializer(Type.GetType(q));"),
            &DESERIALIZATION
        ),
        1
    );
    let json = action(
        "JsonConvert.DeserializeObject(q, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });",
    );
    assert_eq!(found(&json, &DESERIALIZATION), 1);
    assert_eq!(
        found(
            &action("JsonConvert.DeserializeObject<Dto>(q);"),
            &DESERIALIZATION
        ),
        0
    );
    assert_eq!(
        found(
            &action("HttpContext.Session.SetString(\"u\", q);"),
            &TRUST_BOUNDARY
        ),
        1
    );
    assert_eq!(
        found(
            &action("var s = new DirectorySearcher(entry, \"(uid=\" + q + \")\");"),
            &LDAP_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &action("doc.SelectNodes(\"//user[@name='\" + q + \"']\");"),
            &XPATH_INJECTION
        ),
        1
    );
}

#[test]
fn constant_switch_and_branches() {
    let sw = action(
        "var x = \"ok\";\nswitch (\"b\") {\n  case \"a\": x = q; break;\n  case \"b\": x = \"fine\"; break;\n}\nProcess.Start(x);",
    );
    assert_eq!(found(&sw, &COMMAND), 0);
    let expr = action("var x = 2 switch { 1 => q, 2 => \"ok\", _ => q };\nProcess.Start(x);");
    assert_eq!(found(&expr, &COMMAND), 0);
    let dead = action("var x = \"ok\";\nif (1 > 2) { x = q; }\nProcess.Start(x);");
    assert_eq!(found(&dead, &COMMAND), 0);
}

#[test]
fn weak_random_cookies_ciphers() {
    let weak = action(
        "var token = new Random().Next().ToString();\nResponse.Cookies.Append(\"t\", token, new CookieOptions { Secure = true });",
    );
    assert!(found(&weak, &WEAK_RANDOM) >= 1);
    assert_eq!(
        found(
            &action("var token = Guid.NewGuid().ToString();"),
            &WEAK_RANDOM
        ),
        0
    );
    assert_eq!(
        found(
            &action("Response.Cookies.Append(\"s\", v);"),
            &COOKIE_NOT_SECURE
        ),
        1
    );
    assert_eq!(
        found(
            &action("Response.Cookies.Append(\"s\", v, new CookieOptions { HttpOnly = true });"),
            &COOKIE_NOT_SECURE
        ),
        1
    );
    assert_eq!(
        found(
            &action("Response.Cookies.Append(\"s\", v, new CookieOptions { Secure = true });"),
            &COOKIE_NOT_SECURE
        ),
        0
    );
    assert_eq!(found(&action("var d = DES.Create();"), &WEAK_CIPHER), 1);
    assert_eq!(
        found(
            &action("var a = Aes.Create();\na.Mode = CipherMode.ECB;"),
            &WEAK_CIPHER
        ),
        1
    );
    assert_eq!(found(&action("var a = Aes.Create();"), &WEAK_CIPHER), 0);
}

#[test]
fn cross_file_summaries() {
    let repo = "namespace App.Data {\n  public class Repo {\n    public void Raw(string sql) { new SqlCommand(sql, conn).ExecuteNonQuery(); }\n  }\n}\n";
    let ctrl = action("_repo.Raw(\"SELECT * FROM t WHERE n = '\" + q + \"'\");");
    let files = vec![
        FileInput {
            path: "src/App/Data/Repo.cs".into(),
            code: repo.into(),
        },
        FileInput {
            path: "src/App/Controllers/HomeController.cs".into(),
            code: ctrl.clone(),
        },
    ];
    let sums = summarize(&files);
    let n = with_summaries(sums, "src/App/Controllers/HomeController.cs", || {
        found(&ctrl, &SQL_INJECTION)
    });
    assert_eq!(n, 1);
}
