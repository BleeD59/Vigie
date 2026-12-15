use crate::builtins::security::flow::*;
use crate::language::Language;
use crate::types::FileInput;

fn found(code: &str, flow: &Flow) -> usize {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&Language::Java.tree_sitter()).unwrap();
    let t = p.parse(code, None).unwrap();
    check(code, Some(&t), Language::Java, flow).len()
}

/// Servlet `doPost` autour du corps donné.
fn servlet(body: &str) -> String {
    format!(
        "class T extends HttpServlet {{\n  public void doPost(HttpServletRequest request, \
         HttpServletResponse response) throws Exception {{\n{body}\n  }}\n}}\n"
    )
}

#[test]
fn sql_injection_from_parameter_and_prepared_statement() {
    let bad = servlet(
        "String id = request.getParameter(\"id\");\n\
         String sql = \"SELECT * FROM t WHERE id = '\" + id + \"'\";\n\
         java.sql.Statement statement = conn.createStatement();\n\
         statement.executeQuery(sql);",
    );
    assert_eq!(found(&bad, &SQL_INJECTION), 1);
    let good = servlet(
        "String id = request.getParameter(\"id\");\n\
         java.sql.PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM t WHERE id = ?\");\n\
         ps.setString(1, id);\n\
         ps.executeQuery();",
    );
    assert_eq!(found(&good, &SQL_INJECTION), 0);
}

#[test]
fn execute_only_on_data_access_objects() {
    // `super.execute(x)` / `executor.execute(x)` : pas du SQL.
    let code = servlet(
        "String f = request.getParameter(\"f\");\n\
         super.execute(f);\n\
         executor.execute(f);",
    );
    assert_eq!(found(&code, &SQL_INJECTION), 0);
    let code = servlet(
        "statement.execute(\"DELETE FROM t WHERE x='\" + request.getParameter(\"x\") + \"'\");",
    );
    assert_eq!(found(&code, &SQL_INJECTION), 1);
}

#[test]
fn dead_branch_and_constant_switch_are_pruned() {
    let code = servlet(
        "String p = request.getParameter(\"p\");\n\
         String bar = \"safe\";\n\
         int num = 106;\n\
         bar = (7 * 18) + num > 200 ? \"constant\" : p;\n\
         Runtime.getRuntime().exec(bar);",
    );
    assert_eq!(found(&code, &COMMAND), 0);
    let code = servlet(
        "String p = request.getParameter(\"p\");\n\
         String bar;\n\
         switch ('B') {\n  case 'A': bar = p; break;\n  case 'B': bar = \"bob\"; break;\n  default: bar = p;\n}\n\
         Runtime.getRuntime().exec(bar);",
    );
    assert_eq!(found(&code, &COMMAND), 0);
}

#[test]
fn collections_keep_track_of_positions() {
    let code = servlet(
        "String p = request.getParameter(\"p\");\n\
         java.util.List<String> l = new java.util.ArrayList<>();\n\
         l.add(\"safe\");\n\
         l.add(p);\n\
         l.add(\"moresafe\");\n\
         l.remove(0);\n\
         String bar = l.get(1);\n\
         new java.io.File(bar);",
    );
    // Après `remove(0)` : [p, \"moresafe\"] ; l'élément 1 est la constante.
    assert_eq!(found(&code, &PATH_TRAVERSAL), 0);
    let code = servlet(
        "String p = request.getParameter(\"p\");\n\
         java.util.Map<String, Object> m = new java.util.HashMap<>();\n\
         m.put(\"a\", \"safe\");\n\
         m.put(\"b\", p);\n\
         new java.io.File((String) m.get(\"b\"));",
    );
    assert_eq!(found(&code, &PATH_TRAVERSAL), 1);
}

#[test]
fn encoders_sanitize_their_own_flow() {
    let code = servlet(
        "String p = request.getParameter(\"p\");\n\
         response.getWriter().println(org.owasp.esapi.ESAPI.encoder().encodeForHTML(p));",
    );
    assert_eq!(found(&code, &XSS_FLOW), 0);
    let code = servlet("response.getWriter().println(request.getParameter(\"p\"));");
    assert_eq!(found(&code, &XSS_FLOW), 1);
}

#[test]
fn spring_parameters_by_type() {
    let code = "class C {\n  String a(@RequestParam String name) {\n    \
                return jdbcTemplate.queryForObject(\"SELECT x FROM t WHERE n='\" + name + \"'\", String.class);\n  }\n\
                String b(@PathVariable Long id) {\n    \
                return jdbcTemplate.queryForObject(\"SELECT x FROM t WHERE id=\" + id, String.class);\n  }\n}\n";
    assert_eq!(found(code, &SQL_INJECTION), 1);
}

#[test]
fn request_object_passed_to_a_library_is_not_data() {
    let code = servlet(
        "String url = Servlets.domain(WebUtils.toHttp(request)) + \"/home\";\n\
         response.sendRedirect(url);",
    );
    assert_eq!(found(&code, &OPEN_REDIRECT), 0);
    let code = servlet("response.sendRedirect(request.getParameter(\"next\"));");
    assert_eq!(found(&code, &OPEN_REDIRECT), 1);
}

#[test]
fn ssrf_at_connection_not_at_url_parsing() {
    let code = servlet(
        "java.net.URI u = java.net.URI.create(request.getHeader(\"Origin\"));\n\
         String host = u.getHost();",
    );
    assert_eq!(found(&code, &SSRF_FLOW), 0);
    let code = servlet(
        "java.net.URL u = new java.net.URL(request.getParameter(\"u\"));\n\
         u.openStream();",
    );
    assert_eq!(found(&code, &SSRF_FLOW), 1);
}

#[test]
fn path_guards() {
    let code = servlet(
        "String name = request.getParameter(\"f\");\n\
         java.nio.file.Path dir = java.nio.file.Paths.get(\"/data\");\n\
         java.nio.file.Path f = dir.resolve(name).normalize();\n\
         if (!f.startsWith(dir)) { return; }\n\
         java.nio.file.Files.readAllBytes(f);",
    );
    assert_eq!(found(&code, &PATH_TRAVERSAL), 0);
    let code = servlet(
        "String name = request.getParameter(\"f\");\n\
         java.nio.file.Path f = dir.resolve(name).normalize();\n\
         if (!dir.equals(f.getParent())) { return; }\n\
         java.nio.file.Files.copy(in, f);",
    );
    assert_eq!(found(&code, &PATH_TRAVERSAL), 0);
}

#[test]
fn weak_random_reaches_cookie_but_secure_random_does_not() {
    let code = servlet(
        "java.util.Random r = new java.util.Random();\n\
         String v = Long.toString(r.nextLong());\n\
         javax.servlet.http.Cookie c = new javax.servlet.http.Cookie(\"rememberMe\", v);",
    );
    assert_eq!(found(&code, &WEAK_RANDOM), 1);
    let code = servlet(
        "java.security.SecureRandom secureRandomGenerator = java.security.SecureRandom.getInstance(\"SHA1PRNG\");\n\
         String v = Long.toString(secureRandomGenerator.nextLong());\n\
         request.getSession().setAttribute(\"token\", v);",
    );
    assert_eq!(found(&code, &WEAK_RANDOM), 0);
}

#[test]
fn weak_ciphers_and_modes() {
    for (alg, n) in [
        ("DES/CBC/PKCS5Padding", 1),
        ("DESede/ECB/PKCS5Padding", 1),
        ("AES/ECB/PKCS5Padding", 1),
        ("AES", 1),
        ("AES/GCM/NoPadding", 0),
        ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", 0),
    ] {
        let code = servlet(&format!(
            "javax.crypto.Cipher c = javax.crypto.Cipher.getInstance(\"{alg}\");"
        ));
        assert_eq!(found(&code, &WEAK_CIPHER), n, "{alg}");
    }
    let code = servlet("javax.crypto.KeyGenerator.getInstance(\"AES\").generateKey();");
    assert_eq!(found(&code, &WEAK_CIPHER), 0);
}

#[test]
fn weak_hashes() {
    for (alg, n) in [
        ("MD5", 1),
        ("SHA-1", 1),
        ("sha1", 1),
        ("SHA-256", 0),
        ("SHA-512", 0),
    ] {
        let code = servlet(&format!(
            "java.security.MessageDigest.getInstance(\"{alg}\");"
        ));
        assert_eq!(found(&code, &WEAK_HASH), n, "{alg}");
    }
    assert_eq!(found(&servlet("DigestUtils.md5Hex(x);"), &WEAK_HASH), 1);
    assert_eq!(
        found(&servlet("Sha512DigestUtils.shaHex(x);"), &WEAK_HASH),
        0
    );
    // Le nom vient d'une variable à valeur connue.
    let code = servlet("String a = \"MD5\";\njava.security.MessageDigest.getInstance(a);");
    assert_eq!(found(&code, &WEAK_HASH), 1);
}

fn props_project(java: &str, resources: &[(&str, &str)]) -> usize {
    let mut files: Vec<FileInput> = resources
        .iter()
        .map(|(path, code)| FileInput {
            path: (*path).into(),
            code: (*code).into(),
        })
        .collect();
    files.push(FileInput {
        path: "src/main/java/T.java".into(),
        code: java.to_owned(),
    });
    let sums = summarize(&files);
    with_summaries(sums, "src/main/java/T.java", || found(java, &WEAK_HASH))
}

#[test]
fn empty_properties_return_the_default() {
    // Revue externe, constat 04 : une instance jamais chargée est vide
    // (java.util.Properties), le fichier du projet ne la concerne pas.
    let java = servlet(
        "java.util.Properties p = new java.util.Properties();\n\
         String alg = p.getProperty(\"hashAlg1\", \"SHA-512\");\n\
         java.security.MessageDigest.getInstance(alg);",
    );
    assert_eq!(found(&java, &WEAK_HASH), 0);
    let res = [(
        "src/main/resources/app.properties",
        "# config\nhashAlg1=MD5\n",
    )];
    assert_eq!(props_project(&java, &res), 0);
}

#[test]
fn loaded_properties_use_the_named_resource() {
    let java = servlet(
        "java.util.Properties p = new java.util.Properties();\n\
         p.load(this.getClass().getClassLoader().getResourceAsStream(\"app.properties\"));\n\
         String alg = p.getProperty(\"hashAlg1\", \"SHA-512\");\n\
         java.security.MessageDigest.getInstance(alg);",
    );
    let app = ("src/main/resources/app.properties", "hashAlg1=MD5\n");
    let other = (
        "other/src/main/resources/other.properties",
        "hashAlg1=SHA-256\n",
    );
    assert_eq!(props_project(&java, &[app]), 1);
    // Un autre fichier ne compte pas, quel que soit l'ordre.
    assert_eq!(props_project(&java, &[other, app]), 1);
    assert_eq!(props_project(&java, &[app, other]), 1);
    assert_eq!(props_project(&java, &[other]), 0);
}

#[test]
fn diverging_modules_give_an_unknown_value() {
    // Deux modules, même nom de ressource, valeurs différentes : inconnu, donc
    // le défaut constant, quel que soit l'ordre des fichiers.
    let java = servlet(
        "java.util.Properties p = new java.util.Properties();\n\
         p.load(new java.io.FileInputStream(\"conf/app.properties\"));\n\
         String alg = p.getProperty(\"hashAlg1\", \"SHA-512\");\n\
         java.security.MessageDigest.getInstance(alg);",
    );
    let a = ("a/conf/app.properties", "hashAlg1=MD5\n");
    let b = ("b/conf/app.properties", "hashAlg1=SHA-512\n");
    assert_eq!(props_project(&java, &[a, b]), 0);
    assert_eq!(props_project(&java, &[b, a]), 0);
}

#[test]
fn set_property_overrides_the_file() {
    let java = servlet(
        "java.util.Properties p = new java.util.Properties();\n\
         p.setProperty(\"hashAlg1\", \"MD5\");\n\
         java.security.MessageDigest.getInstance(p.getProperty(\"hashAlg1\", \"SHA-512\"));",
    );
    assert_eq!(found(&java, &WEAK_HASH), 1);
}

#[test]
fn cookies_without_secure() {
    let insecure = servlet(
        "javax.servlet.http.Cookie c = new javax.servlet.http.Cookie(\"k\", \"v\");\n\
         c.setSecure(false);\n\
         response.addCookie(c);",
    );
    assert_eq!(found(&insecure, &COOKIE_NOT_SECURE), 1);
    let unset = servlet("Cookie c = new Cookie(\"k\", \"v\");\nresponse.addCookie(c);");
    assert_eq!(found(&unset, &COOKIE_NOT_SECURE), 1);
    let secure = servlet(
        "Cookie c = new Cookie(\"k\", \"v\");\n\
         c.setSecure(true);\n\
         c.setHttpOnly(true);\n\
         response.addCookie(c);",
    );
    assert_eq!(found(&secure, &COOKIE_NOT_SECURE), 0);
    // Valeur décidée à l'exécution : on ne présume pas.
    let dynamic = servlet(
        "Cookie c = new Cookie(\"k\", \"v\");\nc.setSecure(request.isSecure());\nresponse.addCookie(c);",
    );
    assert_eq!(found(&dynamic, &COOKIE_NOT_SECURE), 0);
}

#[test]
fn ldap_search_only_on_directory_contexts() {
    let code = servlet(
        "String u = request.getParameter(\"u\");\n\
         ctx.search(\"ou=users\", \"(uid=\" + u + \")\", controls);",
    );
    assert_eq!(found(&code, &LDAP_INJECTION), 1);
    let code = servlet("service.search(user, request.getParameter(\"t\"));");
    assert_eq!(found(&code, &LDAP_INJECTION), 0);
}

#[test]
fn service_reads_return_stored_data() {
    let code = servlet(
        "String id = request.getParameter(\"id\");\n\
         User u = userRepository.findById(id);\n\
         response.getWriter().println(u.getName());",
    );
    assert_eq!(found(&code, &XSS_FLOW), 0);
    // Une classe utilitaire n'est pas un dépôt : `Paths.get(x)` garde la donnée.
    let code = servlet(
        "java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(request.getParameter(\"f\")));",
    );
    assert_eq!(found(&code, &PATH_TRAVERSAL), 1);
}
