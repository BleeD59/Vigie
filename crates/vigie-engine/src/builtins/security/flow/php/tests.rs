use crate::builtins::security::flow::*;
use crate::language::Language;
use crate::types::FileInput;

fn found(code: &str, flow: &Flow) -> usize {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&Language::Php.tree_sitter()).unwrap();
    let t = p.parse(code, None).unwrap();
    check(code, Some(&t), Language::Php, flow).len()
}

fn php(body: &str) -> String {
    format!("<?php\n{body}\n")
}

#[test]
fn sql_injection_from_superglobals() {
    let bad = php("$id = $_GET['id'];\nmysqli_query($conn, \"SELECT * FROM t WHERE id = '$id'\");");
    assert_eq!(found(&bad, &SQL_INJECTION), 1);
    let cast =
        php("$id = (int) $_GET['id'];\nmysqli_query($conn, \"SELECT * FROM t WHERE id = $id\");");
    assert_eq!(found(&cast, &SQL_INJECTION), 0);
    let escaped = php(
        "$n = mysqli_real_escape_string($conn, $_POST['n']);\n$pdo->query(\"SELECT * FROM t WHERE n = '$n'\");",
    );
    assert_eq!(found(&escaped, &SQL_INJECTION), 0);
    let bound =
        php("$st = $pdo->prepare('SELECT * FROM t WHERE id = ?');\n$st->execute([$_GET['id']]);");
    assert_eq!(found(&bound, &SQL_INJECTION), 0);
    let laravel =
        php("DB::select(\"SELECT * FROM t WHERE n = '\" . $request->input('n') . \"'\");");
    assert_eq!(found(&laravel, &SQL_INJECTION), 1);
    let raw = php("User::query()->whereRaw('name = \"' . request('n') . '\"')->get();");
    assert_eq!(found(&raw, &SQL_INJECTION), 1);
}

#[test]
fn xss_echo_print_and_short_tags() {
    assert_eq!(found(&php("echo 'Hi ' . $_POST['name'];"), &XSS_FLOW), 1);
    assert_eq!(
        found(
            &php("echo htmlspecialchars($_POST['name'], ENT_QUOTES);"),
            &XSS_FLOW
        ),
        0
    );
    assert_eq!(found("<p><?= $_GET['q'] ?></p>\n", &XSS_FLOW), 1);
    assert_eq!(found("<p><?= esc_html($_GET['q']) ?></p>\n", &XSS_FLOW), 0);
    assert_eq!(found(&php("print $_COOKIE['c'];"), &XSS_FLOW), 1);
    assert_eq!(found(&php("die('Erreur : ' . $_GET['e']);"), &XSS_FLOW), 1);
    // Format numérique : `%d` ne laisse passer qu'un nombre.
    assert_eq!(
        found(&php("printf('%d articles', $_GET['n']);"), &XSS_FLOW),
        0
    );
}

#[test]
fn command_and_code_injection() {
    assert_eq!(found(&php("system('ping ' . $_GET['host']);"), &COMMAND), 1);
    assert_eq!(
        found(
            &php("system('ping ' . escapeshellarg($_GET['host']));"),
            &COMMAND
        ),
        0
    );
    assert_eq!(found(&php("$out = `ls {$_GET['dir']}`;"), &COMMAND), 1);
    assert_eq!(
        found(
            &php("eval('$x = ' . $_POST['code'] . ';');"),
            &CODE_INJECTION
        ),
        1
    );
    assert_eq!(found(&php("$f = $_GET['fn'];\n$f();"), &CODE_INJECTION), 1);
    let closure = php("$v = $_GET['v'];\nif ($v instanceof Closure) { $v($q); }");
    assert_eq!(found(&closure, &CODE_INJECTION), 0);
}

#[test]
fn file_inclusion_and_paths() {
    assert_eq!(
        found(&php("include($_GET['page'] . '.php');"), &PATH_TRAVERSAL),
        1
    );
    assert_eq!(
        found(
            &php("readfile('/data/' . basename($_GET['f']));"),
            &PATH_TRAVERSAL
        ),
        0
    );
    let guarded = php(
        "$f = $_GET['f'];\nif (!preg_match('/^[a-z0-9_]+$/', $f)) { die('bad'); }\nreadfile('/data/' . $f);",
    );
    assert_eq!(found(&guarded, &PATH_TRAVERSAL), 0);
    let dots = php(
        "$f = $_GET['f'];\nif (strpos($f, '..') !== false) { exit; }\nreadfile('/data/' . $f);",
    );
    assert_eq!(found(&dots, &PATH_TRAVERSAL), 0);
    let tmp = php("move_uploaded_file($_FILES['a']['tmp_name'], '/up/' . $_FILES['a']['name']);");
    assert_eq!(found(&tmp, &PATH_TRAVERSAL), 1);
}

#[test]
fn guards_on_array_elements_and_alternatives() {
    let octets = php("$o = explode('.', $_REQUEST['ip']);\n\
         if (is_numeric($o[0]) && is_numeric($o[1])) {\n  $t = $o[0] . '.' . $o[1];\n  shell_exec('ping ' . $t);\n}");
    assert_eq!(found(&octets, &COMMAND), 0);
    let ext = php(
        "$e = $_GET['e'];\nif (strtolower($e) == 'jpg' || strtolower($e) == 'png') {\n  readfile('/i/x.' . $e);\n}",
    );
    assert_eq!(found(&ext, &PATH_TRAVERSAL), 0);
}

#[test]
fn constant_branches_switch_and_match() {
    let dead = php("$p = $_GET['p'];\n$x = 'safe';\nif (1 > 2) { $x = $p; }\nsystem($x);");
    assert_eq!(found(&dead, &COMMAND), 0);
    let sw = php(
        "$p = $_GET['p'];\nswitch ('b') {\n  case 'a': $x = $p; break;\n  case 'b': $x = 'ok'; break;\n  default: $x = $p;\n}\nsystem($x);",
    );
    assert_eq!(found(&sw, &COMMAND), 0);
    let fall = php(
        "$p = $_GET['p'];\nswitch ('a') {\n  case 'a':\n  case 'b': $x = $p; break;\n}\nsystem($x);",
    );
    assert_eq!(found(&fall, &COMMAND), 1);
    let m =
        php("$p = $_GET['p'];\n$x = match(2) { 1 => $p, 2 => 'ok', default => $p };\nsystem($x);");
    assert_eq!(found(&m, &COMMAND), 0);
}

#[test]
fn arrays_keep_keys() {
    let code =
        php("$a = ['safe' => 'ls', 'bad' => $_GET['c']];\nsystem($a['safe']);\nsystem($a['bad']);");
    assert_eq!(found(&code, &COMMAND), 1);
    let pushed = php("$a = [];\n$a[] = 'ls';\n$a[] = $_GET['c'];\nsystem($a[0]);");
    assert_eq!(found(&pushed, &COMMAND), 0);
}

#[test]
fn functions_inlined_with_arguments() {
    let code = php("function show($x) { echo $x; }\nshow($_GET['z']);\nshow('ok');");
    assert_eq!(found(&code, &XSS_FLOW), 1);
    let closure = php("$id = $_GET['id'];\n$f = function () use ($id) { system($id); };");
    assert_eq!(found(&closure, &COMMAND), 1);
}

#[test]
fn redirects_need_a_client_chosen_host() {
    assert_eq!(
        found(
            &php("header('Location: ' . $_GET['next']);"),
            &OPEN_REDIRECT
        ),
        1
    );
    assert_eq!(
        found(
            &php("header('Location: /home?x=' . $_GET['next']);"),
            &OPEN_REDIRECT
        ),
        0
    );
    assert_eq!(
        found(&php("header('X-Id: ' . $_GET['next']);"), &OPEN_REDIRECT),
        0
    );
    assert_eq!(
        found(
            &php("wp_redirect(admin_url('edit.php?p=' . $_GET['p']));"),
            &OPEN_REDIRECT
        ),
        0
    );
    assert_eq!(
        found(
            &php("return redirect($request->input('to'));"),
            &OPEN_REDIRECT
        ),
        1
    );
}

#[test]
fn laravel_and_symfony_requests() {
    assert_eq!(
        found(&php("system($request->query->get('c'));"), &COMMAND),
        1
    );
    assert_eq!(
        found(&php("system($request->attributes->get('c'));"), &COMMAND),
        0
    );
    assert_eq!(found(&php("system($request->name);"), &COMMAND), 1);
    assert_eq!(found(&php("system($request->user()->name);"), &COMMAND), 0);
    // Lecture en base : le résultat n'est pas l'entrée de l'utilisateur.
    assert_eq!(
        found(
            &php("$u = User::find($request->id);\necho $u->name;"),
            &XSS_FLOW
        ),
        0
    );
}

#[test]
fn session_deserialization_ssrf() {
    assert_eq!(
        found(&php("$_SESSION['u'] = $_GET['u'];"), &TRUST_BOUNDARY),
        1
    );
    assert_eq!(
        found(&php("$d = unserialize($_COOKIE['d']);"), &DESERIALIZATION),
        1
    );
    assert_eq!(
        found(
            &php("$d = unserialize($_COOKIE['d'], ['allowed_classes' => false]);"),
            &DESERIALIZATION
        ),
        0
    );
    assert_eq!(
        found(
            &php("curl_setopt($ch, CURLOPT_URL, $_GET['u']);"),
            &SSRF_FLOW
        ),
        1
    );
    assert_eq!(
        found(
            &php("curl_setopt($ch, CURLOPT_URL, 'https://api.site/v1?q=' . $_GET['q']);"),
            &SSRF_FLOW
        ),
        0
    );
    assert_eq!(
        found(&php("$client->request('GET', $_POST['url']);"), &SSRF_FLOW),
        1
    );
}

#[test]
fn weak_random_cookies_and_ciphers() {
    assert_eq!(found(&php("$token = md5(mt_rand());"), &WEAK_RANDOM), 1);
    assert_eq!(
        found(&php("$token = bin2hex(random_bytes(16));"), &WEAK_RANDOM),
        0
    );
    assert_eq!(found(&php("setcookie('s', $v);"), &COOKIE_NOT_SECURE), 1);
    assert_eq!(
        found(
            &php("setcookie('s', $v, 0, '/', '', true, true);"),
            &COOKIE_NOT_SECURE
        ),
        0
    );
    assert_eq!(
        found(
            &php("setcookie('s', $v, ['secure' => true, 'httponly' => true]);"),
            &COOKIE_NOT_SECURE
        ),
        0
    );
    assert_eq!(
        found(
            &php("setcookie('s', $v, ['httponly' => true]);"),
            &COOKIE_NOT_SECURE
        ),
        1
    );
    assert_eq!(
        found(
            &php("openssl_encrypt($d, 'aes-128-ecb', $k);"),
            &WEAK_CIPHER
        ),
        1
    );
    assert_eq!(
        found(
            &php("openssl_encrypt($d, 'aes-256-gcm', $k, 0, $iv, $tag);"),
            &WEAK_CIPHER
        ),
        0
    );
}

#[test]
fn cross_file_summaries() {
    let lib =
        "<?php\nclass Repo {\n  public function raw($sql) { return $this->pdo->query($sql); }\n}\n";
    let app = php("$r = new Repo();\n$r->raw('SELECT * FROM t WHERE n = ' . $_GET['n']);");
    let files = vec![
        FileInput {
            path: "src/Repo.php".into(),
            code: lib.into(),
        },
        FileInput {
            path: "public/index.php".into(),
            code: app.clone(),
        },
    ];
    let sums = summarize(&files);
    let n = with_summaries(sums, "public/index.php", || found(&app, &SQL_INJECTION));
    assert_eq!(n, 1);
}

/// Analyse `app` avec les résumés de `lib` et `app`.
fn with_lib(lib: &str, app: &str, flow: &Flow) -> usize {
    let files = vec![
        FileInput {
            path: "inc/lib.php".into(),
            code: lib.into(),
        },
        FileInput {
            path: "admin/page.php".into(),
            code: app.into(),
        },
    ];
    let sums = summarize(&files);
    with_summaries(sums, "admin/page.php", || found(app, flow))
}

#[test]
fn validators_defined_in_the_project() {
    // Renvoie une erreur tant que le chemin n'est pas sûr (WordPress).
    let lib = "<?php\nfunction validate_plugin($plugin) {\n  if (validate_file($plugin)) { return new WP_Error('invalid'); }\n  return 0;\n}\n\
               function is_safe_name($n) {\n  if (!preg_match('/^[a-z]+$/', $n)) { return false; }\n  return true;\n}\n\
               function check_nothing($n) {\n  if (strlen($n) > 3) { return false; }\n  return true;\n}\n";
    let error_style = php(
        "$p = $_GET['p'];\nif (is_wp_error(validate_plugin($p))) { return; }\ninclude WP_PLUGIN_DIR . '/' . $p;",
    );
    assert_eq!(with_lib(lib, &error_style, &PATH_TRAVERSAL), 0);
    let stored = php(
        "$p = $_GET['p'];\n$valid = validate_plugin($p);\nif (is_wp_error($valid)) { return $valid; }\ninclude WP_PLUGIN_DIR . '/' . $p;",
    );
    assert_eq!(with_lib(lib, &stored, &PATH_TRAVERSAL), 0);
    let boolean = php("$n = $_GET['n'];\nif (!is_safe_name($n)) { die(); }\nreadfile('/d/' . $n);");
    assert_eq!(with_lib(lib, &boolean, &PATH_TRAVERSAL), 0);
    // Un WP_Error est vrai : `if (validate_plugin($p))` ne prouve rien.
    let truthy = php("$p = $_GET['p'];\nif (validate_plugin($p)) { include '/x/' . $p; }");
    assert_eq!(with_lib(lib, &truthy, &PATH_TRAVERSAL), 1);
    // Une vérification de longueur ne valide pas le contenu.
    let weak = php("$n = $_GET['n'];\nif (!check_nothing($n)) { die(); }\nreadfile('/d/' . $n);");
    assert_eq!(with_lib(lib, &weak, &PATH_TRAVERSAL), 1);
}
