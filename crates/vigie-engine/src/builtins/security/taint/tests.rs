use super::*;
use crate::language::Language;

fn parse(code: &str, lang: Language) -> Tree {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&lang.tree_sitter()).unwrap();
    p.parse(code, None).unwrap()
}

fn n(code: &str, lang: Language, f: fn(&str, Option<&Tree>, Language) -> Vec<Issue>) -> usize {
    let t = parse(code, lang);
    f(code, Some(&t), lang).len()
}

#[test]
fn command_injection_direct_and_via_var() {
    let js = Language::JavaScript;
    // direct : source sur la ligne du sink
    assert_eq!(
        n(
            "function h(req){\n  exec(req.body.cmd)\n}",
            js,
            check_command_injection
        ),
        1
    );
    // via variable (vraie propagation)
    assert_eq!(
        n(
            "function h(req){\n  const c = req.query.c\n  exec(c)\n}",
            js,
            check_command_injection
        ),
        1
    );
    // multi-hop a -> b -> sink
    assert_eq!(
        n(
            "function h(req){\n  const a = req.body.x\n  const b = a\n  execSync(b)\n}",
            js,
            check_command_injection
        ),
        1
    );
}

#[test]
fn command_injection_sanitized_and_benign_are_clean() {
    let js = Language::JavaScript;
    // assaini
    assert_eq!(
        n(
            "function h(req){\n  exec(parseInt(req.body.n))\n}",
            js,
            check_command_injection
        ),
        0
    );
    // entrée constante
    assert_eq!(
        n(
            "function h(){\n  exec('ls -la')\n}",
            js,
            check_command_injection
        ),
        0
    );
    // source jamais reliée au sink
    assert_eq!(
        n(
            "function h(req){\n  const x = req.body.x\n  exec('git status')\n}",
            js,
            check_command_injection
        ),
        0
    );
}

#[test]
fn code_injection_eval() {
    let js = Language::JavaScript;
    assert_eq!(
        n(
            "function h(req){\n  eval(req.query.code)\n}",
            js,
            check_code_injection
        ),
        1
    );
    assert_eq!(
        n("function h(){\n  eval('1+1')\n}", js, check_code_injection),
        0
    );
}

#[test]
fn xss_innerhtml() {
    let js = Language::JavaScript;
    assert_eq!(
        n(
            "function h(req){\n  el.innerHTML = req.body.html\n}",
            js,
            check_xss
        ),
        1
    );
    assert_eq!(
        n(
            "function h(req){\n  const s = req.query.s\n  document.write(s)\n}",
            js,
            check_xss
        ),
        1
    );
    assert_eq!(
        n(
            "function h(){\n  el.innerHTML = '<b>ok</b>'\n}",
            js,
            check_xss
        ),
        0
    );
}

#[test]
fn sql_concat_flagged_parameterized_clean() {
    let js = Language::JavaScript;
    // concaténation via variable → injection
    assert_eq!(
        n(
            "function h(req){\n  const q = 'SELECT * FROM u WHERE id=' + req.params.id\n  db.query(q)\n}",
            js,
            check_sql_injection
        ),
        1
    );
    // requête paramétrée → propre (input passé en paramètre lié)
    assert_eq!(
        n(
            "function h(req){\n  db.query('SELECT * FROM u WHERE id=?', [req.params.id])\n}",
            js,
            check_sql_injection
        ),
        0
    );
}

#[test]
fn python_command_injection() {
    let py = Language::Python;
    assert_eq!(
        n(
            "def h(request):\n    os.system(request.args.get('c'))\n",
            py,
            check_command_injection
        ),
        1
    );
    assert_eq!(
        n(
            "def h(request):\n    cmd = request.form['c']\n    subprocess.run(cmd)\n",
            py,
            check_command_injection
        ),
        1
    );
}

#[test]
fn scopes_do_not_bleed_between_functions() {
    let js = Language::JavaScript;
    // `x` souillé dans f, mais exec(x) est dans g avec un x propre → pas de flag
    let code = "function f(req){\n  const x = req.body.x\n}\nfunction g(){\n  const x = 'safe'\n  exec(x)\n}";
    assert_eq!(n(code, js, check_command_injection), 0);
}
