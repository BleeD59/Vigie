use crate::builtins::security::flow::*;
use crate::language::Language;

fn found_in(code: &str, lang: Language, flow: &Flow) -> usize {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&lang.tree_sitter()).unwrap();
    let t = p.parse(code, None).unwrap();
    check(code, Some(&t), lang, flow).len()
}

fn found(code: &str, flow: &Flow) -> usize {
    found_in(code, Language::JavaScript, flow)
}

/// Gestionnaire Express autour du corps donné.
fn route(body: &str) -> String {
    format!("app.post('/x', async (req, res) => {{\n{body}\n}});\n")
}

#[test]
fn command_injection_direct_propagated_and_sanitized() {
    assert_eq!(
        found("function h(req){\n  exec(req.body.cmd)\n}", &COMMAND),
        1
    );
    assert_eq!(
        found(
            "function h(req){\n  const c = req.query.c\n  exec(c)\n}",
            &COMMAND
        ),
        1
    );
    assert_eq!(
        found(
            "function h(req){\n  const a = req.body.x\n  const b = a\n  execSync(b)\n}",
            &COMMAND
        ),
        1
    );
    assert_eq!(
        found(
            "function h(req){\n  exec(parseInt(req.body.n))\n}",
            &COMMAND
        ),
        0
    );
    assert_eq!(found("function h(){\n  exec('ls -la')\n}", &COMMAND), 0);
    assert_eq!(
        found(
            "function h(req){\n  const x = req.body.x\n  exec('git status')\n}",
            &COMMAND
        ),
        0
    );
    // RegExp.prototype.exec n'est pas child_process.exec.
    assert_eq!(
        found(&route("const m = /a(b)/.exec(req.query.s);"), &COMMAND),
        0
    );
    assert_eq!(found(&route("spawn('ls', [req.query.dir]);"), &COMMAND), 0);
    assert_eq!(
        found(
            &route("spawn('sh', ['-c', `ls ${req.query.dir}`]);"),
            &COMMAND
        ),
        1
    );
    assert_eq!(
        found(
            &route("spawn('ls', [req.query.dir], { shell: true });"),
            &COMMAND
        ),
        1
    );
}

#[test]
fn code_injection() {
    assert_eq!(
        found(
            "function h(req){\n  eval(req.query.code)\n}",
            &CODE_INJECTION
        ),
        1
    );
    assert_eq!(found("function h(){\n  eval('1+1')\n}", &CODE_INJECTION), 0);
    assert_eq!(
        found(
            &route("const f = new Function(req.body.src);"),
            &CODE_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &route("setTimeout(() => run(req.body.x), 10);"),
            &CODE_INJECTION
        ),
        0
    );
}

#[test]
fn xss_dom_and_responses() {
    assert_eq!(
        found(
            "function h(req){\n  el.innerHTML = req.body.html\n}",
            &XSS_FLOW
        ),
        1
    );
    assert_eq!(
        found(
            "function h(req){\n  const s = req.query.s\n  document.write(s)\n}",
            &XSS_FLOW
        ),
        1
    );
    assert_eq!(
        found("function h(){\n  el.innerHTML = '<b>ok</b>'\n}", &XSS_FLOW),
        0
    );
    assert_eq!(
        found(
            "const q = new URLSearchParams(location.search).get('q');\nel.innerHTML = q;",
            &XSS_FLOW
        ),
        1
    );
    assert_eq!(
        found(&route("res.send(`<p>${req.query.name}</p>`);"), &XSS_FLOW),
        1
    );
    assert_eq!(
        found(
            &route("res.status(200).send('Hi ' + req.query.name);"),
            &XSS_FLOW
        ),
        1
    );
    assert_eq!(
        found(
            &route("res.send(`<p>${escapeHtml(req.query.name)}</p>`);"),
            &XSS_FLOW
        ),
        0
    );
    assert_eq!(
        found(&route("res.send({ name: req.query.name });"), &XSS_FLOW),
        0
    );
    assert_eq!(
        found(&route("res.json({ name: req.query.name });"), &XSS_FLOW),
        0
    );
}

#[test]
fn react_dangerously_set_inner_html() {
    let code = "function P({ html }) {\n  const q = new URLSearchParams(location.search).get('h');\n  return <div dangerouslySetInnerHTML={{ __html: q }} />;\n}";
    assert_eq!(found(code, &XSS_FLOW), 1);
    let safe =
        "function P() {\n  return <div dangerouslySetInnerHTML={{ __html: '<b>x</b>' }} />;\n}";
    assert_eq!(found(safe, &XSS_FLOW), 0);
}

#[test]
fn sql_concat_flagged_parameterized_clean() {
    assert_eq!(
        found(
            "function h(req){\n  const q = 'SELECT * FROM u WHERE id=' + req.params.id\n  db.query(q)\n}",
            &SQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            "function h(req){\n  db.query('SELECT * FROM u WHERE id=?', [req.params.id])\n}",
            &SQL_INJECTION
        ),
        0
    );
    assert_eq!(
        found(
            &route("await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a = '${req.body.a}'`);"),
            &SQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &route("await sql`SELECT * FROM t WHERE a = ${req.body.a}`;"),
            &SQL_INJECTION
        ),
        0
    );
    // `map.get(k)` n'est pas une requête.
    assert_eq!(
        found(&route("const v = cache.get(req.query.k);"), &SQL_INJECTION),
        0
    );
    assert_eq!(
        found(
            &route("db.all(`SELECT * FROM t WHERE a = ${req.query.a}`);"),
            &SQL_INJECTION
        ),
        1
    );
}

#[test]
fn nosql_objects_from_the_request() {
    assert_eq!(
        found(
            &route("const u = await User.findOne({ name: req.body.name, pass: req.body.pass });"),
            &NOSQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &route("const u = await User.findOne({ name: String(req.body.name) });"),
            &NOSQL_INJECTION
        ),
        0
    );
    assert_eq!(
        found(
            &route("const u = await User.findOne({ name: `${req.body.name}` });"),
            &NOSQL_INJECTION
        ),
        0
    );
    assert_eq!(
        found(
            &route("const users = items.find(i => i.id === req.query.id);"),
            &NOSQL_INJECTION
        ),
        0
    );
    assert_eq!(
        found(
            &route("const a = await Address.findOne({ where: { id: req.body.id } });"),
            &NOSQL_INJECTION
        ),
        0
    );
    let lookup =
        "const user = sessions.get(req.cookies.token);\nfs.writeFile(`/up/${user.id}.png`, buf);";
    assert_eq!(found(&route(lookup), &PATH_TRAVERSAL), 0);
    assert_eq!(
        found(
            &route("const r = await reviews.findOne({ _id: req.params.id });"),
            &NOSQL_INJECTION
        ),
        0
    );
}

#[test]
fn files_redirects_and_ssrf() {
    assert_eq!(
        found(
            &route("fs.readFile(path.join(__dirname, req.query.f), cb);"),
            &PATH_TRAVERSAL
        ),
        1
    );
    assert_eq!(
        found(
            &route("fs.readFile(path.join(__dirname, path.basename(req.query.f)), cb);"),
            &PATH_TRAVERSAL
        ),
        0
    );
    assert_eq!(
        found(
            &route("res.sendFile(req.query.f, { root: __dirname + '/public' });"),
            &PATH_TRAVERSAL
        ),
        0
    );
    assert_eq!(
        found(&route("res.sendFile(req.query.f);"), &PATH_TRAVERSAL),
        1
    );
    assert_eq!(
        found(&route("res.redirect(req.query.next);"), &OPEN_REDIRECT),
        1
    );
    assert_eq!(
        found(
            &route("res.redirect(`/items/${req.query.id}`);"),
            &OPEN_REDIRECT
        ),
        0
    );
    assert_eq!(
        found(&route("res.redirect(302, req.query.next);"), &OPEN_REDIRECT),
        1
    );
    assert_eq!(
        found(
            "location.href = new URLSearchParams(location.search).get('next');",
            &OPEN_REDIRECT
        ),
        1
    );
    assert_eq!(
        found(&route("const r = await fetch(req.query.url);"), &SSRF_FLOW),
        1
    );
    assert_eq!(
        found(
            &route("const r = await axios.get(`https://api.example.com/u/${req.query.id}`);"),
            &SSRF_FLOW
        ),
        0
    );
    assert_eq!(
        found(
            &route("const r = await axios.get(req.body.target);"),
            &SSRF_FLOW
        ),
        1
    );
}

#[test]
fn guards_and_constant_branches() {
    let dots = "const f = req.query.f;\nif (f.includes('..')) { return res.sendStatus(400); }\nfs.readFileSync('/d/' + f);";
    assert_eq!(found(&route(dots), &PATH_TRAVERSAL), 0);
    let allow = "const c = req.query.c;\nif (!ALLOWED.includes(c)) return;\nexec(`run ${c}`);";
    assert_eq!(found(&route(allow), &COMMAND), 0);
    let regex = "const id = req.params.id;\nif (!/^\\d+$/.test(id)) return;\ndb.query('SELECT * FROM t WHERE id = ' + id);";
    assert_eq!(found(&route(regex), &SQL_INJECTION), 0);
    let host = "const u = new URL(req.query.url);\nif (u.hostname !== 'api.example.com') return;\nawait fetch(u);";
    assert_eq!(found(&route(host), &SSRF_FLOW), 0);
    let dead = "let c = req.query.c;\nif (1 > 2) { c = 'x'; } else { c = 'y'; }\nexec(c);";
    assert_eq!(found(&route(dead), &COMMAND), 0);
    let switch = "let c = req.query.c;\nconst k = 'b';\nswitch (k) { case 'a': c = c; break; case 'b': c = 'safe'; break; }\nexec(c);";
    assert_eq!(found(&route(switch), &COMMAND), 0);
}

#[test]
fn closures_destructuring_and_objects() {
    let cb = "const { id } = req.query;\ndb.get('SELECT 1', (err, row) => { exec('x ' + id); });";
    assert_eq!(found(&route(cb), &COMMAND), 1);
    let obj = "const o = { safe: 'a', bad: req.body.x };\nexec(o.safe);";
    assert_eq!(found(&route(obj), &COMMAND), 0);
    assert_eq!(found(&route(&obj.replace("o.safe", "o.bad")), &COMMAND), 1);
    let arr = "const a = ['ok'];\na.push(req.body.x);\nexec(a[0]);";
    assert_eq!(found(&route(arr), &COMMAND), 0);
}

#[test]
fn local_functions_and_scopes() {
    let code = "function build(v) { return 'echo ' + v; }\nfunction fixed(v) { return 'echo ok'; }\napp.get('/', (req, res) => { exec(build(req.query.x)); exec(fixed(req.query.x)); });";
    assert_eq!(found(code, &COMMAND), 1);
    let scopes = "function f(req){\n  const x = req.body.x\n}\nfunction g(){\n  const x = 'safe'\n  exec(x)\n}";
    assert_eq!(found(scopes, &COMMAND), 0);
}

#[test]
fn typescript_and_weak_random() {
    let ts = "app.get('/', (req: Request, res: Response) => {\n  const id = req.query.id as string;\n  db.query(`SELECT * FROM t WHERE id = ${id}`);\n});";
    assert_eq!(found_in(ts, Language::TypeScript, &SQL_INJECTION), 1);
    assert_eq!(
        found(
            "const token = Math.random().toString(36).slice(2);",
            &WEAK_RANDOM
        ),
        1
    );
    assert_eq!(
        found("const x = Math.floor(Math.random() * 6);", &WEAK_RANDOM),
        0
    );
    assert_eq!(
        found(
            &route("res.cookie('sid', String(Math.random()));"),
            &WEAK_RANDOM
        ),
        1
    );
    assert_eq!(
        found(&route("req.session.user = req.body.user;"), &TRUST_BOUNDARY),
        1
    );
}

#[test]
fn response_bodies_are_server_data() {
    let code = "async function load() {\n  const res = await fetch('/api/items?q=' + location.hash);\n  el.innerHTML = await res.text();\n}\n";
    assert_eq!(found(code, &XSS_FLOW), 0);
}
