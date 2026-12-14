use crate::builtins::security::flow::*;

fn found(code: &str, flow: &Flow) -> usize {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&crate::language::Language::Python.tree_sitter())
        .unwrap();
    let t = p.parse(code, None).unwrap();
    check(code, Some(&t), crate::language::Language::Python, flow).len()
}

fn route(body: &str) -> String {
    let body: String = body.lines().map(|l| format!("    {l}\n")).collect();
    format!("@app.route('/x', methods=['POST'])\ndef handler():\n{body}")
}

#[test]
fn direct_and_propagated_flows() {
    assert_eq!(
        found(&route("os.system(request.args.get('c'))"), &COMMAND),
        1
    );
    assert_eq!(
        found(
            &route("c = request.form['c']\nb = c\nsubprocess.run(b)"),
            &COMMAND
        ),
        1
    );
    assert_eq!(
        found(
            &route("q = f\"SELECT * FROM t WHERE id = {request.args['id']}\"\ncur.execute(q)"),
            &SQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(&route("eval(request.cookies.get('x'))"), &CODE_INJECTION),
        1
    );
}

#[test]
fn last_assignment_wins() {
    assert_eq!(
        found(
            &route("b = request.args.get('x')\nb = 'safe'\nos.system(b)"),
            &COMMAND
        ),
        0
    );
}

#[test]
fn constant_conditions_prune_dead_branches() {
    let dead =
        "p = request.args.get('x')\nnum = 86\nb = 'ok' if 7 * 42 - num > 200 else p\neval(b)";
    assert_eq!(found(&route(dead), &CODE_INJECTION), 0);
    let live =
        "p = request.args.get('x')\nnum = 86\nb = 'ok' if 7 * 42 - num < 200 else p\neval(b)";
    assert_eq!(found(&route(live), &CODE_INJECTION), 1);
    let iff =
        "p = request.args.get('x')\nb = p\nif 3 > 5:\n    b = 'x'\nelse:\n    b = 'y'\neval(b)";
    assert_eq!(found(&route(iff), &CODE_INJECTION), 0);
    let unknown = "p = request.args.get('x')\nb = 'x'\nif p:\n    b = p\neval(b)";
    assert_eq!(found(&route(unknown), &CODE_INJECTION), 1);
}

#[test]
fn match_on_constant_takes_one_case() {
    let code = |pick: &str| {
        route(&format!(
            "p = request.args.get('x')\nopts = 'XYZ'\ng = opts[{pick}]\nmatch g:\n    case 'X':\n        b = p\n    case 'Y' | 'W':\n        b = 'k'\n    case _:\n        b = p\neval(b)"
        ))
    };
    assert_eq!(found(&code("0"), &CODE_INJECTION), 1);
    assert_eq!(found(&code("1"), &CODE_INJECTION), 0);
    assert_eq!(found(&code("2"), &CODE_INJECTION), 1);
}

#[test]
fn containers_are_tracked_per_element() {
    let dict = "p = request.args.get('x')\nm = {}\nm['a'] = 'v'\nm['b'] = p\nb = m['a']\neval(b)";
    assert_eq!(found(&route(dict), &CODE_INJECTION), 0);
    assert_eq!(
        found(
            &route(&dict.replace("m['a']\neval", "m['b']\neval")),
            &CODE_INJECTION
        ),
        1
    );
    let list = "p = request.args.get('x')\nl = []\nl.append('s')\nl.append(p)\nl.append('t')\nl.pop(0)\neval(l[1])";
    assert_eq!(found(&route(list), &CODE_INJECTION), 0);
    assert_eq!(
        found(&route(&list.replace("l[1]", "l[0]")), &CODE_INJECTION),
        1
    );
    let conf = "import configparser\np = request.args.get('x')\nc = configparser.ConfigParser()\nc.add_section('s')\nc.set('s', 'a', 'v')\nc.set('s', 'b', p)\neval(c.get('s', 'a'))";
    assert_eq!(found(&route(conf), &CODE_INJECTION), 0);
    assert_eq!(
        found(
            &route(&conf.replace("'s', 'a'))", "'s', 'b'))")),
            &CODE_INJECTION
        ),
        1
    );
}

#[test]
fn sanitizers_are_flow_specific() {
    let esc = "import html\nb = html.escape(request.args.get('x'))\n";
    assert_eq!(found(&route(&format!("{esc}return b")), &XSS_FLOW), 0);
    assert_eq!(
        found(
            &route(&format!("{esc}cur.execute('SELECT ' + b)")),
            &SQL_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &route("os.system('ls ' + shlex.quote(request.args['d']))"),
            &COMMAND
        ),
        0
    );
    assert_eq!(
        found(&route("open(int(request.args['n']))"), &PATH_TRAVERSAL),
        0
    );
}

#[test]
fn parameterized_sql_and_safe_yaml_are_clean() {
    assert_eq!(
        found(
            &route("cur.execute('SELECT * FROM t WHERE a = ?', (request.args['a'],))"),
            &SQL_INJECTION
        ),
        0
    );
    assert_eq!(
        found(&route("yaml.safe_load(request.data)"), &DESERIALIZATION),
        0
    );
    assert_eq!(
        found(
            &route("yaml.load(request.data, Loader=yaml.SafeLoader)"),
            &DESERIALIZATION
        ),
        0
    );
    assert_eq!(
        found(
            &route("yaml.load(request.data, Loader=yaml.Loader)"),
            &DESERIALIZATION
        ),
        1
    );
    assert_eq!(
        found(
            &route("pickle.loads(base64.b64decode(request.data))"),
            &DESERIALIZATION
        ),
        1
    );
}

#[test]
fn shell_and_argument_lists() {
    let shell = "a = ['sh', '-c']\na.append(f\"echo {request.args['x']}\")\nsubprocess.run(a)";
    assert_eq!(found(&route(shell), &COMMAND), 1);
    let plain = "subprocess.run(['echo', request.args['x']])";
    assert_eq!(found(&route(plain), &COMMAND), 0);
    let flag = "subprocess.run('echo ' + request.args['x'], shell=True)";
    assert_eq!(found(&route(flag), &COMMAND), 1);
}

#[test]
fn new_flows() {
    assert_eq!(
        found(
            &route("p = pathlib.Path('/data') / request.args['f']\nt = p.read_text()"),
            &PATH_TRAVERSAL
        ),
        1
    );
    assert_eq!(
        found(
            &route("f = open(f\"/data/{request.args['f']}\")"),
            &PATH_TRAVERSAL
        ),
        1
    );
    assert_eq!(
        found(&route("f = open('/data/config.json')"), &PATH_TRAVERSAL),
        0
    );
    assert_eq!(
        found(
            &route("conn.search('dc=x', f\"(uid={request.args['u']})\")"),
            &LDAP_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &route("root.xpath(f\"//u[@id='{request.args['u']}']\")"),
            &XPATH_INJECTION
        ),
        1
    );
    assert_eq!(
        found(
            &route("root.xpath('//u[@id=$id]', id=request.args['u'])"),
            &XPATH_INJECTION
        ),
        0
    );
    assert_eq!(
        found(
            &route("return flask.redirect(request.args['next'])"),
            &OPEN_REDIRECT
        ),
        1
    );
    assert_eq!(
        found(
            &route("flask.session['uid'] = request.args['u']"),
            &TRUST_BOUNDARY
        ),
        1
    );
    assert_eq!(
        found(&route("flask.session['uid'] = 'fixed'"), &TRUST_BOUNDARY),
        0
    );
}

#[test]
fn xss_only_on_route_responses() {
    assert_eq!(
        found(
            &route("r = ''\nr += f\"Hi {request.args['n']}\"\nreturn r"),
            &XSS_FLOW
        ),
        1
    );
    let helper = "def helper():\n    return request.args['n']\n";
    assert_eq!(found(helper, &XSS_FLOW), 0);
}

#[test]
fn local_functions_are_analyzed_with_their_arguments() {
    let code = "def build(v):\n    return 'echo ' + v\n\ndef fixed(v):\n    return 'echo ok'\n\n@app.post('/x')\ndef h():\n    os.system(build(request.args['x']))\n    os.system(fixed(request.args['x']))\n";
    assert_eq!(found(code, &COMMAND), 1);
}

#[test]
fn guards_sanitize_the_checked_variable() {
    let quote =
        "b = request.args['id']\nif \"'\" in b:\n    return 'no'\nroot.xpath(f\"//e[@id='{b}']\")";
    assert_eq!(found(&route(quote), &XPATH_INJECTION), 0);
    let dots = "b = request.args['f']\nif '../' in b:\n    return 'no'\nopen(f'/data/{b}')";
    assert_eq!(found(&route(dots), &PATH_TRAVERSAL), 0);
    let base = "p = (base / request.args['f']).resolve()\nif not str(p).startswith(str(base)):\n    return 'no'\nt = p.read_text()";
    assert_eq!(found(&route(base), &PATH_TRAVERSAL), 0);
    let host = "b = request.args['u']\nu = urllib.parse.urlparse(b)\nif u.netloc not in ['example.org'] or u.scheme != 'https':\n    return 'no'\nreturn flask.redirect(b)";
    assert_eq!(found(&route(host), &OPEN_REDIRECT), 0);
    // Garde dans la branche positive.
    let positive = "b = request.args['f']\nif '..' not in b:\n    open('/d/' + b)\nopen('/d/' + b)";
    assert_eq!(found(&route(positive), &PATH_TRAVERSAL), 1);
}

#[test]
fn static_route_path_is_a_constant() {
    let code = "@app.route('/a/b', methods=['POST'])\ndef h():\n    parts = request.path.split('/')\n    return f'{parts[1]}'\n";
    assert_eq!(found(code, &XSS_FLOW), 0);
    let dynamic = "@app.route('/a/<name>')\ndef h(name):\n    return f'{request.path}'\n";
    assert_eq!(found(dynamic, &XSS_FLOW), 1);
}

#[test]
fn response_headers_are_not_html() {
    let code = "b = request.args['x']\nr = make_response(('ok', {'X-Val': b}))\nreturn r";
    assert_eq!(found(&route(code), &XSS_FLOW), 0);
    let body = "b = request.args['x']\nreturn make_response((f'<p>{b}</p>', 200))";
    assert_eq!(found(&route(body), &XSS_FLOW), 1);
}

#[test]
fn escaped_quote_replacement_and_literal_only_eval() {
    let rep = "b = request.args['id']\nroot.xpath(f\"//e[@id='{b.replace('\\'', '&apos;')}']\")";
    assert_eq!(found(&route(rep), &XPATH_INJECTION), 0);
    let lit = "b = request.args['e']\nif not b.startswith('\\'') or not b.endswith('\\'') or '\\'' in b[1:-1]:\n    return 'no'\nr = eval(b)";
    assert_eq!(found(&route(lit), &CODE_INJECTION), 0);
    let half = "b = request.args['e']\nif not b.startswith('\\''):\n    return 'no'\nr = eval(b)";
    assert_eq!(found(&route(half), &CODE_INJECTION), 1);
}

#[test]
fn weak_random_into_cookie_session_or_secret() {
    assert_eq!(
        found(
            &route("v = str(random.getrandbits(32))\nmysession['remember'] = v"),
            &WEAK_RANDOM
        ),
        1
    );
    assert_eq!(
        found(
            &route("r = make_response('ok')\nr.set_cookie('id', str(random.random()))"),
            &WEAK_RANDOM
        ),
        1
    );
    assert_eq!(
        found(
            "def make():\n    token = ''.join(random.choices('abc', k=16))\n    return token\n",
            &WEAK_RANDOM
        ),
        1
    );
    assert_eq!(
        found(
            &route("v = str(random.SystemRandom().getrandbits(32))\nmysession['remember'] = v"),
            &WEAK_RANDOM
        ),
        0
    );
    assert_eq!(
        found(
            &route("v = secrets.token_hex(16)\nmysession['remember'] = v"),
            &WEAK_RANDOM
        ),
        0
    );
    // Usage sans enjeu de sécurité : pas de constat.
    assert_eq!(
        found(
            "def roll():\n    face = random.randint(1, 6)\n    return face\n",
            &WEAK_RANDOM
        ),
        0
    );
    // La requête n'est pas une source pour cette passe.
    assert_eq!(
        found(&route("mysession['x'] = request.args['x']"), &WEAK_RANDOM),
        0
    );
}

#[test]
fn buffers_and_existence_probes() {
    let buf = "s = io.StringIO()\ns.write(\"//e[@id='\")\ns.write(request.args['id'])\nroot.xpath(s.getvalue())";
    assert_eq!(found(&route(buf), &XPATH_INJECTION), 1);
    assert_eq!(
        found(
            &route("ok = os.path.exists('/d/' + request.args['f'])"),
            &PATH_TRAVERSAL
        ),
        1
    );
    assert_eq!(
        found(
            &route(
                "base = pathlib.Path('/d')\np = base / request.args['f']\nif p.exists():\n    pass"
            ),
            &PATH_TRAVERSAL
        ),
        1
    );
}

#[test]
fn command_line_arguments_are_not_remote_input() {
    assert_eq!(
        found(
            "import sys\nout = sys.argv[1]\nopen(out + '/x.txt', 'w')\n",
            &PATH_TRAVERSAL
        ),
        0
    );
}

#[test]
fn framework_patterns_are_not_flagged() {
    // Rediriger vers le chemin de la requête reste sur le site.
    assert_eq!(
        found(
            &route("return HttpResponseRedirect(request.get_full_path())"),
            &OPEN_REDIRECT
        ),
        0
    );
    // Un rendu de gabarit ne renvoie pas les données passées.
    assert_eq!(
        found(
            &route("c = loader.render_to_string('t.html', {}, request)\nreturn HttpResponse(c)"),
            &XSS_FLOW
        ),
        0
    );
    // Un queryset.exists() n'est pas un accès disque.
    assert_eq!(
        found(
            &route("qs = Site.objects.filter(domain=request.GET['d'])\nif qs.exists():\n    pass"),
            &PATH_TRAVERSAL
        ),
        0
    );
    // Validateur d'URL de Django.
    let django = "n = request.GET.get('next')\nif not url_has_allowed_host_and_scheme(url=n, allowed_hosts={'a'}):\n    n = '/'\nreturn HttpResponseRedirect(n)";
    assert_eq!(found(&route(django), &OPEN_REDIRECT), 0);
}

#[test]
fn redirect_target_fixed_by_the_code_is_safe() {
    assert_eq!(
        found(
            &route("return redirect(f\"/items/{request.args['id']}\")"),
            &OPEN_REDIRECT
        ),
        0
    );
    assert_eq!(
        found(
            &route("return redirect('https://example.org/a?q=' + request.args['q'])"),
            &OPEN_REDIRECT
        ),
        0
    );
    assert_eq!(
        found(
            &route("return redirect('//' + request.args['h'])"),
            &OPEN_REDIRECT
        ),
        1
    );
    assert_eq!(
        found(
            &route("return redirect('https://' + request.args['h'])"),
            &OPEN_REDIRECT
        ),
        1
    );
}

#[test]
fn value_chosen_before_break_survives_the_loop() {
    let code = "p = ''\nfor name in request.form.keys():\n    if 'x' in request.form.getlist(name):\n        p = name\n        break\nos.system('echo ' + p)";
    assert_eq!(found(&route(code), &COMMAND), 1);
}

#[test]
fn either_branch_of_a_failed_conjunction_is_safe() {
    // `(n or …) and not valide(n)` faux : n vide, ou n validé.
    let code = "n = request.POST.get('next')\nif (n or x) and not url_has_allowed_host_and_scheme(url=n, allowed_hosts=h):\n    n = '/'\nreturn HttpResponseRedirect(n)";
    assert_eq!(found(&route(code), &OPEN_REDIRECT), 0);
    let weak = "n = request.POST.get('next')\nif x and not url_has_allowed_host_and_scheme(url=n, allowed_hosts=h):\n    n = '/'\nreturn HttpResponseRedirect(n)";
    assert_eq!(found(&route(weak), &OPEN_REDIRECT), 1);
}

#[test]
fn explicit_validators_clean_their_argument() {
    let code =
        "c = request.POST.get('lang')\nif c and check_for_language(c):\n    os.system('set ' + c)";
    assert_eq!(found(&route(code), &COMMAND), 0);
    let email =
        "e = request.POST['e']\nif not is_valid_email(e):\n    return 'no'\nos.system('mail ' + e)";
    assert_eq!(found(&route(email), &COMMAND), 0);
}

#[test]
fn outbound_requests() {
    assert_eq!(
        found(&route("r = requests.get(request.args['url'])"), &SSRF_FLOW),
        1
    );
    assert_eq!(
        found(
            &route("r = requests.get(f\"https://api.example.org/u/{request.args['id']}\")"),
            &SSRF_FLOW
        ),
        0
    );
    assert_eq!(
        found(
            &route("r = urllib.request.urlopen(request.form['u'])"),
            &SSRF_FLOW
        ),
        1
    );
}
