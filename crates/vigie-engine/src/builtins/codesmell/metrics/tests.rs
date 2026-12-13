use super::*;
use crate::language::Language::Php;

fn parse(code: &str) -> Tree {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&Php.tree_sitter()).unwrap();
    p.parse(code, None).unwrap()
}

fn run(code: &str, f: fn(&str, Option<&Tree>, Language, usize) -> Vec<Issue>, max: usize) -> usize {
    let t = parse(code);
    f(code, Some(&t), Php, max).len()
}

/// Cyclomatic complexity of `function f() { <body> }` — the outer function,
/// so a nested closure's own branches must not leak into it.
fn complexity_of(body: &str) -> usize {
    let code = format!("<?php function f() {{ {body} }}");
    let t = parse(&code);
    let outer = functions(Some(&t), Php)
        .into_iter()
        .find(|f| f.kind() == "function_definition")
        .expect("outer function");
    function_complexity(outer, Php, &code)
}

#[test]
fn finds_every_php_function_form() {
    let code = "<?php
class C {
    public function m() { return 1; }
}
function top() { return 2; }
$a = function () { return 3; };
$b = fn() => 4;
";
    let t = parse(code);
    assert_eq!(functions(Some(&t), Php).len(), 4);
}

#[test]
fn counts_php_branches() {
    assert_eq!(complexity_of("return 1;"), 1); // base path only
    assert_eq!(complexity_of("if ($a) {} "), 2);
    // `elseif` is a branch; the trailing `else` is not.
    assert_eq!(complexity_of("if ($a) {} elseif ($b) {} else {}"), 3);
    // `else if` is an if nested in an else — same count, no double-count.
    assert_eq!(complexity_of("if ($a) {} else if ($b) {} else {}"), 3);
    assert_eq!(complexity_of("foreach ($xs as $x) {}"), 2);
    assert_eq!(complexity_of("while ($a) {}"), 2);
    assert_eq!(complexity_of("do {} while ($a);"), 2);
    assert_eq!(complexity_of("for ($i = 0; $i < 3; $i++) {}"), 2);
    assert_eq!(complexity_of("try {} catch (\\Throwable $e) {}"), 2);
    assert_eq!(complexity_of("$x = $a ? 1 : 2;"), 2);
    // `case` counts, `default` doesn't.
    assert_eq!(
        complexity_of("switch ($a) { case 1: break; default: break; }"),
        2
    );
    assert_eq!(
        complexity_of("$x = match($a) { 1 => 'a', default => 'b' };"),
        2
    );
    // Short-circuit operators, symbols and keywords alike; `xor` doesn't.
    assert_eq!(complexity_of("$x = $a && $b;"), 2);
    assert_eq!(complexity_of("$x = $a and $b;"), 2);
    assert_eq!(complexity_of("$x = $a ?? $b;"), 2);
    assert_eq!(complexity_of("$x = $a xor $b;"), 1);
}

/// Complexité de `fn f() void { <body> }` en Zig.
fn zig_complexity_of(body: &str) -> usize {
    let code = format!("fn f(a: i32, b: ?i32) void {{ {body} }}");
    let mut p = tree_sitter::Parser::new();
    p.set_language(&Language::Zig.tree_sitter()).unwrap();
    let t = p.parse(&code, None).unwrap();
    let f = functions(Some(&t), Language::Zig)
        .into_iter()
        .next()
        .expect("fonction zig");
    function_complexity(f, Language::Zig, &code)
}

#[test]
fn counts_zig_branches() {
    assert_eq!(zig_complexity_of("_ = a;"), 1);
    assert_eq!(zig_complexity_of("if (a > 0) {}"), 2);
    // `else if` : un if dans un else_clause, compté une seule fois.
    assert_eq!(
        zig_complexity_of("if (a > 0) {} else if (a < 0) {} else {}"),
        3
    );
    assert_eq!(zig_complexity_of("while (a > 0) {}"), 2);
    assert_eq!(zig_complexity_of("for (xs) |x| { _ = x; }"), 2);
    // Chaque cas compte, `else =>` non.
    assert_eq!(
        zig_complexity_of("_ = switch (a) { 1 => 2, 2 => 3, else => 4 };"),
        3
    );
    // `and`, `or`, `orelse` ajoutent un chemin.
    assert_eq!(zig_complexity_of("_ = a > 0 and a < 9;"), 2);
    assert_eq!(zig_complexity_of("_ = b orelse 0;"), 2);
}

#[test]
fn finds_zig_functions_and_methods() {
    let code = "fn top() void {}\nconst P = struct { fn m(self: P) void { _ = self; } };";
    let mut p = tree_sitter::Parser::new();
    p.set_language(&Language::Zig.tree_sitter()).unwrap();
    let t = p.parse(code, None).unwrap();
    assert_eq!(functions(Some(&t), Language::Zig).len(), 2);
}

#[test]
fn nested_function_carries_its_own_complexity() {
    // The closure's `if` belongs to the closure, not to `f`.
    assert_eq!(
        complexity_of("$g = function ($x) { if ($x) {} }; return $g;"),
        1
    );
}

#[test]
fn counts_php_params_including_promotion() {
    let promoted = "<?php class C { public function __construct(private A $a, private B $b) {} }";
    assert_eq!(run(promoted, param_count, 1), 1);
    assert_eq!(run(promoted, param_count, 2), 0);
    let variadic = "<?php function f(int $a, string ...$rest) {}";
    assert_eq!(run(variadic, param_count, 1), 1);
}

#[test]
fn measures_php_nesting_without_inflating_on_elseif() {
    let deep = "<?php function f() { if ($a) { foreach ($x as $y) { while ($z) { echo 1; } } } }";
    assert_eq!(run(deep, nesting, 2), 1);
    assert_eq!(run(deep, nesting, 3), 0);
    // if/elseif/else chains stay at one level.
    let chain = "<?php function f() { if ($a) {} elseif ($b) {} elseif ($c) {} else {} }";
    assert_eq!(run(chain, nesting, 1), 0);
}

#[test]
fn counts_php_class_methods() {
    let cls = format!(
        "<?php class Big {{ {} }}",
        (0..5)
            .map(|i| format!("public function m{i}() {{}}"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert_eq!(run(&cls, god_class, 4), 1);
    assert_eq!(run(&cls, god_class, 5), 0);
    // An interface is a contract, not a god class.
    let iface = format!(
        "<?php interface Big {{ {} }}",
        (0..5)
            .map(|i| format!("public function m{i}();"))
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert_eq!(run(&iface, god_class, 4), 0);
}

/// Cognitive score of `function f() { <body> }`.
fn cognitive_of(body: &str) -> usize {
    let code = format!("<?php function f() {{ {body} }}");
    let t = parse(&code);
    let outer = functions(Some(&t), Php)
        .into_iter()
        .find(|f| f.kind() == "function_definition")
        .expect("outer function");
    function_cognitive(outer, Php, &code)
}

#[test]
fn cognitive_charges_for_nesting_not_just_branches() {
    assert_eq!(cognitive_of("return 1;"), 0); // linear code is free
    assert_eq!(cognitive_of("if ($a) {}"), 1);
    // Same three ifs: flat costs 3, nested costs 1 + 2 + 3.
    assert_eq!(cognitive_of("if ($a) {} if ($b) {} if ($c) {}"), 3);
    assert_eq!(cognitive_of("if ($a) { if ($b) { if ($c) {} } }"), 6);
    // A loop inside a loop, with a condition at the bottom.
    assert_eq!(
        cognitive_of("foreach ($a as $x) { foreach ($x as $y) { if ($y) {} } }"),
        1 + 2 + 3
    );
}

#[test]
fn cognitive_counts_else_branches_flat() {
    assert_eq!(cognitive_of("if ($a) {} else {}"), 2); // if 1 + else 1
    assert_eq!(cognitive_of("if ($a) {} elseif ($b) {} else {}"), 3);
    assert_eq!(cognitive_of("if ($a) {} else if ($b) {} else {}"), 3);
    // The else body still nests: the inner if pays 1 + 1.
    assert_eq!(cognitive_of("if ($a) {} else { if ($b) {} }"), 4);
}

#[test]
fn cognitive_counts_operator_sequences_once() {
    assert_eq!(cognitive_of("if ($a && $b && $c) {}"), 2); // if + one sequence
    assert_eq!(cognitive_of("if ($a && $b || $c) {}"), 3); // two sequences
    assert_eq!(cognitive_of("if ($a) {} $x = $b && $c;"), 2);
}

#[test]
fn cognitive_charges_switch_once_and_skips_closures() {
    // One decision to read, whatever the number of cases.
    assert_eq!(
        cognitive_of(
            "switch ($a) { case 1: break; case 2: break; case 3: break; default: break; }"
        ),
        1
    );
    // The closure is scored on its own.
    assert_eq!(
        cognitive_of("$g = function ($x) { if ($x) {} }; return $g;"),
        0
    );
}

#[test]
fn cognitive_flags_over_the_threshold() {
    let deep = "<?php function f() { foreach ($a as $x) { foreach ($x as $y) { foreach ($y \
            as $z) { if ($z) { if ($z > 1) {} } } } } }";
    // 1 + 2 + 3 + 4 + 5 = 15
    assert_eq!(run(deep, cognitive, 15), 0);
    assert_eq!(run(deep, cognitive, 14), 1);
}

#[test]
fn measures_php_function_length() {
    let long = format!("<?php function f() {{\n{}\n}}", "$x = 1;\n".repeat(10));
    assert_eq!(run(&long, function_length, 5), 1);
    assert_eq!(run(&long, function_length, 50), 0);
}
