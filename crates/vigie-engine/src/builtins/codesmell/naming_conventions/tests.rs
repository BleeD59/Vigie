use super::check;
use crate::language::Language;
use crate::language::Language::Php;

fn flags(code: &str) -> Vec<String> {
    flags_lang(Php, code)
}

fn flags_lang(lang: Language, code: &str) -> Vec<String> {
    let mut p = tree_sitter::Parser::new();
    p.set_language(&lang.tree_sitter()).unwrap();
    let tree = p.parse(code, None).unwrap();
    check(code, Some(&tree), lang)
        .into_iter()
        .map(|i| i.message)
        .collect()
}

#[test]
fn flags_psr_violations() {
    assert_eq!(flags("<?php class userController {}").len(), 1);
    assert_eq!(flags("<?php interface user_repo {}").len(), 1);
    assert_eq!(flags("<?php trait timestampable {}").len(), 1);
    assert_eq!(flags("<?php enum status {}").len(), 1);
    assert_eq!(
        flags("<?php class C { public function get_user() {} }").len(),
        1
    );
    assert_eq!(flags("<?php class C { const maxItems = 1; }").len(), 1);
}

#[test]
fn accepts_idiomatic_php() {
    assert!(flags("<?php class UserController {}").is_empty());
    assert!(flags("<?php interface UserRepository {}").is_empty());
    assert!(flags("<?php class C { public function getUser() {} }").is_empty());
    assert!(flags("<?php class C { const MAX_ITEMS = 1; }").is_empty());
    // Magic methods keep their underscores.
    assert!(flags("<?php class C { public function __construct() {} }").is_empty());
    assert!(flags("<?php class C { public function __toString() {} }").is_empty());
    // Plain functions are out of scope — legacy snake_case is not flagged.
    assert!(flags("<?php function get_user_by_id($id) {}").is_empty());
}

#[test]
fn flags_csharp_violations() {
    assert_eq!(
        flags_lang(Language::CSharp, "class userAccount {}").len(),
        1
    );
    assert_eq!(
        flags_lang(Language::CSharp, "interface repository {}").len(),
        1
    );
    assert_eq!(
        flags_lang(Language::CSharp, "class C { void doThing() {} }").len(),
        1
    );
}

#[test]
fn accepts_idiomatic_csharp() {
    assert!(flags_lang(Language::CSharp, "class UserAccount {}").is_empty());
    assert!(flags_lang(Language::CSharp, "interface IRepository {}").is_empty());
    assert!(flags_lang(Language::CSharp, "class C { void DoThing() {} }").is_empty());
}

#[test]
fn flags_ruby_violations() {
    assert_eq!(flags_lang(Language::Ruby, "def getUser\nend").len(), 1);
    assert_eq!(
        flags_lang(Language::Ruby, "class C\n  def self.getUser\n  end\nend").len(),
        1
    );
}

#[test]
fn accepts_idiomatic_ruby() {
    assert!(flags_lang(Language::Ruby, "def get_user\nend").is_empty());
    assert!(flags_lang(Language::Ruby, "class UserAccount\nend").is_empty());
    assert!(flags_lang(Language::Ruby, "module UserAccount\nend").is_empty());
}

/// Convention locale : un fichier où la majorité des fonctions sont déjà
/// en snake_case (ex: le cœur du compilateur Svelte) ne doit pas être
/// combattu comme si camelCase était la seule règle valable.
#[test]
fn accepts_snake_case_dominant_js_file() {
    let code = "\
            function create_sources() {}\n\
            function create_derived() {}\n\
            function compile_svelte() {}\n\
            function generate_report() {}\n\
            function read_profile() {}\n\
        ";
    assert!(flags_lang(Language::JavaScript, code).is_empty());
}

/// Contre-épreuve : un fichier très majoritairement camelCase avec UNE
/// fonction isolée en snake_case reste flagué — ce n'est pas une
/// convention locale, juste un écart isolé.
#[test]
fn flags_isolated_snake_case_in_camel_case_file() {
    let code = "\
            function getUser() {}\n\
            function setUser() {}\n\
            function loadProfile() {}\n\
            function saveProfile() {}\n\
            function fetch_data() {}\n\
        ";
    let issues = flags_lang(Language::JavaScript, code);
    assert_eq!(issues.len(), 1);
    assert!(issues[0].contains("fetch_data"));
}

#[test]
fn flags_kotlin_violations() {
    assert_eq!(flags_lang(Language::Kotlin, "fun get_user() {}").len(), 1);
    assert_eq!(
        flags_lang(Language::Kotlin, "class userAccount {}").len(),
        1
    );
}

#[test]
fn accepts_idiomatic_kotlin() {
    assert!(flags_lang(Language::Kotlin, "fun getUser() {}").is_empty());
    assert!(flags_lang(Language::Kotlin, "class UserAccount {}").is_empty());
}

#[test]
fn flags_c_violations() {
    assert_eq!(
        flags_lang(Language::C, "int getUser(void) { return 0; }").len(),
        1
    );
}

#[test]
fn accepts_idiomatic_c() {
    assert!(flags_lang(Language::C, "int get_user(void) { return 0; }").is_empty());
}

#[test]
fn flags_cpp_violations() {
    assert_eq!(flags_lang(Language::Cpp, "class userAccount {};").len(), 1);
    assert_eq!(
        flags_lang(Language::Cpp, "struct user_account {};").len(),
        1
    );
}

#[test]
fn accepts_idiomatic_cpp() {
    assert!(flags_lang(Language::Cpp, "class UserAccount {};").is_empty());
    assert!(flags_lang(Language::Cpp, "struct UserAccount {};").is_empty());
    // Function casing is deliberately out of scope for C++ (too divergent).
    assert!(flags_lang(Language::Cpp, "int get_user() { return 0; }").is_empty());
}

#[test]
fn flags_swift_violations() {
    assert_eq!(flags_lang(Language::Swift, "func get_user() {}").len(), 1);
    assert_eq!(flags_lang(Language::Swift, "class userAccount {}").len(), 1);
}

#[test]
fn accepts_idiomatic_swift() {
    assert!(flags_lang(Language::Swift, "func getUser() {}").is_empty());
    assert!(flags_lang(Language::Swift, "class UserAccount {}").is_empty());
    assert!(flags_lang(Language::Swift, "protocol UserRepository {}").is_empty());
}

#[test]
fn flags_lua_violations() {
    assert_eq!(flags_lang(Language::Lua, "function getUser() end").len(), 1);
}

#[test]
fn accepts_idiomatic_lua() {
    assert!(flags_lang(Language::Lua, "function get_user() end").is_empty());
}

#[test]
fn flags_dart_violations() {
    assert_eq!(flags_lang(Language::Dart, "void get_user() {}").len(), 1);
    assert_eq!(flags_lang(Language::Dart, "class userAccount {}").len(), 1);
}

#[test]
fn accepts_idiomatic_dart() {
    assert!(flags_lang(Language::Dart, "void getUser() {}").is_empty());
    assert!(flags_lang(Language::Dart, "class UserAccount {}").is_empty());
}
