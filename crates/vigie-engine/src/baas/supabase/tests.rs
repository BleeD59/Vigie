use super::*;

#[test]
fn statements_respect_strings_comments_and_dollar_quotes() {
    let sql = "-- commentaire ; ignoré\ncreate table a (x text default ';');\n/* bloc\n; \
            */\ncreate function f() returns void as $$ begin perform 1; end $$ language \
            plpgsql;\nselect 1";
    let stmts = statements(sql);
    assert_eq!(stmts.len(), 3, "{stmts:#?}");
    assert_eq!(stmts[0].line, 2);
    assert!(stmts[1].text.contains("perform 1;"));
    assert_eq!(stmts[1].line, 5);
}

fn rules(findings: &[SqlFinding]) -> Vec<&'static str> {
    findings.iter().map(|f| f.rule).collect()
}

#[test]
fn rls_state_is_tracked_across_migrations() {
    let migrations = vec![
        (
            "001.sql".to_owned(),
            "create table public.profiles (id uuid primary key);\ncreate table if not exists \
                    \"Notes\" (id int);\ncreate table private.secrets (id int);"
                .to_owned(),
        ),
        (
            "002.sql".to_owned(),
            "alter table public.profiles enable row level security;\ncreate policy \
                    \"own\" on profiles for select using (auth.uid() = id);"
                .to_owned(),
        ),
    ];
    let findings = analyze(&migrations);
    assert_eq!(
        rules(&findings),
        ["supabase-table-without-rls"],
        "{findings:#?}"
    );
    assert!(findings[0].message.contains("public.notes"));
    assert_eq!(findings[0].file, "001.sql");
    assert_eq!(findings[0].line, 2);
}

#[test]
fn open_policies_and_definer_functions() {
    let sql = "create table posts (id int);\nalter table posts enable row level security;\n\
                   create policy \"read all\" on posts for select using (true);\n\
                   create policy \"anyone writes\" on public.posts for insert to anon with check (true);\n\
                   create policy \"by flag\" on posts for update using (is_public);\n\
                   create function public.admin_delete() returns void language sql security \
                       definer as $$ delete from posts $$;\n\
                   create view public.all_posts as select * from posts;";
    let findings = analyze(&[("m.sql".to_owned(), sql.to_owned())]);
    let r = rules(&findings);
    assert_eq!(
        r.iter()
            .filter(|r| **r == "supabase-policy-always-true")
            .count(),
        2,
        "{findings:#?}"
    );
    let write = findings
        .iter()
        .find(|f| f.message.contains("anyone writes"))
        .unwrap();
    assert!(write.critical);
    let read = findings
        .iter()
        .find(|f| f.message.contains("read all"))
        .unwrap();
    assert!(!read.critical);
    assert!(r.contains(&"supabase-policy-without-auth"));
    assert!(r.contains(&"supabase-security-definer-search-path"));
    assert!(r.contains(&"supabase-view-security-definer"));
    assert!(!r.contains(&"supabase-table-without-rls"));
}

#[test]
fn disabling_rls_later_is_caught() {
    let sql = "create table t (id int); alter table t enable row level security; alter table \
            only public.t disable row level security;";
    assert_eq!(
        rules(&analyze(&[("m.sql".to_owned(), sql.to_owned())])),
        ["supabase-table-without-rls"]
    );
}
