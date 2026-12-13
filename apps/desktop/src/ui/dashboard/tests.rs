#[test]
fn dates_are_shown_the_french_way() {
    assert_eq!(
        super::human_date("2026-12-12T10:05:00Z"),
        "12/12/2026 à 10:05 (UTC)"
    );
    assert_eq!(super::human_date("inconnue"), "inconnue");
}
