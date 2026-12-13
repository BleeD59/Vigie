use super::score_sentence;

#[test]
fn the_score_panel_says_it_in_one_sentence() {
    assert_eq!(
        score_sentence(
            Some(0),
            Some(("A+", 2)),
            Some(("Ligne trop longue", 13)),
            None
        ),
        "Stable. Encore 2 points pour A+ : corriger « Ligne trop longue » (13) suffit."
    );
    assert_eq!(
        score_sentence(Some(6), Some(("A+", 1)), None, None),
        "+6 points depuis l'analyse précédente. Encore 1 point pour A+."
    );
    assert_eq!(
        score_sentence(None, Some(("A+", 2)), None, Some(("A+", 98))),
        "Avec les corrections cochées : A+, 98."
    );
    assert_eq!(
        score_sentence(Some(-1), None, None, None),
        "−1 point depuis l'analyse précédente. La meilleure note est atteinte."
    );
}
