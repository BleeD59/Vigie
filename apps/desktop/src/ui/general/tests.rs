use gpui::AssetSource;

use super::{AXES, announcement, axis_score_of, category_icon};
use crate::assets::Assets;
use crate::model::{Category, CategoryScore};

fn score(category: Category, score: u8, applicable: bool) -> CategoryScore {
    CategoryScore {
        category,
        score,
        issue_count: 0,
        applicable,
    }
}

#[test]
fn architecture_averages_its_examined_categories() {
    let categories = [
        score(Category::Pattern, 99, true),
        score(Category::Git, 100, true),
        score(Category::Devops, 0, false),
        score(Category::Tests, 0, false),
        score(Category::Security, 40, true),
    ];
    assert_eq!(axis_score_of(&categories, &AXES[2]), Some(100));
    assert_eq!(axis_score_of(&categories, &AXES[0]), Some(40));
    assert_eq!(axis_score_of(&categories, &AXES[3]), None);
}

#[test]
fn the_vigie_announces_grade_and_criticals() {
    assert_eq!(
        announcement(
            "Cutctus",
            95,
            Some(89),
            &[("Dépendances", 2)],
            Some(("A+", 2))
        ),
        (
            "Cutctus passe à A, +6 points depuis l'analyse précédente.".to_owned(),
            "2 problèmes critiques restent, en dépendances.".to_owned()
        )
    );
    let (headline, detail) = announcement("demo", 94, Some(94), &[], Some(("A+", 3)));
    assert_eq!(headline, "demo reste à A, note stable.");
    assert_eq!(
        detail,
        "Aucun problème critique. Encore 3 points pour atteindre A+."
    );
    let (headline, _) = announcement(
        "demo",
        5,
        None,
        &[("Sécurité", 32), ("Dépendances", 4)],
        None,
    );
    assert_eq!(headline, "demo obtient F à sa première analyse.");
}

#[test]
fn every_category_icon_is_embedded() {
    for category in Category::ALL {
        let icon = category_icon(category);
        assert!(
            Assets.load(icon).unwrap().is_some(),
            "{icon} absente de assets.rs"
        );
    }
}
