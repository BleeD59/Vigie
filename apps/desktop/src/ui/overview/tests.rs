use super::{ProjectLine, Status, status, status_announcement};

fn line(name: &str, score: u8, delta: Option<i16>, critical: u32) -> ProjectLine<'_> {
    ProjectLine {
        name,
        score,
        delta,
        critical,
    }
}

#[test]
fn projects_are_sorted_into_three_columns() {
    assert_eq!(status(5, 46), Status::Urgent);
    assert_eq!(status(73, 2), Status::Urgent);
    assert_eq!(status(75, 1), Status::Improve);
    assert_eq!(status(81, 0), Status::Improve);
    // A avec deux critiques : en bonne santé malgré tout.
    assert_eq!(status(95, 2), Status::Healthy);
    assert_eq!(status(90, 0), Status::Healthy);
}

#[test]
fn the_vigie_announces_urgent_projects_first() {
    let lines = [
        line("Cutctus", 95, Some(6), 2),
        line("heraldapp-rs", 75, None, 1),
        line("rustmotion", 73, Some(-2), 2),
        line("demo-repo-3", 5, None, 46),
        line("devinelaville", 91, None, 0),
        line("demo-patterns", 92, Some(0), 0),
    ];
    let (headline, detail) = status_announcement(&lines);
    assert_eq!(headline, "2 projets demandent une intervention urgente.");
    assert_eq!(
        detail,
        "demo-repo-3 en tête avec 46 problèmes critiques. \
             3 projets en bonne santé, dont Cutctus qui gagne 6 points."
    );
}

#[test]
fn calm_and_empty_portfolios() {
    let (headline, _) = status_announcement(&[line("demo", 92, None, 0)]);
    assert_eq!(headline, "Tous vos projets sont en bonne santé.");
    let (headline, detail) = status_announcement(&[line("demo", 80, Some(3), 0)]);
    assert_eq!(headline, "Aucun projet n'est en urgence.");
    assert_eq!(detail, "demo gagne 3 points.");
    let (headline, _) = status_announcement(&[]);
    assert!(headline.starts_with("Lancez un premier audit"));
}
