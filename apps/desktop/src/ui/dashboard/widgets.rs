//! Éléments du tableau de bord : cartes, jauges, phases.

use super::*;

pub(in crate::ui) fn key(path: &Path) -> String {
    format!("dashboard:{}", path.display())
}

/// Instantané enregistré du dernier audit d'un projet.
pub(in crate::ui) fn load_snapshot(path: &Path) -> Option<Snapshot> {
    let text = store::text_setting(&key(path))?;
    match serde_json::from_str(&text) {
        Ok(snapshot) => Some(snapshot),
        Err(e) => {
            log::error!(
                "[tableau de bord] instantané illisible ({}) : {e}",
                path.display()
            );
            None
        }
    }
}

pub(in crate::ui) fn save_snapshot(path: &Path, snapshot: &Snapshot) {
    match serde_json::to_string(snapshot) {
        Ok(text) => store::set_text_setting(&key(path), &text),
        Err(e) => log::error!("[tableau de bord] enregistrement impossible : {e}"),
    }
}

/// Couleur d'une note selon les seuils de l'app (≥ 80, ≥ 60, ≥ 40).
pub(in crate::ui) fn score_color(score: u32, theme: &Theme) -> Hsla {
    match score {
        80.. => theme.success,
        60..=79 => theme.severity_medium,
        40..=59 => theme.severity_high,
        _ => theme.severity_critical,
    }
}

pub(in crate::ui) fn level_style(level: Level, theme: &Theme) -> (&'static str, Hsla) {
    match level {
        Level::Error => ("Critique", theme.severity_critical),
        Level::Warning => ("Attention", theme.severity_high),
        Level::Info => ("Info", theme.severity_low),
    }
}

/// Nom court d'une phase pour le tableau de bord (le libellé complet du
/// moteur reste dans l'infobulle et les rapports).
pub(in crate::ui) fn phase_short(number: u8) -> &'static str {
    match number {
        0 => "Cartographie du projet",
        1 => "Détection des secrets",
        2 => "Analyse des dépendances",
        3 => "Analyse du code et de l'infrastructure",
        4 => "Contrôle d'accès",
        5 => "Tests dynamiques",
        _ => "LLM & MCP",
    }
}

pub(in crate::ui) fn phase_icon(number: u8) -> IconName {
    match number {
        0 => IconName::Map,
        1 => IconName::Key,
        2 => IconName::Package,
        3 => IconName::Code,
        4 => IconName::User,
        5 => IconName::Globe,
        _ => IconName::Cpu,
    }
}

/// Carte de base du tableau de bord.
pub(in crate::ui) fn panel(theme: Theme) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(metrics::SPACE_3)
        .p(metrics::SPACE_5)
        .rounded(metrics::RADIUS_LG)
        .bg(theme.bg_surface)
        .border_1()
        .border_color(theme.border)
}

pub(in crate::ui) fn card_title(icon: IconName, title: &str, theme: Theme) -> Div {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_3)
        .child(Icon::new(icon, theme.accent).size(px(22.)))
        .child(
            div()
                .text_size(metrics::TEXT_LG)
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.to_owned()),
        )
}

/// Jauge demi-cercle avec la note au centre.
pub(in crate::ui) fn score_gauge(score: u32, color: Hsla, theme: Theme) -> Div {
    div()
        .relative()
        .w(px(200.))
        .h(px(108.))
        .child(semi_gauge(score as f32 / 100., color, theme.track, px(14.)))
        .child(
            div()
                .absolute()
                .left_0()
                .right_0()
                .bottom(px(4.))
                .flex()
                .justify_center()
                .items_baseline()
                .gap(px(4.))
                .child(
                    div()
                        .font_family(fonts::DISPLAY)
                        .font_weight(FontWeight::BOLD)
                        .text_size(metrics::TEXT_SCORE)
                        .line_height(px(44.))
                        .child(score.to_string()),
                )
                .child(
                    div()
                        .text_size(metrics::TEXT_MD)
                        .text_color(theme.ink_muted)
                        .child("/100"),
                ),
        )
}

/// Capsule d'appréciation sous une jauge (icône + texte).
pub(in crate::ui) fn verdict(icon: IconName, label: String, color: Hsla) -> Div {
    div()
        .flex()
        .items_center()
        .gap(metrics::SPACE_2)
        .px(metrics::SPACE_3)
        .py(px(5.))
        .rounded_full()
        .border_1()
        .border_color(alpha(color, 0.45))
        .bg(alpha(color, 0.12))
        .text_size(metrics::TEXT_MD)
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(color)
        .child(Icon::new(icon, color).size(metrics::ICON))
        .child(label)
}

pub(in crate::ui) fn note_left(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .text_size(metrics::TEXT_SM)
        .text_color(color)
        .child(text.into())
}

pub(in crate::ui) fn note(text: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .text_size(metrics::TEXT_SM)
        .text_color(color)
        .text_center()
        .child(text.into())
}

pub(in crate::ui) fn page_title(theme: Theme, snapshot: Option<&Snapshot>) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(
            div()
                .font_family(fonts::DISPLAY)
                .font_weight(FontWeight::BOLD)
                .text_size(metrics::TEXT_TITLE)
                .child("Vue d'ensemble"),
        )
        .child(
            div()
                .text_size(metrics::TEXT_MD)
                .text_color(theme.ink_muted)
                .child(match snapshot {
                    Some(s) => format!(
                        "Synthèse de l'audit de sécurité et de la qualité du projet · audit du {} · {} fichiers",
                        human_date(&s.generated_at),
                        s.files_analyzed
                    ),
                    None => "Synthèse de l'audit de sécurité et de la qualité du projet".to_owned(),
                }),
        )
}

/// « 2026-12-12T10:00:00Z » → « 12/12/2026 à 10:00 (UTC) ».
pub(in crate::ui) fn human_date(rfc3339: &str) -> String {
    let (day, time) = rfc3339.split_once('T').unwrap_or((rfc3339, ""));
    let parts: Vec<&str> = day.split('-').collect();
    let day = match parts.as_slice() {
        [y, m, d] => format!("{d}/{m}/{y}"),
        _ => day.to_owned(),
    };
    match time.get(..5) {
        Some(hm) => format!("{day} à {hm} (UTC)"),
        None => day,
    }
}

/// Note globale du projet (sécurité et qualité réunies), la même que celle
/// du rapport et de l'onglet Projets.
/// Pas de verdict de risque : elle n'est pas plafonnée par les failles graves,
/// c'est la note sécurité qui fait foi pour elles.
pub(in crate::ui) fn global_card(score: u8, snapshot: &Snapshot, theme: Theme) -> Div {
    let grade = crate::model::Grade::from_score(score);
    let color = score_color(u32::from(score), &theme);
    let security_lower = snapshot.security.value + 10 < u32::from(score);
    panel(theme)
        .items_center()
        .child(card_title(IconName::Sparkles, "Note globale", theme).w_full())
        .child(score_gauge(u32::from(score), color, theme))
        .child(verdict(
            IconName::Layers,
            format!("Note {}", grade.label()),
            color,
        ))
        .child(note(
            "Sécurité et qualité réunies, comme dans la liste des projets et le rapport.",
            theme.ink_muted,
        ))
        .when(security_lower, |this| {
            this.child(note(
                "Sans plafond : pour les failles graves, la note sécurité fait foi.",
                theme.warning,
            ))
        })
}

pub(in crate::ui) fn security_card(snapshot: &Snapshot, theme: Theme) -> Div {
    let s = &snapshot.security;
    let color = score_color(s.value, &theme);
    panel(theme)
        .items_center()
        .child(card_title(IconName::Shield, "Note sécurité", theme).w_full())
        .child(score_gauge(s.value, color, theme))
        .child(verdict(
            if s.value >= 80 {
                IconName::CheckCircle
            } else {
                IconName::AlertTriangle
            },
            format!("{} · {}", risk_label(s.value), s.grade),
            color,
        ))
        .when(s.partial, |this| {
            this.child(note(
                "Note partielle : des contrôles n'ont pas été effectués.",
                theme.warning,
            ))
        })
        .children(
            s.caps
                .iter()
                .map(|cap| note(format!("Note plafonnée : {cap}"), theme.severity_critical)),
        )
}

pub(in crate::ui) fn quality_card(snapshot: &Snapshot, theme: Theme) -> Div {
    let s = &snapshot.quality;
    if !s.evaluated {
        return panel(theme)
            .items_center()
            .child(card_title(IconName::Code, "Note qualité", theme).w_full())
            .child(note(
                "Non évaluée : la qualité n'a pas été analysée avec cette sélection de phases.",
                theme.ink_soft,
            ));
    }
    let color = score_color(s.value, &theme);
    panel(theme)
        .items_center()
        .child(card_title(IconName::Code, "Note qualité", theme).w_full())
        .child(score_gauge(s.value, color, theme))
        .child(verdict(
            if s.value >= 75 {
                IconName::CheckCircle
            } else {
                IconName::Info
            },
            format!("{} · {}", quality_label(s.value), s.grade),
            color,
        ))
        .child(note(
            format!("{} constats de qualité", snapshot.counts.quality),
            theme.ink_soft,
        ))
}

pub(in crate::ui) fn coverage_card(snapshot: &Snapshot, theme: Theme) -> Div {
    let (run, complete, partial, not_run) = snapshot.coverage();
    let total = snapshot.phases.len().max(1);
    let legend = |icon: IconName, color: Hsla, text: String| {
        div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_2)
            .text_size(metrics::TEXT_MD)
            .child(Icon::new(icon, color).size(metrics::ICON))
            .child(div().min_w_0().child(text))
    };
    let plural =
        |n: usize, one: &str, many: &str| format!("{n} {}", if n > 1 { many } else { one });
    panel(theme)
        .child(card_title(IconName::Layers, "Couverture de l'audit", theme))
        .child(note_left(
            "Phases exécutées sur les 7 phases de sécurité de Vigie.",
            theme.ink_soft,
        ))
        .child(
            div()
                .flex()
                .items_center()
                .gap(metrics::SPACE_5)
                .child(
                    div()
                        .relative()
                        .flex_none()
                        .size(px(120.))
                        .child(ring_gauge(
                            run as f32 / total as f32,
                            theme.accent,
                            theme.track,
                            px(12.),
                        ))
                        .child(
                            div()
                                .absolute()
                                .inset_0()
                                .flex()
                                .flex_col()
                                .items_center()
                                .justify_center()
                                .child(
                                    div()
                                        .flex()
                                        .items_baseline()
                                        .gap(px(2.))
                                        .child(
                                            div()
                                                .font_family(fonts::DISPLAY)
                                                .font_weight(FontWeight::BOLD)
                                                .text_size(px(34.))
                                                .child(run.to_string()),
                                        )
                                        .child(
                                            div()
                                                .text_color(theme.ink_muted)
                                                .child(format!("/{total}")),
                                        ),
                                )
                                .child(
                                    div()
                                        .text_size(metrics::TEXT_SM)
                                        .text_color(theme.ink_muted)
                                        .child("phases"),
                                ),
                        ),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(metrics::SPACE_3)
                        .child(legend(
                            IconName::CheckCircle,
                            theme.success,
                            plural(complete, "phase complète", "phases complètes"),
                        ))
                        .child(legend(
                            IconName::Hourglass,
                            theme.warning,
                            plural(partial, "phase partielle", "phases partielles"),
                        ))
                        .child(legend(
                            IconName::MinusCircle,
                            theme.severity_unknown,
                            plural(not_run, "phase non exécutée", "phases non exécutées"),
                        )),
                ),
        )
}

pub(in crate::ui) fn phase_status(phase: &PhaseRow, theme: &Theme) -> (IconName, Hsla) {
    match phase.state {
        PhaseState::Complete => (IconName::CheckCircle, theme.success),
        PhaseState::Partial => (IconName::AlertCircle, theme.warning),
        PhaseState::NotRun => (IconName::MinusCircle, theme.severity_unknown),
    }
}

pub(in crate::ui) fn phases_panel(snapshot: &Snapshot, theme: Theme) -> Div {
    let mut panel = panel(theme).child(
        div()
            .text_size(metrics::TEXT_XL)
            .font_weight(FontWeight::SEMIBOLD)
            .child("Phases de l'audit"),
    );
    for phase in &snapshot.phases {
        let (icon, color) = phase_status(phase, &theme);
        let findings = match phase.findings {
            0 if phase.state == PhaseState::NotRun => "—".to_owned(),
            0 => "aucun constat".to_owned(),
            1 => "1 constat".to_owned(),
            n => format!("{n} constats"),
        };
        let detail = match &phase.detail {
            Some(detail) => format!("{} — {detail}", phase.label),
            None => phase.label.clone(),
        };
        panel = panel.child(
            div()
                .id(("phase-row", phase.number as usize))
                .flex()
                .items_center()
                .gap(metrics::SPACE_3)
                .py(px(3.))
                .tooltip(move |_, cx| Tooltip::view(detail.clone(), cx))
                .child(Icon::new(icon, color).size(px(20.)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(metrics::TEXT_MD)
                        .child(phase_short(phase.number)),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(118.))
                        .flex()
                        .justify_end()
                        .child(badge(phase.state.label(), color)),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(96.))
                        .text_right()
                        .text_size(metrics::TEXT_SM)
                        .text_color(if phase.errors > 0 {
                            theme.severity_critical
                        } else {
                            theme.ink_muted
                        })
                        .child(findings),
                ),
        );
    }
    panel.child(
        div()
            .pt(metrics::SPACE_1)
            .text_size(metrics::TEXT_XS)
            .text_color(theme.ink_soft)
            .child(
                "« Terminée » : la phase a été entièrement exécutée, quels que soient ses \
                 constats. Survolez une phase partielle pour en voir la raison.",
            ),
    )
}
