//! Modale « Faux positif » (plan de correction) : la règle signalée, un
//! extrait du code à l'endroit relevé, joint au signalement seulement si
//! l'on coche la case, et un commentaire libre. « Enregistrer le
//! signalement » l'ajoute au journal local `false-positives.jsonl` du dossier
//! de données de Vigie : rien ne quitte la machine.

use std::path::{Path, PathBuf};

use gpui::{
    AnyElement, Entity, FocusHandle, Focusable, FontWeight, KeyDownEvent, SharedString, div,
    prelude::*, px,
};

use super::app::VigieApp;
use super::components::{Button, ButtonVariant, CodeArea, Icon, IconName, SeverityLabel};
use crate::model::Severity;
use crate::theme::{Theme, fonts, metrics};

mod view;
pub(in crate::ui) use view::*;

const MODAL_WIDTH: gpui::Pixels = px(640.);
/// Lignes montrées de part et d'autre de la ligne relevée.
const CONTEXT_LINES: u32 = 3;
const COMMENT_HEIGHT: gpui::Pixels = px(112.);
/// Au-delà, une ligne d'extrait est coupée (fichiers minifiés).
const MAX_LINE_CHARS: usize = 160;

/// Un endroit relevé par la règle.
pub(crate) struct Occurrence {
    file: SharedString,
    line: Option<u32>,
}

/// Lignes de code autour de l'endroit relevé.
struct Excerpt {
    /// (numéro de ligne, texte)
    lines: Vec<(u32, String)>,
    target: u32,
}

/// Envoi du signalement.
enum SendState {
    Idle,
    Sending,
    Sent,
    /// Message à afficher (hors ligne, trop d'envois…).
    Failed(String),
}

/// Ce qui est enregistré localement. Ni le nom du projet ni son chemin sur la
/// machine : seulement le chemin du fichier dans le projet.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct FalsePositivePayload {
    rule: String,
    rule_title: String,
    severity: &'static str,
    file: String,
    line: Option<u32>,
    comment: String,
    /// Seulement avec le consentement de l'utilisateur.
    excerpt: Option<String>,
    excerpt_start_line: Option<u32>,
    app_version: &'static str,
}

/// Modale ouverte sur une correction du plan.
pub(super) struct FalsePositiveModal {
    title: SharedString,
    rule: SharedString,
    severity: Severity,
    root: PathBuf,
    occurrences: Vec<Occurrence>,
    current: usize,
    excerpt: Option<Excerpt>,
    /// Consentement à envoyer l'extrait avec le signalement (non coché par défaut).
    consent: bool,
    comment: Entity<CodeArea>,
    focus: FocusHandle,
    state: SendState,
}

impl VigieApp {
    /// Ouvre la modale de signalement d'une correction du plan.
    pub(super) fn open_false_positive(
        &mut self,
        gi: usize,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        let (Some(project), Some(report)) = (self.project(), self.report()) else {
            return;
        };
        let Some(group) = report.group(gi) else {
            return;
        };
        let occurrences: Vec<Occurrence> = group
            .occurrences
            .iter()
            .filter_map(|&ix| report.issues.get(ix))
            .map(|issue| Occurrence {
                file: issue.file.clone(),
                line: issue.line,
            })
            .collect();
        let root = project.path.clone();
        let excerpt = occurrences.first().and_then(|o| read_excerpt(&root, o));
        let comment = cx.new(|cx| CodeArea::new("", "commentaire.txt", cx).plain());
        let focus = cx.focus_handle();
        // Le curseur est tout de suite dans le commentaire.
        let handle = comment.read(cx).focus_handle(cx);
        window.focus(&handle, cx);
        self.false_positive = Some(FalsePositiveModal {
            title: group.title.clone(),
            rule: group.rule.clone(),
            severity: group.severity,
            root,
            occurrences,
            current: 0,
            excerpt,
            consent: false,
            comment,
            focus,
            state: SendState::Idle,
        });
        cx.notify();
    }

    fn close_false_positive(&mut self, cx: &mut Context<Self>) {
        // Pendant l'envoi, on garde la modale : la réponse arrive ici.
        if matches!(
            self.false_positive.as_ref().map(|m| &m.state),
            Some(SendState::Sending)
        ) {
            return;
        }
        self.false_positive = None;
        cx.notify();
    }

    /// Enregistre le signalement dans le journal local, hors du fil de l'interface.
    fn send_false_positive(&mut self, cx: &mut Context<Self>) {
        let service = self.report_service();
        let Some(modal) = &mut self.false_positive else {
            return;
        };
        if matches!(modal.state, SendState::Sending | SendState::Sent) {
            return;
        }
        let Some(occurrence) = modal.occurrences.get(modal.current) else {
            return;
        };
        let excerpt = modal.excerpt.as_ref().filter(|_| modal.consent);
        let payload = FalsePositivePayload {
            rule: modal.rule.to_string(),
            rule_title: modal.title.to_string(),
            severity: severity_code(modal.severity),
            file: occurrence.file.to_string(),
            line: occurrence.line,
            comment: modal.comment.read(cx).text().trim().to_owned(),
            excerpt: excerpt.map(|excerpt| {
                excerpt
                    .lines
                    .iter()
                    .map(|(_, text)| text.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            }),
            excerpt_start_line: excerpt.and_then(|excerpt| excerpt.lines.first().map(|(n, _)| *n)),
            app_version: env!("CARGO_PKG_VERSION"),
        };
        modal.state = SendState::Sending;
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { service.send(&payload) })
                .await;
            this.update(cx, |app, cx| {
                if let Some(modal) = &mut app.false_positive {
                    modal.state = match result {
                        Ok(()) => SendState::Sent,
                        Err(message) => SendState::Failed(message),
                    };
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn toggle_excerpt_consent(&mut self, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.false_positive {
            modal.consent = !modal.consent;
            cx.notify();
        }
    }

    /// Passe à l'occurrence précédente (-1) ou suivante (+1) de la règle.
    fn step_occurrence(&mut self, delta: isize, cx: &mut Context<Self>) {
        let Some(modal) = &mut self.false_positive else {
            return;
        };
        let Some(next) = modal.current.checked_add_signed(delta) else {
            return;
        };
        if next >= modal.occurrences.len() {
            return;
        }
        modal.current = next;
        modal.excerpt = read_excerpt(&modal.root, &modal.occurrences[next]);
        cx.notify();
    }

    pub(super) fn render_false_positive(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement + use<>> {
        let modal = self.false_positive.as_ref()?;
        let occurrence = &modal.occurrences.get(modal.current)?;
        let header = modal_header(modal, theme, cx);
        let excerpt_block = excerpt_block(modal, occurrence, theme, cx);
        let comment_block = comment_block(modal, theme);
        let actions = actions(modal, theme, cx);
        // Envoyé : remerciement à la place du formulaire.
        let body: Vec<AnyElement> = if matches!(modal.state, SendState::Sent) {
            vec![
                header.into_any_element(),
                sent_notice(modal.consent && modal.excerpt.is_some(), theme, cx).into_any_element(),
            ]
        } else {
            vec![
                header.into_any_element(),
                excerpt_block.into_any_element(),
                comment_block.into_any_element(),
                actions.into_any_element(),
            ]
        };

        Some(
            div()
                .id("false-positive-overlay")
                .track_focus(&modal.focus)
                .on_key_down(cx.listener(|app, event: &KeyDownEvent, _, cx| {
                    if event.keystroke.key == "escape" {
                        app.close_false_positive(cx);
                    }
                }))
                .absolute()
                .top_0()
                .left_0()
                .size_full()
                .flex()
                .items_center()
                .justify_center()
                .bg(theme.ink.opacity(0.35))
                .on_click(cx.listener(|app, _, _, cx| app.close_false_positive(cx)))
                .child(
                    div()
                        .id("false-positive-modal")
                        .w(MODAL_WIDTH)
                        .max_h(gpui::relative(0.9))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap(metrics::SPACE_5)
                        .p(metrics::SPACE_6)
                        .rounded(metrics::RADIUS_LG)
                        .bg(theme.bg_surface)
                        .border_1()
                        .border_color(theme.border)
                        .shadow_lg()
                        // Un clic dans la modale ne la ferme pas.
                        .on_click(|_, _, cx| cx.stop_propagation())
                        .children(body),
                )
                .into_any_element(),
        )
    }
}

/// Gravité telle que l'API la reçoit.
fn severity_code(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "critical",
        Severity::Warning => "warning",
        Severity::Info => "info",
    }
}

/// Lignes autour de l'endroit relevé ; `None` sans ligne ou si le fichier
/// ne se lit pas (supprimé depuis l'analyse, binaire…).
fn read_excerpt(root: &Path, occurrence: &Occurrence) -> Option<Excerpt> {
    let target = occurrence.line?;
    let text = std::fs::read_to_string(root.join(occurrence.file.as_ref())).ok()?;
    excerpt_from(&text, target)
}

fn excerpt_from(text: &str, target: u32) -> Option<Excerpt> {
    let first = target.saturating_sub(CONTEXT_LINES).max(1);
    let last = target + CONTEXT_LINES;
    let lines: Vec<(u32, String)> = text
        .lines()
        .zip(1u32..)
        .filter(|(_, number)| (first..=last).contains(number))
        .map(|(line, number)| {
            let line = line.replace('\t', "    ");
            let line = match line.char_indices().nth(MAX_LINE_CHARS) {
                Some((cut, _)) => format!("{}…", &line[..cut]),
                None => line,
            };
            (number, line)
        })
        .collect();
    lines
        .iter()
        .any(|(number, _)| *number == target)
        .then_some(Excerpt { lines, target })
}

#[cfg(test)]
mod tests;
