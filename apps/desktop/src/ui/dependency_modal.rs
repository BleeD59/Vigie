//! Modale d'un paquet (onglet Dépendances) : le problème (version, avis OSV,
//! version corrigée), la commande qui le corrige, et « Corriger », qui exécute
//! cette commande dans le dossier du projet en montrant sa sortie. Une fois
//! la correction faite, « Relancer l'analyse » relit les versions installées.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use gpui::{
    Animation, AnimationExt, AnyElement, ClipboardItem, FocusHandle, FontWeight, KeyDownEvent,
    SharedString, Task, div, prelude::*, px,
};

use super::app::VigieApp;
use super::components::{Button, ButtonVariant, Icon, IconName, SeverityLabel};
use super::home::count_label;
use crate::engine::cve::{self, Dependency};
use crate::engine::fix_command::{FixCommand, fix_command};
use crate::engine::run_command;
use crate::model::Advisory;
use crate::theme::{Theme, fonts, metrics};

mod view;
pub(in crate::ui) use view::*;

const MODAL_WIDTH: gpui::Pixels = px(620.);
/// Avis listés ; les suivants sont seulement comptés.
const SHOWN_ADVISORIES: usize = 4;
const OUTPUT_MAX_H: gpui::Pixels = px(200.);

/// Exécution de la commande.
enum RunState {
    Running,
    /// Terminée : réussie ou non.
    Done(bool),
    /// Le shell n'a pas pu être lancé.
    Failed(SharedString),
}

/// Modale ouverte sur un paquet.
pub(super) struct DependencyModal {
    dep: Dependency,
    advisories: Vec<Advisory>,
    /// Version qui corrige tous ses avis.
    fix: Option<String>,
    command: Option<FixCommand>,
    /// Dossier du projet, où la commande s'exécute.
    root: PathBuf,
    run: Option<RunState>,
    /// Début de l'exécution (temps écoulé sous la barre de chargement).
    started: Option<Instant>,
    output: Arc<Mutex<String>>,
    copied: bool,
    focus: FocusHandle,
    _ticker: Option<Task<()>>,
}

impl VigieApp {
    /// Ouvre la modale d'un paquet du projet affiché.
    pub(super) fn open_dependency_modal(
        &mut self,
        dep: Dependency,
        advisories: Vec<Advisory>,
        fix: Option<String>,
        window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        let Some(project) = self.project() else {
            return;
        };
        let root = project.path.clone();
        let all = self
            .dependencies
            .get(&root)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let command = fix_command(&dep, fix.as_deref(), all);
        let focus = cx.focus_handle();
        window.focus(&focus, cx);
        self.dependency_modal = Some(DependencyModal {
            dep,
            advisories,
            fix,
            command,
            root,
            run: None,
            started: None,
            output: Arc::new(Mutex::new(String::new())),
            copied: false,
            focus,
            _ticker: None,
        });
        cx.notify();
    }

    fn close_dependency_modal(&mut self, cx: &mut Context<Self>) {
        // Pendant l'exécution, on garde la modale : la sortie reste visible.
        if matches!(
            self.dependency_modal.as_ref().and_then(|m| m.run.as_ref()),
            Some(RunState::Running)
        ) {
            return;
        }
        self.dependency_modal = None;
        cx.notify();
    }

    fn copy_modal_command(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = &mut self.dependency_modal else {
            return;
        };
        if let Some(command) = &modal.command {
            cx.write_to_clipboard(ClipboardItem::new_string(command.command.clone()));
            modal.copied = true;
            cx.notify();
        }
    }

    /// Exécute la commande dans le dossier du projet, en affichant la sortie
    /// au fil de l'eau.
    fn run_modal_command(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = &mut self.dependency_modal else {
            return;
        };
        let Some(command) = modal.command.as_ref().map(|c| c.command.clone()) else {
            return;
        };
        if matches!(modal.run, Some(RunState::Running)) {
            return;
        }
        let output = Arc::new(Mutex::new(String::new()));
        modal.output = Arc::clone(&output);
        modal.run = Some(RunState::Running);
        modal.started = Some(Instant::now());
        let root = modal.root.clone();

        // Rafraîchit la sortie tant que la commande tourne.
        modal._ticker = Some(cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(200))
                    .await;
                let running = this
                    .update(cx, |app, cx| {
                        cx.notify();
                        matches!(
                            app.dependency_modal.as_ref().and_then(|m| m.run.as_ref()),
                            Some(RunState::Running)
                        )
                    })
                    .unwrap_or(false);
                if !running {
                    break;
                }
            }
        }));
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { run_command::run(&root, &command, output) })
                .await;
            this.update(cx, |app, cx| {
                if let Some(modal) = &mut app.dependency_modal {
                    modal.run = Some(match result {
                        Ok(success) => RunState::Done(success),
                        Err(message) => RunState::Failed(message.into()),
                    });
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Après une correction : relance l'analyse pour relire les versions.
    fn rerun_after_fix(&mut self, cx: &mut Context<Self>) {
        self.dependency_modal = None;
        self.start_analysis(cx);
    }

    pub(super) fn render_dependency_modal(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<impl IntoElement + use<>> {
        let modal = self.dependency_modal.as_ref()?;
        let dep = &modal.dep;
        let running = matches!(modal.run, Some(RunState::Running));
        let vulnerable = !modal.advisories.is_empty();

        let status = modal_status(modal, vulnerable);

        let header = modal_header(modal, theme, cx);

        let advisories = advisory_list(modal, theme);

        let command_block = command_block(modal, theme, cx);

        let progress = running.then(|| {
            let elapsed = modal.started.map_or(0, |start| start.elapsed().as_secs());
            loading_bar(elapsed, theme)
        });

        let output = command_output(modal, theme);

        let result = run_result(modal, theme);

        let footer = modal_footer(modal, theme, cx);

        Some(
            div()
                .id("dependency-modal-overlay")
                .track_focus(&modal.focus)
                .on_key_down(cx.listener(|app, event: &KeyDownEvent, _, cx| {
                    if event.keystroke.key == "escape" {
                        app.close_dependency_modal(cx);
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
                .on_click(cx.listener(|app, _, _, cx| app.close_dependency_modal(cx)))
                .child(
                    div()
                        .id("dependency-modal")
                        .w(MODAL_WIDTH)
                        .max_h(gpui::relative(0.9))
                        .overflow_y_scroll()
                        .flex()
                        .flex_col()
                        .gap(metrics::SPACE_4)
                        .p(metrics::SPACE_6)
                        .rounded(metrics::RADIUS_LG)
                        .bg(theme.bg_surface)
                        .border_1()
                        .border_color(theme.border)
                        .shadow_lg()
                        // Un clic dans la modale ne la ferme pas.
                        .on_click(|_, _, cx| cx.stop_propagation())
                        .child(header)
                        .child(
                            div()
                                .text_size(metrics::TEXT_SM)
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(if vulnerable {
                                    theme.danger
                                } else {
                                    theme.success
                                })
                                .child(status),
                        )
                        .when(vulnerable, |this| this.child(advisories))
                        .when(!dep.resolved, |this| {
                            this.child(
                                div()
                                    .text_size(metrics::TEXT_SM)
                                    .text_color(theme.ink_muted)
                                    .child(format!(
                                        "{} déclare {} {} au minimum, sans lockfile. La version \
                                         installée peut déjà être plus récente.",
                                        dep.source, dep.name, dep.version
                                    )),
                            )
                        })
                        .child(command_block)
                        .children(progress)
                        .children(output)
                        .children(result.map(|(color, text)| {
                            div()
                                .text_size(metrics::TEXT_SM)
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(color)
                                .child(text)
                        }))
                        .child(footer),
                )
                .into_any_element(),
        )
    }
}

/// Largeur du segment de la barre de chargement (fraction de la piste).
const SEGMENT: f32 = 0.3;
