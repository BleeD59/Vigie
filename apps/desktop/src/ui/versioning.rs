//! Onglet « Versioning » d'un projet : l'hygiène du dépôt en boîtes.
//!
//! En haut, le score (vérifications respectées), la note Versioning, la
//! branche et le dépôt en ligne. Dessous, une boîte par vérification, comme
//! l'onglet Patterns : « Respecté », « À corriger » ou « À surveiller » avec
//! l'explication, dépliable sur les fichiers ou les commits en cause. Les vérifications de fichiers viennent du rapport
//! d'analyse ; celles du dépôt (branche, commits, changements, synchro) d'une
//! lecture Git faite à l'ouverture de l'onglet (`engine::repo`).

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use gpui::{AnyElement, FontWeight, Hsla, div, prelude::*, px, relative, svg};

use super::app::{VigieApp, WorkspaceView};
use super::components::{Button, ButtonVariant, GradeText, Icon, IconName, ProgressBar};
use super::home::{count_label, surface};
use crate::engine::repo::{self, RepoSnapshot};
use crate::model::{AnalysisReport, Category, Grade, Severity};
use crate::theme::{Theme, fonts, metrics};

mod checks;
pub(in crate::ui) use checks::*;

/// Largeur du score dans le bandeau du haut.
const SCORE_W: gpui::Pixels = px(240.);
/// Boîtes par ligne de la grille (comme l'onglet Patterns).
const GRID_COLUMNS: usize = 3;
/// Lignes montrées quand une vérification est dépliée.
const DETAIL_LIMIT: usize = 12;

/// Lecture du dépôt d'un projet.
enum RepoState {
    Loading,
    /// `None` : le dossier n'est pas un dépôt Git.
    Ready(Option<RepoSnapshot>),
}

/// État de l'onglet, commun à tous les projets.
#[derive(Default)]
pub(super) struct VersioningTab {
    repos: HashMap<PathBuf, RepoState>,
    /// Vérifications dépliées (par identifiant).
    open: HashSet<&'static str>,
}

/// Résultat d'une vérification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Pass,
    /// À corriger : règle critique ou majeure en échec.
    Fail,
    /// À surveiller : règle mineure, ou bonne pratique du dépôt non suivie.
    Watch,
    /// Lecture du dépôt en cours, ou information indisponible.
    Pending,
}

pub(crate) struct Check {
    id: &'static str,
    title: &'static str,
    state: State,
    /// Ligne sous le titre.
    summary: Option<String>,
    /// Lignes montrées quand la vérification est dépliée.
    details: Vec<String>,
    /// Règles du rapport derrière cette vérification (catégorie pour le plan).
    category: Option<Category>,
}

/// Vérifications de fichiers : identifiant, titre, règles du moteur.
const FILE_CHECKS: &[(&str, &str, &[&str])] = &[
    (
        "keys",
        "Aucune clé privée dans le dépôt",
        &["private-key-block", "hardcoded-private-key"],
    ),
    (
        "env",
        "Aucun fichier .env dans le dépôt",
        &["committed-env-file"],
    ),
    (
        "secrets",
        "Aucun fichier de mots de passe dans le dépôt",
        &["committed-secret-file"],
    ),
    (
        "conflicts",
        "Aucun reste de conflit de fusion",
        &["merge-conflict"],
    ),
    (
        "build",
        "Pas de fichiers générés par la compilation",
        &["build-output-committed"],
    ),
    (
        "junk",
        "Pas de fichiers temporaires ni d'artefacts lourds",
        &["junk-committed", "large-artifact-committed"],
    ),
    (
        "lockfiles",
        "Un seul gestionnaire de paquets",
        &["multiple-lockfiles"],
    ),
];

impl VigieApp {
    /// Relit le dépôt du projet affiché, en arrière-plan.
    pub(super) fn refresh_repo(&mut self, cx: &mut Context<Self>) {
        let Some(project) = self.project() else {
            return;
        };
        let path = project.path.clone();
        if matches!(
            self.versioning_tab.repos.get(&path),
            Some(RepoState::Loading)
        ) {
            return;
        }
        self.versioning_tab
            .repos
            .insert(path.clone(), RepoState::Loading);
        cx.notify();
        cx.spawn(async move |this, cx| {
            let dir = path.clone();
            let snapshot = cx
                .background_executor()
                .spawn(async move { repo::snapshot(&dir) })
                .await;
            this.update(cx, |app, cx| {
                app.versioning_tab
                    .repos
                    .insert(path, RepoState::Ready(snapshot));
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    fn toggle_check(&mut self, id: &'static str, cx: &mut Context<Self>) {
        if !self.versioning_tab.open.remove(id) {
            self.versioning_tab.open.insert(id);
        }
        cx.notify();
    }

    pub(super) fn render_versioning(
        &self,
        report: &AnalysisReport,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(project) = self.project() else {
            return div().into_any_element();
        };
        let repo_state = self.versioning_tab.repos.get(&project.path);
        let snapshot = match repo_state {
            Some(RepoState::Ready(Some(snap))) => Some(snap),
            _ => None,
        };
        let not_a_repo = matches!(repo_state, Some(RepoState::Ready(None)));
        let loading = matches!(repo_state, None | Some(RepoState::Loading));
        let mut checks = build_checks(report, snapshot, not_a_repo, loading);
        // Les problèmes d'abord : à corriger, à surveiller, en lecture, respectées.
        checks.sort_by_key(|check| match check.state {
            State::Fail => 0,
            State::Watch => 1,
            State::Pending => 2,
            State::Pass => 3,
        });

        let total = checks.len();
        let passed = checks.iter().filter(|c| c.state == State::Pass).count();
        let caption = format!(
            "{passed} vérification{s} sur {total} respectée{s}. Cliquez sur une boîte marquée \
                d'une flèche pour voir les fichiers ou les commits en cause.",
            s = if passed > 1 { "s" } else { "" },
        );

        let rows: Vec<AnyElement> = checks
            .chunks(GRID_COLUMNS)
            .map(|chunk| {
                let mut line = div().flex().gap(metrics::SPACE_4);
                for check in chunk {
                    line = line.child(self.check_card(check, theme, cx));
                }
                // Ligne incomplète : des cases vides gardent la largeur des cartes.
                for _ in chunk.len()..GRID_COLUMNS {
                    line = line.child(div().flex_1().flex_basis(relative(0.)).min_w_0());
                }
                line.into_any_element()
            })
            .collect();

        div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_4)
            .child(self.summary_bar(report, &checks, passed, snapshot, not_a_repo, theme, cx))
            .child(
                div()
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_muted)
                    .child(caption),
            )
            .children(rows)
            .into_any_element()
    }

    /// Bandeau du haut : score, note Versioning, branche, dépôt en ligne, actions.
    #[allow(clippy::too_many_arguments)]
    fn summary_bar(
        &self,
        report: &AnalysisReport,
        checks: &[Check],
        passed: usize,
        snapshot: Option<&RepoSnapshot>,
        not_a_repo: bool,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let total = checks.len();
        let score = report
            .categories
            .iter()
            .find(|c| c.category == Category::Git);
        let failing: Vec<&Check> = checks.iter().filter(|c| c.state == State::Fail).collect();
        // Le plan filtré sur Versioning si tous les points à corriger en relèvent.
        let plan_filter = failing
            .iter()
            .all(|c| c.category == Some(Category::Git))
            .then_some(Category::Git);

        let score_block = div()
            .w(SCORE_W)
            .flex_none()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_2)
            .child(
                div()
                    .text_size(metrics::TEXT_SM)
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(theme.ink_soft)
                    .child("Hygiène du dépôt"),
            )
            .child(
                div()
                    .flex()
                    .items_baseline()
                    .gap(metrics::SPACE_2)
                    .child(
                        div()
                            .font_family(fonts::DISPLAY)
                            .text_size(px(36.))
                            .font_weight(FontWeight::BOLD)
                            .child(passed.to_string()),
                    )
                    .child(
                        div()
                            .text_color(theme.ink_muted)
                            .child(format!("/ {total} respectées")),
                    ),
            )
            .child(ProgressBar::new(passed as f32 / total.max(1) as f32, theme));

        let mut facts = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_2)
            .text_size(metrics::TEXT_SM)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(metrics::SPACE_2)
                    .child(div().text_color(theme.ink_muted).child("Note Versioning"))
                    .child(GradeText::new(
                        score.map(|s| Grade::from_score(s.score)),
                        theme,
                    ))
                    .children(score.map(|s| {
                        div()
                            .text_color(theme.ink_muted)
                            .child(format!("· {} / 100", s.score))
                    })),
            );
        if not_a_repo {
            facts = facts.child(div().text_color(theme.ink_muted).child(
                "Ce dossier n'est pas un dépôt Git : seules les vérifications de fichiers s'appliquent.",
            ));
        } else {
            let branch = snapshot
                .and_then(|s| s.branch.clone())
                .unwrap_or_else(|| "—".to_owned());
            let remote = snapshot
                .and_then(|s| s.remote.clone())
                .unwrap_or_else(|| "—".to_owned());
            facts = facts
                .child(fact("Branche", branch, theme))
                .child(fact("En ligne", remote, theme));
        }

        let mut actions = div()
            .flex_none()
            .flex()
            .items_center()
            .gap(metrics::SPACE_2)
            .child(
                Button::new("repo-refresh", "Actualiser", theme)
                    .variant(ButtonVariant::Ghost)
                    .on_click(cx.listener(|app, _, _, cx| app.refresh_repo(cx))),
            );
        if !failing.is_empty() {
            let label = format!(
                "Corriger {}",
                count_label(failing.len() as u32, "point", "points")
            );
            actions = actions.child(
                Button::new("repo-fix", label, theme)
                    .variant(ButtonVariant::Primary)
                    .on_click(cx.listener(move |app, _, window, cx| {
                        app.set_workspace_view(WorkspaceView::List, window, cx);
                        app.category_filter = plan_filter;
                        cx.notify();
                    })),
            );
        }

        surface(theme)
            .flex()
            .items_center()
            .gap(metrics::SPACE_6)
            .p(metrics::SPACE_5)
            .child(score_block)
            .child(facts)
            .child(actions)
            .into_any_element()
    }

    /// Boîte d'une vérification : icône, titre, état ; pour un problème, le
    /// fichier en cause et l'explication. Un clic déplie les fichiers ou commits.
    fn check_card(&self, check: &Check, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let expandable = !check.details.is_empty();
        let open = expandable && self.versioning_tab.open.contains(check.id);
        let id = check.id;
        let problem = matches!(check.state, State::Fail | State::Watch);

        let top = div()
            .flex()
            .items_center()
            .justify_between()
            .child(icon_tile(check, theme))
            .when(expandable, |this| {
                this.child(
                    Icon::new(
                        if open {
                            IconName::ChevronDown
                        } else {
                            IconName::ChevronRight
                        },
                        theme.ink_soft,
                    )
                    .size(metrics::ICON_SM),
                )
            });

        let details = open.then(|| {
            div()
                .pt(metrics::SPACE_2)
                .border_t_1()
                .border_color(theme.border_soft)
                .flex()
                .flex_col()
                .gap(px(4.))
                .text_size(metrics::TEXT_SM)
                .font_family(fonts::MONO)
                .text_color(theme.ink_muted)
                .children(
                    check
                        .details
                        .iter()
                        .take(DETAIL_LIMIT)
                        .map(|line| div().truncate().child(line.clone())),
                )
                .when(check.details.len() > DETAIL_LIMIT, |this| {
                    this.child(count_label(
                        (check.details.len() - DETAIL_LIMIT) as u32,
                        "autre",
                        "autres",
                    ))
                })
        });

        surface(theme)
            .id(id)
            .flex_1()
            .flex_basis(relative(0.))
            .min_w_0()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_3)
            .p(metrics::SPACE_4)
            .when(expandable, |this| {
                this.cursor_pointer()
                    .hover(|style| style.bg(theme.bg_hover))
                    .on_click(cx.listener(move |app, _, _, cx| app.toggle_check(id, cx)))
            })
            .child(top)
            .child(
                div()
                    .text_size(metrics::TEXT_MD)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(check.title),
            )
            .child(state_badge(check.state, theme))
            .when(problem, |this| {
                this.children(check.summary.clone().map(|summary| {
                    div()
                        .text_size(metrics::TEXT_SM)
                        .font_family(fonts::MONO)
                        .text_color(theme.ink_muted)
                        .truncate()
                        .child(summary)
                }))
                .child(
                    div()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink)
                        .child(help(check.id)),
                )
            })
            .when(check.state == State::Pending, |this| {
                this.children(check.summary.clone().map(|summary| {
                    div()
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_muted)
                        .child(summary)
                }))
            })
            .children(details)
            .into_any_element()
    }
}
