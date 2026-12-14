//! Automatisation : mise à jour des bases signées (au démarrage puis toutes
//! les heures tant que l'app tourne), actualisation planifiée des dépôts
//! clonés, file d'attente des audits (tous les projets, audit après un ajout
//! ou une actualisation).
//!
//! Chaque automatisme se désactive dans les réglages. Les opérations réseau
//! restent celles des boutons manuels (bases signées vérifiées, `git fetch`
//! d'un clone de Vigie) et s'affichent dans l'en-tête pendant qu'elles
//! tournent.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use gpui::{AnyElement, Context, FontWeight, Task, div, prelude::*, px};

use super::app::VigieApp;
use super::components::{Button, IconName};
use super::settings::{row, section};
use crate::store;
use crate::theme::{Theme, metrics};

/// Réglage : mise à jour automatique des bases (activée par défaut).
pub(super) const AUTO_BASES: &str = "auto_bases_update";
/// Réglage : audit automatique après un ajout ou une actualisation.
pub(super) const AUTO_AUDIT: &str = "auto_audit";
/// Intervalle entre deux vérifications des bases.
const BASES_EVERY: Duration = Duration::from_secs(3600);
/// Fréquence à laquelle les tâches dues sont examinées.
const TICK: Duration = Duration::from_secs(30);

/// Actualisation automatique d'un dépôt cloné.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum AutoRefresh {
    #[default]
    Off,
    Hourly,
    Daily,
}

impl AutoRefresh {
    pub(super) const ALL: [Self; 3] = [Self::Off, Self::Hourly, Self::Daily];

    pub(super) fn key(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Hourly => "hourly",
            Self::Daily => "daily",
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Off => "Désactivée",
            Self::Hourly => "Toutes les heures",
            Self::Daily => "Tous les jours",
        }
    }

    fn from_key(key: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|choice| choice.key() == key)
            .unwrap_or_default()
    }

    /// Intervalle en secondes (`None` : désactivée).
    fn every(self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Hourly => Some(3600),
            Self::Daily => Some(86_400),
        }
    }
}

fn refresh_key(path: &Path) -> String {
    format!("auto_refresh.{}", path.display())
}

fn last_refresh_key(path: &Path) -> String {
    format!("last_refresh.{}", path.display())
}

/// Actualisation automatique choisie pour le projet de `path`.
pub(super) fn auto_refresh(path: &Path) -> AutoRefresh {
    store::text_setting(&refresh_key(path))
        .map_or_else(AutoRefresh::default, |key| AutoRefresh::from_key(&key))
}

pub(super) fn set_auto_refresh(path: &Path, choice: AutoRefresh) {
    store::set_text_setting(&refresh_key(path), choice.key());
}

/// Date (Unix) de la dernière actualisation du dépôt, manuelle ou planifiée.
fn last_refresh_at(path: &Path) -> u64 {
    store::text_setting(&last_refresh_key(path))
        .and_then(|value| value.parse().ok())
        .unwrap_or(0)
}

pub(super) fn mark_refreshed(path: &Path, now: u64) {
    store::set_text_setting(&last_refresh_key(path), &now.to_string());
}

/// Vrai si l'actualisation planifiée du projet est due à `now`.
fn refresh_due(path: &Path, now: u64) -> bool {
    auto_refresh(path)
        .every()
        .is_some_and(|every| now.saturating_sub(last_refresh_at(path)) >= every)
}

impl VigieApp {
    /// Lance la boucle des automatismes ; la tâche rendue doit être gardée.
    pub(super) fn start_automation(cx: &mut Context<Self>) -> Task<()> {
        cx.spawn(async move |this, cx| {
            loop {
                let alive = this.update(cx, |app, cx| app.automation_tick(cx)).is_ok();
                if !alive {
                    break;
                }
                cx.background_executor().timer(TICK).await;
            }
        })
    }

    /// Une opération réseau à la fois : bases d'abord, puis le premier dépôt
    /// dont l'actualisation est due.
    fn automation_tick(&mut self, cx: &mut Context<Self>) {
        // Jamais pendant une analyse : ni bases remplacées ni dépôt réinitialisé
        // sous les pieds du moteur.
        if self.network_busy().is_some() || self.settings.busy || self.analysis_busy() {
            return;
        }
        let now = Instant::now();
        if store::setting(AUTO_BASES, true) && self.next_bases_check.is_none_or(|next| now >= next)
        {
            self.next_bases_check = Some(now + BASES_EVERY);
            log::info!("mise à jour automatique des bases");
            self.update_bases(cx);
            return;
        }
        let unix_now = crate::engine::cve::unix_now();
        let due = self
            .projects
            .iter()
            .position(|p| p.remote.is_some() && refresh_due(&p.path, unix_now));
        if let Some(ix) = due {
            log::info!(
                "actualisation planifiée de {}",
                self.projects[ix].path.display()
            );
            self.refresh_clone_at(ix, true, cx);
        }
    }

    /// Met l'audit du projet `ix` en file d'attente (ou le lance tout de
    /// suite si aucune analyse ne tourne).
    pub(super) fn queue_analysis(&mut self, ix: usize, cx: &mut Context<Self>) {
        let Some(path) = self.projects.get(ix).map(|p| p.path.clone()) else {
            return;
        };
        if !self.analysis_busy() {
            self.start_analysis_at(ix, None, cx);
            return;
        }
        let running = self
            .analysis_run
            .as_ref()
            .is_some_and(|run| run.path == path);
        if !running && !self.analysis_queue.contains(&path) {
            self.analysis_queue.push_back(path);
        }
        cx.notify();
    }

    /// Relance l'audit de tous les projets, l'un après l'autre.
    pub(super) fn analyze_all(&mut self, cx: &mut Context<Self>) {
        for ix in 0..self.projects.len() {
            self.queue_analysis(ix, cx);
        }
    }

    /// Lance l'audit suivant de la file (projets retirés entre-temps ignorés).
    pub(super) fn run_next_queued(&mut self, cx: &mut Context<Self>) {
        while let Some(path) = self.analysis_queue.pop_front() {
            if let Some(ix) = self.projects.iter().position(|p| p.path == path) {
                self.start_analysis_at(ix, None, cx);
                return;
            }
        }
    }

    /// Vrai si l'audit du projet de `path` attend dans la file.
    pub(super) fn is_queued(&self, path: &Path) -> bool {
        self.analysis_queue.iter().any(|queued| queued == path)
    }

    /// Nombre d'audits en attente.
    pub(super) fn queued_count(&self) -> usize {
        self.analysis_queue.len()
    }

    /// Audit après un ajout ou une actualisation, si l'automatisme est actif.
    pub(super) fn audit_if_enabled(&mut self, ix: usize, cx: &mut Context<Self>) {
        if store::setting(AUTO_AUDIT, true) {
            self.queue_analysis(ix, cx);
        }
    }

    /// Actualise le dépôt cloné du projet `ix`. Manuel : l'audit est toujours
    /// relancé. Planifié : seulement si de nouveaux commits sont arrivés (ou
    /// si le projet n'a jamais été audité) et si l'audit automatique est actif.
    pub(super) fn refresh_clone_at(&mut self, ix: usize, scheduled: bool, cx: &mut Context<Self>) {
        let Some(project) = self.projects.get(ix) else {
            return;
        };
        let blocked = if project.remote.is_none() {
            Some(
                "Projet local : ses fichiers sont lus directement, il n'y a pas de dépôt à \
                 actualiser. Lance un audit après tes modifications."
                    .to_owned(),
            )
        } else {
            self.network_activity
                .as_ref()
                .map(|activity| format!("Patiente : opération réseau en cours ({activity})."))
        };
        if let Some(reason) = blocked {
            if !scheduled {
                self.last_refresh = Some((project.path.clone(), reason.into()));
                cx.notify();
            }
            return;
        }
        if self.is_analyzing(&project.path) {
            if !scheduled {
                self.last_refresh = Some((
                    project.path.clone(),
                    "Analyse en cours : actualisation à relancer ensuite.".into(),
                ));
                cx.notify();
            }
            return;
        }
        let path: PathBuf = project.path.clone();
        let never_audited = project.report.is_none();
        self.network_activity = Some(if scheduled {
            "Actualisation planifiée du dépôt".into()
        } else {
            "Mise à jour du dépôt".into()
        });
        if !scheduled {
            self.settings.message = None;
            self.last_refresh = Some((path.clone(), "Actualisation du dépôt…".into()));
        }
        cx.notify();
        cx.spawn(async move |this, cx| {
            let worker_path = path.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    let before = crate::engine::workspace::head_commit(&worker_path);
                    let label = crate::engine::workspace::update_clone(&worker_path)?;
                    let changed = crate::engine::workspace::head_commit(&worker_path) != before;
                    Ok::<_, String>((label, changed))
                })
                .await;
            this.update(cx, |app, cx| {
                app.network_activity = None;
                mark_refreshed(&path, crate::engine::cve::unix_now());
                let ix = app.projects.iter().position(|p| p.path == path);
                match (result, ix) {
                    (Ok((commit, changed)), Some(ix)) => {
                        if !scheduled || ix == app.selected_project {
                            let text = if changed {
                                format!("Dépôt mis à jour : commit {commit}")
                            } else {
                                format!("Dépôt déjà à jour : commit {commit}")
                            };
                            app.last_refresh = Some((path.clone(), text.into()));
                        }
                        if !scheduled {
                            app.queue_analysis(ix, cx);
                        } else if changed || never_audited {
                            app.audit_if_enabled(ix, cx);
                        }
                    }
                    (Err(e), _) => {
                        log::warn!("actualisation de {} : {e}", path.display());
                        if !scheduled {
                            app.last_refresh = Some((path.clone(), e.into()));
                        }
                    }
                    (Ok(_), None) => {}
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }
}

impl VigieApp {
    /// « Tout auditer » de l'onglet Projets (ou le nombre d'audits en attente).
    pub(super) fn analyze_all_button(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let waiting = self.queued_count();
        let label = if waiting > 0 {
            format!("{waiting} audit(s) en attente")
        } else {
            "Tout auditer".to_owned()
        };
        Button::new("overview-analyze-all", label, theme)
            .icon(IconName::Play)
            .disabled(self.projects.is_empty() || waiting > 0)
            .on_click(cx.listener(|app, _, _, cx| app.analyze_all(cx)))
            .into_any_element()
    }

    /// Réglages « Automatisation » du projet sélectionné.
    pub(super) fn automation_section(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let Some(project) = self.project() else {
            return div().into_any_element();
        };
        let section = section("Automatisation", theme);
        if project.remote.is_none() {
            return section
                .child(row(
                    "Actualisation automatique",
                    "Dossier local : Vigie le lit directement, il n'y a pas de dépôt à actualiser. \
                     Relance l'audit après tes modifications.",
                    theme,
                    div(),
                ))
                .into_any_element();
        }
        let path = project.path.clone();
        let current = auto_refresh(&path);
        let last = last_refresh_at(&path);
        let detail = if last == 0 {
            "Récupère le dernier commit du dépôt distant (accès réseau) ; l'audit est relancé si \
             de nouveaux commits sont arrivés."
                .to_owned()
        } else {
            format!(
                "Récupère le dernier commit du dépôt distant (accès réseau) ; l'audit est relancé \
                 si de nouveaux commits sont arrivés. Dernière actualisation : {}.",
                crate::time::relative_label(last, crate::engine::cve::unix_now())
            )
        };
        let choices = div()
            .flex()
            .p(px(2.))
            .gap(px(2.))
            .rounded(metrics::RADIUS)
            .bg(theme.bg_hover)
            .border_1()
            .border_color(theme.border)
            .children(AutoRefresh::ALL.into_iter().map(|choice| {
                let on = choice == current;
                let path = path.clone();
                div()
                    .id(choice.key())
                    .px(metrics::SPACE_3)
                    .py(px(4.))
                    .rounded(metrics::RADIUS)
                    .text_size(metrics::TEXT_SM)
                    .cursor_pointer()
                    .when(on, |this| {
                        this.bg(theme.bg_surface)
                            .font_weight(FontWeight::SEMIBOLD)
                            .border_1()
                            .border_color(theme.border)
                    })
                    .when(!on, |this| {
                        this.text_color(theme.ink_muted)
                            .hover(|style| style.text_color(theme.ink))
                    })
                    .on_click(cx.listener(move |_, _, _, cx| {
                        set_auto_refresh(&path, choice);
                        cx.notify();
                    }))
                    .child(choice.label())
            }));
        section
            .child(row(
                "Actualisation automatique du dépôt",
                &detail,
                theme,
                choices,
            ))
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::AutoRefresh;

    #[test]
    fn auto_refresh_keys_round_trip() {
        for choice in AutoRefresh::ALL {
            assert_eq!(AutoRefresh::from_key(choice.key()), choice);
        }
        assert_eq!(AutoRefresh::from_key("inconnu"), AutoRefresh::Off);
        assert_eq!(AutoRefresh::Off.every(), None);
        assert_eq!(AutoRefresh::Hourly.every(), Some(3600));
    }
}
