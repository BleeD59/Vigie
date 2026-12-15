//! Actualisation des dépôts clonés : un projet (« Actualiser »), tous les
//! projets (« Tout actualiser », l'un après l'autre) ou l'actualisation
//! planifiée ; copie locale effacée puis reconstruite à la demande.

use std::path::{Path, PathBuf};

use gpui::{AnyElement, Context, PromptButton, PromptLevel, Window, prelude::*};

use super::app::VigieApp;
use super::automation::{last_refresh_key, mark_refreshed, refresh_key};
use super::components::{Button, IconName};
use super::settings::{row, section};
use crate::engine::workspace;
use crate::store;
use crate::theme::Theme;

/// Origine d'une actualisation : elle décide des messages et de l'audit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RefreshTrigger {
    /// Bouton « Actualiser » : message affiché, audit toujours relancé.
    Manual,
    /// Actualisation planifiée : silencieuse, audit si nouveaux commits et si
    /// l'audit automatique est actif.
    Scheduled,
    /// « Tout actualiser » : audit si nouveaux commits (ou jamais audité),
    /// erreurs gardées pour chaque projet.
    Batch,
}

impl RefreshTrigger {
    /// Audit à lancer après une actualisation réussie.
    fn audit_after(self, changed: bool, never_audited: bool) -> Option<bool> {
        match self {
            Self::Manual => Some(true),
            Self::Batch => (changed || never_audited).then_some(true),
            // `false` : seulement si l'audit automatique est actif.
            Self::Scheduled => (changed || never_audited).then_some(false),
        }
    }
}

/// Met la copie à jour, ou la reconstruit si elle a été effacée. Rend le
/// commit obtenu et vrai si de nouveaux commits sont arrivés.
fn update_or_restore(path: &Path, remote: &str) -> Result<(String, bool), String> {
    if !path.exists() {
        return workspace::restore_clone(remote, path).map(|label| (label, true));
    }
    let before = workspace::head_commit(path);
    let label = workspace::update_clone(path)?;
    Ok((label, workspace::head_commit(path) != before))
}

impl VigieApp {
    /// Raison d'empêcher l'actualisation du projet `ix`, s'il y en a une.
    fn refresh_blocked(&self, ix: usize) -> Option<String> {
        let project = self.projects.get(ix)?;
        if project.remote.is_none() {
            return Some(
                "Projet local : ses fichiers sont lus directement, il n'y a pas de dépôt à \
                 actualiser. Lance un audit après tes modifications."
                    .to_owned(),
            );
        }
        if let Some(activity) = &self.network_activity {
            return Some(format!(
                "Patiente : opération réseau en cours ({activity})."
            ));
        }
        self.is_analyzing(&project.path)
            .then(|| "Analyse en cours : actualisation à relancer ensuite.".to_owned())
    }

    /// Actualise le dépôt cloné du projet `ix` (voir [`RefreshTrigger`]).
    pub(super) fn refresh_clone_at(
        &mut self,
        ix: usize,
        trigger: RefreshTrigger,
        cx: &mut Context<Self>,
    ) {
        let Some(project) = self.projects.get(ix) else {
            return;
        };
        if let Some(reason) = self.refresh_blocked(ix) {
            if trigger != RefreshTrigger::Scheduled {
                self.last_refresh = Some((project.path.clone(), reason.into()));
                cx.notify();
            }
            return;
        }
        let path: PathBuf = project.path.clone();
        let remote = project.remote.clone().unwrap_or_default();
        let never_audited = project.report.is_none();
        self.network_activity = Some(match trigger {
            RefreshTrigger::Scheduled => "Actualisation planifiée du dépôt".into(),
            RefreshTrigger::Batch => format!("Actualisation de « {} »", project.name).into(),
            RefreshTrigger::Manual => "Mise à jour du dépôt".into(),
        });
        if trigger == RefreshTrigger::Manual {
            self.settings.message = None;
            self.last_refresh = Some((path.clone(), "Actualisation du dépôt…".into()));
        }
        cx.notify();
        cx.spawn(async move |this, cx| {
            let worker_path = path.clone();
            let result = cx
                .background_executor()
                .spawn(async move { update_or_restore(&worker_path, &remote) })
                .await;
            this.update(cx, |app, cx| {
                app.network_activity = None;
                app.refresh_done(&path, trigger, never_audited, result, cx);
                app.run_next_refresh(cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Suite d'une actualisation : date, message et audit éventuel.
    fn refresh_done(
        &mut self,
        path: &Path,
        trigger: RefreshTrigger,
        never_audited: bool,
        result: Result<(String, bool), String>,
        cx: &mut Context<Self>,
    ) {
        let Some(ix) = self.projects.iter().position(|p| p.path == path) else {
            return;
        };
        let (commit, changed) = match result {
            Ok(done) => done,
            Err(e) => {
                log::warn!("actualisation de {} : {e}", path.display());
                if trigger != RefreshTrigger::Scheduled {
                    self.last_refresh = Some((path.to_path_buf(), e.into()));
                }
                return;
            }
        };
        mark_refreshed(path, crate::engine::cve::unix_now());
        if trigger != RefreshTrigger::Scheduled || ix == self.selected_project {
            let text = if changed {
                format!("Dépôt mis à jour : commit {commit}")
            } else {
                format!("Dépôt déjà à jour : commit {commit}")
            };
            self.last_refresh = Some((path.to_path_buf(), text.into()));
        }
        match trigger.audit_after(changed, never_audited) {
            Some(true) => self.queue_analysis(ix, cx),
            Some(false) => self.audit_if_enabled(ix, cx),
            None => {}
        }
    }

    /// « Tout actualiser » : met tous les projets clonés en file d'attente.
    pub(super) fn refresh_all(&mut self, cx: &mut Context<Self>) {
        for project in self.projects.iter().filter(|p| p.remote.is_some()) {
            if !self.refresh_queue.contains(&project.path) {
                self.refresh_queue.push_back(project.path.clone());
            }
        }
        self.run_next_refresh(cx);
        cx.notify();
    }

    /// Lance l'actualisation suivante de la file, si le réseau est libre.
    /// Un projet en cours d'analyse est repoussé en fin de file.
    pub(super) fn run_next_refresh(&mut self, cx: &mut Context<Self>) {
        if self.network_activity.is_some() {
            return;
        }
        let mut postponed = 0;
        while let Some(path) = self.refresh_queue.pop_front() {
            let Some(ix) = self.projects.iter().position(|p| p.path == path) else {
                continue;
            };
            if self.is_analyzing(&path) && postponed < self.refresh_queue.len() + 1 {
                self.refresh_queue.push_back(path);
                postponed += 1;
                continue;
            }
            self.refresh_clone_at(ix, RefreshTrigger::Batch, cx);
            return;
        }
    }

    /// Bouton « Tout actualiser » de l'onglet Projets (ou le nombre en attente).
    pub(super) fn refresh_all_button(&self, theme: Theme, cx: &mut Context<Self>) -> AnyElement {
        let waiting = self.refresh_queue.len();
        let label = if waiting > 0 {
            format!("{waiting} actualisation(s) en attente")
        } else {
            "Tout actualiser".to_owned()
        };
        let clones = self.projects.iter().any(|p| p.remote.is_some());
        Button::new("overview-refresh-all", label, theme)
            .icon(IconName::Refresh)
            .tooltip(if clones {
                "Récupère le dernier commit de chaque dépôt cloné (accès réseau), l'un après \
                 l'autre ; les projets modifiés sont audités ensuite."
            } else {
                "Aucun projet cloné depuis un dépôt : les dossiers locaux sont lus directement."
            })
            .disabled(!clones || waiting > 0)
            .on_click(cx.listener(|app, _, _, cx| app.refresh_all(cx)))
            .into_any_element()
    }

    /// Demande confirmation, puis efface la copie locale du projet `ix`.
    pub(super) fn confirm_clear_local_copy(
        &mut self,
        ix: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(project) = self.projects.get(ix) else {
            return;
        };
        let path = project.path.clone();
        let answer = window.prompt(
            PromptLevel::Warning,
            &format!("Effacer la copie locale de « {} » ?", project.name),
            Some(
                "La copie du dépôt clonée par Vigie est supprimée du disque. Le projet et ses \
                 résultats d'analyse restent ; la prochaine actualisation ou le prochain audit \
                 reclone le dépôt (accès réseau).",
            ),
            &[PromptButton::ok("Effacer"), PromptButton::cancel("Annuler")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await == Ok(0) {
                this.update(cx, |app, cx| app.clear_local_copy(&path, cx))
                    .ok();
            }
        })
        .detach();
    }

    /// Efface la copie clonée par Vigie (jamais un dossier de l'utilisateur).
    pub(super) fn clear_local_copy(&mut self, path: &Path, cx: &mut Context<Self>) {
        let busy = self.is_analyzing(path) || self.network_activity.is_some();
        let message = if busy {
            "Patiente : une analyse ou une opération réseau est en cours.".to_owned()
        } else {
            match workspace::remove_clone(path) {
                Ok(()) => {
                    store::remove_text_setting(&last_refresh_key(path));
                    "Copie locale effacée : la prochaine actualisation la reconstruira.".to_owned()
                }
                Err(e) => e,
            }
        };
        self.last_refresh = Some((path.to_path_buf(), message.into()));
        cx.notify();
    }
}

impl VigieApp {
    /// Réglages du projet : le supprimer de la liste (avec sa copie locale
    /// s'il a été cloné par Vigie).
    pub(super) fn remove_project_section(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(project) = self.project() else {
            return gpui::div().into_any_element();
        };
        let detail = if project.remote.is_some() {
            "Retire le projet de la liste avec ses résultats d'analyse et supprime la copie \
             locale du dépôt clonée par Vigie. Le dépôt distant n'est pas touché."
        } else {
            "Retire le projet de la liste avec ses résultats d'analyse. Le dossier et ses \
             fichiers restent sur votre disque."
        };
        let ix = self.selected_project;
        let button = Button::new("project-remove", "Supprimer le projet", theme)
            .icon(IconName::Close)
            .on_click(
                cx.listener(move |app, _, window, cx| app.confirm_remove_project(ix, window, cx)),
            );
        section("Projet", theme)
            .child(row("Supprimer ce projet", detail, theme, button))
            .into_any_element()
    }
}

/// Projet retiré : sa copie clonée par Vigie et ses réglages d'actualisation
/// sont supprimés (un dossier local de l'utilisateur n'est jamais touché).
pub(super) fn forget_local_copy(path: &Path) {
    store::remove_text_setting(&last_refresh_key(path));
    store::remove_text_setting(&refresh_key(path));
    if workspace::is_managed_clone(path)
        && let Err(e) = workspace::remove_clone(path)
    {
        log::warn!("copie locale de {} : {e}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::RefreshTrigger::*;

    #[test]
    fn audits_after_a_refresh() {
        // Manuel : toujours ; « Tout actualiser » : si le dépôt a changé ou
        // jamais audité ; planifié : idem, selon l'audit automatique.
        assert_eq!(Manual.audit_after(false, false), Some(true));
        assert_eq!(Batch.audit_after(false, false), None);
        assert_eq!(Batch.audit_after(true, false), Some(true));
        assert_eq!(Batch.audit_after(false, true), Some(true));
        assert_eq!(Scheduled.audit_after(true, false), Some(false));
        assert_eq!(Scheduled.audit_after(false, false), None);
    }
}
