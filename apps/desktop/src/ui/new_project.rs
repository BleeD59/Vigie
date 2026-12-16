//! Modale « Nouveau projet » : choix du type de projet à ajouter.
//!
//! - **Dossier local :** sélecteur de dossier natif.
//! - **Dépôt Git :** clonage d'une URL HTTPS dans le dossier de l'app, puis ajout
//!   du dossier cloné (mis à jour avant chaque analyse). L'analyse reste locale.
//! - **Projet de démo :** OWASP NodeGoat, application volontairement vulnérable, clonée de même.

use gpui::{
    ClipboardItem, Entity, FocusHandle, Focusable, FontWeight, KeyDownEvent, SharedString,
    Subscription, Window, div, prelude::*, px,
};

use super::app::VigieApp;
use super::components::{
    Button, ButtonVariant, Icon, IconName, ProgressBar, TextInput, TextInputEvent,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::engine::workspace::{self, CloneError, CloneProgress, DEMO_REPOSITORY};
use crate::model::Project;
use crate::theme::{Theme, metrics};

mod widgets;
pub(in crate::ui) use widgets::*;

mod view;

const MODAL_WIDTH: gpui::Pixels = px(460.);
const OPTION_ICON_BOX: gpui::Pixels = px(36.);

/// État de la modale ouverte.
pub(super) struct NewProjectModal {
    step: Step,
    focus: FocusHandle,
    url_input: Entity<TextInput>,
    busy: bool,
    error: Option<SharedString>,
    /// Échec du dernier clonage, avec l'aide pour un dépôt privé.
    clone_error: Option<CloneError>,
    /// Avancement du clonage en cours, écrit par le fil de Git.
    progress: Arc<Mutex<CloneProgress>>,
    /// Redessine la barre pendant le clonage.
    _ticker: Option<gpui::Task<()>>,
    _subscription: Subscription,
}

impl NewProjectModal {
    /// Clonage d'un dépôt en cours (accès réseau).
    pub(super) fn is_cloning(&self) -> bool {
        self.busy && self.step == Step::GitUrl
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Choose,
    GitUrl,
}

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Local,
    Git,
    Demo,
}

impl Kind {
    pub(super) const ALL: [Self; 3] = [Self::Local, Self::Git, Self::Demo];

    pub(super) fn id(self) -> &'static str {
        match self {
            Self::Local => "new-project-local",
            Self::Git => "new-project-git",
            Self::Demo => "new-project-demo",
        }
    }

    pub(super) fn icon(self) -> IconName {
        match self {
            Self::Local => IconName::FolderUp,
            Self::Git => IconName::GitBranch,
            Self::Demo => IconName::Sparkles,
        }
    }

    pub(super) fn title(self) -> &'static str {
        match self {
            Self::Local => "Dossier local",
            Self::Git => "Dépôt Git",
            Self::Demo => "Projet de démo",
        }
    }

    pub(super) fn description(self) -> &'static str {
        match self {
            Self::Local => "Un dossier de code déjà présent sur cette machine.",
            Self::Git => "Cloner un dépôt GitHub, GitLab ou Bitbucket, puis l'analyser ici.",
            Self::Demo => {
                "OWASP NodeGoat, application volontairement vulnérable, pour découvrir Vigie."
            }
        }
    }
}

impl VigieApp {
    /// Ouvre la modale de choix du type de projet.
    pub(super) fn open_new_project(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let url_input = cx.new(|cx| TextInput::new("https://github.com/organisation/depot", cx));
        let subscription =
            cx.subscribe_in(&url_input, window, |app, _, event, _, cx| match event {
                TextInputEvent::Submit => app.clone_repository(cx),
            });
        let modal = NewProjectModal {
            step: Step::Choose,
            focus: cx.focus_handle(),
            url_input,
            busy: false,
            error: None,
            clone_error: None,
            progress: Arc::default(),
            _ticker: None,
            _subscription: subscription,
        };
        window.focus(&modal.focus, cx);
        self.new_project = Some(modal);
        cx.notify();
    }

    /// Démarre directement un type de projet (cartes de l'accueil).
    pub(super) fn start_project_kind(
        &mut self,
        kind: Kind,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match kind {
            Kind::Local => self.pick_folder(cx),
            Kind::Git | Kind::Demo => {
                self.open_new_project(window, cx);
                self.choose_kind(kind, window, cx);
            }
        }
    }

    fn close_new_project(&mut self, cx: &mut Context<Self>) {
        // Un clonage en cours se termine en arrière-plan ; son résultat est alors ignoré.
        self.new_project = None;
        cx.notify();
    }

    fn choose_kind(&mut self, kind: Kind, window: &mut Window, cx: &mut Context<Self>) {
        match kind {
            Kind::Local => {
                self.close_new_project(cx);
                self.pick_folder(cx);
            }
            Kind::Git => {
                let Some(modal) = &mut self.new_project else {
                    return;
                };
                modal.step = Step::GitUrl;
                modal.error = None;
                let handle = modal.url_input.focus_handle(cx);
                window.focus(&handle, cx);
                cx.notify();
            }
            Kind::Demo => {
                let Some(modal) = &mut self.new_project else {
                    return;
                };
                modal.step = Step::GitUrl;
                modal.url_input.update(cx, |input, cx| {
                    input.set_text(DEMO_REPOSITORY, cx);
                });
                self.clone_repository(cx);
            }
        }
    }

    fn back_to_choices(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(modal) = &mut self.new_project {
            if modal.busy {
                return;
            }
            modal.step = Step::Choose;
            modal.error = None;
            window.focus(&modal.focus, cx);
            cx.notify();
        }
    }

    /// Clone le dépôt saisi en arrière-plan, puis l'ajoute comme projet local.
    fn clone_repository(&mut self, cx: &mut Context<Self>) {
        let Some(modal) = &mut self.new_project else {
            return;
        };
        if modal.busy {
            return;
        }
        let url = modal.url_input.read(cx).text().trim().to_owned();
        let Some(name) = workspace::repository_name(&url) else {
            modal.error = Some(
                "Collez l'adresse HTTPS d'un dépôt, par exemple https://github.com/org/depot."
                    .into(),
            );
            cx.notify();
            return;
        };
        // Dépôt déjà ajouté : on le sélectionne plutôt que de le recloner.
        if let Some(ix) = self
            .projects
            .iter()
            .position(|project| project.remote.as_deref() == Some(url.as_str()))
        {
            self.new_project = None;
            self.select_project(ix, cx);
            self.screen = self.project_screen();
            cx.notify();
            return;
        }
        let Some(modal) = &mut self.new_project else {
            return;
        };
        let Some(dest) = workspace::clone_destination(&name) else {
            modal.error = Some("Dossier personnel introuvable.".into());
            cx.notify();
            return;
        };
        modal.busy = true;
        modal.error = None;
        modal.clone_error = None;
        let progress = Arc::new(Mutex::new(CloneProgress {
            step: "Connexion au dépôt",
            ..CloneProgress::default()
        }));
        modal.progress = Arc::clone(&progress);
        modal._ticker = Some(cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(120))
                    .await;
                let busy = this
                    .update(cx, |app, cx| {
                        cx.notify();
                        app.new_project.as_ref().is_some_and(|modal| modal.busy)
                    })
                    .unwrap_or(false);
                if !busy {
                    break;
                }
            }
        }));
        cx.notify();

        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move {
                    workspace::git_clone(&url, &dest, |update| {
                        if let Ok(mut current) = progress.lock() {
                            // La barre ne recule jamais (Git enchaîne plusieurs étapes).
                            if update.percent >= current.percent {
                                *current = update;
                            }
                        }
                    })
                    .map(|()| (dest, url))
                })
                .await;
            this.update(cx, |app, cx| {
                // Modale fermée entre-temps : l'utilisateur a abandonné.
                let Some(modal) = &mut app.new_project else {
                    return;
                };
                match result {
                    Ok((dest, url)) => {
                        app.new_project = None;
                        // Clone tout frais : l'actualisation planifiée part d'ici.
                        super::automation::mark_refreshed(&dest, crate::engine::cve::unix_now());
                        app.add_existing_project(Project::cloned(dest, url), cx);
                    }
                    Err(error) => {
                        modal.busy = false;
                        modal.error = None;
                        modal.clone_error = Some(error);
                        cx.notify();
                    }
                }
            })
            .ok();
        })
        .detach();
    }
}
