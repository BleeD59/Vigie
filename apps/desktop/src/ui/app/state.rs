//! Projets, alertes et rapports : lecture et mise à jour de l'état de l'app.

use super::*;

impl VigieApp {
    /// Revérifie au démarrage les dépendances connues de chaque projet auprès
    /// d'OSV : une CVE publiée depuis la dernière analyse apparaît sans relancer.
    pub(in crate::ui) fn refresh_alerts(&mut self, cx: &mut Context<Self>) {
        if !store::setting(crate::ui::settings::CVE_ON_START, true) {
            return;
        }
        let projects: Vec<(PathBuf, String)> = self
            .projects
            .iter()
            .map(|project| (project.path.clone(), project.name.to_string()))
            .collect();
        cx.spawn(async move |this, cx| {
            let changed = cx
                .background_executor()
                .spawn(async move {
                    let mut deps = store::all_dependencies();
                    let mut changed = false;
                    for (path, name) in projects {
                        let Some(deps) = deps.remove(&path) else {
                            continue;
                        };
                        match cve::scan(&name, &path, &deps) {
                            Ok(advisories) => {
                                store::replace_alerts(&path, &advisories);
                                changed = true;
                            }
                            Err(err) => {
                                log::error!("[cve] {err}");
                                break;
                            }
                        }
                    }
                    changed
                })
                .await;
            if changed {
                this.update(cx, |app, cx| {
                    app.alerts = store::load_alerts();
                    cx.notify();
                })
                .ok();
            }
        })
        .detach();
    }

    pub(in crate::ui) fn project(&self) -> Option<&Project> {
        self.projects.get(self.selected_project)
    }

    pub(in crate::ui) fn report(&self) -> Option<&AnalysisReport> {
        self.project().and_then(|project| project.report.as_ref())
    }

    pub(in crate::ui) fn selected_group(&self) -> Option<&IssueGroup> {
        self.report()?.group(self.selected_group?)
    }

    /// Indice (dans `AnalysisReport::issues`) de l'occurrence affichée dans la fiche.
    pub(in crate::ui) fn selected_issue_index(&self) -> Option<usize> {
        let group = self.selected_group()?;
        group
            .occurrences
            .get(self.selected_occurrence)
            .or(group.occurrences.first())
            .copied()
    }

    /// Groupes visibles avec le filtre courant, les plus graves d'abord.
    pub(in crate::ui) fn visible_group_indices(&self) -> Vec<usize> {
        self.report()
            .map(|report| report.group_indices(self.category_filter))
            .unwrap_or_default()
    }

    /// Alertes non lues dont la version installée est connue : une faille « à
    /// confirmer » (version déclarée seulement) ne fait pas monter le compteur.
    pub(in crate::ui) fn unread_alert_count(&self) -> usize {
        self.alerts
            .iter()
            .filter(|alert| !alert.read && alert.confirmed)
            .count()
    }

    /// Sélectionne le problème le plus grave du projet, sans filtre.
    pub(in crate::ui) fn reset_selection(&mut self) {
        self.category_filter = None;
        self.celebration = None;
        self.selected_group = self.visible_group_indices().first().copied();
        self.selected_occurrence = 0;
        self.open_pattern = None;
    }

    pub(in crate::ui) fn select_project(&mut self, ix: usize, cx: &mut Context<Self>) {
        if ix >= self.projects.len() || ix == self.selected_project {
            return;
        }
        self.selected_project = ix;
        self.reset_selection();
        if self.report().is_none()
            || matches!(
                self.screen,
                Screen::Home | Screen::Project | Screen::Dashboard
            )
        {
            self.screen = self.project_screen();
        }
        cx.notify();
    }

    /// Écran d'un projet : son tableau de bord s'il a été analysé, sinon sa
    /// page (pour lancer la première analyse).
    pub(in crate::ui) fn project_screen(&self) -> Screen {
        if self.report().is_some() {
            Screen::Dashboard
        } else {
            Screen::Project
        }
    }

    pub(in crate::ui) fn open_dashboard(&mut self, cx: &mut Context<Self>) {
        self.screen = self.project_screen();
        self.project_menu_open = false;
        cx.notify();
    }

    pub(in crate::ui) fn open_analysis(&mut self, cx: &mut Context<Self>) {
        if self.report().is_none() {
            return;
        }
        self.screen = Screen::Analysis;
        cx.notify();
    }

    pub(in crate::ui) fn go_home(&mut self, cx: &mut Context<Self>) {
        self.screen = Screen::Home;
        cx.notify();
    }

    pub(in crate::ui) fn select_group(&mut self, gi: usize, cx: &mut Context<Self>) {
        if self
            .report()
            .is_some_and(|report| gi < report.groups().len())
            && self.selected_group != Some(gi)
        {
            self.selected_group = Some(gi);
            self.selected_occurrence = 0;
            cx.notify();
        }
    }

    /// Marque ou démarque un groupe comme corrigé et fête un changement de note.
    pub(in crate::ui) fn toggle_group_resolved(&mut self, gi: usize, cx: &mut Context<Self>) {
        let Some(report) = self
            .projects
            .get_mut(self.selected_project)
            .and_then(|project| project.report.as_mut())
        else {
            return;
        };
        let before = Grade::from_score(report.projected_score());
        report.toggle_group_resolved(gi);
        let after = Grade::from_score(report.projected_score());
        if let Some(project) = self.projects.get(self.selected_project)
            && let Some(report) = &project.report
        {
            store::save_resolved(&project.path, report);
        }
        self.celebration = after.is_better_than(before).then_some(after);
        cx.notify();
    }

    pub(in crate::ui) fn dismiss_celebration(&mut self, cx: &mut Context<Self>) {
        self.celebration = None;
        cx.notify();
    }

    pub(in crate::ui) fn open_alerts(&mut self, cx: &mut Context<Self>) {
        self.screen = Screen::Alerts;
        cx.notify();
    }

    pub(in crate::ui) fn mark_alert_read(&mut self, ix: usize, cx: &mut Context<Self>) {
        if let Some(alert) = self.alerts.get_mut(ix) {
            alert.read = true;
            store::set_alert_read(alert);
            cx.notify();
        }
    }

    pub(in crate::ui) fn mark_all_alerts_read(&mut self, cx: &mut Context<Self>) {
        for alert in &mut self.alerts {
            alert.read = true;
        }
        store::set_all_alerts_read();
        cx.notify();
    }

    /// Ouvre le projet touché par une alerte et la marque comme lue.
    pub(in crate::ui) fn open_alert_project(&mut self, ix: usize, cx: &mut Context<Self>) {
        let Some(alert) = self.alerts.get_mut(ix) else {
            return;
        };
        alert.read = true;
        store::set_alert_read(alert);
        let path = alert.project_path.clone();
        if let Some(project_ix) = self
            .projects
            .iter()
            .position(|project| project.path == path)
            && project_ix != self.selected_project
        {
            self.selected_project = project_ix;
            self.reset_selection();
        }
        self.screen = self.project_screen();
        cx.notify();
    }

    /// Demande confirmation avant de retirer un projet de l'app.
    pub(in crate::ui) fn confirm_remove_project(
        &mut self,
        ix: usize,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(project) = self.projects.get(ix) else {
            return;
        };
        let path = project.path.clone();
        let cloned = project.remote.is_some();
        let message = if cloned {
            format!("Supprimer « {} » et sa copie locale ?", project.name)
        } else {
            format!("Retirer « {} » de Vigie ?", project.name)
        };
        let detail = if cloned {
            "Le projet, ses résultats d'analyse et la copie locale du dépôt clonée par Vigie \
             sont supprimés. Le dépôt distant n'est pas touché."
        } else {
            "Le dossier et ses fichiers restent sur votre disque. \
             Seuls le projet et ses résultats d'analyse sont retirés de l'app."
        };
        let answer = window.prompt(
            PromptLevel::Warning,
            &message,
            Some(detail),
            &[
                PromptButton::ok(if cloned { "Supprimer" } else { "Retirer" }),
                PromptButton::cancel("Annuler"),
            ],
            cx,
        );

        cx.spawn(async move |this, cx| {
            if answer.await == Ok(0) {
                this.update(cx, |app, cx| app.remove_project(&path, cx))
                    .ok();
            }
        })
        .detach();
    }
}
