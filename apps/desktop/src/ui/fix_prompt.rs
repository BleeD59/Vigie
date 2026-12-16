//! « Prompt IA » : copie dans le presse-papiers un prompt de correction pour
//! une IA (voir `vigie_engine::prompt`). Vigie n'envoie rien : l'utilisateur
//! colle le texte où il veut. Secrets masqués, code présenté comme une
//! donnée, constats à vérifier avant correction.

use gpui::{ClipboardItem, Context};

use super::app::VigieApp;
use crate::model::{AnalysisReport, Issue, Severity};
use vigie_engine::prompt::{self, Item, Request};

/// Ce qui a été copié en dernier (pour l'afficher sous le bouton).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Copied {
    /// Tout le plan (corrections ouvertes).
    Plan,
    /// Une correction du plan (groupe).
    Group(usize),
}

fn severity(s: Severity) -> vigie_engine::types::Severity {
    match s {
        Severity::Critical => vigie_engine::types::Severity::Error,
        Severity::Warning => vigie_engine::types::Severity::Warning,
        Severity::Info => vigie_engine::types::Severity::Info,
    }
}

/// Constat du rapport de l'app, avec les textes « pourquoi » et « comment
/// corriger » affichés dans le plan.
fn item(issue: &Issue) -> Item {
    let text = crate::model::rule_text(&issue.rule);
    Item {
        rule: issue.rule.to_string(),
        severity: severity(issue.severity),
        message: issue.title.to_string(),
        path: issue.file.to_string(),
        line: issue.line.map(|l| l as usize),
        explanation: text
            .map(|t| t.why.to_owned())
            .or_else(|| issue.explanation.as_ref().map(|e| e.to_string())),
        fix: text
            .map(|t| t.fix.to_owned())
            .or_else(|| issue.fix.as_ref().map(|f| f.to_string())),
        references: issue
            .references
            .iter()
            .flat_map(|r| r.split(',').map(|s| s.trim().to_owned()))
            .filter(|s| !s.is_empty())
            .collect(),
    }
}

/// Indices des constats à reprendre : ouverts (ni corrigés ni « À revoir »).
fn open_issues(report: &AnalysisReport, indices: impl Iterator<Item = usize>) -> Vec<usize> {
    indices
        .filter(|&ix| !report.is_resolved(ix))
        .filter(|&ix| report.issues.get(ix).is_some_and(|i| !i.review))
        .collect()
}

/// Prompt Markdown pour les constats `indices` du projet `name` (dossier `root`).
pub(super) fn render(
    name: &str,
    root: &std::path::Path,
    report: &AnalysisReport,
    indices: &[usize],
) -> String {
    let items: Vec<Item> = indices.iter().map(|&ix| item(&report.issues[ix])).collect();
    let request = Request {
        project: name.to_owned(),
        languages: Vec::new(),
        max_items: prompt::DEFAULT_MAX_ITEMS,
    };
    prompt::render(&request, &items, &|path| {
        std::fs::read_to_string(root.join(path)).ok()
    })
}

impl VigieApp {
    /// Copie le prompt de tout le plan (`None`) ou d'une correction.
    pub(super) fn copy_fix_prompt(&mut self, group: Option<usize>, cx: &mut Context<Self>) {
        let (Some(project), Some(report)) = (self.project(), self.report()) else {
            return;
        };
        let indices = match group.and_then(|gi| report.group(gi)) {
            Some(g) => open_issues(report, g.occurrences.iter().copied()),
            None => open_issues(report, 0..report.issues.len()),
        };
        if indices.is_empty() {
            return;
        }
        let text = render(&project.name, &project.path, report, &indices);
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.prompt_copied = Some(match group {
            Some(gi) => Copied::Group(gi),
            None => Copied::Plan,
        });
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vigie_engine::types::Severity as Engine;

    #[test]
    fn severities_map_to_engine_levels() {
        assert!(matches!(severity(Severity::Critical), Engine::Error));
        assert!(matches!(severity(Severity::Warning), Engine::Warning));
        assert!(matches!(severity(Severity::Info), Engine::Info));
    }
}
