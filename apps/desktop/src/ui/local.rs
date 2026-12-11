//! Services de l'app, tous locaux : Vigie n'a ni compte, ni quota, ni service
//! distant. Les signalements de faux positifs sont ajoutés à un journal local.

use std::io::Write;

use gpui::{AnyElement, div, prelude::*};

use super::app::VigieApp;
use crate::theme::{Theme, metrics};

/// Nom du journal local des faux positifs, dans le dossier de données.
pub(super) const FALSE_POSITIVE_LOG: &str = "false-positives.jsonl";

/// Enregistrement des signalements de faux positifs : une ligne JSON par
/// signalement, dans le dossier de données de Vigie. Rien n'est envoyé.
#[derive(Clone)]
pub(super) struct ReportService;

impl ReportService {
    pub(super) fn send(&self, report: &impl serde::Serialize) -> Result<(), String> {
        let dir = crate::paths::data_dir().ok_or("Dossier de données introuvable.")?;
        std::fs::create_dir_all(&dir).map_err(|e| format!("Écriture impossible : {e}"))?;
        let line = serde_json::to_string(report).map_err(|e| e.to_string())?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(FALSE_POSITIVE_LOG))
            .map_err(|e| format!("Écriture impossible : {e}"))?;
        writeln!(file, "{line}").map_err(|e| format!("Écriture impossible : {e}"))
    }
}

impl VigieApp {
    pub(super) fn report_service(&self) -> ReportService {
        ReportService
    }

    /// Version de l'app en bas à droite.
    pub(super) fn render_version(&self, theme: Theme, _cx: &mut Context<Self>) -> AnyElement {
        div()
            .absolute()
            .bottom(metrics::SPACE_2)
            .right(metrics::SPACE_3)
            .text_size(metrics::TEXT_XS)
            .text_color(theme.ink_soft)
            .child(format!("Vigie {}", crate::VERSION))
            .into_any_element()
    }
}
