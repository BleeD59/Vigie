//! Étapes de l'analyse : avancement et libellés.

use super::*;

impl AnalysisRun {
    /// Étape correspondant à l'état du moteur.
    pub(in crate::ui) fn step_of(phase: &Phase) -> usize {
        match phase {
            Phase::Preparing => 0,
            Phase::Rules => 1,
            Phase::Reading { .. } => 2,
            Phase::Analyzing { .. } => 3,
            Phase::Dependencies => 4,
            Phase::Scoring => 5,
        }
    }

    /// Passe à l'étape `step` : clôt les précédentes avec leur durée.
    pub(in crate::ui) fn enter_step(&mut self, step: usize, now: Instant) {
        for previous in 0..step {
            if self.step_took[previous].is_none() {
                let started = self.step_started[previous].unwrap_or(now);
                self.step_took[previous] = Some(now - started);
                if self.step_started[previous + 1].is_none() {
                    self.step_started[previous + 1] = Some(now);
                }
            }
        }
        if self.step_started[step].is_none() {
            self.step_started[step] = Some(now);
        }
    }

    /// Fait avancer l'étape, la jauge et le fichier affiché.
    pub(in crate::ui) fn advance(&mut self) {
        let now = Instant::now();
        let (phase, files, rules, done) = match self.phase.lock() {
            Ok(progress) => (
                progress.phase.clone(),
                if self.files.is_empty() {
                    progress.files.clone()
                } else {
                    Vec::new()
                },
                progress.rules,
                progress.done,
            ),
            Err(_) => return,
        };
        self.rules = rules;
        self.enter_step(Self::step_of(&phase), now);
        if self.files.is_empty() && !files.is_empty() {
            self.files = files.into_iter().map(Into::into).collect();
        }

        // Avant l'analyse, la jauge avance par étape ; pendant, elle suit l'estimation.
        let percent = match phase {
            Phase::Preparing => 2,
            Phase::Rules => 5,
            Phase::Reading { .. } => 8,
            Phase::Analyzing { files } => {
                let started = self.step_started[3].unwrap_or(now);
                let elapsed = (now - started).as_secs_f32() * 1000.;
                let estimate =
                    (2_000. + files as f32 * 100.).clamp(MIN_ESTIMATE_MS, MAX_ESTIMATE_MS);
                // Fichiers réellement terminés (rapportés par le moteur) ;
                // avant le premier, l'estimation au temps.
                let ratio = if done > 0 && files > 0 {
                    (done as f32 / files as f32).min(1.)
                } else {
                    (elapsed / estimate).min(1.)
                };
                if !self.files.is_empty() {
                    let position =
                        ((ratio * self.files.len() as f32) as usize).min(self.files.len() - 1);
                    self.current = Some(position);
                }
                let eased = 1. - (1. - ratio) * (1. - ratio);
                (8. + (PROGRESS_CAP - 8.) * eased) as u32
            }
            Phase::Dependencies => PROGRESS_CAP as u32 + 2,
            Phase::Scoring => PROGRESS_CAP as u32 + 5,
        };
        self.percent = self.percent.max(percent);
    }

    pub(in crate::ui) fn phase_label(&self) -> String {
        match (self.current, self.phase.lock().map(|p| p.phase.clone())) {
            (Some(position), _) => format!(
                "Analyse en cours · {} / {} fichiers",
                position + 1,
                self.files.len()
            ),
            (_, Ok(Phase::Rules)) => match self.rules {
                Some(n) if n > 0 => format!("{n} règles chargées"),
                _ => "Chargement des règles…".to_owned(),
            },
            (_, Ok(phase)) => phase.label(),
            _ => String::new(),
        }
    }
}
