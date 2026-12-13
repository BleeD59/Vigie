//! Vérifications de versionnage et leur aide.

use super::*;

pub(in crate::ui) fn fact(label: &'static str, value: String, theme: Theme) -> impl IntoElement {
    div()
        .flex()
        .gap(metrics::SPACE_2)
        .min_w_0()
        .child(div().flex_none().text_color(theme.ink_muted).child(label))
        .child(
            div()
                .min_w_0()
                .truncate()
                .font_family(fonts::MONO)
                .child(value),
        )
}

/// Teinte de fond et couleur d'une vérification selon son état.
pub(in crate::ui) fn tones(state: State, theme: Theme) -> (Hsla, Hsla) {
    match state {
        State::Pass => (theme.success_bg, theme.success),
        State::Fail => (theme.danger.opacity(0.10), theme.danger),
        State::Watch => (theme.accent_soft, theme.warning),
        State::Pending => (theme.track, theme.ink_soft),
    }
}

/// Icône de la vérification dans un carré teinté, comme les cartes Patterns.
pub(in crate::ui) fn icon_tile(check: &Check, theme: Theme) -> impl IntoElement {
    let (bg, tone) = tones(check.state, theme);
    div()
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .size(px(36.))
        .rounded(metrics::RADIUS_LG)
        .bg(bg)
        .border_1()
        .border_color(theme.border_soft)
        .child(svg().path(icon(check.id)).size(px(20.)).text_color(tone))
}

/// « ✓ Respecté », « À corriger », « À surveiller » ou « En lecture ».
pub(in crate::ui) fn state_badge(state: State, theme: Theme) -> impl IntoElement {
    let (_, tone) = tones(state, theme);
    let base = div()
        .flex_none()
        .flex()
        .items_center()
        .gap(metrics::SPACE_1)
        .text_size(metrics::TEXT_SM)
        .font_weight(FontWeight::MEDIUM)
        .text_color(tone);
    match state {
        State::Pass => base
            .child(Icon::new(IconName::Check, tone).size(metrics::ICON_SM))
            .child("Respecté"),
        State::Fail => base.child("À corriger"),
        State::Watch => base.child("À surveiller"),
        State::Pending => base.child("En lecture"),
    }
}

/// Icône de chaque vérification.
pub(in crate::ui) fn icon(id: &str) -> &'static str {
    match id {
        "keys" | "env" | "secrets" => "icons/lock.svg",
        "conflicts" | "branch" | "sync" => "icons/git-branch.svg",
        "build" => "icons/category-devops.svg",
        "junk" => "icons/folder-up.svg",
        "lockfiles" => "icons/category-dependencies.svg",
        "commits" | "changes" => "icons/pencil.svg",
        _ => "icons/category-pattern.svg",
    }
}

/// Les vérifications, dans l'ordre d'affichage.
pub(in crate::ui) fn build_checks(
    report: &AnalysisReport,
    snapshot: Option<&RepoSnapshot>,
    not_a_repo: bool,
    loading: bool,
) -> Vec<Check> {
    let mut checks: Vec<Check> = FILE_CHECKS
        .iter()
        .map(|&(id, title, rules)| file_check(report, id, title, rules))
        .collect();

    if not_a_repo {
        return checks;
    }
    let pending = |id, title| Check {
        id,
        title,
        state: State::Pending,
        summary: Some(if loading {
            "Lecture du dépôt…".to_owned()
        } else {
            "Indisponible".to_owned()
        }),
        details: Vec::new(),
        category: None,
    };
    let Some(snap) = snapshot else {
        checks.push(pending("branch", "Travail sur une branche dédiée"));
        checks.push(pending("commits", "Messages de commit compréhensibles"));
        checks.push(pending("changes", "Travail en cours enregistré"));
        checks.push(pending("sync", "Synchronisé avec le dépôt en ligne"));
        return checks;
    };

    // Branche : règles `branch:` du moteur (convention, travail sur main…).
    checks.push(Check {
        id: "branch",
        title: "Travail sur une branche dédiée",
        state: match (&snap.branch, snap.branch_flags.is_empty()) {
            (Some(_), true) => State::Pass,
            _ => State::Watch,
        },
        summary: Some(
            snap.branch
                .clone()
                .unwrap_or_else(|| "Aucune branche (HEAD détachée)".to_owned()),
        ),
        details: Vec::new(),
        category: None,
    });

    // Messages des derniers commits : règles `commit:` (wip, convention…).
    let flagged: Vec<&repo::Commit> = snap
        .commits
        .iter()
        .filter(|c| !c.flags.is_empty())
        .collect();
    let total = snap.commits.len();
    checks.push(Check {
        id: "commits",
        title: "Messages de commit compréhensibles",
        state: if flagged.is_empty() {
            State::Pass
        } else {
            State::Watch
        },
        summary: Some(if total == 0 {
            "Aucun commit".to_owned()
        } else {
            format!("{} sur {total} sans souci", total - flagged.len())
        }),
        details: flagged
            .iter()
            .map(|c| format!("{}  « {} »", c.hash, c.subject))
            .collect(),
        category: None,
    });

    // Changements en cours.
    let pending_changes = snap.changed + snap.untracked;
    let mut parts = Vec::new();
    if snap.changed > 0 {
        parts.push(count_label(
            snap.changed as u32,
            "fichier modifié",
            "fichiers modifiés",
        ));
    }
    if snap.untracked > 0 {
        parts.push(count_label(
            snap.untracked as u32,
            "fichier non suivi",
            "fichiers non suivis",
        ));
    }
    checks.push(Check {
        id: "changes",
        title: "Travail en cours enregistré",
        state: if pending_changes == 0 {
            State::Pass
        } else {
            State::Watch
        },
        summary: Some(if parts.is_empty() {
            "Tout est enregistré dans un commit".to_owned()
        } else {
            parts.join(" · ")
        }),
        details: Vec::new(),
        category: None,
    });

    // Synchronisation avec la branche distante suivie.
    let (state, summary) = match (snap.ahead, snap.behind) {
        (Some(0), Some(0)) => (State::Pass, "Identique au dépôt en ligne".to_owned()),
        (Some(ahead), Some(behind)) => {
            let mut parts = Vec::new();
            if ahead > 0 {
                parts.push(format!(
                    "{} à pousser",
                    count_label(ahead, "commit", "commits")
                ));
            }
            if behind > 0 {
                parts.push(format!(
                    "{} à récupérer",
                    count_label(behind, "commit", "commits")
                ));
            }
            (State::Watch, parts.join(" · "))
        }
        _ => (
            State::Watch,
            "Cette branche n'est pas encore sur le dépôt en ligne".to_owned(),
        ),
    };
    checks.push(Check {
        id: "sync",
        title: "Synchronisé avec le dépôt en ligne",
        state,
        summary: Some(summary),
        details: Vec::new(),
        category: None,
    });
    checks
}

/// Vérification réussie si aucune des `rules` n'a de relevé dans le rapport.
pub(in crate::ui) fn file_check(
    report: &AnalysisReport,
    id: &'static str,
    title: &'static str,
    rules: &[&str],
) -> Check {
    let hits: Vec<&crate::model::Issue> = report
        .issues
        .iter()
        .filter(|issue| rules.contains(&issue.rule.as_ref()))
        .collect();
    if hits.is_empty() {
        return Check {
            id,
            title,
            state: State::Pass,
            summary: None,
            details: Vec::new(),
            category: None,
        };
    }
    // Mineur seulement : à surveiller ; critique ou majeur : à corriger.
    let state = if hits.iter().all(|issue| issue.severity == Severity::Info) {
        State::Watch
    } else {
        State::Fail
    };
    let mut locations: Vec<String> = hits
        .iter()
        .map(|issue| issue.location().to_string())
        .collect();
    locations.dedup();
    let summary = match locations.len() {
        1 => locations[0].clone(),
        n => format!(
            "{} et {}",
            locations[0],
            count_label((n - 1) as u32, "autre", "autres")
        ),
    };
    Check {
        id,
        title,
        state,
        summary: Some(summary),
        details: if locations.len() > 1 {
            locations
        } else {
            Vec::new()
        },
        category: hits.first().map(|issue| issue.category),
    }
}

/// Pourquoi la vérification compte et quoi faire, en mots simples.
pub(in crate::ui) fn help(id: &str) -> &'static str {
    match id {
        "keys" => {
            "Une clé privée ouvre l'accès à un serveur ou à un service : toute personne qui voit \
                le code peut s'en servir. Retire le fichier du dépôt, ajoute-le au .gitignore et \
                remplace la clé, car l'ancienne reste dans l'historique."
        }
        "env" => {
            "Le fichier .env contient en général des mots de passe et des clés d'API. Retire-le \
                du dépôt avec « git rm --cached .env », ajoute .env au .gitignore, puis change \
                les mots de passe qu'il contenait."
        }
        "secrets" => {
            "Ce fichier contient des identifiants (mots de passe, jetons, certificats) lisibles \
                par toute personne qui a accès au code. Retire-le du dépôt, ajoute-le au \
                .gitignore et change les identifiants."
        }
        "conflicts" => {
            "Des lignes <<<<<<<, ======= ou >>>>>>> sont restées après la fusion de deux \
                versions : le code ne marche plus. Ouvre le fichier, garde la bonne version et \
                supprime ces lignes."
        }
        "build" => {
            "Ce dossier est recréé automatiquement à chaque compilation (dist/, build/, \
                target/…). Le garder dans le dépôt l'alourdit et provoque des conflits : \
                supprime-le du dépôt et ajoute-le au .gitignore."
        }
        "junk" => {
            "Ces fichiers viennent de ton système ou de tes outils (.DS_Store, journaux .log, \
                sauvegardes) ou sont très lourds (archives, binaires). Ils n'ont pas leur place \
                dans le code : retire-les et ajoute-les au .gitignore."
        }
        "lockfiles" => {
            "Le projet a les fichiers de verrouillage de deux outils (par exemple npm et yarn), \
                qui peuvent installer des versions différentes des paquets. Choisis un seul \
                outil et supprime le fichier de l'autre."
        }
        "branch" => {
            "Tu travailles sur la branche principale (main), ou le nom de ta branche ne dit pas \
                à quoi elle sert. Sur main, chaque erreur part dans la version de référence : \
                crée une branche par tâche, nommée d'après son but, par exemple \
                feature/connexion ou fix/panier."
        }
        "commits" => {
            "Un message comme « wip » ou « fix » ne dit pas ce qui a changé : plus tard, \
                personne ne s'y retrouvera. Écris ce que fait le commit, par exemple « fix: \
                corrige le total du panier »."
        }
        "changes" => {
            "Des fichiers ont été modifiés ou créés sans être enregistrés dans un commit : ils \
                peuvent se perdre. Fais un commit dès qu'une étape est terminée."
        }
        "sync" => {
            "Le dépôt sur ta machine et celui en ligne ne sont pas identiques. « git push » \
                envoie tes commits, « git pull » récupère ceux des autres. Une branche jamais \
                envoyée se publie avec « git push -u origin <branche> »."
        }
        _ => "",
    }
}
