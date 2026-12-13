//! Explorateur de fichiers et diagnostics de l'éditeur.

use super::*;

/// Lignes visibles, dossiers à enfant unique regroupés sur une ligne.
pub(in crate::ui) fn explorer_rows(
    nodes: &[TreeNode],
    expanded: &HashSet<String>,
    counts: &HashMap<String, (usize, Severity)>,
    only_problems: bool,
) -> Vec<ExplorerRow> {
    fn push(
        nodes: &[TreeNode],
        depth: usize,
        expanded: &HashSet<String>,
        counts: &HashMap<String, (usize, Severity)>,
        only_problems: bool,
        out: &mut Vec<ExplorerRow>,
    ) {
        for node in nodes {
            let mut last = node;
            let mut label = node.name.clone();
            while last.is_dir && last.children.len() == 1 && last.children[0].is_dir {
                last = &last.children[0];
                label.push('/');
                label.push_str(&last.name);
            }
            let count = counts.get(&last.path).copied();
            if only_problems && count.is_none() {
                continue;
            }
            let open = last.is_dir && expanded.contains(&last.path);
            out.push(ExplorerRow {
                path: last.path.clone(),
                label,
                depth,
                is_dir: last.is_dir,
                open,
                count,
            });
            if open {
                push(
                    &last.children,
                    depth + 1,
                    expanded,
                    counts,
                    only_problems,
                    out,
                );
            }
        }
    }
    let mut out = Vec::new();
    push(nodes, 0, expanded, counts, only_problems, &mut out);
    out
}

/// Arbre trié (dossiers d'abord) à partir de chemins relatifs.
pub(in crate::ui) fn build_tree(paths: &[String]) -> Vec<TreeNode> {
    #[derive(Default)]
    struct Dir {
        dirs: BTreeMap<String, Dir>,
        files: Vec<String>,
    }
    let mut root = Dir::default();
    for path in paths {
        let mut parts: Vec<&str> = path.split('/').collect();
        let Some(file) = parts.pop() else { continue };
        let mut dir = &mut root;
        for part in parts {
            dir = dir.dirs.entry(part.to_owned()).or_default();
        }
        dir.files.push(file.to_owned());
    }
    fn convert(dir: Dir, prefix: &str) -> Vec<TreeNode> {
        let join = |name: &str| {
            if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            }
        };
        let mut dirs: Vec<(String, Dir)> = dir.dirs.into_iter().collect();
        dirs.sort_by_key(|(name, _)| name.to_lowercase());
        let mut files = dir.files;
        files.sort_by_key(|name| name.to_lowercase());
        dirs.into_iter()
            .map(|(name, sub)| {
                let path = join(&name);
                TreeNode {
                    children: convert(sub, &path),
                    name,
                    path,
                    is_dir: true,
                }
            })
            .chain(files.into_iter().map(|name| TreeNode {
                path: join(&name),
                name,
                children: Vec::new(),
                is_dir: false,
            }))
            .collect()
    }
    convert(root, "")
}

/// Problèmes par fichier, avec la gravité
/// la plus forte ; les dossiers cumulent ceux de leurs fichiers.
pub(in crate::ui) fn issue_counts(
    report: Option<&AnalysisReport>,
) -> HashMap<String, (usize, Severity)> {
    let mut counts: HashMap<String, (usize, Severity)> = HashMap::new();
    let Some(report) = report else {
        return counts;
    };
    for (ix, issue) in report.issues.iter().enumerate() {
        if report.is_resolved(ix) || issue.file == GIT_PSEUDO_FILE {
            continue;
        }
        let path = issue.file.as_ref();
        let mut prefixes: Vec<&str> = path.match_indices('/').map(|(i, _)| &path[..i]).collect();
        prefixes.push(path);
        for prefix in prefixes {
            let entry = counts
                .entry(prefix.to_owned())
                .or_insert((0, issue.severity));
            entry.0 += 1;
            entry.1 = entry.1.min(issue.severity);
        }
    }
    counts
}

/// Marqueurs de la marge pour un fichier.
pub(in crate::ui) fn diagnostics_for(
    report: Option<&AnalysisReport>,
    relative: &str,
) -> Vec<Diagnostic> {
    let Some(report) = report else {
        return Vec::new();
    };
    report
        .issues
        .iter()
        .enumerate()
        .filter(|(ix, issue)| issue.file == relative && !report.is_resolved(*ix))
        .filter_map(|(_, issue)| {
            Some(Diagnostic {
                row: issue.line?.saturating_sub(1) as usize,
                severity: issue.severity,
                message: match &issue.explanation {
                    Some(text) => format!("{} — {text}", issue.title).into(),
                    None => issue.title.clone(),
                },
            })
        })
        .collect()
}

pub(in crate::ui) fn severity_color(severity: Severity, theme: Theme) -> gpui::Hsla {
    match severity {
        Severity::Critical => theme.danger,
        Severity::Warning => theme.warning,
        Severity::Info => theme.ink_soft,
    }
}

pub(in crate::ui) fn tree_contains_dir(nodes: &[TreeNode], path: &str) -> bool {
    nodes.iter().any(|node| {
        node.is_dir
            && (node.path == path
                || (path.starts_with(&format!("{}/", node.path))
                    && tree_contains_dir(&node.children, path)))
    })
}

/// Une ligne de l'explorateur : guides d'indentation, chevron, nom, problèmes.
pub(in crate::ui) fn explorer_row(
    ix: usize,
    row: &ExplorerRow,
    active: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> AnyElement {
    let path = row.path.clone();
    let is_dir = row.is_dir;
    // Un guide par niveau parent, aligné sous le chevron de ce parent.
    let guides = (0..row.depth).map(|level| {
        div()
            .absolute()
            .top_0()
            .bottom_0()
            .left(TREE_LEFT + TREE_INDENT * level as f32 + CHEVRON_WIDTH / 2.)
            .w(GUIDE_WIDTH)
            .bg(theme.border_soft)
    });
    let chevron = is_dir.then(|| {
        Icon::new(
            if row.open {
                IconName::ChevronDown
            } else {
                IconName::ChevronRight
            },
            theme.ink_soft,
        )
        .size(CHEVRON_ICON)
    });
    let problems = row.count.map(|(count, severity)| {
        div()
            .flex_none()
            .flex()
            .items_center()
            .gap(metrics::SPACE_1)
            .text_size(metrics::TEXT_XS)
            .font_weight(FontWeight::MEDIUM)
            .text_color(if is_dir {
                theme.ink_soft
            } else {
                severity_color(severity, theme)
            })
            .when(!is_dir, |this| {
                this.child(
                    div()
                        .size(metrics::DOT)
                        .rounded_full()
                        .bg(severity_color(severity, theme)),
                )
            })
            .child(count.to_string())
    });

    div()
        .id(("tree-row", ix))
        .relative()
        .flex()
        .items_center()
        .gap(metrics::SPACE_1)
        .h(metrics::CONTROL_H - metrics::SPACE_1)
        .pl(TREE_LEFT + TREE_INDENT * row.depth as f32)
        .pr(metrics::SPACE_3)
        .cursor_pointer()
        .text_size(metrics::TEXT_SM)
        .when(active, |this| this.bg(theme.bg_active))
        .when(!active, |this| this.hover(|style| style.bg(theme.bg_hover)))
        .on_click(cx.listener(move |app, _, window, cx| {
            if is_dir {
                app.toggle_dir(path.clone(), cx);
            } else {
                app.open_in_ide(&path, None, window, cx);
            }
        }))
        .children(guides)
        .child(
            div()
                .w(CHEVRON_WIDTH)
                .flex_none()
                .flex()
                .justify_center()
                .children(chevron),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .truncate()
                .when(is_dir, |this| this.font_weight(FontWeight::MEDIUM))
                .when(!is_dir && !active, |this| this.text_color(theme.ink_muted))
                .when(active, |this| this.font_weight(FontWeight::MEDIUM))
                .child(row.label.clone()),
        )
        .children(problems)
        .into_any_element()
}

/// Tous / Problèmes.
pub(in crate::ui) fn explorer_filter(
    only_problems: bool,
    theme: Theme,
    cx: &mut Context<VigieApp>,
) -> impl IntoElement {
    let item = |id: &'static str, label: &'static str, value: bool| {
        let active = only_problems == value;
        div()
            .id(id)
            .flex()
            .items_center()
            .h_full()
            .px(metrics::SPACE_2)
            .cursor_pointer()
            .text_size(metrics::TEXT_XS)
            .when(active, |this| {
                this.bg(theme.bg_active).font_weight(FontWeight::MEDIUM)
            })
            .when(!active, |this| {
                this.text_color(theme.ink_muted)
                    .hover(|style| style.bg(theme.bg_hover))
            })
            .on_click(cx.listener(move |app, _, _, cx| app.set_only_problems(value, cx)))
            .child(label)
    };
    div()
        .flex()
        .flex_none()
        .h(metrics::CONTROL_H - metrics::SPACE_1)
        .rounded(metrics::RADIUS)
        .overflow_hidden()
        .border_1()
        .border_color(theme.border)
        .child(item("explorer-all", "Tous", false))
        .child(div().w(GUIDE_WIDTH).h_full().bg(theme.border))
        .child(item("explorer-problems", "Problèmes", true))
}

/// Lit un fichier texte pour l'éditeur.
pub(in crate::ui) fn read_text(path: &Path) -> Result<String, String> {
    let size = std::fs::metadata(path)
        .map_err(|err| format!("Ouverture impossible : {err}"))?
        .len();
    if size > MAX_OPEN_BYTES {
        return Err("Fichier trop volumineux pour l'éditeur (plus de 2 Mo).".to_owned());
    }
    let bytes = std::fs::read(path).map_err(|err| format!("Lecture impossible : {err}"))?;
    String::from_utf8(bytes)
        .map_err(|_| "Fichier binaire : il ne s'ouvre pas dans l'éditeur.".to_owned())
}
