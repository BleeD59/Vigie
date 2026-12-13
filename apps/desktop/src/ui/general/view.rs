//! Onglet Général : monorepo et cartes par axe.

use super::*;

impl VigieApp {
    /// Monorepo : une ligne par paquet avec sa note, et « Analyser à part »
    /// qui ajoute le paquet comme projet. Rien pour un dépôt d'un seul tenant.
    pub(in crate::ui) fn monorepo_section(
        &self,
        report: &AnalysisReport,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let root = self.project()?.path.clone();
        let named = report
            .packages
            .iter()
            .filter(|p| !p.path.is_empty())
            .count();
        if named < 2 {
            return None;
        }
        let rows = report.packages.iter().enumerate().map(|(ix, package)| {
            let grade = Grade::from_score(package.score);
            let issues = if package.critical_count > 0 {
                format!(
                    "{} · {}",
                    count_label(package.issue_count, "problème", "problèmes"),
                    count_label(package.critical_count, "critique", "critiques")
                )
            } else {
                count_label(package.issue_count, "problème", "problèmes")
            };
            let target = (!package.path.is_empty()).then(|| root.join(package.path.as_ref()));
            div()
                .flex()
                .items_center()
                .gap(metrics::SPACE_4)
                .px(metrics::SPACE_4)
                .py(metrics::SPACE_3)
                .border_t_1()
                .border_color(theme.border_soft)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .truncate()
                                .font_weight(FontWeight::MEDIUM)
                                .child(package.name.clone()),
                        )
                        .child(
                            div()
                                .truncate()
                                .font_family(fonts::MONO)
                                .text_size(metrics::TEXT_XS)
                                .text_color(theme.ink_soft)
                                .child(if package.path.is_empty() {
                                    "racine et dossiers communs".into()
                                } else {
                                    package.path.clone()
                                }),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(96.))
                        .text_size(metrics::TEXT_SM)
                        .text_color(theme.ink_muted)
                        .child(count_label(package.file_count, "fichier", "fichiers")),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(180.))
                        .text_size(metrics::TEXT_SM)
                        .text_color(if package.critical_count > 0 {
                            theme.danger
                        } else {
                            theme.ink_muted
                        })
                        .child(issues),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(72.))
                        .flex()
                        .items_baseline()
                        .justify_end()
                        .gap(metrics::SPACE_1)
                        .child(
                            div()
                                .font_family(fonts::DISPLAY)
                                .font_weight(FontWeight::BOLD)
                                .text_size(metrics::TEXT_LG)
                                .text_color(grade_color(grade, &theme))
                                .child(grade.label()),
                        )
                        .child(
                            div()
                                .text_size(metrics::TEXT_XS)
                                .text_color(theme.ink_soft)
                                .child(package.score.to_string()),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(132.))
                        .flex()
                        .justify_end()
                        .children(target.map(|target| {
                            Button::new(("package-analyze", ix), "Analyser à part", theme)
                                .variant(ButtonVariant::Ghost)
                                .on_click(cx.listener(move |app, _, _, cx| {
                                    app.add_project(target.clone(), cx);
                                    app.start_analysis(cx);
                                }))
                        })),
                )
        });
        Some(
            surface(theme)
                .flex_none()
                .flex()
                .flex_col()
                .child(
                    div()
                        .px(metrics::SPACE_4)
                        .pt(metrics::SPACE_4)
                        .pb(metrics::SPACE_2)
                        .flex()
                        .items_baseline()
                        .gap(metrics::SPACE_2)
                        .child(
                            div()
                                .text_size(metrics::TEXT_XS)
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(theme.ink_soft)
                                .child("MONOREPO"),
                        )
                        .child(
                            div()
                                .text_size(metrics::TEXT_SM)
                                .text_color(theme.ink_muted)
                                .child(format!(
                                    "{}, notés chacun sur leurs fichiers",
                                    count_label(named as u32, "paquet", "paquets")
                                )),
                        ),
                )
                .children(rows)
                .into_any_element(),
        )
    }

    /// Carte d'un axe : icône, nom, note ; ce qui s'y passe ; courbe des
    /// dernières analyses ; les catégories regroupées (Architecture).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::ui) fn axis_card(
        &self,
        ix: usize,
        axis: &'static Axis,
        report: &AnalysisReport,
        trend: Vec<u8>,
        alerts: u32,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let score = axis_score_of(&report.categories, axis);
        let grade = score.map(Grade::from_score);
        let color = grade.map_or(theme.ink_soft, |g| grade_color(g, &theme));
        let line = axis_line(report, axis, alerts);
        let target = axis.categories[0];

        let header = div()
            .flex()
            .items_center()
            .gap(metrics::SPACE_3)
            .child(
                div()
                    .flex_none()
                    .size(px(40.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(metrics::RADIUS)
                    .bg(theme.bg_page)
                    .border_1()
                    .border_color(theme.border_soft)
                    .child(
                        svg()
                            .path(category_icon(axis.categories[0]))
                            .size(px(20.))
                            .text_color(color),
                    ),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(metrics::TEXT_LG)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(axis.name),
            )
            .child(
                div()
                    .flex_none()
                    .font_family(fonts::DISPLAY)
                    .font_weight(FontWeight::BOLD)
                    .text_size(px(44.))
                    .line_height(px(46.))
                    .text_color(color)
                    .child(grade.map_or("—", |g| g.label())),
            );

        let facts = div()
            .flex()
            .flex_wrap()
            .gap(metrics::SPACE_1)
            .text_size(metrics::TEXT_SM)
            .children(line.into_iter().enumerate().map(|(i, (text, alarm))| {
                div()
                    .text_color(if alarm { theme.danger } else { theme.ink_muted })
                    .child(if i == 0 { text } else { format!("· {text}") })
            }));

        let chart = div()
            .flex()
            .items_end()
            .justify_between()
            .gap(metrics::SPACE_4)
            .child(
                div()
                    .flex_1()
                    .min_w(px(80.))
                    .max_w(px(360.))
                    .h(TREND_H)
                    .child(trend_line(trend.clone(), theme.success)),
            )
            .child(
                div()
                    .flex_none()
                    .text_size(metrics::TEXT_XS)
                    .text_color(theme.ink_muted)
                    .child(match trend.len() {
                        0 | 1 => "Première analyse".to_owned(),
                        n => format!("{n} dernières analyses"),
                    }),
            );

        let chips = (axis.categories.len() > 1).then(|| {
            div()
                .flex()
                .flex_wrap()
                .gap(metrics::SPACE_2)
                .children(axis.categories.iter().map(|&category| {
                    let s = category_score(report, category).filter(|s| s.applicable);
                    div()
                        .flex()
                        .items_center()
                        .gap(metrics::SPACE_1)
                        .px(metrics::SPACE_3)
                        .py(px(3.))
                        .rounded_full()
                        .border_1()
                        .border_color(theme.border)
                        .bg(theme.bg_page)
                        .text_size(metrics::TEXT_XS)
                        .child(category.label())
                        .child(
                            div()
                                .font_family(fonts::DISPLAY)
                                .font_weight(FontWeight::BOLD)
                                .text_color(tone(s, theme))
                                .child(s.map_or("—", |s| s.grade().label())),
                        )
                }))
        });

        surface(theme)
            .id(SharedString::from(format!("axis-{ix}")))
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_4)
            .p(metrics::SPACE_5)
            .cursor_pointer()
            .hover(|style| style.border_color(theme.ink_soft))
            .on_click(cx.listener(move |app, _, window, cx| open_category(app, target, window, cx)))
            .child(header)
            .child(facts)
            .child(chart)
            .children(chips)
            .into_any_element()
    }

    /// Fichiers analysés du projet affiché, relus du disque une fois par analyse.
    pub(in crate::ui) fn analyzed_paths(&self, root: &Path, analyzed_at: u64) -> Vec<String> {
        let mut cache = self.code_maps.borrow_mut();
        if let Some((at, paths)) = cache.get(root)
            && *at == analyzed_at
        {
            return paths.clone();
        }
        let paths = crate::engine::collect::analyzed_paths(root, crate::engine::max_files());
        cache.insert(root.to_path_buf(), (analyzed_at, paths.clone()));
        paths
    }

    /// Carte du code : un rectangle par dossier.
    pub(in crate::ui) fn code_map_card(
        &self,
        report: &AnalysisReport,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> Div {
        let card = surface(theme)
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_3)
            .p(metrics::SPACE_4)
            .child(
                div()
                    .text_size(metrics::TEXT_SM)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Carte du code"),
            );
        let Some(project) = self.project() else {
            return card;
        };
        let paths = self.analyzed_paths(&project.path, report.summary.analyzed_at_unix);
        let folders = code_map::folders(&paths, report);
        if folders.is_empty() {
            return card.child(
                div()
                    .py(metrics::SPACE_6)
                    .text_size(metrics::TEXT_SM)
                    .text_color(theme.ink_muted)
                    .child("Le dossier du projet n'est plus accessible sur cet ordinateur."),
            );
        }
        let weights: Vec<f32> = folders.iter().map(|f| f.files as f32).collect();
        let rects = code_map::squarify(&weights, MAP_ASPECT);
        let tiles = folders
            .iter()
            .zip(rects)
            .enumerate()
            .map(|(ix, (folder, rect))| folder_tile(ix, folder, rect, theme, cx));

        card.child(div().relative().w_full().h(MAP_H).children(tiles))
            .child(legend(theme))
    }
}
