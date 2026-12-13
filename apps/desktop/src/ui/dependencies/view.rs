//! Vue des dépendances.

use super::*;

impl VigieApp {
    pub(in crate::ui) fn render_dependencies(
        &self,
        theme: Theme,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let Some(project) = self.project() else {
            return div().into_any_element();
        };
        let deps: &[Dependency] = self
            .dependencies
            .get(&project.path)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let rows = rows(deps, &self.alerts, &project.path);

        let vulnerable = rows.iter().filter(|row| row.is_vulnerable()).count();
        let direct = rows.iter().filter(|row| row.dep.direct).count();
        let filter = self.dependency_tab.filter.unwrap_or(if vulnerable > 0 {
            DependencyFilter::Vulnerable
        } else {
            DependencyFilter::All
        });
        let shown: Vec<&Row> = rows
            .iter()
            .filter(|row| match filter {
                DependencyFilter::Vulnerable => row.is_vulnerable(),
                DependencyFilter::Direct => row.dep.direct,
                DependencyFilter::All => true,
            })
            .collect();

        let total = shown.len();
        let pages = total.div_ceil(PAGE_SIZE).max(1);
        let page = self.dependency_tab.page.min(pages - 1);
        let first = page * PAGE_SIZE;
        let mut list: Vec<AnyElement> = Vec::new();
        for (offset, row) in shown.iter().skip(first).take(PAGE_SIZE).enumerate() {
            let ix = first + offset;
            list.push(dependency_row(ix, row, theme, cx).into_any_element());
        }

        let checking = self.dependency_tab.checking.as_ref() == Some(&project.path);
        let detail = format!(
            "{} · {} · {} au total",
            count_label(vulnerable as u32, "vulnérable", "vulnérables"),
            count_label(direct as u32, "directe", "directes"),
            rows.len()
        );
        let recheck = if checking {
            div()
                .opacity(0.6)
                .child(
                    Button::new("recheck-deps", "Vérification…", theme)
                        .variant(ButtonVariant::Ghost),
                )
                .into_any_element()
        } else {
            Button::new("recheck-deps", "Revérifier (base OSV locale)", theme)
                .variant(ButtonVariant::Ghost)
                .on_click(cx.listener(|app, _, _, cx| app.recheck_dependencies(cx)))
                .into_any_element()
        };

        let empty_message = match (deps.is_empty(), filter) {
            (true, _) => Some(
                "Aucune dépendance trouvée. Vigie lit package.json, Cargo.toml, requirements.txt, \
                 go.mod et leurs lockfiles.",
            ),
            (false, DependencyFilter::Vulnerable) if total == 0 => {
                Some("Aucune vulnérabilité connue dans ces dépendances.")
            }
            _ => None,
        };

        let pagination = (pages > 1).then(|| {
            list_row(theme)
                .items_center()
                .text_size(metrics::TEXT_SM)
                .text_color(theme.ink_muted)
                .child(div().flex_1().child(format!(
                    "{}–{} sur {total} · page {} sur {pages}",
                    first + 1,
                    (first + PAGE_SIZE).min(total),
                    page + 1
                )))
                .child(page_button(
                    "deps-prev",
                    "Précédent",
                    page.checked_sub(1),
                    theme,
                    cx,
                ))
                .child(page_button(
                    "deps-next",
                    "Suivant",
                    (page + 1 < pages).then_some(page + 1),
                    theme,
                    cx,
                ))
        });

        div()
            .flex()
            .flex_col()
            .gap(metrics::SPACE_5)
            .child(
                div()
                    .max_w(EXPLANATION_MAX_WIDTH)
                    .flex()
                    .flex_col()
                    .gap(metrics::SPACE_1)
                    .text_color(theme.ink_muted)
                    .child(source_sentence(deps))
                    .children(
                        self.dependency_tab
                            .check_error
                            .clone()
                            .filter(|_| !checking)
                            .map(|err| div().text_color(theme.danger).child(err)),
                    )
                    // Base absente ou périmée : toujours dit, jamais implicite.
                    .children(
                        cve::base_notice()
                            .filter(|_| self.dependency_tab.check_error.is_none())
                            .map(|notice| {
                                div()
                                    .text_color(theme.danger)
                                    .child(format!("Base OSV locale : {notice}."))
                            }),
                    ),
            )
            .child(
                surface(theme)
                    .flex()
                    .flex_col()
                    .child(
                        section_header("Paquets", detail, theme)
                            .child(recheck)
                            .child(filter_switch(filter, theme, cx)),
                    )
                    .when(!deps.is_empty() && total > 0, |this| {
                        this.child(column_headers(theme))
                    })
                    .children(list)
                    .children(
                        empty_message.map(|message| {
                            list_row(theme).text_color(theme.ink_muted).child(message)
                        }),
                    )
                    .children(pagination),
            )
            .into_any_element()
    }
}
