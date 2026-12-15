//! Rapport HTML **autonome** : un seul fichier, aucune ressource externe,
//! aucun script. Une politique CSP restrictive est embarquée et tout texte
//! issu du code analysé est échappé.

use std::fmt::Write;

use super::{Novelty, Report, ScoreCard, severity_label};
use crate::types::{CheckStatus, Severity};

pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Charte « Vigie — Cyber Watch » : bleu nuit et turquoise, thème clair si le
/// système le demande, fond blanc à l'impression. Aucune ressource externe.
const CSS: &str = r#"
:root{--bg:#0b1120;--card:#151f32;--fg:#f1f5f9;--muted:#94a3b8;--line:#263449;--accent:#2dd4bf;
    --err:#ef4444;--warn:#f97316;--info:#60a5fa;--ok:#22c55e}
@media (prefers-color-scheme:light){:root{--bg:#f1f5f9;--card:#fff;--fg:#0f172a;--muted:#475569;
    --line:#d5dee8;--accent:#0f766e;--err:#dc2626;--warn:#c2410c;--info:#2563eb;--ok:#15803d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 Inter,
    system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 20px 64px}h1{font-size:26px;margin:0;
    letter-spacing:.5px}h2{font-size:18px;margin:36px 0 12px;border-bottom:1px solid var(--line);
    padding-bottom:6px}
.brand{display:flex;align-items:center;gap:14px;margin-bottom:6px}.brand svg{width:44px;
    height:44px;flex:none;color:var(--accent)}.brand .sub{color:var(--muted);font-size:13px}
.meta{color:var(--muted);font-size:13px}.cards{display:grid;
    grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px}
    .card .v{font-size:32px;font-weight:650}.card .g{font-size:14px;color:var(--muted)}
.warnbox{border:1px solid var(--warn);border-left:4px solid var(--warn);border-radius:12px;
    padding:12px 16px;background:var(--card)}.warnbox li{margin:4px 0}
table{width:100%;border-collapse:collapse;font-size:13.5px;background:var(--card);
    border-radius:12px;overflow:hidden}th,td{border-bottom:1px solid var(--line);padding:7px 8px;
    text-align:left;vertical-align:top}
th{font-weight:600;color:var(--muted)}code{font:12.5px "JetBrains Mono",ui-monospace,
    SFMono-Regular,Menlo,monospace;word-break:break-all}
.sev{font-weight:600;white-space:nowrap}.error{color:var(--err)}.warning{color:var(--warn)}
    .info{color:var(--info)}.okc{color:var(--ok)}
.tag{display:inline-block;font-size:11px;border:1px solid var(--line);border-radius:6px;padding:0 5px;margin-left:4px}
footer{margin-top:40px;color:var(--muted);font-size:12.5px}
@media print{:root{--bg:#fff;--card:#fff;--fg:#111;--muted:#444;--line:#ccc;--accent:#0f766e;
    --err:#b91c1c;--warn:#9a3412;--info:#1d4ed8;--ok:#166534}.card,.warnbox,
    tr{break-inside:avoid}}
"#;

/// Phare de Vigie, en ligne (aucun fichier ni réseau ; couleur de l'accent).
const LOGO: &str = concat!(
    r#"<svg viewBox="0 0 64 64" fill="none" stroke="currentColor" stroke-width="2.4""#,
    r#" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path"#,
    r#" d="M26.5 15.5 L4 9.5 L4 23.5 Z M37.5 15.5 L60 9.5 L60 23.5 Z""#,
    r#" fill="currentColor" fill-opacity=".18" stroke="none"/><path d="M25.5 10.5 L32"#,
    r#" 5 L38.5 10.5 Z"/><rect x="27" y="10.5" width="10" height="9" rx="1.2"/><circle"#,
    r#" cx="32" cy="15" r="1.8" fill="currentColor" stroke="none"/><path d="M23.5 22.5"#,
    r#" H40.5 M27.5 22.5 L25.5 54 H38.5 L36.5 22.5 M26.9 32 H37.1 M26.3 42 H37.7 M30"#,
    r#" 54 V49.5 A2 2 0 0 1 34 49.5 V54 M17 58 H47"/></svg>"#,
);

fn sev_class(s: &Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "info",
    }
}

fn card(out: &mut String, title: &str, s: &ScoreCard) {
    let _ = write!(
        out,
        "<div class=\"card\"><div class=\"g\">{}</div><div class=\"v\">{}</div>\
         <div class=\"meta\">{} erreur(s) · {} avertissement(s) · {} info(s){}</div>",
        escape(title),
        escape(&format!("{}{}", s.label(), s.exclusions_note())),
        s.errors,
        s.warnings,
        s.infos,
        if s.partial {
            " · <strong class=\"warning\">note partielle</strong>"
        } else {
            ""
        }
    );
    for cap in &s.caps {
        let _ = write!(
            out,
            "<div class=\"meta error\">Plafond : {}</div>",
            escape(cap)
        );
    }
    out.push_str("</div>");
}

pub fn render(report: &Report) -> String {
    let mut h = String::new();
    head(&mut h, report);
    cards(&mut h, report);
    incomplete(&mut h, report);
    cartography(&mut h, report);
    phases(&mut h, report);
    findings(&mut h, report);
    asvs(&mut h, report);
    suppressed(&mut h, report);
    footer(&mut h);
    h
}

/// En-tête du document et titre du rapport.
fn head(h: &mut String, report: &Report) {
    let _ = write!(
        *h,
        "<!DOCTYPE html>\n<html lang=\"fr\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
             style-src 'unsafe-inline'; img-src data:\">\
         <meta name=\"referrer\" content=\"no-referrer\">\
         <title>Rapport Vigie — {}</title><style>{CSS}</style></head><body><main>",
        escape(&report.target)
    );
    let _ = write!(
        *h,
        "<div class=\"brand\">{LOGO}<div><h1>VIGIE</h1><div class=\"sub\">Rapport d'audit de \
            sécurité du code</div></div></div>\
         <div class=\"meta\"><code>{}</code> · Vigie {} · {} · {} fichier(s) · hors ligne, sans IA</div>",
        escape(&report.target),
        report.tool_version,
        escape(&report.generated_at),
        report.files_analyzed
    );
}

/// Cartes des notes (et baseline).
fn cards(h: &mut String, report: &Report) {
    h.push_str("<div class=\"cards\">");
    card(h, "Sécurité", &report.security);
    card(h, "Qualité (hors sécurité)", &report.quality);
    if let Some(b) = &report.baseline {
        let _ = write!(
            *h,
            "<div class=\"card\"><div class=\"g\">Baseline</div><div class=\"v\">{} <span \
                class=\"g\">nouveau(x)</span></div>\
             <div class=\"meta\">{} déjà connu(s) · {} non retrouvé(s) · {} non réévalué(s)</div></div>",
            b.new, b.known, b.fixed, b.not_rechecked
        );
    }
    h.push_str("</div>");
}

/// Contrôles non effectués ou partiels.
fn incomplete(h: &mut String, report: &Report) {
    let incomplete: Vec<_> = report.incomplete_checks().collect();
    if !incomplete.is_empty() {
        h.push_str("<h2>⚠️ Contrôles non effectués ou partiels</h2><div class=\"warnbox\"><ul>");
        for c in incomplete {
            let (cls, mark) = if c.status == CheckStatus::Skipped {
                ("error", "non effectué")
            } else {
                ("warning", "partiel")
            };
            let _ = write!(
                *h,
                "<li><strong class=\"{cls}\">{mark}</strong> — {} : {}</li>",
                escape(&c.label),
                escape(&c.detail)
            );
        }
        h.push_str("</ul></div>");
    }
}

/// Phase 0 : cartographie et matrice des points d'entrée.
fn cartography(h: &mut String, report: &Report) {
    if let Some(c) = &report.cartography {
        let list = |v: &[String]| {
            if v.is_empty() {
                "aucun détecté".to_owned()
            } else {
                escape(&v.join(", "))
            }
        };
        let langs: Vec<String> = c
            .languages
            .iter()
            .map(|(l, n)| format!("{l} ({n})"))
            .collect();
        let _ = write!(
            *h,
            "<h2>Phase 0 — Cartographie</h2><table><tbody>\
             <tr><th>Langages</th><td>{}</td></tr><tr><th>Frameworks</th><td>{}</td></tr>\
             <tr><th>Services et SDK</th><td>{}</td></tr><tr><th>Infrastructure</th><td>{}</td></tr>\
             <tr><th>Points d'entrée HTTP</th><td>{} (dont <strong class=\"warning\">{}</strong> \
                 sans garde visible)</td></tr></tbody></table>",
            list(&langs),
            list(&c.frameworks),
            list(&c.services),
            list(&c.infrastructure),
            c.routes.len(),
            c.unguarded()
        );
        if !c.routes.is_empty() {
            h.push_str(
                "<details><summary>Matrice des points d'entrée</summary><table><thead><tr>\
                 <th>Méthode</th><th>Route</th><th>Emplacement</th><th>Protection</th>\
                 </tr></thead><tbody>",
            );
            for r in c.routes.iter().take(500) {
                let cls = match r.guard {
                    crate::cartography::Guard::None => "warning",
                    crate::cartography::Guard::Visible | crate::cartography::Guard::Global => "okc",
                    crate::cartography::Guard::Unknown => "meta",
                };
                let _ = write!(
                    *h,
                    "<tr><td>{}</td><td><code>{}</code></td><td><code>{}:{}</code></td><td \
                        class=\"{cls}\">{}</td></tr>",
                    escape(&r.method),
                    escape(&r.path),
                    escape(&r.file),
                    r.line,
                    r.guard.label()
                );
            }
            h.push_str("</tbody></table></details>");
        }
    }
}

/// Constats par phase.
fn phases(h: &mut String, report: &Report) {
    h.push_str(
        "<h2>Par phase</h2><table><thead><tr><th>Phase</th><th>Erreurs</th>\
         <th>Avertissements</th><th>Infos</th></tr></thead><tbody>",
    );
    for p in &report.by_phase {
        let _ = write!(
            *h,
            "<tr><td>{}</td><td class=\"error\">{}</td><td class=\"warning\">{}</td><td class=\"info\">{}</td></tr>",
            escape(p.label),
            p.errors,
            p.warnings,
            p.infos
        );
    }
    h.push_str("</tbody></table>");
}

/// Tableau des constats.
fn findings(h: &mut String, report: &Report) {
    let _ = write!(*h, "<h2>Constats ({})</h2>", report.findings.len());
    if report.findings.is_empty() {
        h.push_str("<p class=\"okc\">Aucun constat sur le périmètre effectivement contrôlé.</p>");
    } else {
        h.push_str(
            "<table><thead><tr><th>Gravité</th><th>Phase</th><th>Emplacement</th>\
             <th>Règle</th><th>Message</th></tr></thead><tbody>",
        );
        for f in &report.findings {
            let _ = write!(
                *h,
                "<tr><td class=\"sev \
                    {}\">{}{}</td><td>{}</td><td><code>{}:{}</code></td><td><code>{}</code>{}</td><td>{}</td></tr>",
                sev_class(&f.severity),
                severity_label(&f.severity),
                if f.novelty == Some(Novelty::New) {
                    "<span class=\"tag\">nouveau</span>"
                } else {
                    ""
                },
                f.phase.number().map_or("—".to_owned(), |n| n.to_string()),
                escape(&f.path),
                f.line,
                escape(&f.rule),
                f.references
                    .iter()
                    .map(|r| format!("<span class=\"tag\">{}</span>", escape(r)))
                    .collect::<String>(),
                escape(&f.message)
            );
        }
        h.push_str("</tbody></table>");
    }
}

/// Checklist OWASP ASVS.
fn asvs(h: &mut String, report: &Report) {
    if let Some(list) = &report.asvs {
        let _ = write!(
            *h,
            "<h2>Checklist OWASP ASVS {} — niveau L{}</h2><p class=\"meta\">{} écart(s) · {} \
                sans écart détecté (vérification automatique partielle) · {} non contrôlée(s) · \
                {} à vérifier manuellement</p>\
             <table><thead><tr><th>Exigence</th><th>Niveau</th><th>Statut</th><th>Constats</th></tr></thead><tbody>",
            list.version,
            list.level,
            list.failed,
            list.no_issue_found,
            list.not_checked,
            list.manual
        );
        for item in &list.items {
            let r = &item.requirement;
            let cls = match item.status {
                crate::asvs::Status::Failed => "error",
                crate::asvs::Status::NotChecked => "warning",
                crate::asvs::Status::NoIssueFound => "okc",
                crate::asvs::Status::Manual => "meta",
            };
            let _ = write!(
                *h,
                "<tr><td><strong>{}</strong> {}<div class=\"meta\">{} › \
                    {}</div></td><td>L{}</td><td \
                    class=\"{cls}\">{}</td><td><code>{}</code></td></tr>",
                escape(&r.id),
                escape(&r.description),
                escape(&r.chapter),
                escape(&r.section),
                r.level,
                item.status.label(),
                escape(&item.evidence.join("\n"))
            );
        }
        let _ = write!(
            *h,
            "</tbody></table><p class=\"meta\">{}</p>",
            escape(list.attribution)
        );
    }
}

/// Exclusions de `.vigieignore` appliquées.
fn suppressed(h: &mut String, report: &Report) {
    if !report.suppressed.is_empty() {
        let _ = write!(
            *h,
            "<h2>Exclusions appliquées \
                ({})</h2><table><thead><tr><th>Emplacement</th><th>Règle</th><th>Justification</th><th>Expire \
                le</th></tr></thead><tbody>",
            report.suppressed.len()
        );
        for s in &report.suppressed {
            let _ = write!(
                *h,
                "<tr><td><code>{}:{}</code></td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                escape(&s.finding.path),
                s.finding.line,
                escape(&s.finding.rule),
                escape(&s.reason),
                escape(&s.expires)
            );
        }
        h.push_str("</tbody></table>");
    }
}

/// Pied de page et fin du document.
fn footer(h: &mut String) {
    h.push_str(
        "<footer>Un constat est un signal à vérifier, pas une preuve d'exploitation. \
         L'absence de constat ne vaut que pour les contrôles effectués. \
         Vigie est un fork de Herald (async-herald), AGPL-3.0-only.</footer></main></body></html>\n",
    );
}

#[cfg(test)]
mod tests {
    use super::super::tests::{build, sample, source};
    use super::super::{Options, Report};
    use super::*;

    #[test]
    fn html_is_standalone_and_escapes_untrusted_text() {
        let mut response = sample();
        response.files[0].issues[0].message = "<script>alert(1)</script>".into();
        let report = Report::build(
            &response,
            Options {
                root: Some(std::path::Path::new("/p")),
                target: "/p\"><img>".into(),
                generated_at: "t".into(),
                files_analyzed: 1,
                phases: None,
                ignore: None,
                baseline: None,
                source: &source,
            },
        );
        let html = render(&report);
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img>"));
        assert!(html.contains("&lt;script&gt;"));
        for external in ["http://", "https://", "src=\"", "<link"] {
            assert!(!html.contains(external), "{external}");
        }
        assert!(html.contains("Content-Security-Policy"));
        assert!(render(&build(None, None, None)).contains("Contrôles non effectués"));
    }
}
