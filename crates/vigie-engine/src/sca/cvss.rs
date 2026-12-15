//! Score de base CVSS 3.0 / 3.1 calculé à partir du vecteur publié par OSV.

use std::collections::HashMap;

/// Poids d'une métrique d'après sa valeur (tableaux de la spécification 3.1).
fn weight(table: &[(&str, f64)], value: &str) -> Option<f64> {
    table.iter().find(|(v, _)| *v == value).map(|(_, w)| *w)
}

const AV: &[(&str, f64)] = &[("N", 0.85), ("A", 0.62), ("L", 0.55), ("P", 0.2)];
const AC: &[(&str, f64)] = &[("L", 0.77), ("H", 0.44)];
const PR_UNCHANGED: &[(&str, f64)] = &[("N", 0.85), ("L", 0.62), ("H", 0.27)];
const PR_CHANGED: &[(&str, f64)] = &[("N", 0.85), ("L", 0.68), ("H", 0.5)];
const UI: &[(&str, f64)] = &[("N", 0.85), ("R", 0.62)];
const CIA: &[(&str, f64)] = &[("H", 0.56), ("L", 0.22), ("N", 0.)];

/// Score de base CVSS 3.0 / 3.1 à partir du vecteur (`CVSS:3.1/AV:N/…`).
pub fn cvss3_base_score(vector: &str) -> Option<f32> {
    if !vector.starts_with("CVSS:3") {
        return None;
    }
    let metrics: HashMap<&str, &str> = vector
        .split('/')
        .skip(1)
        .filter_map(|part| part.split_once(':'))
        .collect();
    let get = |key: &str, table: &[(&str, f64)]| weight(table, metrics.get(key)?);
    let scope_changed = match *metrics.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let pr_table = if scope_changed {
        PR_CHANGED
    } else {
        PR_UNCHANGED
    };
    let exploitability =
        8.22 * get("AV", AV)? * get("AC", AC)? * get("PR", pr_table)? * get("UI", UI)?;
    let (c, i, a) = (get("C", CIA)?, get("I", CIA)?, get("A", CIA)?);
    Some(base_score(
        1. - (1. - c) * (1. - i) * (1. - a),
        exploitability,
        scope_changed,
    ) as f32)
}

/// Score de base à partir de l'ISS (impact) et de l'exploitabilité.
fn base_score(iss: f64, exploitability: f64, scope_changed: bool) -> f64 {
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    if impact <= 0. {
        0.
    } else if scope_changed {
        roundup((1.08 * (impact + exploitability)).min(10.))
    } else {
        roundup((impact + exploitability).min(10.))
    }
}

/// Arrondi supérieur au dixième, tel que défini par la spécification CVSS 3.1.
fn roundup(value: f64) -> f64 {
    let int_input = (value * 100_000.).round() as i64;
    if int_input % 10_000 == 0 {
        int_input as f64 / 100_000.
    } else {
        ((int_input / 10_000) + 1) as f64 / 10.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vectors() {
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Some(6.1)
        );
        assert_eq!(cvss3_base_score("CVSS:4.0/AV:N"), None);
        // Portée changée, privilèges élevés, impact nul, valeur inconnue.
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            Some(10.0)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N"),
            Some(6.4)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N"),
            Some(0.0)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N"),
            Some(3.1)
        );
        assert_eq!(
            cvss3_base_score("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            None
        );
    }
}
