//! Score de base CVSS 3.0 / 3.1 calculé à partir du vecteur publié par OSV.

use std::collections::HashMap;

/// Score de base CVSS 3.0 / 3.1 à partir du vecteur (`CVSS:3.1/AV:N/…`).
pub fn cvss3_base_score(vector: &str) -> Option<f32> {
    let metrics: HashMap<&str, &str> = vector
        .split('/')
        .skip(1)
        .filter_map(|part| part.split_once(':'))
        .collect();
    if !vector.starts_with("CVSS:3") {
        return None;
    }
    let scope_changed = match *metrics.get("S")? {
        "U" => false,
        "C" => true,
        _ => return None,
    };
    let av = match *metrics.get("AV")? {
        "N" => 0.85,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.2,
        _ => return None,
    };
    let ac = match *metrics.get("AC")? {
        "L" => 0.77,
        "H" => 0.44,
        _ => return None,
    };
    let pr = match (*metrics.get("PR")?, scope_changed) {
        ("N", _) => 0.85,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.5,
        _ => return None,
    };
    let ui = match *metrics.get("UI")? {
        "N" => 0.85,
        "R" => 0.62,
        _ => return None,
    };
    let cia = |key: &str| -> Option<f64> {
        match *metrics.get(key)? {
            "H" => Some(0.56),
            "L" => Some(0.22),
            "N" => Some(0.),
            _ => None,
        }
    };
    let (c, i, a) = (cia("C")?, cia("I")?, cia("A")?);

    let iss = 1. - (1. - c) * (1. - i) * (1. - a);
    let impact = if scope_changed {
        7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15)
    } else {
        6.42 * iss
    };
    let exploitability = 8.22 * av * ac * pr * ui;
    let score = if impact <= 0. {
        0.
    } else if scope_changed {
        roundup((1.08 * (impact + exploitability)).min(10.))
    } else {
        roundup((impact + exploitability).min(10.))
    };
    Some(score as f32)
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
    }
}
