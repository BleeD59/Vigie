//! Dates sans dépendance : secondes Unix ↔ `AAAA-MM-JJ`, au jour près.

use std::time::{SystemTime, UNIX_EPOCH};

pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `2024-03-12T15:30:00Z` → secondes Unix (à la journée près suffit).
pub fn parse_rfc3339_date(text: &str) -> Option<u64> {
    let date = text.get(..10)?;
    let mut parts = date.split('-');
    let year: i64 = parts.next()?.parse().ok()?;
    let month: i64 = parts.next()?.parse().ok()?;
    let day: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    // Jours depuis 1970-01-01 (algorithme « days from civil » de H. Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(days * 86_400).ok()
}

/// Date seule : « 12/03/2024 ».
pub fn date_label(at: u64) -> String {
    let days = (at / 86_400) as i64;
    // Inverse de `parse_rfc3339_date` (« civil from days »).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{day:02}/{month:02}/{year}")
}

/// Date ISO « 2024-03-12 ».
pub fn iso_date(at: u64) -> String {
    let label = date_label(at);
    let mut parts = label.split('/');
    let (d, m, y) = (
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
        parts.next().unwrap_or_default(),
    );
    format!("{y}-{m}-{d}")
}

/// Horodatage RFC 3339 en UTC : « 2024-03-12T15:30:00Z ».
pub fn rfc3339(at: u64) -> String {
    let secs = at % 86_400;
    format!(
        "{}T{:02}:{:02}:{:02}Z",
        iso_date(at),
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let at = parse_rfc3339_date("2024-03-12T15:30:00Z").unwrap();
        assert_eq!(date_label(at), "12/03/2024");
        assert_eq!(iso_date(at), "2024-03-12");
        assert_eq!(
            rfc3339(at + 15 * 3_600 + 30 * 60 + 7),
            "2024-03-12T15:30:07Z"
        );
        assert!(parse_rfc3339_date("2024-13-01").is_none());
    }
}
