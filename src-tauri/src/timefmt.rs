//! UTC timestamps and case identifiers without pulling a date/time crate.

use std::time::{SystemTime, UNIX_EPOCH};

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Gregorian date from days since the Unix epoch (Howard Hinnant's algorithm).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// `2026-11-28T03:41:07Z` — always UTC, always fixed width.
pub fn iso_from_unix(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y,
        m,
        d,
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

pub fn now_utc() -> String {
    iso_from_unix(unix_now())
}

/// `FS-20261128-4F2A` — sortable by date, unique within a run.
pub fn new_case_id() -> String {
    let secs = unix_now();
    let days = secs.div_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let rnd = (nanos ^ (secs as u32).rotate_left(7)) & 0xFFFF;
    format!("FS-{:04}{:02}{:02}-{:04X}", y, m, d, rnd)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_and_known_dates() {
        assert_eq!(iso_from_unix(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_from_unix(1_700_000_000), "2023-11-14T22:13:20Z");
        // Leap year + 29 February handling.
        assert_eq!(iso_from_unix(1_709_164_800), "2024-02-29T00:00:00Z");
    }

    #[test]
    fn case_id_shape() {
        let id = new_case_id();
        assert!(id.starts_with("FS-"), "{id}");
        // FS- + 8 digits + - + 4 hex digits, e.g. FS-20261128-4F2A.
        assert_eq!(id.len(), 16, "{id}");
    }
}
