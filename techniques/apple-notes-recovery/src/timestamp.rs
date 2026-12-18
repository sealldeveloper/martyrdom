//! Apple Core Data timestamp conversion (epoch 2001-01-01T00:00:00Z = Unix 978307200).

/// Seconds between Unix epoch (1970-01-01T00:00:00Z) and Apple Core Data epoch (2001-01-01T00:00:00Z).
pub const APPLE_CORE_DATA_EPOCH_OFFSET: i64 = 978_307_200;

/// Minimum supported Unix timestamp (1970-01-01T00:00:00Z).
const MIN_UNIX_SECONDS: i64 = 0;
/// Maximum supported Unix timestamp (9999-12-31T23:59:59Z).
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

/// Convert an Apple Core Data timestamp (seconds since 2001-01-01T00:00:00Z) to RFC 3339 UTC.
///
/// Returns `None` for non-finite values or timestamps outside `1970-01-01T00:00:00Z..=9999-12-31T23:59:59Z`.
pub fn core_data_to_rfc3339(core_data_seconds: f64) -> Option<String> {
    if !core_data_seconds.is_finite() {
        return None;
    }
    let unix_f64 = core_data_seconds + (APPLE_CORE_DATA_EPOCH_OFFSET as f64);
    if !unix_f64.is_finite()
        || unix_f64 < (MIN_UNIX_SECONDS as f64)
        || unix_f64 > (MAX_UNIX_SECONDS as f64) + 0.999_999
    {
        return None;
    }

    let whole_secs = unix_f64.floor();
    let frac = unix_f64 - whole_secs;
    let mut secs = whole_secs as i64;
    let mut micros = (frac * 1_000_000.0).round() as u32;
    if micros >= 1_000_000 {
        secs = secs.checked_add(1)?;
        micros -= 1_000_000;
    }
    if !(MIN_UNIX_SECONDS..=MAX_UNIX_SECONDS).contains(&secs) {
        return None;
    }

    let days = secs.div_euclid(86_400);
    let sec_of_day = secs.rem_euclid(86_400) as u32;
    let hour = sec_of_day / 3_600;
    let minute = (sec_of_day % 3_600) / 60;
    let second = sec_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    if !(1970..=9999).contains(&year) {
        return None;
    }

    if micros == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        let mut frac_str = format!("{micros:06}");
        while frac_str.ends_with('0') {
            frac_str.pop();
        }
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{frac_str}Z"
        ))
    }
}

/// Howard Hinnant's proleptic Gregorian calendar algorithm: days since 1970-01-01 -> (year, month, day).
fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_core_data_epoch_and_known_dates() {
        assert_eq!(
            core_data_to_rfc3339(0.0).as_deref(),
            Some("2001-01-01T00:00:00Z")
        );
        // 1970-01-01T00:00:00Z
        assert_eq!(
            core_data_to_rfc3339(-(APPLE_CORE_DATA_EPOCH_OFFSET as f64)).as_deref(),
            Some("1970-01-01T00:00:00Z")
        );
        // 2024-02-29T12:34:56Z (leap day): Unix = 1709210096 -> Core Data = 730902896
        assert_eq!(
            core_data_to_rfc3339(730_902_896.0).as_deref(),
            Some("2024-02-29T12:34:56Z")
        );
        // Fractional seconds
        assert_eq!(
            core_data_to_rfc3339(730_902_896.25).as_deref(),
            Some("2024-02-29T12:34:56.25Z")
        );
        // 2026-01-15T10:30:00Z: Unix = 1768473000 -> Core Data = 790165800
        assert_eq!(
            core_data_to_rfc3339(790_165_800.0).as_deref(),
            Some("2026-01-15T10:30:00Z")
        );
    }

    #[test]
    fn rejects_non_finite_and_out_of_range() {
        assert_eq!(core_data_to_rfc3339(f64::NAN), None);
        assert_eq!(core_data_to_rfc3339(f64::INFINITY), None);
        assert_eq!(core_data_to_rfc3339(f64::NEG_INFINITY), None);
        assert_eq!(core_data_to_rfc3339(-1_000_000_000.0), None);
        assert_eq!(core_data_to_rfc3339(1e15), None);
    }
}
