//! Pure-Rust bounded epoch timestamp conversion to RFC 3339 UTC.

/// Maximum supported Unix timestamp (9999-12-31T23:59:59Z).
const MAX_EPOCH_SECS: u64 = 253_402_300_799;

/// Convert a Linux auditd `(epoch_secs, millis)` pair into an RFC 3339 UTC string
/// (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_audit_timestamp(epoch_secs: u64, millis: u16) -> Option<String> {
    if millis > 999 || epoch_secs > MAX_EPOCH_SECS {
        return None;
    }

    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil_from_days algorithm (proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    if !(1970..=9999).contains(&year) {
        return None;
    }

    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_known_audit_timestamps() {
        assert_eq!(
            format_audit_timestamp(0, 0).as_deref(),
            Some("1970-01-01T00:00:00.000Z")
        );
        assert_eq!(
            format_audit_timestamp(1_700_000_100, 123).as_deref(),
            Some("2023-11-14T22:15:00.123Z")
        );
        assert_eq!(
            format_audit_timestamp(1_709_208_000, 500).as_deref(),
            Some("2024-02-29T12:00:00.500Z")
        );
        assert_eq!(
            format_audit_timestamp(MAX_EPOCH_SECS, 999).as_deref(),
            Some("9999-12-31T23:59:59.999Z")
        );
    }

    #[test]
    fn rejects_out_of_range_timestamps() {
        assert_eq!(format_audit_timestamp(1_700_000_000, 1000), None);
        assert_eq!(format_audit_timestamp(MAX_EPOCH_SECS + 1, 0), None);
    }
}
