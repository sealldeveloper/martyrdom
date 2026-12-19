//! Mac Absolute Time (`2001-01-01T00:00:00Z`) to RFC 3339 UTC formatting.

/// Seconds between Unix epoch (`1970-01-01T00:00:00Z`) and Mac Absolute Time (`2001-01-01T00:00:00Z`).
pub const MAC_ABSOLUTE_TO_UNIX_EPOCH_SECS: i64 = 978_307_200;

const MIN_VALID_YEAR: i64 = 1970;
const MAX_VALID_YEAR: i64 = 2200;

/// Convert Mac Absolute Time seconds (`f64`, seconds since `2001-01-01T00:00:00Z`) to RFC 3339 UTC.
pub fn mac_absolute_f64_to_rfc3339(mac_seconds: f64) -> Option<String> {
    if !mac_seconds.is_finite() {
        return None;
    }
    let unix_f64 = mac_seconds + (MAC_ABSOLUTE_TO_UNIX_EPOCH_SECS as f64);
    if !unix_f64.is_finite() || unix_f64 < 0.0 || unix_f64 > 7_289_654_400.0 {
        return None;
    }
    let whole_secs = unix_f64.floor() as i64;
    let frac = unix_f64 - (whole_secs as f64);
    let mut micros = (frac * 1_000_000.0).round() as u32;
    let adjusted_secs = if micros >= 1_000_000 {
        micros = 0;
        whole_secs.checked_add(1)?
    } else {
        whole_secs
    };
    unix_secs_micros_to_rfc3339(adjusted_secs, micros)
}

/// Convert a Spotlight record header `date_updated` varint value to RFC 3339 UTC.
///
/// Handles real-world Spotlight encodings:
/// - `0` -> unset (`None`)
/// - `1..=3_200_000_000`: whole Mac Absolute Time seconds since `2001-01-01T00:00:00Z`
/// - `1_000_000_000_000..=3_200_000_000_000_000`: Mac Absolute Time microseconds
/// - IEEE-754 `f64` bit pattern representing plausible Mac Absolute Time seconds
/// - 40.24 fixed-point Spotlight timestamp (`(raw >> 24)` seconds, low 24 bits fractional)
pub fn spotlight_varint_time_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 {
        return None;
    }
    if raw <= 3_200_000_000 {
        let unix_secs = (raw as i64).checked_add(MAC_ABSOLUTE_TO_UNIX_EPOCH_SECS)?;
        return unix_secs_micros_to_rfc3339(unix_secs, 0);
    }
    if (1_000_000_000_000..=3_200_000_000_000_000).contains(&raw) {
        let secs = (raw / 1_000_000) as i64;
        let micros = (raw % 1_000_000) as u32;
        let unix_secs = secs.checked_add(MAC_ABSOLUTE_TO_UNIX_EPOCH_SECS)?;
        return unix_secs_micros_to_rfc3339(unix_secs, micros);
    }
    let as_f64 = f64::from_bits(raw);
    if as_f64.is_finite() && (0.0..=3_200_000_000.0).contains(&as_f64) {
        return mac_absolute_f64_to_rfc3339(as_f64);
    }
    let fixed_secs = raw >> 24;
    if (1..=3_200_000_000).contains(&fixed_secs) {
        let frac = (raw & 0x00FF_FFFF) as f64 / 16_777_216.0;
        return mac_absolute_f64_to_rfc3339((fixed_secs as f64) + frac);
    }
    None
}

fn unix_secs_micros_to_rfc3339(unix_secs: i64, micros: u32) -> Option<String> {
    if unix_secs < 0 {
        return None;
    }
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400) as u32;
    let (year, month, day) = civil_from_days(days);
    if !(MIN_VALID_YEAR..=MAX_VALID_YEAR).contains(&year) {
        return None;
    }
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    if micros == 0 {
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
        ))
    } else {
        let frac = format!("{micros:06}");
        let trimmed = frac.trim_end_matches('0');
        Some(format!(
            "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{trimmed}Z"
        ))
    }
}

/// Howard Hinnant's proleptic Gregorian calendar conversion from Unix day count.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_mac_absolute_epoch_and_known_dates() {
        assert_eq!(
            mac_absolute_f64_to_rfc3339(0.0).as_deref(),
            Some("2001-01-01T00:00:00Z")
        );
        // 2024-01-01T00:00:00Z = 725_760_000s after 2001-01-01
        assert_eq!(
            mac_absolute_f64_to_rfc3339(725_760_000.0).as_deref(),
            Some("2024-01-01T00:00:00Z")
        );
        // 2024-02-29T12:34:56.5Z (leap day!)
        // Jan has 31 days, Feb 29 is day 59 -> +59*86400 + 12*3600 + 34*60 + 56.5
        let leap = 725_760_000.0 + (59.0 * 86_400.0) + 45_296.5;
        assert_eq!(
            mac_absolute_f64_to_rfc3339(leap).as_deref(),
            Some("2024-02-29T12:34:56.5Z")
        );
    }

    #[test]
    fn converts_varint_encodings() {
        // Whole seconds
        assert_eq!(
            spotlight_varint_time_to_rfc3339(725_760_000).as_deref(),
            Some("2024-01-01T00:00:00Z")
        );
        // Microseconds
        assert_eq!(
            spotlight_varint_time_to_rfc3339(725_760_000_250_000).as_deref(),
            Some("2024-01-01T00:00:00.25Z")
        );
        // Zero -> None
        assert_eq!(spotlight_varint_time_to_rfc3339(0), None);
        // Non-finite -> None
        assert_eq!(mac_absolute_f64_to_rfc3339(f64::NAN), None);
        assert_eq!(mac_absolute_f64_to_rfc3339(f64::INFINITY), None);
    }
}
