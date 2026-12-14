use chrono::{DateTime, SecondsFormat, Utc};

const FILETIME_UNIX_EPOCH_TICKS: i128 = 116_444_736_000_000_000;
const TICKS_PER_SECOND: i128 = 10_000_000;
const NANOS_PER_TICK: i128 = 100;

pub fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 || raw >= 2_650_467_744_000_000_000 {
        return None;
    }
    let unix_ticks = i128::from(raw) - FILETIME_UNIX_EPOCH_TICKS;
    let seconds = unix_ticks.div_euclid(TICKS_PER_SECOND);
    let tick_remainder = unix_ticks.rem_euclid(TICKS_PER_SECOND);
    let nanoseconds = tick_remainder.checked_mul(NANOS_PER_TICK)?;
    let seconds = i64::try_from(seconds).ok()?;
    let nanoseconds = u32::try_from(nanoseconds).ok()?;
    DateTime::<Utc>::from_timestamp(seconds, nanoseconds)
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_filetime_precision() {
        assert_eq!(filetime_to_rfc3339(0), None);
        assert_eq!(
            filetime_to_rfc3339(133_485_408_000_000_000).as_deref(),
            Some("2024-01-01T00:00:00.000000000Z")
        );
        assert_eq!(
            filetime_to_rfc3339(133_485_408_001_234_567).as_deref(),
            Some("2024-01-01T00:00:00.123456700Z")
        );
    }
}
