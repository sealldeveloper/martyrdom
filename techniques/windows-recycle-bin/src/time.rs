use chrono::{SecondsFormat, TimeZone, Utc};

const WINDOWS_TO_UNIX_SECONDS: i128 = 11_644_473_600;

pub fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 {
        return None;
    }
    let ticks = i128::from(raw);
    let seconds = ticks / 10_000_000 - WINDOWS_TO_UNIX_SECONDS;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    Utc.timestamp_opt(i64::try_from(seconds).ok()?, nanos)
        .single()
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Nanos, true))
}

#[cfg(test)]
mod tests {
    use super::filetime_to_rfc3339;

    #[test]
    fn converts_filetime_without_losing_subseconds() {
        assert_eq!(
            filetime_to_rfc3339(116_444_736_001_234_567).as_deref(),
            Some("1970-01-01T00:00:00.123456700Z")
        );
    }
}
