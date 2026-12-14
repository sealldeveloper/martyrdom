use chrono::{DateTime, NaiveDate, TimeZone, Utc};

const WINDOWS_TO_UNIX_SECONDS: i128 = 11_644_473_600;

pub fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 {
        return None;
    }
    let ticks = i128::from(raw);
    let seconds = ticks / 10_000_000 - WINDOWS_TO_UNIX_SECONDS;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    let seconds = i64::try_from(seconds).ok()?;
    Utc.timestamp_opt(seconds, nanos)
        .single()
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

pub fn unix_to_rfc3339(raw: i64) -> Option<String> {
    Utc.timestamp_opt(raw, 0)
        .single()
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

pub fn normalize_rfc3339(raw: &str) -> Option<String> {
    DateTime::parse_from_rfc3339(raw).ok().map(|value| {
        value
            .with_timezone(&Utc)
            .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    })
}

pub fn yyyymmdd_to_rfc3339(raw: &str) -> Option<String> {
    NaiveDate::parse_from_str(raw, "%Y%m%d")
        .ok()?
        .and_hms_opt(0, 0, 0)
        .map(|value| {
            Utc.from_utc_datetime(&value)
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        })
}
