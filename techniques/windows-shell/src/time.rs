use chrono::{TimeZone, Utc};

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
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true))
}

pub fn unix_to_rfc3339(raw: i64) -> Option<String> {
    Utc.timestamp_opt(raw, 0)
        .single()
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

