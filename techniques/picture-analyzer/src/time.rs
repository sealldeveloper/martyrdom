use chrono::{DateTime, FixedOffset, NaiveDateTime, SecondsFormat, TimeZone, Utc};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampEvidence {
    pub raw: String,
    pub normalized: String,
    pub utc: Option<String>,
    pub timezone_known: bool,
    pub source: String,
}

pub fn normalize_timestamp(
    raw: &str,
    subsecond: Option<&str>,
    offset: Option<&str>,
    fallback_offset_minutes: Option<i32>,
    source: &str,
) -> Option<TimestampEvidence> {
    let raw = raw.trim().trim_matches('\0');
    if raw.is_empty() {
        return None;
    }
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(raw) {
        return Some(from_datetime(raw, timestamp, source));
    }
    for format in [
        "%Y-%m-%dT%H:%M:%S%.f%:z",
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%d %H:%M:%S%.f%:z",
        "%Y-%m-%d %H:%M:%S%.f%z",
    ] {
        if let Ok(timestamp) = DateTime::parse_from_str(raw, format) {
            return Some(from_datetime(raw, timestamp, source));
        }
    }

    let base = raw.replace('T', " ");
    let naive = ["%Y:%m:%d %H:%M:%S", "%Y-%m-%d %H:%M:%S"]
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(&base, format).ok())?;
    let naive = if let Some(subsecond) = subsecond {
        let digits: String = subsecond
            .chars()
            .take_while(char::is_ascii_digit)
            .take(9)
            .collect();
        if digits.is_empty() {
            naive
        } else {
            let nanoseconds = format!("{digits:0<9}").parse::<u32>().ok()?;
            naive.with_nanosecond(nanoseconds).unwrap_or(naive)
        }
    } else {
        naive
    };
    let normalized = naive.format("%Y-%m-%dT%H:%M:%S%.f").to_string();
    let parsed_offset = offset.and_then(parse_offset).or_else(|| {
        fallback_offset_minutes.and_then(|minutes| FixedOffset::east_opt(minutes * 60))
    });
    let utc = parsed_offset.and_then(|offset| {
        offset
            .from_local_datetime(&naive)
            .single()
            .map(|timestamp| {
                timestamp
                    .with_timezone(&Utc)
                    .to_rfc3339_opts(SecondsFormat::AutoSi, true)
            })
    });
    Some(TimestampEvidence {
        raw: raw.to_owned(),
        normalized: utc.clone().unwrap_or(normalized),
        timezone_known: utc.is_some(),
        utc,
        source: source.to_owned(),
    })
}

fn from_datetime(raw: &str, timestamp: DateTime<FixedOffset>, source: &str) -> TimestampEvidence {
    let utc = timestamp
        .with_timezone(&Utc)
        .to_rfc3339_opts(SecondsFormat::AutoSi, true);
    TimestampEvidence {
        raw: raw.to_owned(),
        normalized: utc.clone(),
        utc: Some(utc),
        timezone_known: true,
        source: source.to_owned(),
    }
}

fn parse_offset(value: &str) -> Option<FixedOffset> {
    let value = value.trim().trim_matches('\0');
    if matches!(value, "Z" | "z") {
        return FixedOffset::east_opt(0);
    }
    let sign = match value.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits = value[1..].replace(':', "");
    if digits.len() != 4 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let hours = digits[..2].parse::<i32>().ok()?;
    let minutes = digits[2..].parse::<i32>().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    FixedOffset::east_opt(sign * (hours * 60 + minutes) * 60)
}

trait NaiveDateTimeExt {
    fn with_nanosecond(self, nanosecond: u32) -> Option<Self>
    where
        Self: Sized;
}

impl NaiveDateTimeExt for NaiveDateTime {
    fn with_nanosecond(self, nanosecond: u32) -> Option<Self> {
        chrono::Timelike::with_nanosecond(&self, nanosecond)
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_timestamp;

    #[test]
    fn preserves_naive_time_without_inventing_timezone() {
        let timestamp = normalize_timestamp(
            "2024:05:06 07:08:09",
            Some("123"),
            None,
            None,
            "EXIF:DateTimeOriginal",
        )
        .unwrap();
        assert_eq!(timestamp.normalized, "2024-05-06T07:08:09.123");
        assert!(!timestamp.timezone_known);
        assert!(timestamp.utc.is_none());
    }

    #[test]
    fn normalizes_known_offset_to_utc() {
        let timestamp = normalize_timestamp(
            "2024:05:06 07:08:09",
            None,
            Some("+10:00"),
            None,
            "EXIF:DateTimeOriginal",
        )
        .unwrap();
        assert_eq!(timestamp.utc.as_deref(), Some("2024-05-05T21:08:09Z"));
    }
}
