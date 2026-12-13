use chrono::{DateTime, FixedOffset, NaiveDateTime, SecondsFormat, TimeZone, Utc};

#[derive(Debug, Clone)]
pub struct TimestampEvidence {
    pub raw: String,
    pub normalized: String,
    pub utc: Option<String>,
    pub instant: Option<DateTime<Utc>>,
    pub timezone_known: bool,
}

pub fn normalize(raw: &str, fallback_offset_minutes: Option<i32>) -> Option<TimestampEvidence> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > 128 {
        return None;
    }
    if let Ok(timestamp) = DateTime::parse_from_rfc3339(raw) {
        let instant = timestamp.with_timezone(&Utc);
        let utc = instant.to_rfc3339_opts(SecondsFormat::AutoSi, true);
        return Some(TimestampEvidence {
            raw: raw.into(),
            normalized: utc.clone(),
            utc: Some(utc),
            instant: Some(instant),
            timezone_known: true,
        });
    }
    let naive = ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
        .iter()
        .find_map(|format| NaiveDateTime::parse_from_str(raw, format).ok())?;
    let normalized = naive.format("%Y-%m-%dT%H:%M:%S%.f").to_string();
    let Some(minutes) = fallback_offset_minutes else {
        return Some(TimestampEvidence {
            raw: raw.into(),
            normalized,
            utc: None,
            instant: None,
            timezone_known: false,
        });
    };
    let offset = FixedOffset::east_opt(minutes.checked_mul(60)?)?;
    let local = offset.from_local_datetime(&naive).single()?;
    let instant = local.with_timezone(&Utc);
    let utc = instant.to_rfc3339_opts(SecondsFormat::AutoSi, true);
    Some(TimestampEvidence {
        raw: raw.into(),
        normalized: utc.clone(),
        utc: Some(utc),
        instant: Some(instant),
        timezone_known: true,
    })
}
