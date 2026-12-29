use std::sync::atomic::{AtomicBool, Ordering};

use chrono::{DateTime, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::model::{Artifact, InputMessage, PLUGIN_VERSION, PluginError, Provenance, Warning};

pub fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn metadata_string(metadata: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|key| metadata.get(*key).and_then(Value::as_str))
        .map(ToOwned::to_owned)
}

pub fn source_name(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["source_path", "sourcePath"])
        .unwrap_or_else(|| input.staged_path.display().to_string())
}

pub fn source_basename(input: &InputMessage) -> String {
    metadata_string(&input.metadata, &["basename"])
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_default()
}

pub fn provenance(
    input: &InputMessage,
    format: &str,
    offset: Option<u64>,
    length: Option<u64>,
    table: Option<&str>,
    rowid: Option<Value>,
    schema_version: Option<i64>,
    fields: Vec<String>,
) -> Provenance {
    Provenance {
        source: source_name(input),
        format: format.to_owned(),
        offset,
        length,
        table: table.map(ToOwned::to_owned),
        rowid,
        schema_version,
        fields,
        related: Vec::new(),
        parser: "org.martyrdom.browser.cache".into(),
        parser_version: PLUGIN_VERSION.into(),
    }
}

pub fn warning(code: &str, message: impl Into<String>) -> Warning {
    Warning {
        code: code.to_owned(),
        message: message.into(),
    }
}

pub fn cache_artifact(
    input: &InputMessage,
    browser_family: &str,
    browser_name: &str,
    timestamp: Option<String>,
    mut attributes: Map<String, Value>,
    provenance: Provenance,
) -> Artifact {
    let context = browser_context(input, browser_family, browser_name);
    for (key, value) in context {
        attributes.entry(key).or_insert(value);
    }
    Artifact {
        artifact_type: "web.cache".into(),
        category: "data".into(),
        timestamp,
        attributes,
        provenance,
        sensitivity: "private".into(),
    }
}

fn yandex_profile_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    ["/appdata/local/yandex/yandexbrowser/user data/",
     "/library/application support/yandex/yandexbrowser/",
     "/.cache/yandex-browser/"]
        .iter()
        .any(|root| lower.find(root).is_some_and(|index| {
            let prefix = &lower[..index];
            let Some((home, user)) = prefix.rsplit_once('/') else { return false };
            let expected_home = if *root == "/.cache/yandex-browser/" { "/home" } else { "/users" };
            if !home.ends_with(expected_home) || user.is_empty() || matches!(user, "." | "..") { return false; }
            let tail = &lower[index + root.len()..];
            let Some((profile, rest)) = tail.split_once('/') else { return false };
            let valid = profile == "default"
                || profile.strip_prefix("profile ").is_some_and(|number| number.parse::<u32>().is_ok());
            valid && !rest.is_empty() && !rest.split('/').any(|part| part == "." || part == "..")
        }))
}

#[cfg(test)]
mod yandex_tests {
    use super::browser_context;
    use crate::model::InputMessage;
    use serde_json::{Map, Value};

    fn browser(path: &str) -> Value {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), Value::from(path));
        let input = InputMessage {
            input_id: "test".into(), object_id: None,
            staged_path: "/stage/data_0".into(), companions: vec![], metadata,
        };
        browser_context(&input, "chromium", "Google Chrome")["browser"].clone()
    }

    #[test]
    fn identifies_only_documented_yandex_profile_paths() {
        for path in [
            "C:/Users/u/AppData/Local/Yandex/YandexBrowser/User Data/Default/Cache/data_0",
            "/Users/u/Library/Application Support/Yandex/YandexBrowser/Profile 2/Cache/data_0",
            "/home/u/.cache/yandex-browser/Default/Cache/data_0",
        ] {
            assert_eq!(browser(path), "Yandex Browser", "{path}");
        }
        for path in [
            "/home/u/.config/yandex-browser/Default/Cache/data_0",
            "/home/u/.cache/yandex-browser/Profile x/Cache/data_0",
            "/home/u/Downloads/yandex/Default/Cache/data_0",
            "/home/u/Downloads/.cache/yandex-browser/Default/Cache/data_0",
            "C:/Users/u/Downloads/AppData/Local/Yandex/YandexBrowser/User Data/Default/Cache/data_0",
        ] {
            assert_ne!(browser(path), "Yandex Browser", "{path}");
        }
    }

    #[test]
    fn parses_chromium_partitioned_cache_keys_and_mobile_browsers() {
        let mut attrs = Map::new();
        let key = b"1/0/_dk_https://google.com https://google.com https://www.google.com/complete/search?q=test";
        let extracted = super::add_safe_key_attributes(&mut attrs, key).expect("partitioned url");
        assert_eq!(extracted, "https://www.google.com/complete/search?q=test");
        assert_eq!(attrs["url"], "https://www.google.com/complete/search?q=test");
        assert_eq!(
            attrs["cache_partition"],
            "https://google.com https://google.com"
        );

        let mut attrs2 = Map::new();
        let key2 = b"1/0/_dk_https://page.invalid https://video.invalid/part0.mp4?bytestart=0";
        let extracted2 = super::add_safe_key_attributes(&mut attrs2, key2).expect("2-part url");
        assert_eq!(extracted2, "https://video.invalid/part0.mp4?bytestart=0");
        assert_eq!(attrs2["cache_partition"], "https://page.invalid");

        assert_eq!(
            browser("/data/data/com.android.chrome/cache/Cache_Data/0000000000000000_0"),
            "Google Chrome"
        );
        assert_eq!(
            browser("/data/data/com.opera.browser/app_opera/History"),
            "Opera"
        );
        assert_eq!(
            browser("/Users/alice/Library/Application Support/HiddenReflex/Epic/Default/Cache/data_0"),
            "Epic Privacy Browser"
        );
    }
}

pub fn browser_context(
    input: &InputMessage,
    browser_family: &str,
    fallback_browser: &str,
) -> Map<String, Value> {
    let source_path = source_name(input);
    let lower = source_path.replace('\\', "/").to_ascii_lowercase();
    let browser = metadata_string(&input.metadata, &["browser", "browser_name", "browserName"])
        .unwrap_or_else(|| match browser_family {
            "chromium" if lower.contains("microsoft/edge")
                || lower.contains("/edge/")
                || lower.contains("/com.microsoft.emmx/") =>
            {
                "Microsoft Edge".into()
            }
            "chromium" if lower.contains("brave") || lower.contains("/com.brave.browser/") => {
                "Brave".into()
            }
            "chromium" if lower.contains("vivaldi") => "Vivaldi".into(),
            "chromium" if lower.contains("/appdata/local/epic privacy browser/user data/")
                || lower.contains("/library/application support/hiddenreflex/epic/") =>
            {
                "Epic Privacy Browser".into()
            }
            "chromium" if lower.contains("/appdata/roaming/opera software/opera gx stable/")
                || lower.contains("/library/application support/com.operasoftware.operagx/") => "Opera GX".into(),
            "chromium" if lower.contains("/appdata/roaming/opera software/opera stable/")
                || lower.contains("/library/application support/com.operasoftware.opera/")
                || lower.contains("/.config/opera/")
                || lower.contains("/com.opera.browser/") => "Opera".into(),
            "chromium" if lower.contains("/library/application support/arc/user data/")
                || lower.contains("/appdata/local/packages/thebrowsercompany.arc_ttt1ap7aakyb4/localcache/local/arc/user data/") => "Arc".into(),
            "chromium" if yandex_profile_path(&source_path) => "Yandex Browser".into(),
            "chromium" if lower.contains("/com.android.chrome/")
                || lower.contains("/com.google.chrome/") => "Google Chrome".into(),
            "chromium" if lower.contains("chromium") => "Chromium".into(),
            _ => fallback_browser.into(),
        });
    let inferred = infer_profile(browser_family, &source_path);
    let profile = metadata_string(&input.metadata, &["profile", "profile_name", "profileName"])
        .or_else(|| inferred.as_ref().map(|value| value.0.clone()))
        .unwrap_or_else(|| "unknown".into());
    let profile_path = metadata_string(&input.metadata, &["profile_path", "profilePath"])
        .or_else(|| inferred.map(|value| value.1));

    let mut context = Map::new();
    context.insert(
        "browser_family".into(),
        Value::String(browser_family.to_owned()),
    );
    context.insert("browser".into(), Value::String(browser));
    context.insert("profile".into(), Value::String(profile.clone()));
    context.insert("profile_name".into(), Value::String(profile));
    if let Some(profile_path) = profile_path {
        context.insert("profile_path".into(), Value::String(profile_path));
    }
    context.insert("source_path".into(), Value::String(source_path));
    context.insert(
        "staged_companion_count".into(),
        json!(input.companions.len()),
    );
    if let Some(object_id) = &input.object_id {
        context.insert("source_object_id".into(), object_id.clone());
    }
    context
}

fn infer_profile(family: &str, path: &str) -> Option<(String, String)> {
    let normalized = path.replace('\\', "/");
    let components = normalized.split('/').collect::<Vec<_>>();
    let lower = components
        .iter()
        .map(|component| component.to_ascii_lowercase())
        .collect::<Vec<_>>();
    match family {
        "chromium" => {
            if yandex_profile_path(&normalized) {
                let lower_path = normalized.to_ascii_lowercase();
                for root in ["/appdata/local/yandex/yandexbrowser/user data/", "/library/application support/yandex/yandexbrowser/", "/.cache/yandex-browser/"] {
                    if let Some(start) = lower_path.find(root) {
                        let profile_start = start + root.len();
                        let name = normalized[profile_start..].split('/').next()?;
                        return Some((name.to_owned(), normalized[..profile_start + name.len()].to_owned()));
                    }
                }
            }
            for marker in ["opera gx stable", "opera stable", "com.operasoftware.operagx", "com.operasoftware.opera"] {
                if let Some(index) = lower.iter().position(|component| component == marker) {
                    return Some((components[index].to_owned(), components[..=index].join("/")));
                }
            }
            if let Some(index) = lower.iter().position(|component| component == "user data")
                && let Some(profile) = components.get(index + 1)
            {
                return Some(((*profile).to_owned(), components[..=index + 1].join("/")));
            }
            for marker in [
                "google-chrome",
                "google-chrome-beta",
                "chromium",
                "microsoft-edge",
                "microsoft-edge-dev",
                "vivaldi",
            ] {
                if let Some(index) = lower.iter().position(|component| component == marker)
                    && let Some(profile) = components.get(index + 1)
                {
                    return Some(((*profile).to_owned(), components[..=index + 1].join("/")));
                }
            }
            None
        }
        "firefox" => {
            if let Some(index) = lower.iter().position(|component| component == "profiles")
                && let Some(profile) = components.get(index + 1)
            {
                return Some(((*profile).to_owned(), components[..=index + 1].join("/")));
            }
            if let Some(index) = lower
                .windows(2)
                .position(|window| window == [".mozilla", "firefox"])
                && let Some(profile) = components.get(index + 2)
            {
                return Some(((*profile).to_owned(), components[..=index + 2].join("/")));
            }
            None
        }
        "safari" => lower
            .windows(3)
            .position(|window| window == ["library", "caches", "com.apple.safari"])
            .map(|index| ("Default".into(), components[..=index + 2].join("/")))
            .or_else(|| {
                lower
                    .windows(2)
                    .position(|window| window == ["library", "safari"])
                    .map(|index| ("Default".into(), components[..=index + 1].join("/")))
            }),
        _ => None,
    }
}

pub fn add_safe_key_attributes(
    attributes: &mut Map<String, Value>,
    raw_key: &[u8],
) -> Option<String> {
    attributes.insert("cache_key_length".into(), json!(raw_key.len()));
    attributes.insert(
        "cache_key_sha256".into(),
        Value::String(hex_lower(&Sha256::digest(raw_key))),
    );
    let key = std::str::from_utf8(raw_key).ok()?;
    let (candidate, partition) = extract_http_url_and_partition(key)?;
    let (safe, redacted) = sanitize_url(candidate)?;
    attributes.insert("url".into(), Value::String(safe.clone()));
    if let Some(partition) = partition {
        attributes.insert("cache_partition".into(), Value::String(partition));
    }
    if redacted {
        attributes.insert("url_redacted".into(), Value::Bool(true));
    }
    Some(safe)
}

fn extract_http_url_and_partition(value: &str) -> Option<(&str, Option<String>)> {
    let trimmed = match value.find(['\0', '\r', '\n']) {
        Some(end) => &value[..end],
        None => value,
    };
    // Chromium 85+ double/triple-keyed HTTP cache partitioning encodes keys as:
    //   1/0/_dk_<top-frame-site> [<frame-site>] <resource-url>
    // Extract the final whitespace-delimited HTTP(S) URL token and preserve
    // the partition prefix when present.
    if trimmed.contains(' ') {
        let mut tokens = trimmed.split_ascii_whitespace().collect::<Vec<_>>();
        if let Some(pos) = tokens
            .iter()
            .rposition(|token| token.starts_with("http://") || token.starts_with("https://"))
        {
            let url = tokens[pos];
            let partition = if pos > 0 {
                tokens.truncate(pos);
                let joined = tokens.join(" ");
                let cleaned = joined
                    .find("_dk_")
                    .map(|idx| &joined[idx + 4..])
                    .unwrap_or(&joined)
                    .trim();
                (!cleaned.is_empty()).then(|| cleaned.to_owned())
            } else {
                None
            };
            return Some((url, partition));
        }
    }
    let http = trimmed.find("http://");
    let https = trimmed.find("https://");
    let start = match (http, https) {
        (Some(left), Some(right)) => left.min(right),
        (Some(value), None) | (None, Some(value)) => value,
        (None, None) => return None,
    };
    Some((&trimmed[start..], None))
}

fn sanitize_url(value: &str) -> Option<(String, bool)> {
    let url = Url::parse(value).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    Some((value.to_owned(), false))
}

pub fn add_timestamp(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    raw: impl Into<String>,
    source_field: &str,
    epoch: &str,
    unit: &str,
    precision: &str,
    timezone: &str,
    normalized_utc: Option<String>,
    meaning: Option<&str>,
) {
    let timestamps = attributes
        .entry("timestamps")
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(timestamps) = timestamps else {
        return;
    };
    let mut timestamp = Map::new();
    timestamp.insert("raw".into(), Value::String(raw.into()));
    timestamp.insert("sourceField".into(), Value::String(source_field.into()));
    timestamp.insert("epoch".into(), Value::String(epoch.into()));
    timestamp.insert("unit".into(), Value::String(unit.into()));
    timestamp.insert("precision".into(), Value::String(precision.into()));
    timestamp.insert("timezone".into(), Value::String(timezone.into()));
    if let Some(normalized_utc) = normalized_utc {
        timestamp.insert("normalizedUtc".into(), Value::String(normalized_utc));
    }
    if let Some(meaning) = meaning {
        timestamp.insert("meaning".into(), Value::String(meaning.into()));
    }
    timestamps.insert(semantic.into(), Value::Object(timestamp));
}

pub fn parse_http_metadata(bytes: &[u8], attributes: &mut Map<String, Value>) -> Option<String> {
    let start = find_http_marker(bytes)?;
    let bounded = &bytes[start..bytes.len().min(start.saturating_add(512 * 1024))];
    let lines = split_header_lines(bounded);
    let status_line = lines.first()?.trim();
    if !status_line.starts_with("HTTP/") {
        return None;
    }
    let mut status_parts = status_line.splitn(3, ' ');
    if let Some(version) = status_parts.next() {
        attributes.insert("http_version".into(), Value::String(version.to_owned()));
    }
    if let Some(code) = status_parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
    {
        attributes.insert("status_code".into(), json!(code));
    }
    let _ = status_parts.next();

    let mut event_timestamp = None;
    for line in lines.into_iter().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if value.is_empty() || value.len() > 8 * 1024 {
            continue;
        }
        match name.as_str() {
            "content-type" => {
                attributes.insert("mime_type".into(), Value::String(value.to_owned()));
            }
            "content-length" => {
                if let Ok(size) = value.parse::<u64>() {
                    attributes.insert("response_content_length".into(), json!(size));
                }
            }
            "content-encoding" => {
                attributes.insert("content_encoding".into(), Value::String(value.to_owned()));
            }
            "cache-control" => {
                attributes.insert("cache_control".into(), Value::String(value.to_owned()));
            }
            "date" => {
                let normalized = parse_http_date(value);
                attributes.insert("response_date".into(), Value::String(value.to_owned()));
                add_timestamp(
                    attributes,
                    "response_date",
                    value,
                    "HTTP.Date",
                    "http-date",
                    "text",
                    "second",
                    "UTC",
                    normalized.clone(),
                    None,
                );
                event_timestamp = normalized.or(event_timestamp);
            }
            "last-modified" => {
                let normalized = parse_http_date(value);
                attributes.insert(
                    "last_modified_header".into(),
                    Value::String(value.to_owned()),
                );
                add_timestamp(
                    attributes,
                    "response_last_modified",
                    value,
                    "HTTP.Last-Modified",
                    "http-date",
                    "text",
                    "second",
                    "UTC",
                    normalized.clone(),
                    None,
                );
                event_timestamp = event_timestamp.or(normalized);
            }
            "expires" => {
                let normalized = parse_http_date(value);
                attributes.insert("expires_header".into(), Value::String(value.to_owned()));
                add_timestamp(
                    attributes,
                    "response_expires",
                    value,
                    "HTTP.Expires",
                    "http-date",
                    "text",
                    "second",
                    "UTC",
                    normalized,
                    None,
                );
            }
            "vary" => {
                attributes.insert("vary".into(), Value::String(value.to_owned()));
            }
            _ => {}
        }
    }
    event_timestamp
}

fn find_http_marker(bytes: &[u8]) -> Option<usize> {
    [
        b"HTTP/1.".as_slice(),
        b"HTTP/2".as_slice(),
        b"HTTP/3".as_slice(),
    ]
    .iter()
    .filter_map(|marker| find_bytes(bytes, marker))
    .min()
}

fn split_header_lines(bytes: &[u8]) -> Vec<String> {
    let mut normalized = Vec::with_capacity(bytes.len().min(512 * 1024));
    let mut consecutive_terminators = 0_u8;
    for byte in bytes.iter().copied() {
        if byte == 0 || byte == b'\n' {
            consecutive_terminators = consecutive_terminators.saturating_add(1);
            normalized.push(b'\n');
            if consecutive_terminators >= 2 {
                break;
            }
        } else if byte != b'\r' {
            consecutive_terminators = 0;
            if byte.is_ascii_graphic() || byte == b' ' || byte == b'\t' {
                normalized.push(byte);
            } else {
                normalized.push(b' ');
            }
        }
    }
    String::from_utf8_lossy(&normalized)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

pub fn unix_seconds_to_utc(value: u64) -> Option<String> {
    let seconds = i64::try_from(value).ok()?;
    DateTime::<Utc>::from_timestamp(seconds, 0)
        .filter(|value| (1990..=2200).contains(&value.year()))
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Secs, true))
}

pub fn chromium_time_to_utc(value: u64) -> Option<String> {
    const WINDOWS_TO_UNIX_MICROS: i128 = 11_644_473_600_i128 * 1_000_000;
    let micros = i128::from(value).checked_sub(WINDOWS_TO_UNIX_MICROS)?;
    let seconds = micros.div_euclid(1_000_000);
    let remainder = micros.rem_euclid(1_000_000) as u32;
    let seconds = i64::try_from(seconds).ok()?;
    DateTime::<Utc>::from_timestamp(seconds, remainder * 1_000)
        .filter(|value| (1990..=2200).contains(&value.year()))
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Micros, true))
}

pub fn filetime_to_utc(value: u64) -> Option<String> {
    const FILETIME_EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
    let since_unix_100ns = value.checked_sub(FILETIME_EPOCH_DIFF_100NS)?;
    let micros = since_unix_100ns / 10;
    let seconds = i64::try_from(micros / 1_000_000).ok()?;
    let remainder_micros = (micros % 1_000_000) as u32;
    DateTime::<Utc>::from_timestamp(seconds, remainder_micros * 1_000)
        .filter(|value| (1990..=2200).contains(&value.year()))
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Micros, true))
}

pub fn unix_millis_to_utc(value: i64) -> Option<String> {
    if value <= 0 {
        return None;
    }
    let seconds = value.div_euclid(1_000);
    let millis = value.rem_euclid(1_000) as u32;
    DateTime::<Utc>::from_timestamp(seconds, millis * 1_000_000)
        .filter(|value| (1990..=2200).contains(&value.year()))
        .map(|value| value.to_rfc3339_opts(SecondsFormat::Millis, true))
}

pub fn add_sqlite_timestamp(
    attributes: &mut Map<String, Value>,
    semantic: &str,
    source_field: &str,
    value: &rusqlite::types::Value,
) -> Option<String> {
    use rusqlite::types::Value as SqlValue;

    match value {
        SqlValue::Integer(value) => {
            let raw = value.to_string();
            add_timestamp(
                attributes,
                semantic,
                raw,
                source_field,
                "unknown",
                "unknown",
                "unknown",
                "unknown",
                None,
                Some("numeric encoding is schema-dependent; not guessed"),
            );
            None
        }
        SqlValue::Real(value) if value.is_finite() => {
            let raw = value.to_string();
            add_timestamp(
                attributes,
                semantic,
                raw,
                source_field,
                "unknown",
                "unknown",
                "unknown",
                "unknown",
                None,
                Some("numeric encoding is schema-dependent; not guessed"),
            );
            None
        }
        SqlValue::Text(value) => {
            if let Ok(parsed) = DateTime::parse_from_rfc3339(value) {
                let precision = text_time_precision(value);
                let timezone = if parsed.offset().local_minus_utc() == 0 {
                    "UTC".to_owned()
                } else {
                    parsed.offset().to_string()
                };
                let normalized = parsed.with_timezone(&Utc).to_rfc3339_opts(
                    match precision {
                        "nanosecond" => SecondsFormat::Nanos,
                        "microsecond" => SecondsFormat::Micros,
                        "millisecond" => SecondsFormat::Millis,
                        _ => SecondsFormat::Secs,
                    },
                    true,
                );
                add_timestamp(
                    attributes,
                    semantic,
                    value,
                    source_field,
                    "iso-8601",
                    "text",
                    precision,
                    &timezone,
                    Some(normalized.clone()),
                    None,
                );
                Some(normalized)
            } else if let Ok(parsed) = NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S") {
                let normalized = Utc
                    .from_utc_datetime(&parsed)
                    .to_rfc3339_opts(SecondsFormat::Secs, true);
                add_timestamp(
                    attributes,
                    semantic,
                    value,
                    source_field,
                    "sqlite-current-timestamp",
                    "text",
                    "second",
                    "UTC",
                    Some(normalized.clone()),
                    None,
                );
                Some(normalized)
            } else {
                add_timestamp(
                    attributes,
                    semantic,
                    value,
                    source_field,
                    "unknown",
                    "text",
                    "unknown",
                    "unknown",
                    None,
                    Some("unrecognized textual timestamp"),
                );
                None
            }
        }
        SqlValue::Null | SqlValue::Blob(_) => None,
        SqlValue::Real(_) => None,
    }
}

fn text_time_precision(value: &str) -> &'static str {
    let fraction_digits = value
        .split_once('.')
        .map(|(_, suffix)| {
            suffix
                .chars()
                .take_while(|character| character.is_ascii_digit())
                .count()
        })
        .unwrap_or(0);
    match fraction_digits {
        0 => "second",
        1..=3 => "millisecond",
        4..=6 => "microsecond",
        _ => "nanosecond",
    }
}

pub fn parse_http_date(value: &str) -> Option<String> {
    DateTime::parse_from_rfc2822(value).ok().map(|value| {
        value
            .with_timezone(&Utc)
            .to_rfc3339_opts(SecondsFormat::Secs, true)
    })
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

trait DateYear {
    fn year(&self) -> i32;
}

impl DateYear for DateTime<Utc> {
    fn year(&self) -> i32 {
        chrono::Datelike::year(self)
    }
}

#[cfg(test)]
mod url_tests {
    use super::sanitize_url;

    #[test]
    fn preserves_cached_urls_verbatim() {
        let full = "https://user:pass@cache.example/resource?token=SECRET_TOKEN&sig=abc#frag";
        assert_eq!(sanitize_url(full), Some((full.to_owned(), false)));
        assert_eq!(sanitize_url("not a url"), None);
    }
}
