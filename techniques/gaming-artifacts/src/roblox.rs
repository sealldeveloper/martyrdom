//! Roblox forensic artifact parsers:
//! - `LocalStorage/appStorage.json` (including `.ROBLOSECURITY` and session tokens)
//! - `GlobalBasicSettings_13.xml` (bounded pure-Rust XML property extraction, no DTD/entity expansion)
//! - `logs/*.log` (game join events, PlaceId/UniverseId/GameId/UserId, server IP/port)

use crate::{
    AccountFields, ActivityFields, ArtifactSink, MAX_TEXT_CHARS, MAX_TOKEN_CHARS,
    PROGRESS_INTERVAL, ParseStats, ParserConfig, PluginError, build_account_artifact,
    build_activity_artifact, build_provenance, check_cancelled, extract_first_ip_and_port,
    open_regular_file, read_bounded_line, sanitize_text, time,
};
use serde_json::{Map, Value, json};
use std::{io::BufReader, path::Path, sync::atomic::AtomicBool};

const PLATFORM: &str = "Roblox";
const MAX_XML_SETTINGS: usize = 512;

pub fn parse_app_storage(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    max_records: usize,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let text = String::from_utf8_lossy(bytes);
    let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    let root: Value = serde_json::from_str(stripped).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let mut has_saved_session = false;
    let mut roblosecurity: Option<String> = None;
    let mut session_tokens = Map::new();
    for (k, v) in obj {
        let kl = k.to_ascii_lowercase();
        if kl.contains("roblosecurity")
            || kl.contains("cookie")
            || kl.contains("sessiontoken")
            || kl.contains("authtoken")
            || kl.contains("securitytoken")
        {
            match v {
                Value::String(s) if !s.trim().is_empty() => {
                    has_saved_session = true;
                    let clean = sanitize_text(s, MAX_TOKEN_CHARS);
                    if kl.contains("roblosecurity") && roblosecurity.is_none() {
                        roblosecurity = Some(clean.clone());
                    }
                    session_tokens.insert(sanitize_text(k, 128), json!(clean));
                }
                Value::Object(m) if !m.is_empty() => {
                    has_saved_session = true;
                }
                Value::Array(a) if !a.is_empty() => {
                    has_saved_session = true;
                }
                _ => {}
            }
        }
    }

    let user_id = json_id_ci(obj, &["UserId", "userid", "LastUserId"]);
    let username = json_str_ci(obj, &["Username", "UserName", "username"]);
    let display_name = json_str_ci(obj, &["DisplayName", "displayName"]);
    let country_code = json_str_ci(obj, &["CountryCode", "countryCode"]);

    if user_id.is_some()
        || username.is_some()
        || display_name.is_some()
        || country_code.is_some()
        || has_saved_session
    {
        if stats.artifacts as usize >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        let mut extra = Map::new();
        if let Some(tracker) = json_str_ci(obj, &["BrowserTrackerId"]) {
            extra.insert(
                "browser_tracker_id".into(),
                json!(sanitize_text(&tracker, 128)),
            );
        }
        if let Some(ref cookie) = roblosecurity {
            extra.insert("roblosecurity".into(), json!(cookie));
        }
        if !session_tokens.is_empty() {
            extra.insert("session_tokens".into(), Value::Object(session_tokens));
        }
        let artifact = build_account_artifact(
            AccountFields {
                platform: PLATFORM,
                account_id: user_id.clone(),
                username: username.clone(),
                display_name,
                has_saved_session: Some(has_saved_session),
                country_code,
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "roblox.app_storage.account",
                sha256,
                Some("appStorage.json".into()),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    // Recent Place IDs and Universe IDs.
    let mut emitted_ids: Vec<(String, &'static str)> = Vec::new();
    for (keys, id_kind) in [
        (
            &["RecentPlaceIds", "PlaceIds", "LastPlaceId"][..],
            "place_id",
        ),
        (
            &["RecentUniverseIds", "UniverseIds", "LastUniverseId"][..],
            "universe_id",
        ),
    ] {
        for key in keys {
            if let Some((_, val)) = obj
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(key))
            {
                for id in extract_id_list(val) {
                    if !emitted_ids.iter().any(|(e, k)| e == &id && *k == id_kind) {
                        emitted_ids.push((id, id_kind));
                    }
                }
            }
        }
    }

    for (idx, (id, id_kind)) in emitted_ids.into_iter().enumerate() {
        check_cancelled(cancelled)?;
        if stats.artifacts as usize >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        let mut extra = Map::new();
        extra.insert("id_kind".into(), json!(id_kind));
        if id_kind == "place_id" {
            extra.insert("place_id".into(), json!(id));
        } else {
            extra.insert("universe_id".into(), json!(id));
        }
        let artifact = build_activity_artifact(
            ActivityFields {
                platform: PLATFORM,
                activity_type: "game_played",
                account_id: user_id.clone(),
                username: username.clone(),
                app_id: Some(id),
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "roblox.app_storage.recent",
                sha256,
                Some(format!("appStorage.json#{id_kind}[{idx}]")),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    Ok(stats)
}

pub fn parse_global_basic_settings(
    bytes: &[u8],
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let text = String::from_utf8_lossy(bytes);
    let stripped = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
    if !stripped.contains("<roblox") {
        return Err(PluginError::Malformed);
    }

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let mut settings = Map::new();
    let mut item_classes: Vec<String> = Vec::new();

    // Pure-Rust bounded scan of `<Item class="...">` and `<(string|int|int64|float|double|bool|token) name="...">val</tag>`.
    // Does not parse or expand XML DTDs/entities, preventing XXE / billion-laughs attacks.
    let mut pos = 0usize;
    let s = stripped;
    while pos < s.len() {
        check_cancelled(cancelled)?;
        let Some(rel_lt) = s[pos..].find('<') else {
            break;
        };
        let tag_start = pos + rel_lt;
        let rest = &s[tag_start + 1..];

        // Skip XML comments `<!-- ... -->` and processing instructions `<? ... ?>` / `<! ... >`.
        if rest.starts_with("!--") {
            if let Some(end_c) = rest.find("-->") {
                pos = tag_start + 1 + end_c + 3;
                continue;
            }
            break;
        }
        if rest.starts_with('?') || rest.starts_with('!') || rest.starts_with('/') {
            if let Some(end_gt) = rest.find('>') {
                pos = tag_start + 1 + end_gt + 1;
                continue;
            }
            break;
        }

        let Some(rel_gt) = rest.find('>') else {
            break;
        };
        let tag_inner = &rest[..rel_gt];
        let after_tag = tag_start + 1 + rel_gt + 1;
        let self_closing = tag_inner.ends_with('/');
        let tag_body = tag_inner.trim_end_matches('/').trim();

        let tag_name = tag_body
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");

        if tag_name.eq_ignore_ascii_case("Item") {
            if let Some(class_val) = extract_xml_attr(tag_body, "class")
                && !item_classes.contains(&class_val)
                && item_classes.len() < 32
            {
                item_classes.push(sanitize_text(&class_val, 128));
            }
            pos = after_tag;
            continue;
        }

        let is_prop_tag = matches!(
            tag_name,
            "string" | "int" | "int64" | "float" | "double" | "bool" | "token"
        );
        if is_prop_tag && !self_closing && settings.len() < MAX_XML_SETTINGS {
            let close_pat = format!("</{tag_name}>");
            if let Some(rel_close) = s[after_tag..].find(&close_pat) {
                let raw_val = &s[after_tag..after_tag + rel_close];
                if let Some(prop_name) = extract_xml_attr(tag_body, "name") {
                    let decoded = unescape_xml_basic(raw_val.trim());
                    let typed_val = match tag_name {
                        "bool" => match decoded.to_ascii_lowercase().as_str() {
                            "true" => json!(true),
                            "false" => json!(false),
                            _ => json!(sanitize_text(&decoded, MAX_TOKEN_CHARS)),
                        },
                        "int" | "int64" | "token" => decoded
                            .parse::<i64>()
                            .map(|n| json!(n))
                            .unwrap_or_else(|_| json!(sanitize_text(&decoded, MAX_TOKEN_CHARS))),
                        "float" | "double" => decoded
                            .parse::<f64>()
                            .ok()
                            .filter(|f| f.is_finite())
                            .map(|f| json!(f))
                            .unwrap_or_else(|| json!(sanitize_text(&decoded, MAX_TOKEN_CHARS))),
                        _ => json!(sanitize_text(&decoded, MAX_TOKEN_CHARS)),
                    };
                    settings.insert(sanitize_text(&prop_name, 128), typed_val);
                }
                pos = after_tag + rel_close + close_pat.len();
                continue;
            }
        }

        pos = after_tag;
    }

    if settings.is_empty() && item_classes.is_empty() {
        return Ok(stats);
    }

    let mut extra = Map::new();
    if !item_classes.is_empty() {
        extra.insert("item_classes".into(), json!(item_classes));
    }
    extra.insert("settings_count".into(), json!(settings.len()));
    extra.insert("settings".into(), Value::Object(settings));

    let artifact = build_activity_artifact(
        ActivityFields {
            platform: PLATFORM,
            activity_type: "profile",
            app_name: Some("Roblox GlobalBasicSettings".into()),
            extra,
            ..Default::default()
        },
        build_provenance(
            source,
            input_id,
            "roblox.global_basic_settings",
            sha256,
            Some("GlobalBasicSettings_13.xml".into()),
        ),
    );
    sink.artifact(artifact)?;
    stats.artifacts += 1;

    Ok(stats)
}

pub fn parse_roblox_log(
    path: &Path,
    config: &ParserConfig,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let file = open_regular_file(path)?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line_buf = Vec::with_capacity(4096);
    let mut stats = ParseStats::default();
    let mut line_number: u64 = 0;
    let mut current_user_id: Option<String> = None;

    loop {
        check_cancelled(cancelled)?;
        let Some(consumed) = read_bounded_line(&mut reader, config.max_line_bytes, &mut line_buf)?
        else {
            break;
        };
        stats.bytes_read = stats.bytes_read.saturating_add(consumed as u64);
        if stats.bytes_read > config.max_input_bytes {
            return Err(PluginError::InputLimit);
        }
        line_number += 1;
        if line_number % PROGRESS_INTERVAL == 0 {
            sink.progress(stats.artifacts, None, "parsing Roblox log")?;
        }

        let line = String::from_utf8_lossy(&line_buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed_ts = time::parse_leading_timestamp(trimmed);
        let rest = parsed_ts
            .as_ref()
            .map_or(trimmed, |t| trimmed[t.rest_offset..].trim());
        let lower = rest.to_ascii_lowercase();

        let line_user_id = extract_numeric_field(rest, "userId")
            .or_else(|| extract_numeric_field(rest, "userid"))
            .or_else(|| extract_after_colon_digits(rest, "setUserId"));
        if let Some(ref uid) = line_user_id {
            current_user_id = Some(uid.clone());
        }

        let mut place_id = extract_numeric_field(rest, "placeId")
            .or_else(|| extract_numeric_field(rest, "placeid"));
        let universe_id = extract_numeric_field(rest, "universeId")
            .or_else(|| extract_numeric_field(rest, "universeid"));
        let mut game_id = extract_string_field(rest, "gameId")
            .or_else(|| extract_string_field(rest, "gameid"));

        // Handle classic Roblox join line:
        // `! Joining game '<GameId>' place <PlaceId> at <IP>[:<Port>]`
        let is_joining_game = lower.contains("joining game");
        if is_joining_game {
            if game_id.is_none() {
                game_id = extract_single_quoted_after(rest, "Joining game");
            }
            if place_id.is_none() {
                place_id = extract_digits_after_word(rest, "place");
            }
        }

        let is_join_event = is_joining_game
            || lower.contains("joingame")
            || lower.contains("gamejoinutil")
            || place_id.is_some()
            || universe_id.is_some();

        let is_network_connect = lower.contains("connecting to udmux")
            || lower.contains("connecting to rcc")
            || lower.contains("udmux server")
            || lower.contains("serverconnection");

        if !is_join_event && !is_network_connect {
            continue;
        }
        if stats.artifacts as usize >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }

        let (server_host, server_port) = extract_first_ip_and_port(rest);
        let activity_type = if is_join_event {
            "game_join"
        } else {
            "server_connection"
        };

        let mut extra = Map::new();
        extra.insert("line_number".into(), json!(line_number));
        extra.insert("message".into(), json!(sanitize_text(rest, MAX_TEXT_CHARS)));
        if let Some(ref pid) = place_id {
            extra.insert("place_id".into(), json!(pid));
        }
        if let Some(ref uid) = universe_id {
            extra.insert("universe_id".into(), json!(uid));
        }
        if let Some(ref gid) = game_id {
            extra.insert("game_id".into(), json!(sanitize_text(gid, 128)));
        }
        if let Some(ref ts) = parsed_ts {
            extra.insert("timestamp_assumed_utc".into(), json!(ts.assumed_utc));
        }

        let artifact = build_activity_artifact(
            ActivityFields {
                platform: PLATFORM,
                activity_type,
                account_id: line_user_id.or_else(|| current_user_id.clone()),
                app_id: place_id.or(universe_id),
                server_host,
                server_port,
                timestamp: parsed_ts.map(|t| t.rfc3339_utc),
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "roblox.log",
                sha256,
                Some(format!("line:{line_number}")),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    Ok(stats)
}

fn json_str_ci(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for target in keys {
        if let Some((_, val)) = obj
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
            && let Some(s) = val.as_str()
            && !s.trim().is_empty()
        {
            return Some(s.trim().to_owned());
        }
    }
    None
}

fn json_id_ci(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for target in keys {
        if let Some((_, val)) = obj.iter().find(|(k, _)| k.eq_ignore_ascii_case(target)) {
            match val {
                Value::String(s) if !s.trim().is_empty() => return Some(s.trim().to_owned()),
                Value::Number(n) => return Some(n.to_string()),
                _ => {}
            }
        }
    }
    None
}

fn extract_id_list(val: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match val {
        Value::Array(arr) => {
            for item in arr.iter().take(256) {
                match item {
                    Value::Number(n) => out.push(n.to_string()),
                    Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit()) {
                            out.push(t.to_owned());
                        }
                    }
                    _ => {}
                }
            }
        }
        Value::Number(n) => out.push(n.to_string()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('[')
                && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
            {
                return extract_id_list(&parsed);
            }
            for part in trimmed
                .split(|c: char| !c.is_ascii_digit())
                .filter(|p| !p.is_empty())
                .take(256)
            {
                out.push(part.to_owned());
            }
        }
        _ => {}
    }
    out
}

fn extract_xml_attr(tag_body: &str, attr_name: &str) -> Option<String> {
    let pattern_dq = format!("{attr_name}=\"");
    if let Some(pos) = tag_body.find(&pattern_dq) {
        let start = pos + pattern_dq.len();
        if let Some(end) = tag_body[start..].find('"') {
            return Some(tag_body[start..start + end].to_owned());
        }
    }
    let pattern_sq = format!("{attr_name}='");
    if let Some(pos) = tag_body.find(&pattern_sq) {
        let start = pos + pattern_sq.len();
        if let Some(end) = tag_body[start..].find('\'') {
            return Some(tag_body[start..start + end].to_owned());
        }
    }
    None
}

fn unescape_xml_basic(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Extract numeric value from `"field":123`, `field=123`, or `field: 123` (case-insensitive).
fn extract_numeric_field(line: &str, field: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let needle = field.to_ascii_lowercase();
    let mut start = 0;
    while start < lower.len() {
        let rel = lower[start..].find(&needle)?;
        let pos = start + rel;
        if pos > 0 && line.as_bytes()[pos - 1].is_ascii_alphanumeric() {
            start = pos + needle.len();
            continue;
        }
        let mut idx = pos + needle.len();
        let bytes = line.as_bytes();
        if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
            idx += 1;
        }
        while idx < bytes.len() && bytes[idx] == b' ' {
            idx += 1;
        }
        if idx >= bytes.len() || (bytes[idx] != b':' && bytes[idx] != b'=') {
            start = pos + needle.len();
            continue;
        }
        idx += 1;
        while idx < bytes.len() && matches!(bytes[idx], b' ' | b'"' | b'\'') {
            idx += 1;
        }
        let d_start = idx;
        while idx < bytes.len() && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx > d_start {
            return Some(line[d_start..idx].to_owned());
        }
        start = idx;
    }
    None
}

fn extract_string_field(line: &str, field: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let needle = field.to_ascii_lowercase();
    let mut start = 0;
    while start < lower.len() {
        let rel = lower[start..].find(&needle)?;
        let pos = start + rel;
        if pos > 0 && line.as_bytes()[pos - 1].is_ascii_alphanumeric() {
            start = pos + needle.len();
            continue;
        }
        let mut idx = pos + needle.len();
        let bytes = line.as_bytes();
        if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
            idx += 1;
        }
        while idx < bytes.len() && bytes[idx] == b' ' {
            idx += 1;
        }
        if idx >= bytes.len() || (bytes[idx] != b':' && bytes[idx] != b'=') {
            start = pos + needle.len();
            continue;
        }
        idx += 1;
        while idx < bytes.len() && bytes[idx] == b' ' {
            idx += 1;
        }
        if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
            let q = bytes[idx];
            idx += 1;
            if let Some(rel_end) = line[idx..].find(q as char)
                && rel_end > 0
            {
                return Some(line[idx..idx + rel_end].to_owned());
            }
        } else {
            let end = line[idx..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | '}' | ')' | '"' | '\'')
                })
                .map_or(line.len(), |r| idx + r);
            if end > idx {
                return Some(line[idx..end].to_owned());
            }
        }
        start = idx;
    }
    None
}

fn extract_after_colon_digits(line: &str, prefix: &str) -> Option<String> {
    extract_numeric_field(line, prefix)
}

fn extract_single_quoted_after(line: &str, anchor: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let pos = lower.find(&anchor.to_ascii_lowercase())?;
    let after = &line[pos + anchor.len()..];
    let q1 = after.find('\'')?;
    let rest = &after[q1 + 1..];
    let q2 = rest.find('\'')?;
    let val = rest[..q2].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_owned())
    }
}

fn extract_digits_after_word(line: &str, word: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let needle = format!(" {} ", word.to_ascii_lowercase());
    let pos = lower.find(&needle)?;
    let after = line[pos + needle.len()..].trim_start();
    let end = after
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end > 0 {
        Some(after[..end].to_owned())
    } else {
        None
    }
}
