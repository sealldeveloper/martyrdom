//! Epic Games Launcher forensic artifact parsers:
//! - `LauncherInstalled.dat`
//! - `GameUserSettings.ini` (with strict `[RememberMe]` `Data=` non-emission)
//! - `EpicGamesLauncher.log` (with strict `Bearer`/auth token redaction)

use crate::{
    AccountFields, ActivityFields, ArtifactSink, MAX_TEXT_CHARS, PROGRESS_INTERVAL, ParseStats,
    ParserConfig, PluginError, build_account_artifact, build_activity_artifact, build_provenance,
    check_cancelled, extract_first_ip_and_port, open_regular_file, read_bounded_line,
    sanitize_text, time,
};
use serde_json::{Map, Value, json};
use std::{io::BufReader, path::Path, sync::atomic::AtomicBool};

const PLATFORM: &str = "Epic Games";

pub fn parse_launcher_installed(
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
    let list = root
        .get("InstallationList")
        .and_then(Value::as_array)
        .ok_or(PluginError::Malformed)?;

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    for (idx, item) in list.iter().enumerate() {
        check_cancelled(cancelled)?;
        let Some(obj) = item.as_object() else {
            stats.warnings += 1;
            continue;
        };
        if stats.artifacts as usize >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }

        let app_name = json_str(obj, "AppName").or_else(|| json_str(obj, "ArtifactId"));
        let artifact_id = json_str(obj, "ArtifactId");
        let item_id = json_str(obj, "ItemId");
        let app_id = artifact_id
            .clone()
            .or_else(|| item_id.clone())
            .or_else(|| app_name.clone());
        let install_path = json_str(obj, "InstallLocation");
        let app_version = json_str(obj, "AppVersion");
        let namespace_id = json_str(obj, "NamespaceId");

        let mut extra = Map::new();
        if let Some(ref v) = app_version {
            extra.insert("app_version".into(), json!(sanitize_text(v, 256)));
        }
        if let Some(ref ns) = namespace_id {
            extra.insert("namespace_id".into(), json!(sanitize_text(ns, 256)));
        }
        if let Some(ref iid) = item_id {
            extra.insert("item_id".into(), json!(sanitize_text(iid, 256)));
        }

        let artifact = build_activity_artifact(
            ActivityFields {
                platform: PLATFORM,
                activity_type: "installed_game",
                app_id,
                app_name,
                install_path,
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "epic.launcher_installed",
                sha256,
                Some(format!("InstallationList[{idx}]")),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    Ok(stats)
}

pub fn parse_game_user_settings(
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

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let mut current_section = String::new();
    let mut has_remember_me_section = false;
    let mut remember_me_enabled: Option<bool> = None;
    let mut remember_me_has_data = false;

    let mut account_id: Option<String> = None;
    let mut email: Option<String> = None;
    let mut username: Option<String> = None;
    let mut display_name: Option<String> = None;
    let mut country_code: Option<String> = None;
    let mut language: Option<String> = None;
    let mut region: Option<String> = None;

    for raw_line in stripped.lines() {
        check_cancelled(cancelled)?;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
            continue;
        }
        if let Some(inner) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            current_section = inner.trim().to_ascii_lowercase();
            if current_section == "rememberme" {
                has_remember_me_section = true;
            }
            continue;
        }
        let Some((raw_k, raw_v)) = line.split_once('=') else {
            continue;
        };
        let key = raw_k.trim().to_ascii_lowercase();
        let val = raw_v.trim();

        // Security invariant: NEVER read, store, or emit `[RememberMe] Data=` or any secret key!
        if current_section == "rememberme" {
            match key.as_str() {
                "data" => {
                    if !val.is_empty() {
                        remember_me_has_data = true;
                    }
                    continue;
                }
                "enable" | "enabled" => {
                    remember_me_enabled = parse_ini_bool(val);
                    continue;
                }
                _ => {
                    // Ignore any other potentially sensitive keys under [RememberMe].
                    continue;
                }
            }
        }

        if is_secret_ini_key(&key) {
            continue;
        }

        if val.is_empty() {
            continue;
        }

        match key.as_str() {
            "userid" | "accountid" | "epicaccountid" | "lastuserid" => {
                if account_id.is_none() {
                    account_id = Some(val.to_owned());
                }
            }
            "email" | "lastemail" => {
                if email.is_none() {
                    email = Some(val.to_owned());
                }
            }
            "displayname" => {
                if display_name.is_none() {
                    display_name = Some(val.to_owned());
                }
            }
            "username" | "lastloggedinuser" | "lastuser" => {
                if val.contains('@') && email.is_none() {
                    email = Some(val.to_owned());
                }
                if username.is_none() {
                    username = Some(val.to_owned());
                }
            }
            "countrycode" | "country" => {
                if country_code.is_none() {
                    country_code = Some(val.to_owned());
                }
            }
            "region" | "selectedregion" => {
                if region.is_none() {
                    region = Some(val.to_owned());
                }
            }
            "language" | "culture" => {
                if language.is_none() {
                    language = Some(val.to_owned());
                }
            }
            _ => {}
        }
    }

    let has_saved_session = if remember_me_has_data || remember_me_enabled == Some(true) {
        Some(true)
    } else if has_remember_me_section {
        Some(false)
    } else {
        None
    };

    if has_saved_session.is_none()
        && account_id.is_none()
        && email.is_none()
        && username.is_none()
        && display_name.is_none()
        && country_code.is_none()
        && region.is_none()
        && language.is_none()
    {
        return Ok(stats);
    }

    let mut extra = Map::new();
    if let Some(ref r) = region {
        extra.insert("region".into(), json!(sanitize_text(r, 128)));
    }
    if let Some(ref lang) = language {
        extra.insert("language".into(), json!(sanitize_text(lang, 128)));
    }
    extra.insert("remember_me_data_present".into(), json!(remember_me_has_data));

    let artifact = build_account_artifact(
        AccountFields {
            platform: PLATFORM,
            account_id,
            username,
            display_name,
            email,
            auto_login: remember_me_enabled,
            has_saved_session,
            country_code: country_code.or(region),
            extra,
            ..Default::default()
        },
        build_provenance(
            source,
            input_id,
            "epic.game_user_settings",
            sha256,
            Some("GameUserSettings.ini".into()),
        ),
    );
    sink.artifact(artifact)?;
    stats.artifacts += 1;

    Ok(stats)
}

pub fn parse_launcher_log(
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
    let mut current_account_id: Option<String> = None;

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
            sink.progress(stats.artifacts, None, "parsing Epic Games Launcher log")?;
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

        let extracted_uid = extract_kv_value(rest, "UserId")
            .or_else(|| extract_kv_value(rest, "AccountId"))
            .or_else(|| extract_kv_value(rest, "EpicAccountId"));
        if let Some(ref uid) = extracted_uid {
            current_account_id = Some(uid.clone());
        }

        let activity_type = if lower.contains("launchgame")
            || lower.contains("launching")
            || lower.contains("gamelaunch")
            || lower.contains("processmonitor")
        {
            Some("game_played")
        } else if lower.contains("download")
            || lower.contains("buildpatchservices")
            || lower.contains("installapp")
            || lower.contains("starting install")
        {
            Some("installed_game")
        } else if lower.contains("login")
            || lower.contains("logged in")
            || lower.contains("logout")
            || lower.contains("logon")
            || lower.contains("fusermanager")
            || lower.contains("auth")
        {
            Some("server_connection")
        } else {
            None
        };

        let Some(activity_type) = activity_type else {
            continue;
        };
        if stats.artifacts as usize >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }

        let app_name = extract_kv_value(rest, "AppName")
            .or_else(|| extract_kv_value(rest, "ArtifactId"))
            .or_else(|| extract_kv_value(rest, "App"));
        let (server_host, server_port) = extract_first_ip_and_port(rest);

        // Sanitize & redact any Bearer/auth tokens before emitting!
        let safe_message = sanitize_text(rest, MAX_TEXT_CHARS);

        let mut extra = Map::new();
        extra.insert("line_number".into(), json!(line_number));
        extra.insert("message".into(), json!(safe_message));
        if let Some(ref ts) = parsed_ts {
            extra.insert("timestamp_assumed_utc".into(), json!(ts.assumed_utc));
        }

        let artifact = build_activity_artifact(
            ActivityFields {
                platform: PLATFORM,
                activity_type,
                account_id: extracted_uid.or_else(|| current_account_id.clone()),
                app_id: app_name.clone(),
                app_name,
                server_host,
                server_port,
                timestamp: parsed_ts.map(|t| t.rfc3339_utc),
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "epic.launcher_log",
                sha256,
                Some(format!("line:{line_number}")),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    Ok(stats)
}

fn json_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn parse_ini_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn is_secret_ini_key(key_lower: &str) -> bool {
    key_lower == "data"
        || key_lower.contains("token")
        || key_lower.contains("secret")
        || key_lower.contains("password")
        || key_lower.contains("cookie")
        || key_lower.contains("auth")
}

/// Extract a simple `Key=Value` or `Key: Value` token from a log line (case-insensitive).
fn extract_kv_value(line: &str, key: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    let needle = key.to_ascii_lowercase();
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
        while idx < bytes.len() && bytes[idx] == b' ' {
            idx += 1;
        }
        if idx >= bytes.len() || (bytes[idx] != b'=' && bytes[idx] != b':') {
            start = pos + needle.len();
            continue;
        }
        idx += 1;
        while idx < bytes.len() && bytes[idx] == b' ' {
            idx += 1;
        }
        let quote = if idx < bytes.len() && (bytes[idx] == b'"' || bytes[idx] == b'\'') {
            let q = bytes[idx];
            idx += 1;
            Some(q)
        } else {
            None
        };
        let end = if let Some(q) = quote {
            line[idx..].find(q as char).map_or(line.len(), |r| idx + r)
        } else {
            line[idx..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ',' | ';' | ')' | ']' | '}' | '"' | '\'')
                })
                .map_or(line.len(), |r| idx + r)
        };
        if end > idx {
            return Some(line[idx..end].to_owned());
        }
        start = idx;
    }
    None
}
