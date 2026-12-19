//! Minecraft forensic artifact parsers:
//! - `launcher_accounts.json` (including `accessToken`, `refreshToken`, `mojangClientToken`)
//! - `launcher_profiles.json`
//! - `logs/latest.log`

use crate::{
    AccountFields, ActivityFields, ArtifactSink, MAX_TEXT_CHARS, MAX_TOKEN_CHARS,
    PROGRESS_INTERVAL, ParseStats, ParserConfig, PluginError, build_account_artifact,
    build_activity_artifact, build_provenance, check_cancelled, open_regular_file,
    read_bounded_line, sanitize_text, time,
};
use serde_json::{Map, Value, json};
use std::{io::BufReader, path::Path, sync::atomic::AtomicBool};

const PLATFORM: &str = "Minecraft";

pub fn parse_launcher_accounts(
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
    let accounts = root
        .get("accounts")
        .and_then(Value::as_object)
        .ok_or(PluginError::Malformed)?;
    let active_id = root.get("activeAccountLocalId").and_then(Value::as_str);
    let mojang_client_token = root
        .get("mojangClientToken")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .map(|s| sanitize_text(s, MAX_TOKEN_CHARS));

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    for (key, val) in accounts {
        check_cancelled(cancelled)?;
        let Some(obj) = val.as_object() else {
            stats.warnings += 1;
            continue;
        };
        if stats.artifacts as usize >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }

        let profile = obj.get("minecraftProfile").and_then(Value::as_object);
        let profile_id = profile.and_then(|p| json_str(p, "id"));
        let profile_name = profile.and_then(|p| json_str(p, "name"));
        let local_id = json_str(obj, "localId").unwrap_or_else(|| key.clone());
        let remote_id = json_str(obj, "remoteId");
        let username = json_str(obj, "username");
        let email = username.as_ref().filter(|u| u.contains('@')).cloned();

        let account_id = profile_id
            .clone()
            .or_else(|| remote_id.clone())
            .or_else(|| Some(local_id.clone()));

        let profile_type = json_str(obj, "type").map(|t| normalize_account_type(&t));
        let last_used = json_str(obj, "lastUsed")
            .and_then(|s| time::parse_iso_timestamp(&s).map(|(ts, _)| ts));
        let persistent = obj.get("persistent").and_then(Value::as_bool);
        let is_active = active_id.map(|a| a == key || a == local_id);

        let access_token = obj
            .get("accessToken")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| sanitize_text(s, MAX_TOKEN_CHARS));
        let refresh_token = obj
            .get("refreshToken")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .map(|s| sanitize_text(s, MAX_TOKEN_CHARS));
        let has_saved_session = Some(access_token.is_some() || refresh_token.is_some());

        let mut extra = Map::new();
        extra.insert("local_id".into(), json!(sanitize_text(&local_id, 128)));
        if let Some(ref rid) = remote_id {
            extra.insert("remote_id".into(), json!(sanitize_text(rid, 128)));
        }
        if let Some(ref tok) = access_token {
            extra.insert("access_token".into(), json!(tok));
        }
        if let Some(ref tok) = refresh_token {
            extra.insert("refresh_token".into(), json!(tok));
        }
        if let Some(ref tok) = mojang_client_token {
            extra.insert("mojang_client_token".into(), json!(tok));
        }
        if let Some(legacy) = obj.get("legacy").and_then(Value::as_bool) {
            extra.insert("legacy".into(), json!(legacy));
        }
        if let Some(exp) = json_str(obj, "accessTokenExpiresAt")
            .and_then(|s| time::parse_iso_timestamp(&s).map(|(ts, _)| ts))
        {
            extra.insert("session_expires_at".into(), json!(exp));
        }

        let artifact = build_account_artifact(
            AccountFields {
                platform: PLATFORM,
                account_id,
                username,
                display_name: profile_name,
                email,
                last_login_at: last_used.clone(),
                timestamp: last_used,
                auto_login: persistent,
                most_recent: is_active,
                has_saved_session,
                profile_type,
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "minecraft.launcher_accounts",
                sha256,
                Some(format!("accounts/{key}")),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    Ok(stats)
}

pub fn parse_launcher_profiles(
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
    let profiles = root
        .get("profiles")
        .and_then(Value::as_object)
        .ok_or(PluginError::Malformed)?;

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    for (profile_id, val) in profiles {
        check_cancelled(cancelled)?;
        let Some(obj) = val.as_object() else {
            stats.warnings += 1;
            continue;
        };
        if stats.artifacts as usize >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }

        let name = json_str(obj, "name");
        let last_version_id = json_str(obj, "lastVersionId");
        let game_dir = json_str(obj, "gameDir");
        let profile_type = json_str(obj, "type");
        let last_used = json_str(obj, "lastUsed")
            .and_then(|s| time::parse_iso_timestamp(&s).map(|(ts, _)| ts));
        let created = json_str(obj, "created")
            .and_then(|s| time::parse_iso_timestamp(&s).map(|(ts, _)| ts));

        let mut extra = Map::new();
        extra.insert("profile_id".into(), json!(sanitize_text(profile_id, 128)));
        if let Some(ref pt) = profile_type {
            extra.insert("profile_type".into(), json!(sanitize_text(pt, 64)));
        }
        if let Some(ref ver) = last_version_id {
            extra.insert("last_version_id".into(), json!(sanitize_text(ver, 128)));
        }
        if let Some(ref c) = created {
            extra.insert("created_at".into(), json!(c));
        }

        let artifact = build_activity_artifact(
            ActivityFields {
                platform: PLATFORM,
                activity_type: "profile",
                app_id: last_version_id.clone().or_else(|| Some(profile_id.clone())),
                app_name: name.or(last_version_id).or_else(|| Some(profile_id.clone())),
                install_path: game_dir,
                timestamp: last_used.or(created),
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "minecraft.launcher_profiles",
                sha256,
                Some(format!("profiles/{profile_id}")),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    // Also support legacy `authenticationDatabase` if present.
    if let Some(auth_db) = root.get("authenticationDatabase").and_then(Value::as_object) {
        for (acc_key, val) in auth_db {
            check_cancelled(cancelled)?;
            let Some(obj) = val.as_object() else {
                continue;
            };
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            let username = json_str(obj, "username");
            let email = username.as_ref().filter(|u| u.contains('@')).cloned();
            let access_token = obj
                .get("accessToken")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .map(|s| sanitize_text(s, MAX_TOKEN_CHARS));
            let has_token = access_token.is_some();

            let (profile_id, display_name) = obj
                .get("profiles")
                .and_then(Value::as_object)
                .and_then(|p| p.iter().next())
                .map(|(pid, pv)| {
                    (
                        Some(pid.clone()),
                        pv.as_object().and_then(|o| json_str(o, "displayName")),
                    )
                })
                .unwrap_or((None, json_str(obj, "displayName")));

            let mut extra = Map::new();
            if let Some(ref tok) = access_token {
                extra.insert("access_token".into(), json!(tok));
            }

            let artifact = build_account_artifact(
                AccountFields {
                    platform: PLATFORM,
                    account_id: profile_id.or_else(|| Some(acc_key.clone())),
                    username,
                    display_name,
                    email,
                    has_saved_session: Some(has_token),
                    profile_type: Some("Mojang".into()),
                    extra,
                    ..Default::default()
                },
                build_provenance(
                    source,
                    input_id,
                    "minecraft.launcher_profiles.auth",
                    sha256,
                    Some(format!("authenticationDatabase/{acc_key}")),
                ),
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
    }

    Ok(stats)
}

pub fn parse_latest_log(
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
    let mut current_user: Option<String> = None;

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
            sink.progress(stats.artifacts, None, "parsing Minecraft latest.log")?;
        }

        let line = String::from_utf8_lossy(&line_buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed_ts = time::parse_leading_timestamp(trimmed);
        let (timestamp, log_time, rest) = if let Some(ref ts) = parsed_ts {
            (
                Some(ts.rfc3339_utc.clone()),
                None,
                trimmed[ts.rest_offset..].trim(),
            )
        } else if let Some((t_only, offset)) = time::parse_leading_time_only(trimmed) {
            (None, Some(t_only), trimmed[offset..].trim())
        } else {
            (None, None, trimmed)
        };

        // Strip `[Thread/LEVEL]: ` prefix if present to inspect message payload.
        let payload = strip_mc_log_prefix(rest);

        // 1. Player login name: `Setting user: <username>`
        if let Some(user) = payload.strip_prefix("Setting user:") {
            let user_clean = user.trim();
            if !user_clean.is_empty() {
                current_user = Some(user_clean.to_owned());
                if stats.artifacts as usize >= config.max_records {
                    return Err(PluginError::RecordLimit(config.max_records));
                }
                let mut extra = Map::new();
                extra.insert("line_number".into(), json!(line_number));
                if let Some(ref lt) = log_time {
                    extra.insert("log_time".into(), json!(lt));
                }
                let artifact = build_account_artifact(
                    AccountFields {
                        platform: PLATFORM,
                        username: Some(user_clean.to_owned()),
                        display_name: Some(user_clean.to_owned()),
                        last_login_at: timestamp.clone(),
                        timestamp,
                        extra,
                        ..Default::default()
                    },
                    build_provenance(
                        source,
                        input_id,
                        "minecraft.latest_log.user",
                        sha256,
                        Some(format!("line:{line_number}")),
                    ),
                );
                sink.artifact(artifact)?;
                stats.artifacts += 1;
            }
            continue;
        }

        // 2. Server connection: `Connecting to <host>, <port>` or `Connecting to <host>:<port>`
        if let Some(conn_rest) = payload
            .strip_prefix("Connecting to ")
            .or_else(|| find_after_substring(payload, "Connecting to "))
        {
            if let Some((host, port)) = parse_mc_connecting_target(conn_rest) {
                if stats.artifacts as usize >= config.max_records {
                    return Err(PluginError::RecordLimit(config.max_records));
                }
                let mut extra = Map::new();
                extra.insert("line_number".into(), json!(line_number));
                extra.insert(
                    "message".into(),
                    json!(sanitize_text(payload, MAX_TEXT_CHARS)),
                );
                if let Some(ref lt) = log_time {
                    extra.insert("log_time".into(), json!(lt));
                }
                let artifact = build_activity_artifact(
                    ActivityFields {
                        platform: PLATFORM,
                        activity_type: "server_connection",
                        username: current_user.clone(),
                        server_host: Some(host),
                        server_port: port,
                        timestamp,
                        extra,
                        ..Default::default()
                    },
                    build_provenance(
                        source,
                        input_id,
                        "minecraft.latest_log.connect",
                        sha256,
                        Some(format!("line:{line_number}")),
                    ),
                );
                sink.artifact(artifact)?;
                stats.artifacts += 1;
                continue;
            }
        }

        // 3. Chat / join events: `[CHAT] ...`, `joined the game`, `left the game`, `Logged in`
        let lower = payload.to_ascii_lowercase();
        if payload.contains("[CHAT]")
            || lower.contains("joined the game")
            || lower.contains("left the game")
            || lower.contains("logged in with entity id")
        {
            if stats.artifacts as usize >= config.max_records {
                return Err(PluginError::RecordLimit(config.max_records));
            }
            let chat_text = payload
                .split_once("[CHAT]")
                .map(|(_, after)| after.trim())
                .unwrap_or(payload);
            let mut extra = Map::new();
            extra.insert("line_number".into(), json!(line_number));
            extra.insert(
                "message".into(),
                json!(sanitize_text(payload, MAX_TEXT_CHARS)),
            );
            if let Some(ref lt) = log_time {
                extra.insert("log_time".into(), json!(lt));
            }
            let artifact = build_activity_artifact(
                ActivityFields {
                    platform: PLATFORM,
                    activity_type: "game_join",
                    username: current_user.clone(),
                    caption: Some(chat_text.to_owned()),
                    timestamp,
                    extra,
                    ..Default::default()
                },
                build_provenance(
                    source,
                    input_id,
                    "minecraft.latest_log.chat_join",
                    sha256,
                    Some(format!("line:{line_number}")),
                ),
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
    }

    Ok(stats)
}

fn json_str(obj: &Map<String, Value>, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn normalize_account_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "xbox" | "msa" | "microsoft" => "Microsoft".into(),
        "mojang" => "Mojang".into(),
        _ => raw.trim().to_owned(),
    }
}

fn strip_mc_log_prefix(rest: &str) -> &str {
    // Typical Minecraft prefix: `[Render thread/INFO]: ...` or `[main/INFO] [class]: ...`
    if let Some(idx) = rest.find("]: ") {
        rest[idx + 3..].trim()
    } else if let Some(idx) = rest.find("]:") {
        rest[idx + 2..].trim()
    } else {
        rest.trim()
    }
}

fn find_after_substring<'a>(haystack: &'a str, needle: &str) -> Option<&'a str> {
    haystack.find(needle).map(|i| &haystack[i + needle.len()..])
}

/// Parse `<host>, <port>` or `<host>:<port>` from Minecraft `Connecting to ...`.
fn parse_mc_connecting_target(target: &str) -> Option<(String, Option<u16>)> {
    let trimmed = target.trim().trim_end_matches('.');
    if trimmed.is_empty() {
        return None;
    }
    if let Some((host_part, port_part)) = trimmed.split_once(',') {
        let host = host_part.trim().trim_end_matches('.');
        let port = port_part
            .split_whitespace()
            .next()
            .and_then(|p| p.trim_end_matches(['.', ',', ')']).parse::<u16>().ok());
        if !host.is_empty() {
            return Some((host.to_owned(), port));
        }
    }
    let first = trimmed.split_whitespace().next()?;
    if let Some((host, port_str)) = first.rsplit_once(':')
        && let Ok(port) = port_str.parse::<u16>()
        && !host.is_empty()
    {
        return Some((host.trim_matches(['[', ']']).to_owned(), Some(port)));
    }
    Some((first.to_owned(), None))
}
