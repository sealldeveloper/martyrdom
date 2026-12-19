//! Steam forensic artifact parsers:
//! - `loginusers.vdf`
//! - `config.vdf` (including `ConnectCache` entries)
//! - `localconfig.vdf`
//! - `screenshots.vdf`
//! - `connection_log*.txt`

use crate::{
    AccountFields, ActivityFields, ArtifactSink, MAX_TEXT_CHARS, MAX_TOKEN_CHARS,
    PROGRESS_INTERVAL, ParseStats, ParserConfig, PluginError, build_account_artifact,
    build_activity_artifact, build_provenance, check_cancelled, extract_first_ip_and_port,
    open_regular_file, read_bounded_line, sanitize_text, time,
    vdf::{VdfObject, parse_vdf},
};
use serde_json::{Map, json};
use std::{
    collections::HashMap,
    io::BufReader,
    path::Path,
    sync::atomic::AtomicBool,
};

const PLATFORM: &str = "Steam";
const STEAM_ID64_BASE: u64 = 76_561_197_960_265_728;

pub fn parse_loginusers_vdf(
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
    let root = parse_vdf(&text).map_err(|_| PluginError::Malformed)?;
    let users = root.get_obj("users").ok_or(PluginError::Malformed)?;

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    for (steam_id64, val) in &users.entries {
        check_cancelled(cancelled)?;
        let Some(obj) = val.as_object() else {
            stats.warnings += 1;
            continue;
        };
        if stats.artifacts as usize >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }

        let account_name = obj.get_str("AccountName").map(str::to_owned);
        let persona_name = obj.get_str("PersonaName").map(str::to_owned);
        let remember_password = obj.get_str("RememberPassword").and_then(parse_vdf_bool);
        let most_recent = obj.get_str("MostRecent").and_then(parse_vdf_bool);
        let allow_auto_login = obj.get_str("AllowAutoLogin").and_then(parse_vdf_bool);
        let wants_offline = obj.get_str("WantsOfflineMode").and_then(parse_vdf_bool);
        let timestamp = obj
            .get_str("Timestamp")
            .and_then(time::parse_unix_epoch_str);

        let mut extra = Map::new();
        if let Some(rp) = remember_password {
            extra.insert("remember_password".into(), json!(rp));
        }
        if let Some(offline) = wants_offline {
            extra.insert("wants_offline_mode".into(), json!(offline));
        }
        if let Some(id3) = steam_id64_to_id3(steam_id64) {
            extra.insert("steam_id3".into(), json!(id3));
        }

        let artifact = build_account_artifact(
            AccountFields {
                platform: PLATFORM,
                account_id: Some(steam_id64.clone()),
                username: account_name,
                display_name: persona_name,
                last_login_at: timestamp.clone(),
                timestamp,
                auto_login: allow_auto_login,
                most_recent,
                has_saved_session: remember_password,
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "steam.loginusers",
                sha256,
                Some(format!("users/{steam_id64}")),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    Ok(stats)
}

pub fn parse_config_vdf(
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
    let root = parse_vdf(&text).map_err(|_| PluginError::Malformed)?;

    let steam = root
        .get_path(&["InstallConfigStore", "Software", "Valve", "Steam"])
        .or_else(|| root.get_path(&["Software", "Valve", "Steam"]))
        .ok_or(PluginError::Malformed)?;

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let connect_cache_obj = steam.get_obj("ConnectCache");
    let connect_cache_count = connect_cache_obj.map_or(0, VdfObject::len);
    let has_connect_cache = connect_cache_count > 0;
    let mut connect_cache_map = Map::new();
    if let Some(cc) = connect_cache_obj {
        for (k, v) in cc.entries.iter().take(64) {
            if let Some(val_str) = v.as_str() {
                let clean_k = sanitize_text(k, 256);
                let clean_v = sanitize_text(val_str, MAX_TOKEN_CHARS);
                if !clean_k.is_empty() && !clean_v.is_empty() {
                    connect_cache_map.insert(clean_k, json!(clean_v));
                }
            }
        }
    }
    let auto_login_user = steam
        .get_str("AutoLoginUser")
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let mut emitted_accounts = 0u64;
    if let Some(accounts) = steam.get_obj("Accounts") {
        for (username, val) in &accounts.entries {
            check_cancelled(cancelled)?;
            let Some(acc_obj) = val.as_object() else {
                stats.warnings += 1;
                continue;
            };
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            let steam_id = acc_obj.get_str("SteamID").map(str::to_owned);
            let is_auto = auto_login_user
                .as_deref()
                .map(|u| u.eq_ignore_ascii_case(username));
            let mut extra = Map::new();
            extra.insert("connect_cache_present".into(), json!(has_connect_cache));
            if has_connect_cache {
                extra.insert("connect_cache_entries".into(), json!(connect_cache_count));
            }
            if !connect_cache_map.is_empty() {
                extra.insert(
                    "connect_cache".into(),
                    serde_json::Value::Object(connect_cache_map.clone()),
                );
            }
            if let Some(id3) = steam_id.as_deref().and_then(steam_id64_to_id3) {
                extra.insert("steam_id3".into(), json!(id3));
            }

            let artifact = build_account_artifact(
                AccountFields {
                    platform: PLATFORM,
                    account_id: steam_id,
                    username: Some(username.clone()),
                    auto_login: is_auto,
                    has_saved_session: Some(has_connect_cache),
                    extra,
                    ..Default::default()
                },
                build_provenance(
                    source,
                    input_id,
                    "steam.config",
                    sha256,
                    Some(format!("Accounts/{username}")),
                ),
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
            emitted_accounts += 1;
        }
    }

    if emitted_accounts == 0 && (has_connect_cache || auto_login_user.is_some()) {
        if stats.artifacts as usize >= max_records {
            return Err(PluginError::RecordLimit(max_records));
        }
        let mut extra = Map::new();
        extra.insert("connect_cache_present".into(), json!(has_connect_cache));
        if has_connect_cache {
            extra.insert("connect_cache_entries".into(), json!(connect_cache_count));
        }
        if !connect_cache_map.is_empty() {
            extra.insert(
                "connect_cache".into(),
                serde_json::Value::Object(connect_cache_map),
            );
        }
        let artifact = build_account_artifact(
            AccountFields {
                platform: PLATFORM,
                username: auto_login_user.clone(),
                auto_login: auto_login_user.as_ref().map(|_| true),
                has_saved_session: Some(has_connect_cache),
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "steam.config",
                sha256,
                Some("InstallConfigStore/Software/Valve/Steam".into()),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    // Collect BaseInstallFolder_* library paths from Steam section.
    for (key, val) in &steam.entries {
        check_cancelled(cancelled)?;
        if key.to_ascii_lowercase().starts_with("baseinstallfolder_")
            && let Some(path_str) = val.as_str()
            && !path_str.is_empty()
        {
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            let mut extra = Map::new();
            extra.insert("library_key".into(), json!(key));
            let artifact = build_activity_artifact(
                ActivityFields {
                    platform: PLATFORM,
                    activity_type: "installed_game",
                    app_name: Some("Steam Library Folder".into()),
                    install_path: Some(path_str.to_owned()),
                    extra,
                    ..Default::default()
                },
                build_provenance(
                    source,
                    input_id,
                    "steam.config.library",
                    sha256,
                    Some(format!("Steam/{key}")),
                ),
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
    }

    Ok(stats)
}

pub fn parse_localconfig_vdf(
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
    let root = parse_vdf(&text).map_err(|_| PluginError::Malformed)?;
    let store = root
        .get_obj("UserLocalConfigStore")
        .unwrap_or(&root);

    let steam_id3 = extract_steam_id3_from_path(source);
    let owner_id = steam_id3
        .as_deref()
        .and_then(steam_id3_to_id64)
        .or_else(|| steam_id3.clone());

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    // Parse friends section (local PersonaName + friend aliases/nicknames).
    if let Some(friends) = store.get_obj("friends") {
        let local_persona = friends
            .get_str("PersonaName")
            .filter(|s| !s.is_empty())
            .map(str::to_owned);

        let mut friend_entries: Vec<(&str, &VdfObject)> = Vec::new();
        for (k, v) in &friends.entries {
            if let Some(fobj) = v.as_object()
                && k.bytes().all(|b| b.is_ascii_digit())
            {
                friend_entries.push((k.as_str(), fobj));
            }
        }

        if local_persona.is_some() || owner_id.is_some() {
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            let mut extra = Map::new();
            if let Some(ref id3) = steam_id3 {
                extra.insert("steam_id3".into(), json!(id3));
            }
            extra.insert("friend_count".into(), json!(friend_entries.len()));

            let artifact = build_account_artifact(
                AccountFields {
                    platform: PLATFORM,
                    account_id: owner_id.clone(),
                    display_name: local_persona,
                    extra,
                    ..Default::default()
                },
                build_provenance(
                    source,
                    input_id,
                    "steam.localconfig.account",
                    sha256,
                    Some("UserLocalConfigStore/friends".into()),
                ),
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }

        for (friend_id3, fobj) in friend_entries {
            check_cancelled(cancelled)?;
            let name = fobj.get_str("name").filter(|s| !s.is_empty());
            let nickname = fobj.get_str("nickname").filter(|s| !s.is_empty());
            let mut name_history = Vec::new();
            if let Some(hist) = fobj.get_obj("NameHistory") {
                for (_, hv) in &hist.entries {
                    if let Some(hs) = hv.as_str()
                        && !hs.is_empty()
                    {
                        let cleaned = sanitize_text(hs, 256);
                        if !cleaned.is_empty() && !name_history.contains(&cleaned) {
                            name_history.push(cleaned);
                        }
                    }
                }
            }
            if name.is_none() && nickname.is_none() && name_history.is_empty() {
                continue;
            }
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }
            let mut extra = Map::new();
            extra.insert("friend_steam_id3".into(), json!(friend_id3));
            if let Some(fid64) = steam_id3_to_id64(friend_id3) {
                extra.insert("friend_steam_id64".into(), json!(fid64));
            }
            if let Some(n) = name {
                extra.insert("friend_name".into(), json!(sanitize_text(n, 256)));
            }
            if let Some(nn) = nickname {
                extra.insert("friend_nickname".into(), json!(sanitize_text(nn, 256)));
            }
            if !name_history.is_empty() {
                extra.insert("name_history".into(), json!(name_history));
            }

            let artifact = build_activity_artifact(
                ActivityFields {
                    platform: PLATFORM,
                    activity_type: "profile",
                    account_id: owner_id.clone(),
                    username: name.map(str::to_owned),
                    caption: nickname.map(str::to_owned),
                    extra,
                    ..Default::default()
                },
                build_provenance(
                    source,
                    input_id,
                    "steam.localconfig.friend",
                    sha256,
                    Some(format!("UserLocalConfigStore/friends/{friend_id3}")),
                ),
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
    }

    // Parse Software/Valve/Steam/apps/<appid>
    if let Some(apps) = store.get_path(&["Software", "Valve", "Steam", "apps"]) {
        for (appid, val) in &apps.entries {
            check_cancelled(cancelled)?;
            let Some(app_obj) = val.as_object() else {
                continue;
            };
            let last_played = app_obj
                .get_str("LastPlayed")
                .and_then(time::parse_unix_epoch_str);
            let playtime = app_obj
                .get_str("Playtime")
                .or_else(|| app_obj.get_str("PlaytimeForever"))
                .and_then(|s| s.trim().parse::<u64>().ok());
            let launch_options = app_obj
                .get_str("LaunchOptions")
                .map(|s| sanitize_text(s, MAX_TEXT_CHARS))
                .filter(|s| !s.is_empty());

            if last_played.is_none() && playtime.is_none() && launch_options.is_none() {
                continue;
            }
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }

            let mut extra = Map::new();
            if let Some(ref id3) = steam_id3 {
                extra.insert("steam_id3".into(), json!(id3));
            }
            if let Some(ref opts) = launch_options {
                extra.insert("launch_options".into(), json!(opts));
            }

            let artifact = build_activity_artifact(
                ActivityFields {
                    platform: PLATFORM,
                    activity_type: "game_played",
                    account_id: owner_id.clone(),
                    app_id: Some(appid.clone()),
                    playtime_minutes: playtime,
                    timestamp: last_played,
                    extra,
                    ..Default::default()
                },
                build_provenance(
                    source,
                    input_id,
                    "steam.localconfig.app",
                    sha256,
                    Some(format!("Software/Valve/Steam/apps/{appid}")),
                ),
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
    }

    Ok(stats)
}

pub fn parse_screenshots_vdf(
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
    let root = parse_vdf(&text).map_err(|_| PluginError::Malformed)?;
    let screenshots = root.get_obj("screenshots").ok_or(PluginError::Malformed)?;

    let steam_id3 = extract_steam_id3_from_path(source);
    let owner_id = steam_id3
        .as_deref()
        .and_then(steam_id3_to_id64)
        .or_else(|| steam_id3.clone());

    let mut shortcut_names: HashMap<String, String> = HashMap::new();
    if let Some(shortcuts) = screenshots.get_obj("shortcutnames") {
        for (k, v) in &shortcuts.entries {
            if let Some(name) = v.as_str()
                && !name.is_empty()
            {
                shortcut_names.insert(k.clone(), name.to_owned());
            }
        }
    }

    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    for (appid, val) in &screenshots.entries {
        check_cancelled(cancelled)?;
        if appid.eq_ignore_ascii_case("shortcutnames") {
            continue;
        }
        let Some(app_entries) = val.as_object() else {
            continue;
        };
        let app_name = shortcut_names.get(appid).cloned();

        for (idx_key, entry_val) in &app_entries.entries {
            check_cancelled(cancelled)?;
            let Some(entry) = entry_val.as_object() else {
                continue;
            };
            if stats.artifacts as usize >= max_records {
                return Err(PluginError::RecordLimit(max_records));
            }

            let filename = entry.get_str("filename").map(str::to_owned);
            let creation = entry
                .get_str("creation")
                .and_then(time::parse_unix_epoch_str);
            let caption = entry
                .get_str("caption")
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let permissions_raw = entry.get_str("Permissions");
            let privacy = permissions_raw.map(decode_steam_screenshot_privacy);

            let mut tagged_steam_ids = Vec::new();
            if let Some(tagged) = entry.get_obj("taggedusers") {
                for (_, tv) in &tagged.entries {
                    if let Some(ts) = tv.as_str()
                        && !ts.is_empty()
                    {
                        tagged_steam_ids.push(sanitize_text(ts, 64));
                    }
                }
            }

            let mut extra = Map::new();
            if let Some(ref f) = filename {
                extra.insert("filename".into(), json!(sanitize_text(f, MAX_TEXT_CHARS)));
            }
            if let Some(thumb) = entry.get_str("thumbnail")
                && !thumb.is_empty()
            {
                extra.insert(
                    "thumbnail".into(),
                    json!(sanitize_text(thumb, MAX_TEXT_CHARS)),
                );
            }
            if let Some(p) = privacy {
                extra.insert("privacy".into(), json!(p));
            }
            if let Some(pr) = permissions_raw {
                extra.insert("permissions".into(), json!(pr));
            }
            if !tagged_steam_ids.is_empty() {
                extra.insert("tagged_steam_ids".into(), json!(tagged_steam_ids));
            }
            if let Some(ref id3) = steam_id3 {
                extra.insert("steam_id3".into(), json!(id3));
            }

            let artifact = build_activity_artifact(
                ActivityFields {
                    platform: PLATFORM,
                    activity_type: "screenshot",
                    account_id: owner_id.clone(),
                    app_id: Some(appid.clone()),
                    app_name: app_name.clone(),
                    install_path: filename,
                    caption,
                    timestamp: creation,
                    extra,
                    ..Default::default()
                },
                build_provenance(
                    source,
                    input_id,
                    "steam.screenshots",
                    sha256,
                    Some(format!("screenshots/{appid}/{idx_key}")),
                ),
            );
            sink.artifact(artifact)?;
            stats.artifacts += 1;
        }
    }

    Ok(stats)
}

pub fn parse_connection_log(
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
    let mut current_steam_id: Option<String> = None;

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
            sink.progress(stats.artifacts, None, "parsing Steam connection log")?;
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

        if let Some(id64) = extract_steam_u_bracket_id(rest) {
            current_steam_id = Some(id64);
        }

        let is_relevant = lower.contains("setsteamid")
            || lower.contains("connect()")
            || lower.contains("connectioncompleted")
            || lower.contains("logon")
            || lower.contains("logoff")
            || lower.contains("disconnected")
            || lower.contains("cmlist")
            || lower.contains("websocket");

        if !is_relevant {
            continue;
        }
        if stats.artifacts as usize >= config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }

        let (mut host, mut port) = extract_first_ip_and_port(rest);
        if host.is_none() {
            let (h, p) = extract_hostname_port(rest);
            host = h;
            port = p;
        }

        let protocol = if lower.contains("udp") {
            Some("UDP")
        } else if lower.contains("websocket") || lower.contains("wss://") {
            Some("WebSocket")
        } else if lower.contains("tcp") {
            Some("TCP")
        } else {
            None
        };

        let mut extra = Map::new();
        extra.insert("line_number".into(), json!(line_number));
        extra.insert("message".into(), json!(sanitize_text(rest, MAX_TEXT_CHARS)));
        if let Some(proto) = protocol {
            extra.insert("protocol".into(), json!(proto));
        }
        if let Some(ref ts) = parsed_ts {
            extra.insert("timestamp_assumed_utc".into(), json!(ts.assumed_utc));
        }

        let artifact = build_activity_artifact(
            ActivityFields {
                platform: PLATFORM,
                activity_type: "server_connection",
                account_id: current_steam_id.clone(),
                server_host: host,
                server_port: port,
                timestamp: parsed_ts.map(|t| t.rfc3339_utc),
                extra,
                ..Default::default()
            },
            build_provenance(
                source,
                input_id,
                "steam.connection_log",
                sha256,
                Some(format!("line:{line_number}")),
            ),
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    Ok(stats)
}

fn parse_vdf_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

fn decode_steam_screenshot_privacy(raw: &str) -> &'static str {
    match raw.trim() {
        "2" => "private",
        "4" => "friends_only",
        "8" => "public",
        "16" => "unlisted",
        _ => "unknown",
    }
}

fn extract_steam_id3_from_path(source: &str) -> Option<String> {
    let parts: Vec<&str> = source.split(['/', '\\']).collect();
    for pair in parts.windows(2) {
        if pair[0].eq_ignore_ascii_case("userdata")
            && !pair[1].is_empty()
            && pair[1].bytes().all(|b| b.is_ascii_digit())
        {
            return Some(pair[1].to_owned());
        }
    }
    None
}

fn steam_id3_to_id64(id3: &str) -> Option<String> {
    let val = id3.trim().parse::<u64>().ok()?;
    if val == 0 {
        return None;
    }
    STEAM_ID64_BASE.checked_add(val).map(|n| n.to_string())
}

fn steam_id64_to_id3(id64: &str) -> Option<String> {
    let val = id64.trim().parse::<u64>().ok()?;
    val.checked_sub(STEAM_ID64_BASE)
        .filter(|n| *n > 0)
        .map(|n| n.to_string())
}

/// Extract `[U:1:<id3>]` from a Steam log line and convert to SteamID64.
fn extract_steam_u_bracket_id(text: &str) -> Option<String> {
    let start = text.find("[U:1:")?;
    let after = &text[start + 5..];
    let end = after.find(']')?;
    let id3 = after[..end].trim();
    if id3.is_empty() || !id3.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    steam_id3_to_id64(id3)
}

fn extract_hostname_port(text: &str) -> (Option<String>, Option<u16>) {
    for tok in text.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | '\'' | '"'))
    {
        let stripped = tok
            .strip_prefix("wss://")
            .or_else(|| tok.strip_prefix("https://"))
            .or_else(|| tok.strip_prefix("http://"))
            .unwrap_or(tok);
        let stripped = stripped.split('/').next().unwrap_or(stripped);
        if let Some((host, port_str)) = stripped.rsplit_once(':')
            && host.contains('.')
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
            && let Ok(port) = port_str.parse::<u16>()
        {
            return (Some(host.to_owned()), Some(port));
        }
    }
    (None, None)
}
