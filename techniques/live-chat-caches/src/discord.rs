//! Discord Desktop offline cache parser:
//! - `discord/sentry/scope_v3.json` (user ID, username, email, OS/build metadata)
//! - `discord/settings.json` (desktop client profile metadata)
//! - `discord/Local Storage/leveldb/CURRENT` (`SelectedChannelStore`, `UserStore`, `GuildStore`,
//!   `DraftStore`, `MultiAccountStore`, `RecentMentions`, `user_id_cache`, `email_cache`,
//!   and auth token extraction)
//! - Discord API JSON payloads from Chromium HTTP cache (`/api/v9/channels/.../messages`,
//!   `/api/v9/users/@me`, channels, guilds) with Discord Snowflake UTC timestamp derivation.

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::AtomicBool,
};

use serde_json::{Map, Value};

use crate::{
    ChatApp, ExtractedAccount, ExtractedChannel, ExtractedMessage, ParseConfig, ParsedOutput,
    PluginError, check,
    leveldb::{LevelDbEntry, decode_chromium_string, decode_entry_json_values, decode_local_storage_key},
    redact::is_sensitive_token_key,
    time::{discord_snowflake_to_utc, normalize_timestamp_value},
};

const MAX_RECURSION_DEPTH: usize = 32;

/// Parse Discord Desktop `sentry/scope_v3.json`.
pub fn parse_sentry_scope_json(
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;
    let scope = obj.get("scope").and_then(Value::as_object).unwrap_or(obj);

    let user = scope
        .get("user")
        .and_then(Value::as_object)
        .or_else(|| obj.get("user").and_then(Value::as_object));

    let account_id = user.and_then(|u| first_str(u, &["id", "user_id"]));
    let username = user.and_then(|u| first_str(u, &["username", "name"]));
    let display_name = user.and_then(|u| first_str(u, &["global_name", "display_name"]));
    let email = user.and_then(|u| first_str(u, &["email"]));

    let contexts = scope.get("contexts").and_then(Value::as_object);
    let tags = scope.get("tags").and_then(Value::as_object);

    let os_metadata = contexts.and_then(|c| c.get("os")).cloned().or_else(|| {
        tags.and_then(|t| {
            let mut m = Map::new();
            for k in ["os", "os.name", "distro", "platform"] {
                if let Some(v) = t.get(k) {
                    m.insert(k.into(), v.clone());
                }
            }
            if m.is_empty() { None } else { Some(Value::Object(m)) }
        })
    });

    let mut build_map = Map::new();
    if let Some(app_ctx) = contexts.and_then(|c| c.get("app")).and_then(Value::as_object) {
        for (k, v) in app_ctx {
            build_map.insert(k.clone(), v.clone());
        }
    }
    if let Some(t) = tags {
        for k in [
            "release_channel",
            "build_number",
            "app_version",
            "electron_version",
            "nativeBuildNumber",
            "distro",
        ] {
            if let Some(v) = t.get(k) {
                build_map.insert(k.into(), v.clone());
            }
        }
    }
    let build_metadata = if build_map.is_empty() {
        None
    } else {
        Some(Value::Object(build_map))
    };

    let release_channel = tags
        .and_then(|t| first_str(t, &["release_channel", "channel"]))
        .or_else(|| first_str(scope, &["release", "environment"]));
    let device_id = contexts
        .and_then(|c| c.get("device"))
        .and_then(Value::as_object)
        .and_then(|d| first_str(d, &["name", "model", "arch"]))
        .or_else(|| {
            contexts
                .and_then(|c| c.get("os"))
                .and_then(Value::as_object)
                .and_then(|o| first_str(o, &["name"]))
        });

    // Timestamp: explicit scope/breadcrumb timestamp, or Discord Snowflake of account_id.
    let breadcrumb_ts = scope
        .get("breadcrumbs")
        .and_then(Value::as_array)
        .and_then(|arr| arr.last())
        .and_then(Value::as_object)
        .and_then(|b| b.get("timestamp"))
        .and_then(normalize_timestamp_value);
    let timestamp = breadcrumb_ts
        .or_else(|| first_timestamp(scope, &["timestamp", "date"]))
        .or_else(|| account_id.as_deref().and_then(discord_snowflake_to_utc));

    let auth_token = extract_token_recursive(obj, 0);
    let has_auth_token = auth_token.is_some();

    let mut out = ParsedOutput::default();
    if account_id.is_some()
        || username.is_some()
        || email.is_some()
        || os_metadata.is_some()
        || build_metadata.is_some()
    {
        out.push_account(
            ExtractedAccount {
                app: ChatApp::Discord,
                account_id,
                username,
                display_name,
                email,
                workspace_or_homeserver: release_channel,
                device_id,
                has_auth_token,
                auth_token,
                refresh_token: None,
                auth_cookie: None,
                crypto_pickle_key: None,
                additional_auth_tokens: Vec::new(),
                timestamp,
                os_metadata,
                build_metadata,
                storage_format: "discord_sentry_scope_v3",
                member: None,
                cache_url: None,
            },
            config.max_records,
        )?;
    }

    Ok(out)
}

/// Parse Discord Desktop `settings.json`.
pub fn parse_settings_json(
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    let account_id = first_str(obj, &["USER_ID", "user_id", "userId"]);
    let username = first_str(obj, &["USERNAME", "username"]);
    let email = first_str(obj, &["EMAIL", "email"]);
    let release_channel = first_str(obj, &["RELEASE_CHANNEL", "releaseChannel", "UPDATE_ENDPOINT"])
        .or_else(|| Some("discord-desktop".to_owned()));

    let mut build_map = Map::new();
    for k in [
        "RELEASE_CHANNEL",
        "UPDATE_ENDPOINT",
        "MINIMIZE_TO_TRAY",
        "OPEN_ON_STARTUP",
        "IS_MAXIMIZED",
        "SKIP_HOST_UPDATE",
        "chromiumSwitches",
    ] {
        if let Some(v) = obj.get(k) {
            build_map.insert(k.into(), v.clone());
        }
    }

    let auth_token = extract_token_recursive(obj, 0);
    let has_auth_token = auth_token.is_some();
    let timestamp = account_id.as_deref().and_then(discord_snowflake_to_utc);

    let mut out = ParsedOutput::default();
    out.push_account(
        ExtractedAccount {
            app: ChatApp::Discord,
            account_id,
            username,
            display_name: None,
            email,
            workspace_or_homeserver: release_channel,
            device_id: None,
            has_auth_token,
            auth_token,
            refresh_token: None,
            auth_cookie: None,
            crypto_pickle_key: None,
            additional_auth_tokens: Vec::new(),
            timestamp,
            os_metadata: None,
            build_metadata: if build_map.is_empty() {
                None
            } else {
                Some(Value::Object(build_map))
            },
            storage_format: "discord_settings_json",
            member: None,
            cache_url: None,
        },
        config.max_records,
    )?;
    Ok(out)
}

#[derive(Default)]
struct DiscordLdbState {
    local_user_id: Option<String>,
    local_email: Option<String>,
    any_auth_token: bool,
    local_auth_token: Option<String>,
    user_tokens: HashMap<String, String>,
    guilds: HashMap<String, String>,
    channels: HashMap<String, (Option<String>, Option<String>)>,
    accounts: HashMap<String, ExtractedAccount>,
    seen_channels: HashSet<String>,
    seen_messages: HashSet<String>,
}

/// Parse Discord Desktop `Local Storage/leveldb` entries.
pub fn parse_discord_leveldb(
    entries: &[LevelDbEntry],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let mut state = DiscordLdbState::default();
    let mut out = ParsedOutput::default();

    // Pass 1: collect identity, auth tokens, guilds, and channels.
    let mut decoded_entries: Vec<(&LevelDbEntry, String, Option<String>, Vec<Value>)> = Vec::new();

    for entry in entries {
        check(cancelled)?;
        let (_origin, key_name) = decode_local_storage_key(&entry.key);
        let key_lower = key_name.to_ascii_lowercase();
        let str_val = decode_chromium_string(&entry.value);
        let json_vals = decode_entry_json_values(&entry.value);

        if key_lower == "token" || key_lower == "auth_token" || key_lower == "access_token" {
            if let Some(ref s) = str_val {
                let unquoted = s.trim().trim_matches('"').trim();
                if !unquoted.is_empty() && unquoted != "null" {
                    state.any_auth_token = true;
                    state.local_auth_token = Some(unquoted.to_owned());
                }
            } else if !entry.value.is_empty() {
                state.any_auth_token = true;
            }
            continue;
        }
        if key_lower == "tokens" {
            for val in &json_vals {
                if let Some(map) = val.as_object() {
                    for (uid, tok) in map {
                        if let Some(tok_str) = tok.as_str().map(str::trim) {
                            if !tok_str.is_empty() && tok_str != "null" {
                                state.any_auth_token = true;
                                if looks_like_snowflake(uid) {
                                    state.user_tokens.insert(uid.clone(), tok_str.to_owned());
                                } else if state.local_auth_token.is_none() {
                                    state.local_auth_token = Some(tok_str.to_owned());
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }

        if key_lower == "user_id_cache" {
            if let Some(ref s) = str_val {
                let cleaned = s.trim().trim_matches('"').trim();
                if looks_like_snowflake(cleaned) {
                    state.local_user_id = Some(cleaned.to_owned());
                }
            }
            continue;
        }
        if key_lower == "email_cache" {
            if let Some(ref s) = str_val {
                let cleaned = s.trim().trim_matches('"').trim();
                if cleaned.contains('@') {
                    state.local_email = Some(cleaned.to_owned());
                }
            }
            continue;
        }

        // Gather guild/channel lookup tables from parsed JSON.
        for val in &json_vals {
            collect_discord_lookup(val, 0, &mut state);
        }

        decoded_entries.push((entry, key_name, str_val, json_vals));
    }

    // Pass 2: extract structured Discord stores, channels, drafts, accounts, and cached messages.
    for (entry, key_name, _str_val, json_vals) in &decoded_entries {
        check(cancelled)?;
        let key_lower = key_name.to_ascii_lowercase();
        let storage_format = match entry.container {
            crate::leveldb::LevelDbContainer::Log => "discord_leveldb_log",
            crate::leveldb::LevelDbContainer::Table => "discord_leveldb_table",
        };

        for val in json_vals {
            match key_lower.as_str() {
                "selectedchannelstore" => {
                    extract_selected_channel_store(
                        val,
                        storage_format,
                        &entry.member_name,
                        config.max_records,
                        &mut state,
                        &mut out,
                    )?;
                }
                "draftstore" | "threaddraftstore" => {
                    extract_draft_store(
                        val,
                        entry.deleted,
                        storage_format,
                        &entry.member_name,
                        config.max_records,
                        &mut state,
                        &mut out,
                    )?;
                }
                "multiaccountstore" => {
                    extract_multi_account_store(val, storage_format, &entry.member_name, &mut state);
                }
                "userstore" | "usersettingsprotostore" => {
                    extract_user_store(val, storage_format, &entry.member_name, &mut state);
                }
                "guildstore" | "selectedguildstore" | "sortedguildstore" => {
                    extract_guild_store(
                        val,
                        storage_format,
                        &entry.member_name,
                        config.max_records,
                        &mut state,
                        &mut out,
                    )?;
                }
                _ => {
                    if key_lower.contains("draft") {
                        extract_draft_store(
                            val,
                            entry.deleted,
                            storage_format,
                            &entry.member_name,
                            config.max_records,
                            &mut state,
                            &mut out,
                        )?;
                    } else if key_lower.contains("mention")
                        || key_lower.contains("message")
                        || key_lower.contains("notification")
                    {
                        extract_discord_api_json(
                            val,
                            None,
                            None,
                            Some(&entry.member_name),
                            storage_format,
                            entry.deleted,
                            config.max_records,
                            cancelled,
                            &mut out,
                        )?;
                    } else {
                        // General recursive inspection for embedded Discord messages/channels/users.
                        extract_discord_generic_value(
                            val,
                            0,
                            entry.deleted,
                            storage_format,
                            &entry.member_name,
                            config.max_records,
                            cancelled,
                            &mut state,
                            &mut out,
                        )?;
                    }
                }
            }
        }
    }

    // Reconcile local user_id_cache, email_cache, and extracted auth tokens.
    if let Some(ref uid) = state.local_user_id {
        let entry = state.accounts.entry(uid.clone()).or_insert_with(|| ExtractedAccount {
            app: ChatApp::Discord,
            account_id: Some(uid.clone()),
            username: None,
            display_name: None,
            email: None,
            workspace_or_homeserver: Some("discord.com".into()),
            device_id: None,
            has_auth_token: false,
            auth_token: None,
            refresh_token: None,
            auth_cookie: None,
            crypto_pickle_key: None,
            additional_auth_tokens: Vec::new(),
            timestamp: discord_snowflake_to_utc(uid),
            os_metadata: None,
            build_metadata: None,
            storage_format: "discord_local_storage",
            member: None,
            cache_url: None,
        });
        if entry.email.is_none() {
            entry.email = state.local_email.clone();
        }
        if state.any_auth_token || state.user_tokens.contains_key(uid) {
            entry.has_auth_token = true;
        }
        if let Some(ref tok) = state.local_auth_token {
            record_account_token(entry, tok.clone());
        }
    }

    for (uid, tok) in &state.user_tokens {
        let entry = state.accounts.entry(uid.clone()).or_insert_with(|| ExtractedAccount {
            app: ChatApp::Discord,
            account_id: Some(uid.clone()),
            username: None,
            display_name: None,
            email: None,
            workspace_or_homeserver: Some("discord.com".into()),
            device_id: None,
            has_auth_token: true,
            auth_token: None,
            refresh_token: None,
            auth_cookie: None,
            crypto_pickle_key: None,
            additional_auth_tokens: Vec::new(),
            timestamp: discord_snowflake_to_utc(uid),
            os_metadata: None,
            build_metadata: None,
            storage_format: "discord_local_storage",
            member: None,
            cache_url: None,
        });
        entry.has_auth_token = true;
        record_account_token(entry, tok.clone());
    }

    if state.any_auth_token {
        if state.accounts.is_empty() {
            out.push_account(
                ExtractedAccount {
                    app: ChatApp::Discord,
                    account_id: None,
                    username: None,
                    display_name: None,
                    email: state.local_email.clone(),
                    workspace_or_homeserver: Some("discord.com".into()),
                    device_id: None,
                    has_auth_token: true,
                    auth_token: state.local_auth_token.clone(),
                    refresh_token: None,
                    auth_cookie: None,
                    crypto_pickle_key: None,
                    additional_auth_tokens: Vec::new(),
                    timestamp: None,
                    os_metadata: None,
                    build_metadata: None,
                    storage_format: "discord_local_storage",
                    member: None,
                    cache_url: None,
                },
                config.max_records,
            )?;
        } else {
            for acct in state.accounts.values_mut() {
                if state.user_tokens.is_empty()
                    || acct
                        .account_id
                        .as_deref()
                        .is_some_and(|id| state.user_tokens.contains_key(id))
                {
                    acct.has_auth_token = true;
                    if let Some(ref tok) = state.local_auth_token {
                        record_account_token(acct, tok.clone());
                    }
                }
            }
        }
    }

    let mut sorted_accounts: Vec<(String, ExtractedAccount)> = state.accounts.into_iter().collect();
    sorted_accounts.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, acct) in sorted_accounts {
        out.push_account(acct, config.max_records)?;
    }

    Ok(out)
}

fn collect_discord_lookup(val: &Value, depth: usize, state: &mut DiscordLdbState) {
    if depth > MAX_RECURSION_DEPTH {
        return;
    }
    match val {
        Value::Array(items) => {
            for item in items {
                collect_discord_lookup(item, depth + 1, state);
            }
        }
        Value::Object(obj) => {
            if let Some(sel_map) = obj
                .get("selectedChannelIds")
                .or_else(|| obj.get("mostRecentSelectedTextChannelIds"))
                .and_then(Value::as_object)
            {
                for (gid, cid_val) in sel_map {
                    if let Some(cid) = cid_val.as_str() {
                        if looks_like_snowflake(cid) && looks_like_snowflake(gid) {
                            state
                                .channels
                                .entry(cid.to_owned())
                                .or_insert((None, Some(gid.clone())));
                        }
                    }
                }
            }
            if let Some(id) = first_str(obj, &["id"]) {
                if looks_like_snowflake(&id) {
                    if obj.contains_key("guild_id") || obj.contains_key("topic") || obj.contains_key("recipients") {
                        let cname = first_str(obj, &["name"]);
                        let gid = first_str(obj, &["guild_id", "guildId"]);
                        state.channels.insert(id.clone(), (cname, gid));
                    } else if obj.contains_key("member_count")
                        || obj.contains_key("memberCount")
                        || obj.contains_key("features")
                        || obj.contains_key("owner_id")
                    {
                        if let Some(name) = first_str(obj, &["name"]) {
                            state.guilds.insert(id.clone(), name);
                        }
                    }
                }
            }
            for child in obj.values() {
                if matches!(child, Value::Object(_) | Value::Array(_)) {
                    collect_discord_lookup(child, depth + 1, state);
                }
            }
        }
        _ => {}
    }
}

fn extract_selected_channel_store(
    val: &Value,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    state: &mut DiscordLdbState,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    let root = obj.get("_state").and_then(Value::as_object).unwrap_or(obj);

    let mut channel_pairs: Vec<(String, Option<String>)> = Vec::new();
    for k in ["selectedChannelId", "mostRecentSelectedChannelId"] {
        if let Some(cid) = first_str(root, &[k]) {
            if looks_like_snowflake(&cid) {
                channel_pairs.push((cid, None));
            }
        }
    }
    if let Some(map) = root
        .get("selectedChannelIds")
        .or_else(|| root.get("mostRecentSelectedTextChannelIds"))
        .and_then(Value::as_object)
    {
        for (gid, cid_val) in map {
            if let Some(cid) = cid_val.as_str() {
                if looks_like_snowflake(cid) {
                    let g = if looks_like_snowflake(gid) {
                        Some(gid.clone())
                    } else {
                        None
                    };
                    channel_pairs.push((cid.to_owned(), g));
                }
            }
        }
    }

    for (cid, gid_opt) in channel_pairs {
        if !state.seen_channels.insert(cid.clone()) {
            continue;
        }
        let (cname, cached_gid) = state.channels.get(&cid).cloned().unwrap_or((None, None));
        let gid = gid_opt.or(cached_gid);
        let workspace = gid
            .as_deref()
            .and_then(|g| state.guilds.get(g).cloned())
            .or(gid);
        out.push_channel(
            ExtractedChannel {
                app: ChatApp::Discord,
                channel_id: Some(cid.clone()),
                channel_name: cname,
                workspace_or_guild: workspace,
                channel_type: Some("selected_channel".into()),
                topic: None,
                member_count: None,
                timestamp: discord_snowflake_to_utc(&cid),
                storage_format,
                member: Some(member_name.to_owned()),
                cache_url: None,
            },
            max_records,
        )?;
    }

    Ok(())
}

fn extract_draft_store(
    val: &Value,
    entry_deleted: bool,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    state: &mut DiscordLdbState,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    let root = obj
        .get("_state")
        .and_then(Value::as_object)
        .or_else(|| obj.get("drafts").and_then(Value::as_object))
        .unwrap_or(obj);

    // Direct draft object `{ "channelId": "...", "draft": "..." }`
    if let Some(draft_text) = first_str(root, &["draft", "text", "content"]) {
        let cid = first_str(root, &["channelId", "channel_id"]);
        let ts = first_timestamp(root, &["timestamp", "updatedAt"])
            .or_else(|| cid.as_deref().and_then(discord_snowflake_to_utc));
        emit_discord_draft(
            cid,
            draft_text,
            ts,
            entry_deleted,
            storage_format,
            member_name,
            max_records,
            state,
            out,
        )?;
        return Ok(());
    }

    // Nested map `{ "<channel_id>": { "0": { "draft": "...", "timestamp": ... } } }` or `{ "<channel_id>": "text" }`
    for (k, v) in root {
        let cid = if looks_like_snowflake(k) {
            Some(k.clone())
        } else {
            None
        };
        match v {
            Value::String(text) if !text.trim().is_empty() && cid.is_some() => {
                let ts = cid.as_deref().and_then(discord_snowflake_to_utc);
                emit_discord_draft(
                    cid,
                    text.clone(),
                    ts,
                    entry_deleted,
                    storage_format,
                    member_name,
                    max_records,
                    state,
                    out,
                )?;
            }
            Value::Object(inner) => {
                if let Some(text) = first_str(inner, &["draft", "text", "content"]) {
                    let ts = first_timestamp(inner, &["timestamp", "updatedAt"])
                        .or_else(|| cid.as_deref().and_then(discord_snowflake_to_utc));
                    emit_discord_draft(
                        cid,
                        text,
                        ts,
                        entry_deleted,
                        storage_format,
                        member_name,
                        max_records,
                        state,
                        out,
                    )?;
                } else {
                    for sub in inner.values() {
                        if let Some(sub_obj) = sub.as_object() {
                            if let Some(text) = first_str(sub_obj, &["draft", "text", "content"]) {
                                let ts = first_timestamp(sub_obj, &["timestamp", "updatedAt"])
                                    .or_else(|| cid.as_deref().and_then(discord_snowflake_to_utc));
                                emit_discord_draft(
                                    cid.clone(),
                                    text,
                                    ts,
                                    entry_deleted,
                                    storage_format,
                                    member_name,
                                    max_records,
                                    state,
                                    out,
                                )?;
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_discord_draft(
    channel_id: Option<String>,
    body: String,
    timestamp: Option<String>,
    is_deleted: bool,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    state: &mut DiscordLdbState,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    if body.trim().is_empty() {
        return Ok(());
    }
    let dedup = format!(
        "draft|{}|{}",
        channel_id.as_deref().unwrap_or(""),
        &body[..body.len().min(64)]
    );
    if !state.seen_messages.insert(dedup) {
        return Ok(());
    }
    let (cname, gid) = channel_id
        .as_deref()
        .and_then(|c| state.channels.get(c).cloned())
        .unwrap_or((None, None));
    let workspace = gid.as_deref().and_then(|g| state.guilds.get(g).cloned()).or(gid);
    out.push_message(
        ExtractedMessage {
            app: ChatApp::Discord,
            message_id: None,
            channel_id,
            channel_name: cname,
            workspace_or_guild: workspace,
            sender_id: state.local_user_id.clone(),
            sender_name: None,
            body,
            timestamp,
            thread_id: None,
            attachment_names: Vec::new(),
            is_draft: true,
            is_deleted,
            msgtype: None,
            timestamp_source: None,
            storage_format,
            member: Some(member_name.to_owned()),
            cache_url: None,
        },
        max_records,
    )
}

fn extract_multi_account_store(
    val: &Value,
    storage_format: &'static str,
    member_name: &str,
    state: &mut DiscordLdbState,
) {
    let Some(obj) = val.as_object() else {
        return;
    };
    let root = obj.get("_state").and_then(Value::as_object).unwrap_or(obj);
    if let Some(users) = root.get("users").and_then(Value::as_array) {
        for u in users {
            if let Some(uobj) = u.as_object() {
                let has_tok = object_has_nonempty_token(uobj)
                    || uobj.get("tokenStatus").and_then(Value::as_u64) == Some(2);
                upsert_discord_account(uobj, has_tok, storage_format, Some(member_name), state);
            }
        }
    }
}

fn extract_user_store(
    val: &Value,
    storage_format: &'static str,
    member_name: &str,
    state: &mut DiscordLdbState,
) {
    let Some(obj) = val.as_object() else {
        return;
    };
    let root = obj.get("_state").and_then(Value::as_object).unwrap_or(obj);
    if looks_like_discord_user_obj(root) {
        let has_tok = object_has_nonempty_token(root);
        upsert_discord_account(root, has_tok, storage_format, Some(member_name), state);
    }
    for key in ["users", "currentUser", "user"] {
        match root.get(key) {
            Some(Value::Object(map)) => {
                if looks_like_discord_user_obj(map) {
                    let has_tok = object_has_nonempty_token(map);
                    upsert_discord_account(map, has_tok, storage_format, Some(member_name), state);
                } else {
                    for v in map.values() {
                        if let Some(uobj) = v.as_object() {
                            if looks_like_discord_user_obj(uobj) {
                                let has_tok = object_has_nonempty_token(uobj);
                                upsert_discord_account(
                                    uobj,
                                    has_tok,
                                    storage_format,
                                    Some(member_name),
                                    state,
                                );
                            }
                        }
                    }
                }
            }
            Some(Value::Array(arr)) => {
                for v in arr {
                    if let Some(uobj) = v.as_object() {
                        if looks_like_discord_user_obj(uobj) {
                            let has_tok = object_has_nonempty_token(uobj);
                            upsert_discord_account(
                                uobj,
                                has_tok,
                                storage_format,
                                Some(member_name),
                                state,
                            );
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn upsert_discord_account(
    uobj: &Map<String, Value>,
    has_token: bool,
    storage_format: &'static str,
    member_name: Option<&str>,
    state: &mut DiscordLdbState,
) {
    let Some(id) = first_str(uobj, &["id", "user_id"]) else {
        return;
    };
    let username = first_str(uobj, &["username"]);
    let display_name = first_str(uobj, &["global_name", "globalName", "displayName", "nick"]);
    let email = first_str(uobj, &["email"]);
    let extracted_token = extract_object_token(uobj);
    let ts = first_timestamp(uobj, &["timestamp", "created_at"])
        .or_else(|| discord_snowflake_to_utc(&id));

    let entry = state.accounts.entry(id.clone()).or_insert_with(|| ExtractedAccount {
        app: ChatApp::Discord,
        account_id: Some(id.clone()),
        username: None,
        display_name: None,
        email: None,
        workspace_or_homeserver: Some("discord.com".into()),
        device_id: None,
        has_auth_token: false,
        auth_token: None,
        refresh_token: None,
        auth_cookie: None,
        crypto_pickle_key: None,
        additional_auth_tokens: Vec::new(),
        timestamp: ts.clone(),
        os_metadata: None,
        build_metadata: None,
        storage_format,
        member: member_name.map(ToOwned::to_owned),
        cache_url: None,
    });
    if entry.username.is_none() {
        entry.username = username;
    }
    if entry.display_name.is_none() {
        entry.display_name = display_name;
    }
    if entry.email.is_none() {
        entry.email = email;
    }
    if entry.timestamp.is_none() {
        entry.timestamp = ts;
    }
    if has_token || extracted_token.is_some() {
        entry.has_auth_token = true;
    }
    if let Some(tok) = extracted_token {
        record_account_token(entry, tok);
    }
}

fn extract_guild_store(
    val: &Value,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    state: &mut DiscordLdbState,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let Some(obj) = val.as_object() else {
        return Ok(());
    };
    let root = obj.get("_state").and_then(Value::as_object).unwrap_or(obj);
    let guilds_val = root.get("guilds").unwrap_or(val);
    match guilds_val {
        Value::Object(map) => {
            for (k, v) in map {
                if let Some(gobj) = v.as_object() {
                    emit_discord_guild(
                        gobj,
                        Some(k.as_str()),
                        storage_format,
                        Some(member_name),
                        None,
                        max_records,
                        &mut state.seen_channels,
                        out,
                    )?;
                }
            }
        }
        Value::Array(items) => {
            for v in items {
                if let Some(gobj) = v.as_object() {
                    emit_discord_guild(
                        gobj,
                        None,
                        storage_format,
                        Some(member_name),
                        None,
                        max_records,
                        &mut state.seen_channels,
                        out,
                    )?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_discord_generic_value(
    val: &Value,
    depth: usize,
    entry_deleted: bool,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    cancelled: &AtomicBool,
    state: &mut DiscordLdbState,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    if depth > MAX_RECURSION_DEPTH {
        return Ok(());
    }
    match val {
        Value::Array(items) => {
            for item in items {
                extract_discord_generic_value(
                    item,
                    depth + 1,
                    entry_deleted,
                    storage_format,
                    member_name,
                    max_records,
                    cancelled,
                    state,
                    out,
                )?;
            }
            Ok(())
        }
        Value::Object(obj) => {
            if looks_like_discord_message_obj(obj) {
                emit_discord_message(
                    obj,
                    None,
                    None,
                    entry_deleted,
                    storage_format,
                    Some(member_name),
                    max_records,
                    &mut state.seen_messages,
                    out,
                )?;
                return Ok(());
            }
            if looks_like_discord_channel_obj(obj) {
                emit_discord_channel(
                    obj,
                    storage_format,
                    Some(member_name),
                    None,
                    max_records,
                    &mut state.seen_channels,
                    out,
                )?;
                return Ok(());
            }
            if looks_like_discord_user_obj(obj) {
                let has_tok = object_has_nonempty_token(obj);
                upsert_discord_account(obj, has_tok, storage_format, Some(member_name), state);
                return Ok(());
            }
            for (k, child) in obj {
                if is_sensitive_token_key(k) {
                    if let Some(s) = child.as_str().map(str::trim) {
                        if !s.is_empty() && s != "null" {
                            state.any_auth_token = true;
                            if state.local_auth_token.is_none() {
                                state.local_auth_token = Some(s.to_owned());
                            }
                        }
                    }
                }
                if matches!(child, Value::Object(_) | Value::Array(_)) {
                    extract_discord_generic_value(
                        child,
                        depth + 1,
                        entry_deleted,
                        storage_format,
                        member_name,
                        max_records,
                        cancelled,
                        state,
                        out,
                    )?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Extract Discord messages, accounts, and channels from a Discord HTTP API JSON payload
/// (e.g., `/api/v9/channels/{id}/messages`, `/api/v9/users/@me`, `/api/v9/users/@me/channels`).
#[allow(clippy::too_many_arguments)]
pub fn extract_discord_api_json(
    val: &Value,
    cache_url: Option<&str>,
    fallback_timestamp: Option<&str>,
    member_name: Option<&str>,
    storage_format: &'static str,
    is_deleted: bool,
    max_records: usize,
    cancelled: &AtomicBool,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    let url_channel_id = cache_url.and_then(extract_channel_id_from_url);
    let mut seen_messages = HashSet::new();
    let mut seen_channels = HashSet::new();
    let mut seen_accounts = HashSet::new();
    extract_discord_api_recursive(
        val,
        0,
        cache_url,
        url_channel_id.as_deref(),
        fallback_timestamp,
        member_name,
        storage_format,
        is_deleted,
        max_records,
        cancelled,
        &mut seen_messages,
        &mut seen_channels,
        &mut seen_accounts,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_discord_api_recursive(
    val: &Value,
    depth: usize,
    cache_url: Option<&str>,
    url_channel_id: Option<&str>,
    fallback_timestamp: Option<&str>,
    member_name: Option<&str>,
    storage_format: &'static str,
    is_deleted: bool,
    max_records: usize,
    cancelled: &AtomicBool,
    seen_messages: &mut HashSet<String>,
    seen_channels: &mut HashSet<String>,
    seen_accounts: &mut HashSet<String>,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    if depth > MAX_RECURSION_DEPTH {
        return Ok(());
    }
    match val {
        Value::Array(items) => {
            for item in items {
                extract_discord_api_recursive(
                    item,
                    depth + 1,
                    cache_url,
                    url_channel_id,
                    fallback_timestamp,
                    member_name,
                    storage_format,
                    is_deleted,
                    max_records,
                    cancelled,
                    seen_messages,
                    seen_channels,
                    seen_accounts,
                    out,
                )?;
            }
            Ok(())
        }
        Value::Object(obj) => {
            if looks_like_discord_message_obj(obj) {
                emit_discord_message(
                    obj,
                    cache_url,
                    url_channel_id,
                    is_deleted,
                    storage_format,
                    member_name,
                    max_records,
                    seen_messages,
                    out,
                )?;
                return Ok(());
            }
            if looks_like_discord_channel_obj(obj) {
                emit_discord_channel(
                    obj,
                    storage_format,
                    member_name,
                    cache_url,
                    max_records,
                    seen_channels,
                    out,
                )?;
                return Ok(());
            }
            if looks_like_discord_guild_obj(obj) {
                emit_discord_guild(
                    obj,
                    None,
                    storage_format,
                    member_name,
                    cache_url,
                    max_records,
                    seen_channels,
                    out,
                )?;
                return Ok(());
            }
            if looks_like_discord_user_obj(obj) {
                let id = first_str(obj, &["id"]);
                let key = id
                    .clone()
                    .or_else(|| first_str(obj, &["username"]))
                    .unwrap_or_default();
                if !key.is_empty() && seen_accounts.insert(key) {
                    let ts = first_timestamp(obj, &["timestamp"])
                        .or_else(|| id.as_deref().and_then(discord_snowflake_to_utc))
                        .or_else(|| fallback_timestamp.map(ToOwned::to_owned));
                    let auth_token = extract_object_token(obj);
                    let has_auth_token = auth_token.is_some();
                    out.push_account(
                        ExtractedAccount {
                            app: ChatApp::Discord,
                            account_id: id,
                            username: first_str(obj, &["username"]),
                            display_name: first_str(obj, &["global_name", "globalName", "display_name"]),
                            email: first_str(obj, &["email"]),
                            workspace_or_homeserver: Some("discord.com".into()),
                            device_id: None,
                            has_auth_token,
                            auth_token,
                            refresh_token: None,
                            auth_cookie: None,
                            crypto_pickle_key: None,
                            additional_auth_tokens: Vec::new(),
                            timestamp: ts,
                            os_metadata: None,
                            build_metadata: None,
                            storage_format,
                            member: member_name.map(ToOwned::to_owned),
                            cache_url: cache_url.map(ToOwned::to_owned),
                        },
                        max_records,
                    )?;
                }
                return Ok(());
            }
            // Wrapper objects such as Discord search responses `{ "messages": [[...]], "channels": [...] }`
            for child in obj.values() {
                if matches!(child, Value::Object(_) | Value::Array(_)) {
                    extract_discord_api_recursive(
                        child,
                        depth + 1,
                        cache_url,
                        url_channel_id,
                        fallback_timestamp,
                        member_name,
                        storage_format,
                        is_deleted,
                        max_records,
                        cancelled,
                        seen_messages,
                        seen_channels,
                        seen_accounts,
                        out,
                    )?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn looks_like_discord_message_obj(obj: &Map<String, Value>) -> bool {
    if obj.contains_key("origin_server_ts") || obj.contains_key("event_id") {
        return false;
    }
    let has_content_or_att = obj.get("content").and_then(Value::as_str).is_some()
        || obj.get("attachments").and_then(Value::as_array).is_some();
    if !has_content_or_att {
        return false;
    }
    let has_discord_ids = obj.get("channel_id").and_then(Value::as_str).is_some()
        || obj.get("author").and_then(Value::as_object).is_some()
        || obj
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(looks_like_snowflake);
    has_discord_ids
}

#[allow(clippy::too_many_arguments)]
fn emit_discord_message(
    obj: &Map<String, Value>,
    cache_url: Option<&str>,
    url_channel_id: Option<&str>,
    is_deleted: bool,
    storage_format: &'static str,
    member_name: Option<&str>,
    max_records: usize,
    seen: &mut HashSet<String>,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let message_id = first_str(obj, &["id"]);
    let channel_id = first_str(obj, &["channel_id", "channelId"])
        .or_else(|| url_channel_id.map(ToOwned::to_owned));
    let guild_id = first_str(obj, &["guild_id", "guildId"]);
    let author = obj.get("author").and_then(Value::as_object);
    let sender_id = author
        .and_then(|a| first_str(a, &["id"]))
        .or_else(|| first_str(obj, &["author_id"]));
    let sender_name = author.and_then(|a| {
        first_str(a, &["global_name", "globalName", "username", "name"])
    });
    let body = first_str(obj, &["content"]).unwrap_or_default();

    let explicit_ts = first_timestamp(obj, &["timestamp", "edited_timestamp"]);
    let (timestamp, ts_source) = if let Some(ts) = explicit_ts {
        (Some(ts), Some("iso8601".to_owned()))
    } else if let Some(sf_ts) = message_id.as_deref().and_then(discord_snowflake_to_utc) {
        (Some(sf_ts), Some("discord_snowflake".to_owned()))
    } else if let Some(sf_ts) = channel_id.as_deref().and_then(discord_snowflake_to_utc) {
        (Some(sf_ts), Some("discord_channel_snowflake".to_owned()))
    } else {
        (None, None)
    };

    let thread_id = obj
        .get("thread")
        .and_then(Value::as_object)
        .and_then(|t| first_str(t, &["id"]))
        .or_else(|| {
            obj.get("message_reference")
                .and_then(Value::as_object)
                .and_then(|r| first_str(r, &["message_id"]))
        })
        .or_else(|| {
            obj.get("referenced_message")
                .and_then(Value::as_object)
                .and_then(|r| first_str(r, &["id"]))
        });

    let attachment_names = obj
        .get("attachments")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_object)
                .filter_map(|a| first_str(a, &["filename", "title", "name"]))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let dedup = format!(
        "{}|{}|{}",
        message_id.as_deref().unwrap_or(""),
        channel_id.as_deref().unwrap_or(""),
        &body[..body.len().min(64)]
    );
    if !seen.insert(dedup) {
        return Ok(());
    }

    let deleted = is_deleted || obj.get("deleted").and_then(Value::as_bool).unwrap_or(false);

    out.push_message(
        ExtractedMessage {
            app: ChatApp::Discord,
            message_id,
            channel_id,
            channel_name: None,
            workspace_or_guild: guild_id,
            sender_id,
            sender_name,
            body,
            timestamp,
            thread_id,
            attachment_names,
            is_draft: false,
            is_deleted: deleted,
            msgtype: None,
            timestamp_source: ts_source,
            storage_format,
            member: member_name.map(ToOwned::to_owned),
            cache_url: cache_url.map(ToOwned::to_owned),
        },
        max_records,
    )
}

fn looks_like_discord_channel_obj(obj: &Map<String, Value>) -> bool {
    let Some(id) = obj.get("id").and_then(Value::as_str) else {
        return false;
    };
    if !looks_like_snowflake(id) || obj.contains_key("content") || obj.contains_key("author") {
        return false;
    }
    let has_channel_type = obj.get("type").and_then(Value::as_u64).is_some_and(|t| t <= 16);
    has_channel_type
        && (obj.contains_key("guild_id")
            || obj.contains_key("recipients")
            || obj.contains_key("topic")
            || obj.contains_key("last_message_id")
            || obj.contains_key("parent_id"))
}

fn emit_discord_channel(
    obj: &Map<String, Value>,
    storage_format: &'static str,
    member_name: Option<&str>,
    cache_url: Option<&str>,
    max_records: usize,
    seen: &mut HashSet<String>,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let Some(id) = first_str(obj, &["id"]) else {
        return Ok(());
    };
    if !seen.insert(id.clone()) {
        return Ok(());
    }
    let channel_type = obj
        .get("type")
        .and_then(Value::as_u64)
        .map(discord_channel_type_name);
    let mut channel_name = first_str(obj, &["name"]);
    if channel_name.is_none() {
        if let Some(recipients) = obj.get("recipients").and_then(Value::as_array) {
            let names: Vec<String> = recipients
                .iter()
                .filter_map(Value::as_object)
                .filter_map(|r| first_str(r, &["global_name", "username"]))
                .take(4)
                .collect();
            if !names.is_empty() {
                channel_name = Some(names.join(", "));
            }
        }
    }
    let member_count = obj
        .get("member_count")
        .and_then(Value::as_u64)
        .or_else(|| {
            obj.get("recipients")
                .and_then(Value::as_array)
                .map(|r| r.len() as u64)
        });
    let timestamp = first_timestamp(obj, &["timestamp", "last_pin_timestamp"])
        .or_else(|| discord_snowflake_to_utc(&id));

    out.push_channel(
        ExtractedChannel {
            app: ChatApp::Discord,
            channel_id: Some(id),
            channel_name,
            workspace_or_guild: first_str(obj, &["guild_id", "guildId"]),
            channel_type,
            topic: first_str(obj, &["topic"]),
            member_count,
            timestamp,
            storage_format,
            member: member_name.map(ToOwned::to_owned),
            cache_url: cache_url.map(ToOwned::to_owned),
        },
        max_records,
    )
}

fn looks_like_discord_guild_obj(obj: &Map<String, Value>) -> bool {
    let Some(id) = obj.get("id").and_then(Value::as_str) else {
        return false;
    };
    if !looks_like_snowflake(id) || obj.contains_key("content") || obj.contains_key("channel_id") {
        return false;
    }
    obj.get("name").and_then(Value::as_str).is_some()
        && (obj.contains_key("owner")
            || obj.contains_key("owner_id")
            || obj.contains_key("features")
            || obj.contains_key("permissions")
            || obj.contains_key("approximate_member_count")
            || obj.contains_key("member_count"))
}

#[allow(clippy::too_many_arguments)]
fn emit_discord_guild(
    obj: &Map<String, Value>,
    key_hint: Option<&str>,
    storage_format: &'static str,
    member_name: Option<&str>,
    cache_url: Option<&str>,
    max_records: usize,
    seen: &mut HashSet<String>,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let id = first_str(obj, &["id"]).or_else(|| key_hint.map(ToOwned::to_owned));
    let Some(id) = id.filter(|s| looks_like_snowflake(s)) else {
        return Ok(());
    };
    let name = first_str(obj, &["name"]);
    if name.is_none() {
        return Ok(());
    }
    if !seen.insert(format!("guild:{id}")) {
        return Ok(());
    }
    let member_count = obj
        .get("member_count")
        .or_else(|| obj.get("memberCount"))
        .or_else(|| obj.get("approximate_member_count"))
        .and_then(Value::as_u64);
    let timestamp = first_timestamp(obj, &["joined_at", "joinedAt"])
        .or_else(|| discord_snowflake_to_utc(&id));

    out.push_channel(
        ExtractedChannel {
            app: ChatApp::Discord,
            channel_id: Some(id),
            channel_name: name.clone(),
            workspace_or_guild: name,
            channel_type: Some("guild".into()),
            topic: first_str(obj, &["description"]),
            member_count,
            timestamp,
            storage_format,
            member: member_name.map(ToOwned::to_owned),
            cache_url: cache_url.map(ToOwned::to_owned),
        },
        max_records,
    )
}

fn looks_like_discord_user_obj(obj: &Map<String, Value>) -> bool {
    if obj.contains_key("content") || obj.contains_key("channel_id") {
        return false;
    }
    let has_id = obj
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(looks_like_snowflake);
    let has_username = obj.get("username").and_then(Value::as_str).is_some();
    has_id
        && has_username
        && (obj.contains_key("discriminator")
            || obj.contains_key("global_name")
            || obj.contains_key("globalName")
            || obj.contains_key("email")
            || obj.contains_key("avatar")
            || obj.contains_key("mfa_enabled")
            || obj.contains_key("verified"))
}

fn discord_channel_type_name(kind: u64) -> String {
    match kind {
        0 => "guild_text",
        1 => "dm",
        2 => "guild_voice",
        3 => "group_dm",
        4 => "guild_category",
        5 => "guild_announcement",
        10 => "announcement_thread",
        11 => "public_thread",
        12 => "private_thread",
        13 => "guild_stage_voice",
        14 => "guild_directory",
        15 => "guild_forum",
        16 => "guild_media",
        _ => "channel",
    }
    .to_owned()
}

pub(crate) fn extract_channel_id_from_url(url: &str) -> Option<String> {
    let idx = url.find("/channels/")?;
    let rest = &url[idx + "/channels/".len()..];
    let candidate = rest.split(['/', '?', '&']).next()?;
    if looks_like_snowflake(candidate) {
        Some(candidate.to_owned())
    } else {
        None
    }
}

pub(crate) fn looks_like_snowflake(s: &str) -> bool {
    (17..=20).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn record_account_token(acct: &mut ExtractedAccount, token: String) {
    if token.is_empty() {
        return;
    }
    match acct.auth_token {
        None => acct.auth_token = Some(token),
        Some(ref existing) if existing == &token => {}
        Some(_) => {
            if !acct.additional_auth_tokens.contains(&token) {
                acct.additional_auth_tokens.push(token);
            }
        }
    }
}

fn extract_object_token(obj: &Map<String, Value>) -> Option<String> {
    if let Some(tok) = first_str(
        obj,
        &[
            "token",
            "auth_token",
            "authToken",
            "access_token",
            "accessToken",
            "session_token",
            "sessionToken",
        ],
    ) {
        if tok != "null" {
            return Some(tok);
        }
    }
    for (k, v) in obj {
        if is_sensitive_token_key(k) {
            if let Some(s) = v.as_str().map(str::trim) {
                if !s.is_empty() && s != "null" {
                    return Some(s.to_owned());
                }
            }
        }
    }
    None
}

fn object_has_nonempty_token(obj: &Map<String, Value>) -> bool {
    extract_object_token(obj).is_some()
}

fn extract_token_recursive(obj: &Map<String, Value>, depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    if let Some(tok) = extract_object_token(obj) {
        return Some(tok);
    }
    for v in obj.values() {
        if let Some(child) = v.as_object() {
            if let Some(tok) = extract_token_recursive(child, depth + 1) {
                return Some(tok);
            }
        }
    }
    None
}

fn first_str(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(Value::String(s)) = obj.get(k) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

fn first_timestamp(obj: &Map<String, Value>, keys: &[&str]) -> Option<String> {
    for &k in keys {
        if let Some(v) = obj.get(k) {
            if let Some(ts) = normalize_timestamp_value(v) {
                return Some(ts);
            }
        }
    }
    None
}
