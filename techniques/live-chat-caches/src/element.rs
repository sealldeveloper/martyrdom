//! Element / Matrix Desktop offline cache parser:
//! - `Element/config.json` (default homeserver URL / server name, brand metadata)
//! - `Element/IndexedDB/**/CURRENT` & `Element/Local Storage/leveldb/CURRENT`
//!   (`mx_user_id`, `mx_device_id`, `mx_hs_url`, `mx_access_token`, `mx_refresh_token`,
//!   `mx_crypto_pickle_key`, room IDs/names/aliases/topics, decrypted/plaintext
//!   `m.room.message` and `m.room.member` events, composer drafts)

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
    time::{format_unix_millis_utc, normalize_timestamp_value},
};

const MAX_RECURSION_DEPTH: usize = 32;

/// Parse Element Desktop `config.json`.
pub fn parse_config_json(
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    let hs_obj = obj
        .get("default_server_config")
        .and_then(Value::as_object)
        .and_then(|c| c.get("m.homeserver"))
        .and_then(Value::as_object);

    let hs_url = hs_obj
        .and_then(|h| first_str(h, &["base_url"]))
        .or_else(|| first_str(obj, &["default_hs_url", "homeserver_url", "default_server_name"]));
    let server_name = hs_obj
        .and_then(|h| first_str(h, &["server_name"]))
        .or_else(|| first_str(obj, &["default_server_name"]));

    let workspace_or_homeserver = match (hs_url.as_deref(), server_name.as_deref()) {
        (Some(url), Some(name)) if !url.contains(name) => Some(format!("{url} ({name})")),
        (Some(url), _) => Some(url.to_owned()),
        (None, Some(name)) => Some(name.to_owned()),
        (None, None) => None,
    };

    let mut build_map = Map::new();
    for k in ["brand", "default_country_code", "default_federate", "disable_custom_urls"] {
        if let Some(v) = obj.get(k) {
            build_map.insert(k.into(), v.clone());
        }
    }
    if let Some(is_url) = obj
        .get("default_server_config")
        .and_then(Value::as_object)
        .and_then(|c| c.get("m.identity_server"))
        .and_then(Value::as_object)
        .and_then(|i| first_str(i, &["base_url"]))
    {
        build_map.insert("identity_server_url".into(), Value::String(is_url));
    }

    let auth_token = extract_token_recursive(obj, 0);
    let has_auth_token = auth_token.is_some();

    let mut out = ParsedOutput::default();
    if workspace_or_homeserver.is_some() || !build_map.is_empty() {
        out.push_account(
            ExtractedAccount {
                app: ChatApp::Element,
                account_id: first_str(obj, &["user_id", "mx_user_id"]),
                username: None,
                display_name: None,
                email: None,
                workspace_or_homeserver,
                device_id: first_str(obj, &["device_id", "mx_device_id"]),
                has_auth_token,
                auth_token,
                refresh_token: None,
                auth_cookie: None,
                crypto_pickle_key: None,
                additional_auth_tokens: Vec::new(),
                timestamp: None,
                os_metadata: None,
                build_metadata: if build_map.is_empty() {
                    None
                } else {
                    Some(Value::Object(build_map))
                },
                storage_format: "element_config_json",
                member: None,
                cache_url: None,
            },
            config.max_records,
        )?;
    }

    Ok(out)
}

#[derive(Default)]
struct RoomInfo {
    name: Option<String>,
    alias: Option<String>,
    topic: Option<String>,
    member_count: Option<u64>,
    channel_type: Option<String>,
    timestamp: Option<String>,
    member_source: Option<String>,
    storage_format: &'static str,
}

#[derive(Default)]
struct ElementState {
    user_id: Option<String>,
    device_id: Option<String>,
    homeserver: Option<String>,
    display_name: Option<String>,
    email: Option<String>,
    has_auth_token: bool,
    auth_token: Option<String>,
    refresh_token: Option<String>,
    crypto_pickle_key: Option<String>,
    account_member: Option<String>,
    account_format: &'static str,
    member_names: HashMap<String, String>,
    rooms: HashMap<String, RoomInfo>,
    seen_events: HashSet<String>,
}

/// Parse Element / Matrix Desktop IndexedDB and Local Storage LevelDB entries.
pub fn parse_element_leveldb(
    entries: &[LevelDbEntry],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let mut state = ElementState {
        account_format: "element_leveldb",
        ..Default::default()
    };

    let mut decoded_entries: Vec<(&LevelDbEntry, String, Option<String>, Vec<Value>)> = Vec::new();

    // Pass 1: gather Local Storage identity keys, auth/refresh tokens,
    // room state metadata, and member display names.
    for entry in entries {
        check(cancelled)?;
        let (_origin, key_name) = decode_local_storage_key(&entry.key);
        let key_lower = key_name.to_ascii_lowercase();
        let str_val = decode_chromium_string(&entry.value);
        let json_vals = decode_entry_json_values(&entry.value);
        let storage_format = match entry.container {
            crate::leveldb::LevelDbContainer::Log => "element_leveldb_log",
            crate::leveldb::LevelDbContainer::Table => "element_leveldb_table",
        };

        if matches!(
            key_lower.as_str(),
            "mx_access_token"
                | "mx_refresh_token"
                | "mx_crypto_pickle_key"
                | "mx_has_access_token"
                | "access_token"
                | "refresh_token"
        ) {
            if let Some(ref s) = str_val {
                let cleaned = s.trim().trim_matches('"').trim();
                if !cleaned.is_empty() && cleaned != "false" && cleaned != "null" {
                    state.has_auth_token = true;
                    match key_lower.as_str() {
                        "mx_access_token" | "access_token" => {
                            state.auth_token = Some(cleaned.to_owned());
                        }
                        "mx_refresh_token" | "refresh_token" => {
                            state.refresh_token = Some(cleaned.to_owned());
                        }
                        "mx_crypto_pickle_key" => {
                            state.crypto_pickle_key = Some(cleaned.to_owned());
                        }
                        _ => {}
                    }
                    state.account_member.get_or_insert_with(|| entry.member_name.clone());
                    state.account_format = storage_format;
                }
            } else if !entry.value.is_empty() {
                state.has_auth_token = true;
            }
            continue;
        }

        if key_lower == "mx_user_id" {
            if let Some(ref s) = str_val {
                let cleaned = s.trim().trim_matches('"').trim();
                if looks_like_matrix_user_id(cleaned) {
                    state.user_id = Some(cleaned.to_owned());
                    state.account_member.get_or_insert_with(|| entry.member_name.clone());
                    state.account_format = storage_format;
                }
            }
            continue;
        }
        if key_lower == "mx_device_id" {
            if let Some(ref s) = str_val {
                let cleaned = s.trim().trim_matches('"').trim();
                if !cleaned.is_empty() && cleaned != "null" {
                    state.device_id = Some(cleaned.to_owned());
                    state.account_member.get_or_insert_with(|| entry.member_name.clone());
                    state.account_format = storage_format;
                }
            }
            continue;
        }
        if key_lower == "mx_hs_url" {
            if let Some(ref s) = str_val {
                let cleaned = s.trim().trim_matches('"').trim();
                if cleaned.starts_with("http://") || cleaned.starts_with("https://") {
                    state.homeserver = Some(cleaned.to_owned());
                    state.account_member.get_or_insert_with(|| entry.member_name.clone());
                    state.account_format = storage_format;
                }
            }
            continue;
        }
        if key_lower == "mx_last_room_id" {
            if let Some(ref s) = str_val {
                let cleaned = s.trim().trim_matches('"').trim();
                if looks_like_matrix_room_id(cleaned) {
                    ensure_room(&mut state, cleaned, storage_format, &entry.member_name);
                }
            }
            continue;
        }

        for val in &json_vals {
            collect_element_context(val, 0, None, storage_format, &entry.member_name, &mut state);
        }

        decoded_entries.push((entry, key_name, str_val, json_vals));
    }

    // Pass 2: emit account, rooms, messages, member events, and drafts.
    let mut out = ParsedOutput::default();

    if state.user_id.is_some()
        || state.device_id.is_some()
        || state.homeserver.is_some()
        || state.has_auth_token
    {
        let username = state
            .user_id
            .as_deref()
            .and_then(matrix_localpart);
        let homeserver = state.homeserver.clone().or_else(|| {
            state
                .user_id
                .as_deref()
                .and_then(matrix_domain)
                .map(ToOwned::to_owned)
        });
        let display_name = state.display_name.clone().or_else(|| {
            state
                .user_id
                .as_deref()
                .and_then(|uid| state.member_names.get(uid).cloned())
        });
        out.push_account(
            ExtractedAccount {
                app: ChatApp::Element,
                account_id: state.user_id.clone(),
                username,
                display_name,
                email: state.email.clone(),
                workspace_or_homeserver: homeserver,
                device_id: state.device_id.clone(),
                has_auth_token: state.has_auth_token,
                auth_token: state.auth_token.clone(),
                refresh_token: state.refresh_token.clone(),
                auth_cookie: None,
                crypto_pickle_key: state.crypto_pickle_key.clone(),
                additional_auth_tokens: Vec::new(),
                timestamp: None,
                os_metadata: None,
                build_metadata: None,
                storage_format: state.account_format,
                member: state.account_member.clone(),
                cache_url: None,
            },
            config.max_records,
        )?;
    }

    for (entry, key_name, str_val, json_vals) in &decoded_entries {
        check(cancelled)?;
        let key_lower = key_name.to_ascii_lowercase();
        let storage_format = match entry.container {
            crate::leveldb::LevelDbContainer::Log => "element_leveldb_log",
            crate::leveldb::LevelDbContainer::Table => "element_leveldb_table",
        };

        // Element composer draft keys (`mx_cstate_!room:domain` / `mx_draft_!room:domain`)
        if key_lower.starts_with("mx_cstate_") || key_lower.starts_with("mx_draft_") {
            let room_hint = extract_room_id_from_str(key_name);
            extract_element_draft(
                room_hint.as_deref(),
                str_val.as_deref(),
                json_vals,
                entry.deleted,
                storage_format,
                &entry.member_name,
                config.max_records,
                &mut state,
                &mut out,
            )?;
            continue;
        }

        let key_room_hint = extract_room_id_from_str(key_name);
        for val in json_vals {
            extract_element_events(
                val,
                0,
                key_room_hint.as_deref(),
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

    // Emit deduplicated rooms as `chat.channel`.
    let mut room_ids: Vec<String> = state.rooms.keys().cloned().collect();
    room_ids.sort();
    for room_id in room_ids {
        let info = &state.rooms[&room_id];
        let channel_name = info.name.clone().or_else(|| info.alias.clone());
        let workspace = state.homeserver.clone().or_else(|| {
            matrix_domain(&room_id).map(ToOwned::to_owned)
        });
        out.push_channel(
            ExtractedChannel {
                app: ChatApp::Element,
                channel_id: Some(room_id),
                channel_name,
                workspace_or_guild: workspace,
                channel_type: info.channel_type.clone().or_else(|| Some("room".into())),
                topic: info.topic.clone(),
                member_count: info.member_count,
                timestamp: info.timestamp.clone(),
                storage_format: if info.storage_format.is_empty() {
                    "element_leveldb"
                } else {
                    info.storage_format
                },
                member: info.member_source.clone(),
                cache_url: None,
            },
            config.max_records,
        )?;
    }

    Ok(out)
}

fn ensure_room<'a>(
    state: &'a mut ElementState,
    room_id: &str,
    storage_format: &'static str,
    member_name: &str,
) -> &'a mut RoomInfo {
    state
        .rooms
        .entry(room_id.to_owned())
        .or_insert_with(|| RoomInfo {
            storage_format,
            member_source: Some(member_name.to_owned()),
            ..Default::default()
        })
}

fn collect_element_context(
    val: &Value,
    depth: usize,
    room_hint: Option<&str>,
    storage_format: &'static str,
    member_name: &str,
    state: &mut ElementState,
) {
    if depth > MAX_RECURSION_DEPTH {
        return;
    }
    match val {
        Value::Array(items) => {
            for item in items {
                collect_element_context(item, depth + 1, room_hint, storage_format, member_name, state);
            }
        }
        Value::Object(obj) => {
            // Capture token keys verbatim when present.
            for (k, v) in obj {
                if is_sensitive_token_key(k) {
                    if let Some(s) = v.as_str().map(str::trim) {
                        if !s.is_empty() && s != "null" {
                            state.has_auth_token = true;
                            let kl = k.to_ascii_lowercase();
                            if kl.contains("refresh") {
                                if state.refresh_token.is_none() {
                                    state.refresh_token = Some(s.to_owned());
                                }
                            } else if kl.contains("pickle_key") {
                                if state.crypto_pickle_key.is_none() {
                                    state.crypto_pickle_key = Some(s.to_owned());
                                }
                            } else if state.auth_token.is_none() {
                                state.auth_token = Some(s.to_owned());
                            }
                        }
                    }
                }
            }

            // Account metadata inside IndexedDB account/sync stores
            if let Some(uid) = first_str(obj, &["mx_user_id", "userId", "user_id"]) {
                if looks_like_matrix_user_id(&uid) && state.user_id.is_none() {
                    state.user_id = Some(uid);
                    state.account_member.get_or_insert_with(|| member_name.to_owned());
                    state.account_format = storage_format;
                }
            }
            if let Some(did) = first_str(obj, &["mx_device_id", "deviceId", "device_id"]) {
                if state.device_id.is_none() {
                    state.device_id = Some(did);
                }
            }
            if let Some(hs) = first_str(obj, &["mx_hs_url", "homeserver", "hs_url", "baseUrl"]) {
                if (hs.starts_with("http://") || hs.starts_with("https://")) && state.homeserver.is_none() {
                    state.homeserver = Some(hs);
                }
            }
            if let Some(dn) = first_str(obj, &["displayname", "display_name"]) {
                if !obj.contains_key("event_id") && state.display_name.is_none() {
                    state.display_name = Some(dn);
                }
            }
            if let Some(email) = first_str(obj, &["email"]) {
                if email.contains('@') && state.email.is_none() {
                    state.email = Some(email);
                }
            }

            // Room context from `room_id` / `roomId`
            let current_room = first_str(obj, &["room_id", "roomId"])
                .filter(|r| looks_like_matrix_room_id(r))
                .or_else(|| room_hint.map(ToOwned::to_owned));

            if let Some(ref rid) = current_room {
                let info = ensure_room(state, rid, storage_format, member_name);
                if !obj.contains_key("event_id") {
                    if info.name.is_none() {
                        info.name = first_str(obj, &["name", "roomName"]);
                    }
                    if info.alias.is_none() {
                        info.alias = first_str(obj, &["canonicalAlias", "canonical_alias", "alias"]);
                    }
                    if info.topic.is_none() {
                        info.topic = first_str(obj, &["topic"]);
                    }
                    if info.member_count.is_none() {
                        info.member_count = obj
                            .get("joinedMemberCount")
                            .or_else(|| obj.get("member_count"))
                            .or_else(|| {
                                obj.get("summary")
                                    .and_then(Value::as_object)
                                    .and_then(|s| s.get("m.joined_member_count"))
                            })
                            .and_then(Value::as_u64);
                    }
                }
            }

            // State events enriching rooms and member display names
            if let Some(ev_type) = obj.get("type").and_then(Value::as_str) {
                let content = obj.get("content").and_then(Value::as_object);
                let ts = obj
                    .get("origin_server_ts")
                    .and_then(Value::as_i64)
                    .and_then(format_unix_millis_utc);
                match ev_type {
                    "m.room.name" => {
                        if let (Some(rid), Some(c)) = (current_room.as_deref(), content) {
                            let info = ensure_room(state, rid, storage_format, member_name);
                            if let Some(n) = first_str(c, &["name"]) {
                                info.name = Some(n);
                            }
                            if info.timestamp.is_none() {
                                info.timestamp = ts;
                            }
                        }
                    }
                    "m.room.canonical_alias" => {
                        if let (Some(rid), Some(c)) = (current_room.as_deref(), content) {
                            let info = ensure_room(state, rid, storage_format, member_name);
                            if let Some(a) = first_str(c, &["alias"]) {
                                info.alias = Some(a);
                            }
                            if info.timestamp.is_none() {
                                info.timestamp = ts;
                            }
                        }
                    }
                    "m.room.topic" => {
                        if let (Some(rid), Some(c)) = (current_room.as_deref(), content) {
                            let info = ensure_room(state, rid, storage_format, member_name);
                            if let Some(t) = first_str(c, &["topic"]) {
                                info.topic = Some(t);
                            }
                            if info.timestamp.is_none() {
                                info.timestamp = ts;
                            }
                        }
                    }
                    "m.room.create" => {
                        if let (Some(rid), Some(c)) = (current_room.as_deref(), content) {
                            let info = ensure_room(state, rid, storage_format, member_name);
                            if c.get("type").and_then(Value::as_str) == Some("m.space") {
                                info.channel_type = Some("space".into());
                            }
                            if info.timestamp.is_none() {
                                info.timestamp = ts;
                            }
                        }
                    }
                    "m.room.member" => {
                        if let Some(c) = content {
                            let target = first_str(obj, &["state_key", "sender"]);
                            if let (Some(uid), Some(dn)) = (target, first_str(c, &["displayname"])) {
                                state.member_names.insert(uid, dn);
                            }
                        }
                    }
                    _ => {}
                }
            }

            // Recurse into nested objects, propagating map keys that look like `!room:domain`!
            for (k, child) in obj {
                if matches!(child, Value::Object(_) | Value::Array(_)) {
                    let next_room = if looks_like_matrix_room_id(k) {
                        ensure_room(state, k, storage_format, member_name);
                        Some(k.as_str())
                    } else {
                        current_room.as_deref()
                    };
                    collect_element_context(
                        child,
                        depth + 1,
                        next_room,
                        storage_format,
                        member_name,
                        state,
                    );
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_element_events(
    val: &Value,
    depth: usize,
    room_hint: Option<&str>,
    entry_deleted: bool,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    cancelled: &AtomicBool,
    state: &mut ElementState,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    if depth > MAX_RECURSION_DEPTH {
        return Ok(());
    }
    match val {
        Value::Array(items) => {
            for item in items {
                extract_element_events(
                    item,
                    depth + 1,
                    room_hint,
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
            let current_room = first_str(obj, &["room_id", "roomId"])
                .filter(|r| looks_like_matrix_room_id(r))
                .or_else(|| room_hint.map(ToOwned::to_owned));

            // Check if this is a Matrix event (direct or decrypted inner payload)
            let ev_type = obj.get("type").and_then(Value::as_str);
            if matches!(
                ev_type,
                Some("m.room.message" | "m.room.member" | "m.room.redaction")
            ) {
                emit_matrix_event(
                    obj,
                    current_room.as_deref(),
                    entry_deleted,
                    storage_format,
                    member_name,
                    max_records,
                    state,
                    out,
                )?;
                return Ok(());
            }

            // Encrypted wrapper carrying decrypted clear event (`decrypted` / `clearEvent`)
            for clear_key in ["decrypted", "clearEvent", "clear_event"] {
                if let Some(clear_obj) = obj.get(clear_key).and_then(Value::as_object) {
                    if let Some(ct) = clear_obj.get("type").and_then(Value::as_str) {
                        if matches!(ct, "m.room.message" | "m.room.member") {
                            let mut merged = clear_obj.clone();
                            for outer_k in ["event_id", "room_id", "sender", "origin_server_ts", "unsigned"] {
                                if !merged.contains_key(outer_k) {
                                    if let Some(v) = obj.get(outer_k) {
                                        merged.insert(outer_k.into(), v.clone());
                                    }
                                }
                            }
                            emit_matrix_event(
                                &merged,
                                current_room.as_deref(),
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

            for (k, child) in obj {
                if matches!(child, Value::Object(_) | Value::Array(_)) {
                    let next_room = if looks_like_matrix_room_id(k) {
                        Some(k.as_str())
                    } else {
                        current_room.as_deref()
                    };
                    extract_element_events(
                        child,
                        depth + 1,
                        next_room,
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

#[allow(clippy::too_many_arguments)]
fn emit_matrix_event(
    obj: &Map<String, Value>,
    room_hint: Option<&str>,
    entry_deleted: bool,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    state: &mut ElementState,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let ev_type = obj.get("type").and_then(Value::as_str).unwrap_or_default();
    let event_id = first_str(obj, &["event_id", "eventId"]);
    let room_id = first_str(obj, &["room_id", "roomId"]).or_else(|| room_hint.map(ToOwned::to_owned));
    let sender = first_str(obj, &["sender", "user_id"]);
    let content = obj.get("content").and_then(Value::as_object);

    let origin_ts = obj
        .get("origin_server_ts")
        .and_then(Value::as_i64)
        .and_then(format_unix_millis_utc);
    let ts_source = if origin_ts.is_some() {
        Some("origin_server_ts".to_owned())
    } else {
        None
    };
    let timestamp = origin_ts.or_else(|| first_timestamp(obj, &["timestamp", "ts"]));

    let redacted = obj
        .get("unsigned")
        .and_then(Value::as_object)
        .and_then(|u| u.get("redacted_because"))
        .is_some();
    let is_deleted = entry_deleted || redacted || ev_type == "m.room.redaction";

    let (body, msgtype, attachment_names, thread_id) = match ev_type {
        "m.room.message" => {
            let mt = content.and_then(|c| first_str(c, &["msgtype"]));
            let body = content
                .and_then(|c| first_str(c, &["body"]))
                .unwrap_or_default();
            let mut attachments = Vec::new();
            if let Some(c) = content {
                if let Some(fname) = first_str(c, &["filename"]) {
                    attachments.push(fname);
                } else if matches!(
                    mt.as_deref(),
                    Some("m.file" | "m.image" | "m.video" | "m.audio")
                ) && !body.is_empty()
                {
                    attachments.push(body.clone());
                }
            }
            let thread_id = content
                .and_then(|c| c.get("m.relates_to"))
                .and_then(Value::as_object)
                .and_then(|rel| {
                    first_str(rel, &["event_id"]).or_else(|| {
                        rel.get("m.in_reply_to")
                            .and_then(Value::as_object)
                            .and_then(|r| first_str(r, &["event_id"]))
                    })
                });
            (body, mt, attachments, thread_id)
        }
        "m.room.member" => {
            let membership = content
                .and_then(|c| first_str(c, &["membership"]))
                .unwrap_or_else(|| "unknown".into());
            let target = first_str(obj, &["state_key"]).or_else(|| sender.clone());
            let dn = content.and_then(|c| first_str(c, &["displayname"]));
            let summary = match (target.as_deref(), dn.as_deref()) {
                (Some(t), Some(d)) => format!("membership {membership}: {d} ({t})"),
                (Some(t), None) => format!("membership {membership}: {t}"),
                (None, Some(d)) => format!("membership {membership}: {d}"),
                (None, None) => format!("membership {membership}"),
            };
            (summary, Some("m.room.member".into()), Vec::new(), None)
        }
        "m.room.redaction" => {
            let target = first_str(obj, &["redacts"]);
            let reason = content.and_then(|c| first_str(c, &["reason"]));
            let summary = match (target.as_deref(), reason.as_deref()) {
                (Some(t), Some(r)) => format!("redacted {t}: {r}"),
                (Some(t), None) => format!("redacted {t}"),
                (None, Some(r)) => format!("redacted: {r}"),
                (None, None) => "redacted event".into(),
            };
            (summary, Some("m.room.redaction".into()), Vec::new(), target)
        }
        _ => return Ok(()),
    };

    let dedup = format!(
        "{}|{}|{}|{}",
        event_id.as_deref().unwrap_or(""),
        room_id.as_deref().unwrap_or(""),
        ev_type,
        &body[..body.len().min(64)]
    );
    if !state.seen_events.insert(dedup) {
        return Ok(());
    }

    let channel_name = room_id.as_deref().and_then(|rid| {
        state
            .rooms
            .get(rid)
            .and_then(|r| r.name.clone().or_else(|| r.alias.clone()))
    });
    let workspace = state.homeserver.clone().or_else(|| {
        room_id
            .as_deref()
            .and_then(matrix_domain)
            .or_else(|| sender.as_deref().and_then(matrix_domain))
            .map(ToOwned::to_owned)
    });
    let sender_name = sender
        .as_deref()
        .and_then(|s| state.member_names.get(s).cloned())
        .or_else(|| {
            if ev_type == "m.room.member" {
                content.and_then(|c| first_str(c, &["displayname"]))
            } else {
                None
            }
        });

    out.push_message(
        ExtractedMessage {
            app: ChatApp::Element,
            message_id: event_id,
            channel_id: room_id,
            channel_name,
            workspace_or_guild: workspace,
            sender_id: sender,
            sender_name,
            body,
            timestamp,
            thread_id,
            attachment_names,
            is_draft: false,
            is_deleted,
            msgtype,
            timestamp_source: ts_source,
            storage_format,
            member: Some(member_name.to_owned()),
            cache_url: None,
        },
        max_records,
    )
}

#[allow(clippy::too_many_arguments)]
fn extract_element_draft(
    room_id: Option<&str>,
    str_val: Option<&str>,
    json_vals: &[Value],
    is_deleted: bool,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    state: &mut ElementState,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let mut draft_text = String::new();
    for val in json_vals {
        if let Some(obj) = val.as_object() {
            if let Some(parts) = obj.get("parts").and_then(Value::as_array) {
                for p in parts {
                    if let Some(t) = p.get("text").and_then(Value::as_str) {
                        draft_text.push_str(t);
                    }
                }
            } else if let Some(b) = first_str(obj, &["body", "text", "draft"]) {
                draft_text = b;
            }
        }
    }
    if draft_text.is_empty() {
        if let Some(s) = str_val {
            let trimmed = s.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('{') {
                draft_text = trimmed.to_owned();
            }
        }
    }
    if draft_text.trim().is_empty() {
        return Ok(());
    }

    let channel_name = room_id.and_then(|rid| {
        state
            .rooms
            .get(rid)
            .and_then(|r| r.name.clone().or_else(|| r.alias.clone()))
    });
    let workspace = state.homeserver.clone().or_else(|| {
        room_id.and_then(matrix_domain).map(ToOwned::to_owned)
    });

    out.push_message(
        ExtractedMessage {
            app: ChatApp::Element,
            message_id: None,
            channel_id: room_id.map(ToOwned::to_owned),
            channel_name,
            workspace_or_guild: workspace,
            sender_id: state.user_id.clone(),
            sender_name: state.display_name.clone(),
            body: draft_text,
            timestamp: None,
            thread_id: None,
            attachment_names: Vec::new(),
            is_draft: true,
            is_deleted,
            msgtype: Some("m.text".into()),
            timestamp_source: None,
            storage_format,
            member: Some(member_name.to_owned()),
            cache_url: None,
        },
        max_records,
    )
}

fn looks_like_matrix_user_id(s: &str) -> bool {
    s.starts_with('@') && s.contains(':') && s.len() >= 4 && !s.contains(char::is_whitespace)
}

fn looks_like_matrix_room_id(s: &str) -> bool {
    s.starts_with('!') && s.contains(':') && s.len() >= 4 && !s.contains(char::is_whitespace)
}

fn matrix_localpart(user_id: &str) -> Option<String> {
    let rest = user_id.strip_prefix('@')?;
    let (local, _) = rest.split_once(':')?;
    if local.is_empty() {
        None
    } else {
        Some(local.to_owned())
    }
}

fn matrix_domain(id: &str) -> Option<&str> {
    let (_, domain) = id.split_once(':')?;
    if domain.is_empty() { None } else { Some(domain) }
}

fn extract_room_id_from_str(s: &str) -> Option<String> {
    let start = s.find('!')?;
    let rest = &s[start..];
    let candidate = rest.split(['/', '_', ' ', '\0']).next()?;
    if looks_like_matrix_room_id(candidate) {
        Some(candidate.to_owned())
    } else {
        None
    }
}

fn extract_token_recursive(obj: &Map<String, Value>, depth: usize) -> Option<String> {
    if depth > 8 {
        return None;
    }
    for (k, v) in obj {
        if is_sensitive_token_key(k) {
            if let Some(s) = v.as_str().map(str::trim) {
                if !s.is_empty() && s != "null" {
                    return Some(s.to_owned());
                }
            }
        } else if let Some(child) = v.as_object() {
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
