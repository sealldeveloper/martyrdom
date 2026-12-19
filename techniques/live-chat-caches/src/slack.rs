//! Slack Desktop offline cache parser:
//! - `Slack/storage/root-state.json` (workspaces, team IDs/names, users, email/domain, recent workspaces)
//! - `Slack/IndexedDB/**/CURRENT` & `Slack/Local Storage/leveldb/CURRENT` (messages with Slack `ts`
//!   converted to RFC 3339 UTC, threads, attachments, drafts, channels, users/accounts)
//!
//! Preserves raw Slack tokens/cookies (`xoxc-`, `xoxd-`, `xoxb-`, `xoxp-`) and message text verbatim.

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::AtomicBool,
};

use serde_json::{Map, Value};

use crate::{
    ChatApp, ExtractedAccount, ExtractedChannel, ExtractedMessage, ParseConfig, ParsedOutput,
    PluginError, check,
    leveldb::{LevelDbEntry, decode_entry_json_values, decode_local_storage_key},
    redact::is_sensitive_token_key,
    time::{normalize_timestamp_value, slack_ts_to_utc},
};

const MAX_RECURSION_DEPTH: usize = 32;

/// Parse Slack Desktop `storage/root-state.json`.
pub fn parse_root_state_json(
    bytes: &[u8],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| PluginError::Malformed)?;
    let obj = root.as_object().ok_or(PluginError::Malformed)?;

    let mut out = ParsedOutput::default();
    let mut seen_teams: HashSet<String> = HashSet::new();

    // Primary `workspaces` or legacy `teams` collection (map or array).
    for container_key in ["workspaces", "teams", "appTeams", "loggedInWorkspaces"] {
        if let Some(container) = obj.get(container_key) {
            extract_workspace_collection(
                container,
                "slack_root_state",
                None,
                config.max_records,
                cancelled,
                &mut seen_teams,
                &mut out,
            )?;
        }
    }

    // `recentWorkspaces` (may be array of team IDs or workspace objects).
    if let Some(recent) = obj.get("recentWorkspaces").and_then(Value::as_array) {
        for item in recent {
            check(cancelled)?;
            match item {
                Value::String(team_id) if !team_id.trim().is_empty() => {
                    if seen_teams.insert(team_id.clone()) {
                        out.push_account(
                            ExtractedAccount {
                                app: ChatApp::Slack,
                                account_id: None,
                                username: None,
                                display_name: None,
                                email: None,
                                workspace_or_homeserver: Some(team_id.clone()),
                                device_id: None,
                                has_auth_token: false,
                                auth_token: None,
                                refresh_token: None,
                                auth_cookie: None,
                                crypto_pickle_key: None,
                                additional_auth_tokens: Vec::new(),
                                timestamp: None,
                                os_metadata: None,
                                build_metadata: None,
                                storage_format: "slack_root_state",
                                member: None,
                                cache_url: None,
                            },
                            config.max_records,
                        )?;
                    }
                }
                Value::Object(ws) => {
                    extract_workspace_object(
                        ws,
                        None,
                        "slack_root_state",
                        None,
                        config.max_records,
                        &mut seen_teams,
                        &mut out,
                    )?;
                }
                _ => {}
            }
        }
    }

    // Fallback: top-level workspace/user metadata if present.
    if out.accounts.is_empty() && (obj.contains_key("team_id") || obj.contains_key("userId") || obj.contains_key("email")) {
        extract_workspace_object(
            obj,
            None,
            "slack_root_state",
            None,
            config.max_records,
            &mut seen_teams,
            &mut out,
        )?;
    }

    Ok(out)
}

fn extract_workspace_collection(
    container: &Value,
    storage_format: &'static str,
    member: Option<&str>,
    max_records: usize,
    cancelled: &AtomicBool,
    seen_teams: &mut HashSet<String>,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    match container {
        Value::Object(map) => {
            for (team_key, val) in map {
                check(cancelled)?;
                if let Some(ws) = val.as_object() {
                    extract_workspace_object(
                        ws,
                        Some(team_key.as_str()),
                        storage_format,
                        member,
                        max_records,
                        seen_teams,
                        out,
                    )?;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                check(cancelled)?;
                if let Some(ws) = item.as_object() {
                    extract_workspace_object(
                        ws,
                        None,
                        storage_format,
                        member,
                        max_records,
                        seen_teams,
                        out,
                    )?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn extract_workspace_object(
    ws: &Map<String, Value>,
    key_hint: Option<&str>,
    storage_format: &'static str,
    member: Option<&str>,
    max_records: usize,
    seen_teams: &mut HashSet<String>,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let team_id = first_str(ws, &["id", "teamId", "team_id"])
        .or_else(|| key_hint.map(ToOwned::to_owned));
    let team_name = first_str(ws, &["name", "teamName", "team_name"]);
    let domain = first_str(ws, &["domain", "teamDomain", "url"]);
    let user_id = first_str(ws, &["userId", "user_id", "selfId", "self_id"]);
    let username = first_str(ws, &["userName", "username", "handle"]);
    let display_name = first_str(ws, &["displayName", "display_name", "realName", "real_name"]);
    let email = first_str(ws, &["email", "userEmail", "user_email"]);
    let (auth_token, refresh_token, auth_cookie, has_auth_token) = extract_object_tokens(ws);
    let timestamp = first_timestamp(
        ws,
        &[
            "lastActive",
            "last_active",
            "updated",
            "updatedAt",
            "created",
            "ts",
        ],
    );

    if team_id.is_none() && team_name.is_none() && domain.is_none() && user_id.is_none() && email.is_none() {
        return Ok(());
    }

    let workspace_label = match (team_name.as_deref(), domain.as_deref(), team_id.as_deref()) {
        (Some(n), Some(d), _) if !d.eq_ignore_ascii_case(n) => Some(format!("{n} ({d})")),
        (Some(n), _, _) => Some(n.to_owned()),
        (None, Some(d), _) => Some(d.to_owned()),
        (None, None, Some(id)) => Some(id.to_owned()),
        (None, None, None) => None,
    };

    if let Some(ref tid) = team_id {
        seen_teams.insert(tid.clone());
    }

    out.push_account(
        ExtractedAccount {
            app: ChatApp::Slack,
            account_id: user_id.or(team_id),
            username,
            display_name,
            email,
            workspace_or_homeserver: workspace_label,
            device_id: first_str(ws, &["deviceId", "device_id", "enterprise_id"]),
            has_auth_token,
            auth_token,
            refresh_token,
            auth_cookie,
            crypto_pickle_key: None,
            additional_auth_tokens: Vec::new(),
            timestamp,
            os_metadata: None,
            build_metadata: None,
            storage_format,
            member: member.map(ToOwned::to_owned),
            cache_url: None,
        },
        max_records,
    )
}

#[derive(Default)]
struct SlackContext {
    users: HashMap<String, String>,
    channels: HashMap<String, (Option<String>, Option<String>)>,
    teams: HashMap<String, String>,
    default_team: Option<String>,
    seen_messages: HashSet<String>,
    seen_channels: HashSet<String>,
    seen_accounts: HashSet<String>,
}

/// Parse Slack IndexedDB / Local Storage LevelDB entries.
pub fn parse_slack_leveldb(
    entries: &[LevelDbEntry],
    config: &ParseConfig,
    cancelled: &AtomicBool,
) -> Result<ParsedOutput, PluginError> {
    check(cancelled)?;
    let mut ctx = SlackContext::default();
    let mut decoded_entries: Vec<(&LevelDbEntry, String, Vec<Value>)> = Vec::new();

    // Pass 1: decode entries and build user/channel/team lookup maps for enrichment.
    for entry in entries {
        check(cancelled)?;
        let (_origin, key_name) = decode_local_storage_key(&entry.key);
        let values = decode_entry_json_values(&entry.value);
        if values.is_empty() {
            continue;
        }
        for val in &values {
            collect_slack_context(val, 0, &mut ctx);
        }
        decoded_entries.push((entry, key_name, values));
    }

    // Pass 2: extract accounts, channels, and messages with enriched names.
    let mut out = ParsedOutput::default();
    for (entry, key_name, values) in &decoded_entries {
        check(cancelled)?;
        let key_lower = key_name.to_ascii_lowercase();
        let is_draft_key = key_lower.contains("draft");
        let storage_format = match entry.container {
            crate::leveldb::LevelDbContainer::Log => "slack_leveldb_log",
            crate::leveldb::LevelDbContainer::Table => "slack_leveldb_table",
        };
        for val in values {
            extract_slack_value(
                val,
                0,
                is_draft_key,
                entry.deleted,
                storage_format,
                &entry.member_name,
                config.max_records,
                cancelled,
                &mut ctx,
                &mut out,
            )?;
        }
    }

    Ok(out)
}

fn collect_slack_context(val: &Value, depth: usize, ctx: &mut SlackContext) {
    if depth > MAX_RECURSION_DEPTH {
        return;
    }
    match val {
        Value::Array(items) => {
            for item in items {
                collect_slack_context(item, depth + 1, ctx);
            }
        }
        Value::Object(obj) => {
            // Team / workspace map (e.g. localConfig_v2.teams)
            if let Some(teams) = obj.get("teams").and_then(Value::as_object) {
                for (tid, tval) in teams {
                    if let Some(tobj) = tval.as_object() {
                        if let Some(name) = first_str(tobj, &["name", "domain"]) {
                            ctx.teams.insert(tid.clone(), name.clone());
                            if ctx.default_team.is_none() {
                                ctx.default_team = Some(name);
                            }
                        }
                    }
                }
            }
            if let Some(id) = obj.get("id").and_then(Value::as_str) {
                if looks_like_slack_team_id(id) {
                    if let Some(name) = first_str(obj, &["name", "domain"]) {
                        ctx.teams.insert(id.to_owned(), name.clone());
                        if ctx.default_team.is_none() {
                            ctx.default_team = Some(name);
                        }
                    }
                } else if looks_like_slack_user_id(id) {
                    let display = obj
                        .get("profile")
                        .and_then(Value::as_object)
                        .and_then(|p| {
                            first_str(p, &["display_name", "real_name", "display_name_normalized"])
                        })
                        .or_else(|| first_str(obj, &["real_name", "name", "display_name"]));
                    if let Some(name) = display {
                        ctx.users.insert(id.to_owned(), name);
                    }
                } else if looks_like_slack_channel_id(id) {
                    let cname = first_str(obj, &["name", "name_normalized"]);
                    let tid = first_str(obj, &["team_id", "context_team_id"]);
                    if cname.is_some() || tid.is_some() {
                        ctx.channels.insert(id.to_owned(), (cname, tid));
                    }
                }
            }
            for child in obj.values() {
                if matches!(child, Value::Object(_) | Value::Array(_)) {
                    collect_slack_context(child, depth + 1, ctx);
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_slack_value(
    val: &Value,
    depth: usize,
    is_draft_context: bool,
    entry_deleted: bool,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    cancelled: &AtomicBool,
    ctx: &mut SlackContext,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    check(cancelled)?;
    if depth > MAX_RECURSION_DEPTH {
        return Ok(());
    }
    match val {
        Value::Array(items) => {
            for item in items {
                extract_slack_value(
                    item,
                    depth + 1,
                    is_draft_context,
                    entry_deleted,
                    storage_format,
                    member_name,
                    max_records,
                    cancelled,
                    ctx,
                    out,
                )?;
            }
            Ok(())
        }
        Value::Object(obj) => {
            // 1. Slack localConfig_v2 `teams` / `workspaces` map
            for container_key in ["teams", "workspaces"] {
                if let Some(container) = obj.get(container_key) {
                    extract_workspace_collection(
                        container,
                        storage_format,
                        Some(member_name),
                        max_records,
                        cancelled,
                        &mut ctx.seen_accounts,
                        out,
                    )?;
                }
            }

            // 2. Slack message object
            if is_slack_message_object(obj, is_draft_context) {
                extract_slack_message(
                    obj,
                    is_draft_context,
                    entry_deleted,
                    storage_format,
                    member_name,
                    max_records,
                    ctx,
                    out,
                )?;
                return Ok(());
            }

            // 3. Slack channel / conversation object
            if is_slack_channel_object(obj) {
                extract_slack_channel(obj, storage_format, member_name, max_records, ctx, out)?;
                return Ok(());
            }

            // 4. Slack user / account object
            if is_slack_user_object(obj) {
                extract_slack_user(obj, storage_format, member_name, max_records, ctx, out)?;
                return Ok(());
            }

            // 5. Recurse into nested collections (e.g. `{ "messages": [...], "channels": [...] }`)
            for (k, child) in obj {
                if matches!(child, Value::Object(_) | Value::Array(_)) {
                    let child_draft = is_draft_context || k.to_ascii_lowercase().contains("draft");
                    extract_slack_value(
                        child,
                        depth + 1,
                        child_draft,
                        entry_deleted,
                        storage_format,
                        member_name,
                        max_records,
                        cancelled,
                        ctx,
                        out,
                    )?;
                }
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn is_slack_message_object(obj: &Map<String, Value>, is_draft_context: bool) -> bool {
    let has_slack_ts = obj
        .get("ts")
        .and_then(Value::as_str)
        .and_then(slack_ts_to_utc)
        .is_some();
    let has_body_or_files = obj.get("text").and_then(Value::as_str).is_some()
        || obj.get("blocks").and_then(Value::as_array).is_some()
        || obj.get("files").and_then(Value::as_array).is_some();
    let is_message_type = obj
        .get("type")
        .and_then(Value::as_str)
        .is_none_or(|t| t == "message" || t == "draft");

    if has_slack_ts && has_body_or_files && is_message_type {
        // Guard against Matrix/Discord objects accidentally matching
        if obj.contains_key("origin_server_ts") || obj.contains_key("event_id") {
            return false;
        }
        return true;
    }

    if is_draft_context
        && (obj.get("text").and_then(Value::as_str).is_some()
            || obj.get("blocks").and_then(Value::as_array).is_some())
        && (obj.contains_key("destinations")
            || obj.contains_key("channel")
            || obj.contains_key("channel_id")
            || obj.contains_key("client_draft_id"))
    {
        return true;
    }

    false
}

#[allow(clippy::too_many_arguments)]
fn extract_slack_message(
    obj: &Map<String, Value>,
    is_draft_context: bool,
    entry_deleted: bool,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    ctx: &mut SlackContext,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let ts_raw = first_str(obj, &["ts"]);
    let timestamp = ts_raw
        .as_deref()
        .and_then(slack_ts_to_utc)
        .or_else(|| first_timestamp(obj, &["date_created", "date_updated", "timestamp"]));
    let ts_source = if ts_raw.as_deref().and_then(slack_ts_to_utc).is_some() {
        Some("slack_ts".to_owned())
    } else {
        None
    };

    let channel_id = first_str(obj, &["channel", "channel_id", "channelId"]).or_else(|| {
        obj.get("destinations")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_object)
            .and_then(|d| first_str(d, &["channel_id", "channel"]))
    });
    let sender_id = first_str(obj, &["user", "user_id", "bot_id"]);
    let message_id = first_str(obj, &["client_msg_id", "client_draft_id"]).or_else(|| ts_raw.clone());
    let thread_id = first_str(obj, &["thread_ts"]);

    let mut body = first_str(obj, &["text"]).unwrap_or_default();
    if body.is_empty() {
        if let Some(blocks) = obj.get("blocks").and_then(Value::as_array) {
            body = extract_slack_blocks_text(blocks);
        }
    }

    let attachment_names = obj
        .get("files")
        .and_then(Value::as_array)
        .map(|files| {
            files
                .iter()
                .filter_map(Value::as_object)
                .filter_map(|f| first_str(f, &["name", "title"]))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let subtype = first_str(obj, &["subtype"]);
    let is_deleted = entry_deleted
        || obj.get("deleted").and_then(Value::as_bool).unwrap_or(false)
        || obj.get("is_deleted").and_then(Value::as_bool).unwrap_or(false)
        || matches!(
            subtype.as_deref(),
            Some("tombstone" | "message_deleted")
        );
    let is_draft = is_draft_context
        || obj.get("is_draft").and_then(Value::as_bool).unwrap_or(false)
        || obj.get("type").and_then(Value::as_str) == Some("draft")
        || obj.contains_key("client_draft_id");

    let dedup_key = format!(
        "{}|{}|{}|{}|{}",
        channel_id.as_deref().unwrap_or(""),
        message_id.as_deref().unwrap_or(""),
        sender_id.as_deref().unwrap_or(""),
        is_deleted,
        &body[..body.len().min(64)]
    );
    if !ctx.seen_messages.insert(dedup_key) {
        return Ok(());
    }

    let sender_name = first_str(obj, &["username", "user_name"]).or_else(|| {
        sender_id
            .as_deref()
            .and_then(|uid| ctx.users.get(uid).cloned())
    });

    let (channel_name, channel_team_id) = channel_id
        .as_deref()
        .and_then(|cid| ctx.channels.get(cid).cloned())
        .unwrap_or((None, None));

    let team_id = first_str(obj, &["team", "team_id"]).or(channel_team_id);
    let workspace_or_guild = team_id
        .as_deref()
        .and_then(|tid| ctx.teams.get(tid).cloned())
        .or(team_id)
        .or_else(|| ctx.default_team.clone());

    out.push_message(
        ExtractedMessage {
            app: ChatApp::Slack,
            message_id,
            channel_id,
            channel_name,
            workspace_or_guild,
            sender_id,
            sender_name,
            body,
            timestamp,
            thread_id,
            attachment_names,
            is_draft,
            is_deleted,
            msgtype: subtype,
            timestamp_source: ts_source,
            storage_format,
            member: Some(member_name.to_owned()),
            cache_url: None,
        },
        max_records,
    )
}

fn extract_slack_blocks_text(blocks: &[Value]) -> String {
    let mut parts = Vec::new();
    for block in blocks {
        collect_block_text(block, 0, &mut parts);
        if parts.len() >= 64 {
            break;
        }
    }
    parts.join(" ")
}

fn collect_block_text(val: &Value, depth: usize, parts: &mut Vec<String>) {
    if depth > 10 || parts.len() >= 64 {
        return;
    }
    match val {
        Value::Object(obj) => {
            if let Some(Value::String(t)) = obj.get("text") {
                if !t.trim().is_empty() {
                    parts.push(t.trim().to_owned());
                }
            }
            for key in ["elements", "text"] {
                if let Some(child) = obj.get(key) {
                    if matches!(child, Value::Object(_) | Value::Array(_)) {
                        collect_block_text(child, depth + 1, parts);
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_block_text(item, depth + 1, parts);
            }
        }
        _ => {}
    }
}

fn is_slack_channel_object(obj: &Map<String, Value>) -> bool {
    let Some(id) = obj.get("id").and_then(Value::as_str) else {
        return false;
    };
    if !looks_like_slack_channel_id(id) {
        return false;
    }
    obj.contains_key("is_channel")
        || obj.contains_key("is_group")
        || obj.contains_key("is_im")
        || obj.contains_key("is_mpim")
        || obj.contains_key("is_private")
        || obj.contains_key("topic")
        || obj.contains_key("purpose")
        || obj.contains_key("num_members")
        || obj.get("name").and_then(Value::as_str).is_some()
}

fn extract_slack_channel(
    obj: &Map<String, Value>,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    ctx: &mut SlackContext,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let Some(id) = first_str(obj, &["id"]) else {
        return Ok(());
    };
    if !ctx.seen_channels.insert(id.clone()) {
        return Ok(());
    }
    let channel_name = first_str(obj, &["name", "name_normalized"]);
    let channel_type = if obj.get("is_im").and_then(Value::as_bool) == Some(true) || id.starts_with('D') {
        Some("dm".to_owned())
    } else if obj.get("is_mpim").and_then(Value::as_bool) == Some(true) {
        Some("group_dm".to_owned())
    } else if obj.get("is_private").and_then(Value::as_bool) == Some(true)
        || obj.get("is_group").and_then(Value::as_bool) == Some(true)
        || id.starts_with('G')
    {
        Some("private_channel".to_owned())
    } else {
        Some("public_channel".to_owned())
    };
    let topic = obj
        .get("topic")
        .and_then(|v| match v {
            Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
            Value::Object(m) => first_str(m, &["value"]),
            _ => None,
        })
        .or_else(|| {
            obj.get("purpose").and_then(|v| match v {
                Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
                Value::Object(m) => first_str(m, &["value"]),
                _ => None,
            })
        });
    let member_count = obj
        .get("num_members")
        .or_else(|| obj.get("member_count"))
        .and_then(Value::as_u64);
    let team_id = first_str(obj, &["team_id", "context_team_id"]);
    let workspace_or_guild = team_id
        .as_deref()
        .and_then(|tid| ctx.teams.get(tid).cloned())
        .or(team_id)
        .or_else(|| ctx.default_team.clone());
    let timestamp = first_timestamp(obj, &["created", "updated", "latest"]);

    out.push_channel(
        ExtractedChannel {
            app: ChatApp::Slack,
            channel_id: Some(id),
            channel_name,
            workspace_or_guild,
            channel_type,
            topic,
            member_count,
            timestamp,
            storage_format,
            member: Some(member_name.to_owned()),
            cache_url: None,
        },
        max_records,
    )
}

fn is_slack_user_object(obj: &Map<String, Value>) -> bool {
    let Some(id) = obj.get("id").and_then(Value::as_str) else {
        return false;
    };
    if !looks_like_slack_user_id(id) {
        return false;
    }
    obj.get("profile").and_then(Value::as_object).is_some()
        || obj.contains_key("real_name")
        || obj.contains_key("team_id")
        || obj.contains_key("email")
}

fn extract_slack_user(
    obj: &Map<String, Value>,
    storage_format: &'static str,
    member_name: &str,
    max_records: usize,
    ctx: &mut SlackContext,
    out: &mut ParsedOutput,
) -> Result<(), PluginError> {
    let Some(id) = first_str(obj, &["id"]) else {
        return Ok(());
    };
    if !ctx.seen_accounts.insert(id.clone()) {
        return Ok(());
    }
    let profile = obj.get("profile").and_then(Value::as_object);
    let username = first_str(obj, &["name", "username"]);
    let display_name = profile
        .and_then(|p| first_str(p, &["display_name", "real_name"]))
        .or_else(|| first_str(obj, &["real_name", "display_name"]));
    let email = profile
        .and_then(|p| first_str(p, &["email"]))
        .or_else(|| first_str(obj, &["email"]));
    let team_id = first_str(obj, &["team_id"]);
    let workspace_or_homeserver = team_id
        .as_deref()
        .and_then(|tid| ctx.teams.get(tid).cloned())
        .or(team_id)
        .or_else(|| ctx.default_team.clone());
    let timestamp = first_timestamp(obj, &["updated", "created"]);

    let (auth_token, refresh_token, auth_cookie, has_auth_token) = extract_object_tokens(obj);

    out.push_account(
        ExtractedAccount {
            app: ChatApp::Slack,
            account_id: Some(id),
            username,
            display_name,
            email,
            workspace_or_homeserver,
            device_id: None,
            has_auth_token,
            auth_token,
            refresh_token,
            auth_cookie,
            crypto_pickle_key: None,
            additional_auth_tokens: Vec::new(),
            timestamp,
            os_metadata: None,
            build_metadata: None,
            storage_format,
            member: Some(member_name.to_owned()),
            cache_url: None,
        },
        max_records,
    )
}

fn looks_like_slack_team_id(s: &str) -> bool {
    (s.starts_with('T') || s.starts_with('E'))
        && s.len() >= 6
        && s.len() <= 24
        && s[1..].bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn looks_like_slack_user_id(s: &str) -> bool {
    (s.starts_with('U') || s.starts_with('W'))
        && s.len() >= 6
        && s.len() <= 24
        && s[1..].bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn looks_like_slack_channel_id(s: &str) -> bool {
    (s.starts_with('C') || s.starts_with('G') || s.starts_with('D'))
        && s.len() >= 6
        && s.len() <= 24
        && s[1..].bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

fn extract_object_tokens(
    obj: &Map<String, Value>,
) -> (Option<String>, Option<String>, Option<String>, bool) {
    let mut auth_token = first_str(
        obj,
        &[
            "token",
            "auth_token",
            "authToken",
            "access_token",
            "accessToken",
            "session_token",
            "sessionToken",
            "enterprise_token",
            "enterpriseToken",
            "xoxc",
        ],
    );
    let refresh_token = first_str(obj, &["refresh_token", "refreshToken"]);
    let auth_cookie = first_str(obj, &["cookie", "xoxd"]);
    let mut has_any = auth_token.is_some() || refresh_token.is_some() || auth_cookie.is_some();

    for (k, v) in obj {
        if is_sensitive_token_key(k) {
            match v {
                Value::String(s) if !s.trim().is_empty() && s.trim() != "null" => {
                    has_any = true;
                    if auth_token.is_none()
                        && !k.eq_ignore_ascii_case("cookie")
                        && !k.eq_ignore_ascii_case("xoxd")
                        && !k.to_ascii_lowercase().contains("refresh")
                    {
                        auth_token = Some(s.trim().to_owned());
                    }
                }
                Value::Object(m) if !m.is_empty() => {
                    has_any = true;
                }
                _ => {}
            }
        }
    }
    (auth_token, refresh_token, auth_cookie, has_any)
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
