//! Dynamic Zoom SQLite table discovery and row extraction.
//!
//! Uses `sqlite_master` and `pragma_table_info` to adapt across Zoom client
//! versions without hardcoding a single schema revision.

use crate::{
    Artifact, ArtifactSink, ParseStats, PluginError, Provenance, check_cancelled,
    sqlite::{quote_ident, table_columns, table_has_rowid},
};
use rusqlite::{Connection, types::ValueRef};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::atomic::AtomicBool};

const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_FIELD_BYTES: usize = (isize::MAX - 1) as usize;
const MAX_PARTICIPANTS: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableKind {
    Kv,
    Contact,
    Conversation,
    Message,
    Meeting,
}

pub struct TableScanContext<'a> {
    pub source: &'a str,
    pub input_id: &'a str,
    pub operation: &'a str,
    pub parser: &'a str,
    pub parser_version: &'a str,
    pub sha256: &'a str,
    pub max_rows_per_table: usize,
    pub wal_replayed: bool,
}

impl TableScanContext<'_> {
    fn provenance(&self, table_name: &str, sqlite_rowid: i64) -> Provenance {
        Provenance {
            source: self.source.to_owned(),
            input_id: self.input_id.to_owned(),
            operation: self.operation.to_owned(),
            parser: self.parser.to_owned(),
            parser_version: self.parser_version.to_owned(),
            sha256: self.sha256.to_owned(),
            table_name: table_name.to_owned(),
            sqlite_rowid,
        }
    }
}

pub fn classify_table(name: &str) -> Option<TableKind> {
    let lower = name.to_ascii_lowercase();

    // Skip SQLite FTS3/4/5 shadow tables so they do not duplicate or garble rows.
    for suffix in [
        "_content",
        "_segments",
        "_segdir",
        "_docsize",
        "_stat",
        "_idx",
        "_data",
        "_config",
    ] {
        if lower.ends_with(suffix) {
            return None;
        }
    }

    if matches!(lower.as_str(), "zoom_kv" | "zoom_conf_kv")
        || lower.starts_with("zoom_kv_")
        || lower.starts_with("zoom_conf_kv_")
    {
        return Some(TableKind::Kv);
    }

    if lower.starts_with("zoom_mm_message")
        || lower.starts_with("zoom_chat_message")
        || matches!(lower.as_str(), "messages" | "zoom_messages" | "chat_messages")
    {
        return Some(TableKind::Message);
    }

    if matches!(
        lower.as_str(),
        "zoom_mm_buddy" | "zoom_buddy" | "contacts" | "zoom_contacts"
    ) || lower.starts_with("zoom_mm_buddy_")
        || lower.starts_with("zoom_buddy_")
        || lower.starts_with("zoom_contact_")
    {
        return Some(TableKind::Contact);
    }

    if matches!(
        lower.as_str(),
        "zoom_mm_session" | "zoom_mm_channel" | "zoom_sessions" | "channels" | "zoom_channels"
    ) || lower.starts_with("zoom_mm_session_")
        || lower.starts_with("zoom_mm_channel_")
        || lower.starts_with("zoom_chat_session")
    {
        return Some(TableKind::Conversation);
    }

    if matches!(
        lower.as_str(),
        "zoom_meeting_history"
            | "meeting_history"
            | "zoom_call_history"
            | "call_history"
            | "meetings"
            | "zoom_meetings"
            | "zoom_calls"
    ) || lower.starts_with("zoom_meeting_")
        || lower.starts_with("zoom_call_history_")
    {
        return Some(TableKind::Meeting);
    }

    None
}

pub fn scan_table(
    conn: &Connection,
    table_name: &str,
    kind: TableKind,
    ctx: &TableScanContext<'_>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<bool, PluginError> {
    check_cancelled(cancelled)?;
    let columns = table_columns(conn, table_name)?;
    if columns.is_empty() {
        return Ok(false);
    }
    let col_map: HashMap<String, String> = columns
        .iter()
        .map(|c| (c.to_ascii_lowercase(), c.clone()))
        .collect();
    let has_rowid = table_has_rowid(conn, table_name);

    match kind {
        TableKind::Kv => scan_kv_table(conn, table_name, &col_map, has_rowid, ctx, cancelled, sink, stats),
        TableKind::Contact => {
            scan_contact_table(conn, table_name, &col_map, has_rowid, ctx, cancelled, sink, stats)
        }
        TableKind::Conversation => scan_conversation_table(
            conn, table_name, &col_map, has_rowid, ctx, cancelled, sink, stats,
        ),
        TableKind::Message => {
            scan_message_table(conn, table_name, &col_map, has_rowid, ctx, cancelled, sink, stats)
        }
        TableKind::Meeting => {
            scan_meeting_table(conn, table_name, &col_map, has_rowid, ctx, cancelled, sink, stats)
        }
    }
}

fn resolve_col<'a>(col_map: &'a HashMap<String, String>, candidates: &[&str]) -> Option<&'a str> {
    candidates
        .iter()
        .find_map(|c| col_map.get(*c).map(String::as_str))
}

fn sql_expr(col: Option<&str>) -> String {
    col.map(quote_ident).unwrap_or_else(|| "NULL".to_owned())
}

fn build_select(table_name: &str, has_rowid: bool, exprs: &[String]) -> String {
    let rowid_expr = if has_rowid { "rowid" } else { "NULL" };
    let order = if has_rowid { " ORDER BY rowid" } else { "" };
    format!(
        "SELECT {rowid_expr}, {} FROM {}{order} LIMIT ?1",
        exprs.join(", "),
        quote_ident(table_name)
    )
}

fn base_attributes(table_name: &str, sqlite_rowid: i64) -> Map<String, Value> {
    let mut attrs = Map::new();
    attrs.insert("app".into(), Value::String("Zoom".into()));
    attrs.insert("table_name".into(), Value::String(table_name.to_owned()));
    attrs.insert("sqlite_rowid".into(), Value::Number(sqlite_rowid.into()));
    attrs
}

fn opt_str(value: Option<String>) -> Value {
    value.map(Value::String).unwrap_or(Value::Null)
}

fn opt_i64(value: Option<i64>) -> Value {
    value.map(Value::from).unwrap_or(Value::Null)
}

fn opt_bool(value: Option<bool>) -> Value {
    value.map(Value::Bool).unwrap_or(Value::Null)
}

#[allow(clippy::too_many_arguments)]
fn scan_kv_table(
    conn: &Connection,
    table_name: &str,
    col_map: &HashMap<String, String>,
    has_rowid: bool,
    ctx: &TableScanContext<'_>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<bool, PluginError> {
    let key_col = resolve_col(
        col_map,
        &["key", "k", "name", "item_key", "setting_key", "pref_key"],
    );
    let val_col = resolve_col(
        col_map,
        &["value", "v", "val", "item_value", "setting_value", "pref_value"],
    );
    if key_col.is_none() || val_col.is_none() {
        return Ok(false);
    }
    let section_col = resolve_col(
        col_map,
        &["section", "sec", "category", "group", "namespace", "domain"],
    );
    let ts_col = resolve_col(
        col_map,
        &[
            "updated_at",
            "update_time",
            "modified_time",
            "timestamp",
            "time",
            "last_modified",
        ],
    );

    let sql = build_select(
        table_name,
        has_rowid,
        &[
            sql_expr(key_col),
            sql_expr(val_col),
            sql_expr(section_col),
            sql_expr(ts_col),
        ],
    );
    let limit = ctx.max_rows_per_table;
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt
        .query([(limit as i64).saturating_add(1)])
        .map_err(|_| PluginError::MalformedSqlite)?;

    let mut emitted = 0usize;
    let mut synthetic_rowid = 0i64;
    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        check_cancelled(cancelled)?;
        if emitted >= limit {
            record_truncation(table_name, limit, sink, stats)?;
            break;
        }
        synthetic_rowid += 1;
        let sqlite_rowid = read_rowid(row.get_ref(0), synthetic_rowid);

        let Some(key) = read_opt_string(row.get_ref(1), MAX_FIELD_BYTES, false) else {
            continue;
        };
        let section = read_opt_string(row.get_ref(3), MAX_FIELD_BYTES, false);
        let row_ts = parse_timestamp_ref(row.get_ref(4)).0;

        let mut attrs = base_attributes(table_name, sqlite_rowid);
        attrs.insert("section".into(), opt_str(section.clone()));
        attrs.insert("key".into(), Value::String(key.clone()));
        attrs.insert(
            "setting_category".into(),
            Value::String(classify_kv_category(&key).to_owned()),
        );

        let raw_val = row.get_ref(2);
        let sensitive_key = is_sensitive_kv_key(section.as_deref(), &key);
        let mut artifact_ts = row_ts;

        if sensitive_key {
            let byte_len = raw_value_byte_len(raw_val);
            attrs.insert("value".into(), Value::Null);
            attrs.insert("redacted".into(), Value::Bool(true));
            attrs.insert(
                "redaction_reason".into(),
                Value::String("sensitive_key".into()),
            );
            attrs.insert("value_byte_len".into(), Value::from(byte_len as u64));
            attrs.insert("field_encrypted".into(), Value::Bool(false));
        } else {
            match inspect_payload(raw_val, false, MAX_FIELD_BYTES, true) {
                PayloadOutcome::Empty => {
                    attrs.insert("value".into(), Value::Null);
                    attrs.insert("redacted".into(), Value::Bool(false));
                    attrs.insert("field_encrypted".into(), Value::Bool(false));
                }
                PayloadOutcome::Encrypted {
                    byte_len,
                    sha256,
                    hint,
                } => {
                    attrs.insert("value".into(), Value::Null);
                    attrs.insert("redacted".into(), Value::Bool(false));
                    attrs.insert("field_encrypted".into(), Value::Bool(true));
                    attrs.insert("value_byte_len".into(), Value::from(byte_len as u64));
                    attrs.insert("value_sha256".into(), Value::String(sha256));
                    attrs.insert("encryption_hint".into(), Value::String(hint.to_owned()));
                }
                PayloadOutcome::Plaintext { text, truncated } => {
                    if is_sensitive_kv_value(&text) {
                        attrs.insert("value".into(), Value::Null);
                        attrs.insert("redacted".into(), Value::Bool(true));
                        attrs.insert(
                            "redaction_reason".into(),
                            Value::String("sensitive_value".into()),
                        );
                        attrs.insert("value_byte_len".into(), Value::from(text.len() as u64));
                        attrs.insert("field_encrypted".into(), Value::Bool(false));
                    } else {
                        if artifact_ts.is_none() && is_timestamp_kv_key(&key) {
                            artifact_ts = parse_timestamp_str(&text).0;
                        }
                        attrs.insert("value".into(), Value::String(text));
                        attrs.insert("redacted".into(), Value::Bool(false));
                        attrs.insert("field_encrypted".into(), Value::Bool(false));
                        if truncated {
                            attrs.insert("value_truncated".into(), Value::Bool(true));
                        }
                    }
                }
            }
        }

        let artifact = Artifact {
            artifact_type: "app.setting".into(),
            category: "application".into(),
            timestamp: artifact_ts,
            attributes: attrs,
            provenance: ctx.provenance(table_name, sqlite_rowid),
            sensitivity: "private".into(),
        };
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.settings += 1;
        emitted += 1;
    }

    stats.tables_scanned += 1;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn scan_contact_table(
    conn: &Connection,
    table_name: &str,
    col_map: &HashMap<String, String>,
    has_rowid: bool,
    ctx: &TableScanContext<'_>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<bool, PluginError> {
    let jid_col = resolve_col(
        col_map,
        &[
            "jid",
            "buddy_jid",
            "user_jid",
            "contact_jid",
            "xmpp_jid",
            "id",
        ],
    );
    let email_col = resolve_col(col_map, &["email", "mail", "user_email", "email_address"]);
    let display_name_col = resolve_col(
        col_map,
        &[
            "display_name",
            "screen_name",
            "screenname",
            "name",
            "full_name",
            "fullname",
            "nick_name",
            "nickname",
        ],
    );
    let first_name_col = resolve_col(col_map, &["first_name", "firstname"]);
    let last_name_col = resolve_col(col_map, &["last_name", "lastname"]);
    let phone_col = resolve_col(
        col_map,
        &["phone", "phone_number", "mobile", "telephone", "phone_no"],
    );
    let dept_col = resolve_col(col_map, &["department", "dept"]);
    let company_col = resolve_col(
        col_map,
        &["company", "company_name", "organization", "org", "org_name"],
    );
    let external_col = resolve_col(
        col_map,
        &["is_external", "external", "is_external_contact", "isexternal"],
    );
    let ts_col = resolve_col(
        col_map,
        &[
            "updated_at",
            "update_time",
            "last_modified",
            "created_at",
            "timestamp",
        ],
    );

    if jid_col.is_none() && email_col.is_none() && display_name_col.is_none() {
        return Ok(false);
    }

    let sql = build_select(
        table_name,
        has_rowid,
        &[
            sql_expr(jid_col),
            sql_expr(email_col),
            sql_expr(display_name_col),
            sql_expr(first_name_col),
            sql_expr(last_name_col),
            sql_expr(phone_col),
            sql_expr(dept_col),
            sql_expr(company_col),
            sql_expr(external_col),
            sql_expr(ts_col),
        ],
    );
    let limit = ctx.max_rows_per_table;
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt
        .query([(limit as i64).saturating_add(1)])
        .map_err(|_| PluginError::MalformedSqlite)?;

    let mut emitted = 0usize;
    let mut synthetic_rowid = 0i64;
    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        check_cancelled(cancelled)?;
        if emitted >= limit {
            record_truncation(table_name, limit, sink, stats)?;
            break;
        }
        synthetic_rowid += 1;
        let sqlite_rowid = read_rowid(row.get_ref(0), synthetic_rowid);

        let jid = read_opt_string(row.get_ref(1), MAX_FIELD_BYTES, false);
        let email = read_opt_string(row.get_ref(2), MAX_FIELD_BYTES, false);
        let mut display_name = read_opt_string(row.get_ref(3), MAX_FIELD_BYTES, false);
        if display_name.is_none() {
            let first = read_opt_string(row.get_ref(4), MAX_FIELD_BYTES, false);
            let last = read_opt_string(row.get_ref(5), MAX_FIELD_BYTES, false);
            display_name = match (first, last) {
                (Some(f), Some(l)) => Some(format!("{f} {l}")),
                (Some(f), None) => Some(f),
                (None, Some(l)) => Some(l),
                (None, None) => None,
            };
        }
        let phone = read_opt_string(row.get_ref(6), MAX_FIELD_BYTES, false);
        let department = read_opt_string(row.get_ref(7), MAX_FIELD_BYTES, false);
        let company = read_opt_string(row.get_ref(8), MAX_FIELD_BYTES, false);
        let is_external = read_opt_bool(row.get_ref(9));
        let ts = parse_timestamp_ref(row.get_ref(10)).0;

        if jid.is_none() && email.is_none() && display_name.is_none() && phone.is_none() {
            continue;
        }

        let mut attrs = base_attributes(table_name, sqlite_rowid);
        attrs.insert("jid".into(), opt_str(jid));
        attrs.insert("email".into(), opt_str(email));
        attrs.insert("display_name".into(), opt_str(display_name));
        attrs.insert("phone".into(), opt_str(phone));
        attrs.insert("department".into(), opt_str(department));
        attrs.insert("company".into(), opt_str(company));
        attrs.insert("is_external".into(), opt_bool(is_external));

        let artifact = Artifact {
            artifact_type: "chat.contact".into(),
            category: "Communications".into(),
            timestamp: ts,
            attributes: attrs,
            provenance: ctx.provenance(table_name, sqlite_rowid),
            sensitivity: "private".into(),
        };
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.contacts += 1;
        emitted += 1;
    }

    stats.tables_scanned += 1;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn scan_conversation_table(
    conn: &Connection,
    table_name: &str,
    col_map: &HashMap<String, String>,
    has_rowid: bool,
    ctx: &TableScanContext<'_>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<bool, PluginError> {
    let session_id_col = resolve_col(
        col_map,
        &[
            "session_id",
            "sessionid",
            "channel_id",
            "channelid",
            "jid",
            "group_id",
            "groupid",
            "conversation_id",
            "id",
        ],
    );
    let name_col = resolve_col(
        col_map,
        &[
            "name",
            "channel_name",
            "session_name",
            "group_name",
            "title",
            "display_name",
            "topic",
            "subject",
        ],
    );
    let topic_col = resolve_col(col_map, &["topic", "subject", "description", "desc"]);
    let type_col = resolve_col(
        col_map,
        &[
            "session_type",
            "sessiontype",
            "channel_type",
            "type",
            "group_type",
            "chat_type",
            "is_group",
        ],
    );
    let member_count_col = resolve_col(
        col_map,
        &[
            "member_count",
            "membercount",
            "members_count",
            "participant_count",
            "user_count",
        ],
    );
    let last_msg_col = resolve_col(
        col_map,
        &[
            "last_message_time",
            "last_msg_time",
            "lastmessagetime",
            "last_time",
            "update_time",
            "updated_at",
            "modify_time",
            "timestamp",
        ],
    );

    if session_id_col.is_none() && name_col.is_none() {
        return Ok(false);
    }

    let sql = build_select(
        table_name,
        has_rowid,
        &[
            sql_expr(session_id_col),
            sql_expr(name_col),
            sql_expr(topic_col),
            sql_expr(type_col),
            sql_expr(member_count_col),
            sql_expr(last_msg_col),
        ],
    );
    let limit = ctx.max_rows_per_table;
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt
        .query([(limit as i64).saturating_add(1)])
        .map_err(|_| PluginError::MalformedSqlite)?;

    let mut emitted = 0usize;
    let mut synthetic_rowid = 0i64;
    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        check_cancelled(cancelled)?;
        if emitted >= limit {
            record_truncation(table_name, limit, sink, stats)?;
            break;
        }
        synthetic_rowid += 1;
        let sqlite_rowid = read_rowid(row.get_ref(0), synthetic_rowid);

        let session_id = read_opt_string(row.get_ref(1), MAX_FIELD_BYTES, false);
        let name = read_opt_string(row.get_ref(2), MAX_FIELD_BYTES, false);
        let topic = read_opt_string(row.get_ref(3), MAX_FIELD_BYTES, false);
        let session_type = read_session_type(row.get_ref(4));
        let member_count = read_opt_i64(row.get_ref(5));
        let (last_message_time, _) = parse_timestamp_ref(row.get_ref(6));

        if session_id.is_none() && name.is_none() && topic.is_none() {
            continue;
        }

        let mut attrs = base_attributes(table_name, sqlite_rowid);
        attrs.insert("session_id".into(), opt_str(session_id));
        attrs.insert("name".into(), opt_str(name));
        attrs.insert("topic".into(), opt_str(topic));
        attrs.insert("session_type".into(), opt_str(session_type));
        attrs.insert("member_count".into(), opt_i64(member_count));
        attrs.insert("last_message_time".into(), opt_str(last_message_time.clone()));

        let artifact = Artifact {
            artifact_type: "chat.conversation".into(),
            category: "Communications".into(),
            timestamp: last_message_time,
            attributes: attrs,
            provenance: ctx.provenance(table_name, sqlite_rowid),
            sensitivity: "private".into(),
        };
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.conversations += 1;
        emitted += 1;
    }

    stats.tables_scanned += 1;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn scan_message_table(
    conn: &Connection,
    table_name: &str,
    col_map: &HashMap<String, String>,
    has_rowid: bool,
    ctx: &TableScanContext<'_>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<bool, PluginError> {
    let msg_id_col = resolve_col(
        col_map,
        &[
            "message_id",
            "messageid",
            "msg_id",
            "msgid",
            "guid",
            "msg_guid",
            "svr_msg_id",
            "id",
        ],
    );
    let session_id_col = resolve_col(
        col_map,
        &[
            "session_id",
            "sessionid",
            "channel_id",
            "channelid",
            "conversation_id",
            "chat_id",
            "group_id",
            "to_jid",
        ],
    );
    let sender_jid_col = resolve_col(
        col_map,
        &[
            "sender_jid",
            "senderjid",
            "sender",
            "sender_id",
            "from_jid",
            "fromjid",
            "author_jid",
            "user_jid",
        ],
    );
    let sender_name_col = resolve_col(
        col_map,
        &[
            "sender_name",
            "sendername",
            "sender_display_name",
            "from_name",
            "author_name",
            "screen_name",
            "display_name",
        ],
    );
    let body_col = resolve_col(
        col_map,
        &[
            "body",
            "message",
            "msg",
            "text",
            "content",
            "msg_body",
            "message_body",
            "plain_text",
            "data",
        ],
    );
    let ts_col = resolve_col(
        col_map,
        &[
            "timestamp",
            "time",
            "send_time",
            "sendtime",
            "create_time",
            "createtime",
            "sent_at",
            "created_at",
            "msg_time",
            "svr_time",
            "date",
        ],
    );
    let msg_type_col = resolve_col(
        col_map,
        &[
            "message_type",
            "messagetype",
            "msg_type",
            "msgtype",
            "type",
            "content_type",
        ],
    );
    let edited_col = resolve_col(col_map, &["is_edited", "isedited", "edited", "has_edited"]);
    let deleted_col = resolve_col(
        col_map,
        &[
            "is_deleted",
            "isdeleted",
            "deleted",
            "is_recalled",
            "recalled",
            "is_revoked",
        ],
    );
    let reply_col = resolve_col(
        col_map,
        &[
            "reply_to",
            "replyto",
            "thread_id",
            "threadid",
            "parent_message_id",
            "parent_msg_id",
            "quote_msg_id",
            "reply_msg_id",
        ],
    );
    let enc_col = resolve_col(
        col_map,
        &[
            "is_encrypted",
            "encrypted",
            "encrypt_type",
            "e2e_flag",
            "enc_flag",
        ],
    );

    if body_col.is_none() && msg_id_col.is_none() && sender_jid_col.is_none() {
        return Ok(false);
    }

    let sql = build_select(
        table_name,
        has_rowid,
        &[
            sql_expr(msg_id_col),
            sql_expr(session_id_col),
            sql_expr(sender_jid_col),
            sql_expr(sender_name_col),
            sql_expr(body_col),
            sql_expr(ts_col),
            sql_expr(msg_type_col),
            sql_expr(edited_col),
            sql_expr(deleted_col),
            sql_expr(reply_col),
            sql_expr(enc_col),
        ],
    );
    let limit = ctx.max_rows_per_table;
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt
        .query([(limit as i64).saturating_add(1)])
        .map_err(|_| PluginError::MalformedSqlite)?;

    let mut emitted = 0usize;
    let mut synthetic_rowid = 0i64;
    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        check_cancelled(cancelled)?;
        if emitted >= limit {
            record_truncation(table_name, limit, sink, stats)?;
            break;
        }
        synthetic_rowid += 1;
        let sqlite_rowid = read_rowid(row.get_ref(0), synthetic_rowid);

        let message_id = read_opt_string(row.get_ref(1), MAX_FIELD_BYTES, false);
        let session_id = read_opt_string(row.get_ref(2), MAX_FIELD_BYTES, false);
        let sender_jid = read_opt_string(row.get_ref(3), MAX_FIELD_BYTES, false);
        let sender_name = read_opt_string(row.get_ref(4), MAX_FIELD_BYTES, false);
        let (timestamp, _) = parse_timestamp_ref(row.get_ref(6));
        let message_type = read_opt_string(row.get_ref(7), 128, false);
        let is_edited = read_opt_bool(row.get_ref(8));
        let is_deleted = read_opt_bool(row.get_ref(9));
        let reply_to = read_opt_string(row.get_ref(10), MAX_FIELD_BYTES, false);
        let explicit_enc = read_opt_bool(row.get_ref(11)).unwrap_or(false);

        let payload = inspect_payload(row.get_ref(5), explicit_enc, MAX_BODY_BYTES, false);
        if message_id.is_none()
            && sender_jid.is_none()
            && matches!(payload, PayloadOutcome::Empty)
        {
            continue;
        }

        let mut attrs = base_attributes(table_name, sqlite_rowid);
        attrs.insert("message_id".into(), opt_str(message_id));
        attrs.insert("session_id".into(), opt_str(session_id));
        attrs.insert("sender_jid".into(), opt_str(sender_jid));
        attrs.insert("sender_name".into(), opt_str(sender_name));
        attrs.insert("timestamp".into(), opt_str(timestamp.clone()));
        attrs.insert("message_type".into(), opt_str(message_type));
        attrs.insert("is_edited".into(), opt_bool(is_edited));
        attrs.insert("is_deleted".into(), opt_bool(is_deleted));
        attrs.insert("reply_to".into(), opt_str(reply_to));

        match payload {
            PayloadOutcome::Empty => {
                attrs.insert("body".into(), Value::Null);
                attrs.insert("field_encrypted".into(), Value::Bool(false));
            }
            PayloadOutcome::Plaintext { text, truncated } => {
                attrs.insert("body".into(), Value::String(text));
                attrs.insert("field_encrypted".into(), Value::Bool(false));
                if truncated {
                    attrs.insert("body_truncated".into(), Value::Bool(true));
                }
            }
            PayloadOutcome::Encrypted {
                byte_len,
                sha256,
                hint,
            } => {
                attrs.insert("body".into(), Value::Null);
                attrs.insert("field_encrypted".into(), Value::Bool(true));
                attrs.insert("body_byte_len".into(), Value::from(byte_len as u64));
                attrs.insert("body_sha256".into(), Value::String(sha256));
                attrs.insert("encryption_hint".into(), Value::String(hint.to_owned()));
            }
        }

        let artifact = Artifact {
            artifact_type: "chat.message".into(),
            category: "Communications".into(),
            timestamp,
            attributes: attrs,
            provenance: ctx.provenance(table_name, sqlite_rowid),
            sensitivity: "private".into(),
        };
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.messages += 1;
        emitted += 1;
    }

    stats.tables_scanned += 1;
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn scan_meeting_table(
    conn: &Connection,
    table_name: &str,
    col_map: &HashMap<String, String>,
    has_rowid: bool,
    ctx: &TableScanContext<'_>,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<bool, PluginError> {
    let meeting_num_col = resolve_col(
        col_map,
        &[
            "meeting_number",
            "meetingnumber",
            "meeting_num",
            "meeting_no",
            "conf_no",
            "confno",
            "meeting_id",
            "meetingid",
            "call_id",
            "id",
        ],
    );
    let meeting_id_col = resolve_col(
        col_map,
        &[
            "meeting_id",
            "meetingid",
            "meeting_uuid",
            "uuid",
            "conf_id",
            "call_id",
            "meeting_number",
        ],
    );
    let topic_col = resolve_col(
        col_map,
        &["topic", "meeting_topic", "title", "subject", "name"],
    );
    let host_name_col = resolve_col(
        col_map,
        &["host_name", "hostname", "host", "organizer_name", "creator_name"],
    );
    let host_id_col = resolve_col(
        col_map,
        &["host_id", "hostid", "host_jid", "organizer_id", "creator_id"],
    );
    let start_col = resolve_col(
        col_map,
        &[
            "start_time",
            "starttime",
            "begin_time",
            "call_start_time",
            "join_time",
            "timestamp",
            "time",
            "created_at",
        ],
    );
    let end_col = resolve_col(
        col_map,
        &[
            "end_time",
            "endtime",
            "finish_time",
            "leave_time",
            "call_end_time",
        ],
    );
    let duration_col = resolve_col(
        col_map,
        &[
            "duration_seconds",
            "duration_sec",
            "duration",
            "call_duration",
            "length",
        ],
    );
    let join_url_col = resolve_col(
        col_map,
        &["join_url", "joinurl", "meeting_url", "url", "invite_url", "link"],
    );
    let participants_col = resolve_col(
        col_map,
        &[
            "participants",
            "attendees",
            "participant_list",
            "members",
            "callee",
            "caller",
        ],
    );

    if meeting_num_col.is_none()
        && meeting_id_col.is_none()
        && topic_col.is_none()
        && start_col.is_none()
    {
        return Ok(false);
    }

    let sql = build_select(
        table_name,
        has_rowid,
        &[
            sql_expr(meeting_num_col),
            sql_expr(meeting_id_col),
            sql_expr(topic_col),
            sql_expr(host_name_col),
            sql_expr(host_id_col),
            sql_expr(start_col),
            sql_expr(end_col),
            sql_expr(duration_col),
            sql_expr(join_url_col),
            sql_expr(participants_col),
        ],
    );
    let limit = ctx.max_rows_per_table;
    let mut stmt = conn.prepare(&sql).map_err(|_| PluginError::MalformedSqlite)?;
    let mut rows = stmt
        .query([(limit as i64).saturating_add(1)])
        .map_err(|_| PluginError::MalformedSqlite)?;

    let mut emitted = 0usize;
    let mut synthetic_rowid = 0i64;
    while let Some(row) = rows.next().map_err(|_| PluginError::MalformedSqlite)? {
        check_cancelled(cancelled)?;
        if emitted >= limit {
            record_truncation(table_name, limit, sink, stats)?;
            break;
        }
        synthetic_rowid += 1;
        let sqlite_rowid = read_rowid(row.get_ref(0), synthetic_rowid);

        let meeting_number = read_opt_string(row.get_ref(1), 256, false);
        let meeting_id = read_opt_string(row.get_ref(2), 256, false);
        let topic = read_opt_string(row.get_ref(3), MAX_FIELD_BYTES, false);
        let host_name = read_opt_string(row.get_ref(4), MAX_FIELD_BYTES, false);
        let host_id = read_opt_string(row.get_ref(5), MAX_FIELD_BYTES, false);
        let (start_time, start_secs) = parse_timestamp_ref(row.get_ref(6));
        let (end_time, end_secs) = parse_timestamp_ref(row.get_ref(7));
        let duration_seconds = read_opt_i64(row.get_ref(8)).or_else(|| {
            match (start_secs, end_secs) {
                (Some(s), Some(e)) if e >= s => Some(e - s),
                _ => None,
            }
        });
        let join_url = read_opt_string(row.get_ref(9), MAX_FIELD_BYTES, false);
        let participants = read_participants(row.get_ref(10));

        if meeting_number.is_none()
            && meeting_id.is_none()
            && topic.is_none()
            && start_time.is_none()
        {
            continue;
        }

        let mut attrs = base_attributes(table_name, sqlite_rowid);
        attrs.insert("meeting_number".into(), opt_str(meeting_number));
        attrs.insert("meeting_id".into(), opt_str(meeting_id));
        attrs.insert("topic".into(), opt_str(topic));
        attrs.insert("host_name".into(), opt_str(host_name));
        attrs.insert("host_id".into(), opt_str(host_id));
        attrs.insert("start_time".into(), opt_str(start_time.clone()));
        attrs.insert("end_time".into(), opt_str(end_time.clone()));
        attrs.insert("duration_seconds".into(), opt_i64(duration_seconds));
        attrs.insert("join_url".into(), opt_str(join_url));
        attrs.insert("participants".into(), participants);

        let artifact = Artifact {
            artifact_type: "chat.call".into(),
            category: "Communications".into(),
            timestamp: start_time.or(end_time),
            attributes: attrs,
            provenance: ctx.provenance(table_name, sqlite_rowid),
            sensitivity: "private".into(),
        };
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.calls += 1;
        emitted += 1;
    }

    stats.tables_scanned += 1;
    Ok(true)
}

fn record_truncation(
    table_name: &str,
    limit: usize,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    stats.warnings += 1;
    stats.truncated_tables += 1;
    let message = format!("Table '{table_name}' exceeded bounded row cap of {limit}; remaining rows skipped");
    sink.warning("ROW_LIMIT_REACHED", &message)
}

fn read_rowid(val: Result<ValueRef<'_>, rusqlite::Error>, fallback: i64) -> i64 {
    match val {
        Ok(ValueRef::Integer(n)) => n,
        _ => fallback,
    }
}

fn read_opt_string(
    val: Result<ValueRef<'_>, rusqlite::Error>,
    max_len: usize,
    preserve_newlines: bool,
) -> Option<String> {
    match val.ok()? {
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).ok()?;
            let (clean, _) = sanitize_bounded(s, max_len, preserve_newlines);
            let trimmed = clean.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        ValueRef::Integer(n) => Some(n.to_string()),
        ValueRef::Real(n) if n.is_finite() => Some(n.to_string()),
        _ => None,
    }
}

fn read_opt_i64(val: Result<ValueRef<'_>, rusqlite::Error>) -> Option<i64> {
    match val.ok()? {
        ValueRef::Integer(n) => Some(n),
        ValueRef::Real(n) if n.is_finite() => Some(n.round() as i64),
        ValueRef::Text(bytes) => std::str::from_utf8(bytes).ok()?.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn read_opt_bool(val: Result<ValueRef<'_>, rusqlite::Error>) -> Option<bool> {
    match val.ok()? {
        ValueRef::Null => None,
        ValueRef::Integer(n) => Some(n != 0),
        ValueRef::Real(n) if n.is_finite() => Some(n != 0.0),
        ValueRef::Real(_) => None,
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).ok()?.trim().to_ascii_lowercase();
            match s.as_str() {
                "" => None,
                "1" | "true" | "yes" | "y" | "on" => Some(true),
                "0" | "false" | "no" | "n" | "off" => Some(false),
                other => other.parse::<i64>().ok().map(|n| n != 0),
            }
        }
        ValueRef::Blob(_) => None,
    }
}

fn read_session_type(val: Result<ValueRef<'_>, rusqlite::Error>) -> Option<String> {
    match val.ok()? {
        ValueRef::Integer(code) => Some(match code {
            0 => "direct".to_owned(),
            1 => "group".to_owned(),
            2 => "channel".to_owned(),
            3 => "muc".to_owned(),
            other => other.to_string(),
        }),
        ValueRef::Text(bytes) => {
            let s = std::str::from_utf8(bytes).ok()?.trim();
            if s.is_empty() {
                None
            } else {
                Some(sanitize_bounded(s, 128, false).0)
            }
        }
        _ => None,
    }
}

fn read_participants(val: Result<ValueRef<'_>, rusqlite::Error>) -> Value {
    let Some(raw) = read_opt_string(val, MAX_BODY_BYTES, false) else {
        return Value::Null;
    };
    if raw.starts_with('[') && raw.ends_with(']') {
        if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw) {
            let bounded: Vec<Value> = items.into_iter().take(MAX_PARTICIPANTS).collect();
            return Value::Array(bounded);
        }
    }
    if raw.contains(',') || raw.contains(';') {
        let parts: Vec<Value> = raw
            .split([',', ';'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .take(MAX_PARTICIPANTS)
            .map(|s| json!(s))
            .collect();
        if !parts.is_empty() {
            return Value::Array(parts);
        }
    }
    Value::String(raw)
}

fn raw_value_byte_len(val: Result<ValueRef<'_>, rusqlite::Error>) -> usize {
    match val {
        Ok(ValueRef::Text(b)) | Ok(ValueRef::Blob(b)) => b.len(),
        Ok(ValueRef::Integer(n)) => n.to_string().len(),
        Ok(ValueRef::Real(n)) => n.to_string().len(),
        _ => 0,
    }
}

enum PayloadOutcome {
    Empty,
    Plaintext {
        text: String,
        truncated: bool,
    },
    Encrypted {
        byte_len: usize,
        sha256: String,
        hint: &'static str,
    },
}

fn inspect_payload(
    val: Result<ValueRef<'_>, rusqlite::Error>,
    explicit_encrypted: bool,
    max_len: usize,
    single_line: bool,
) -> PayloadOutcome {
    let Ok(v) = val else {
        return PayloadOutcome::Empty;
    };
    match v {
        ValueRef::Null => PayloadOutcome::Empty,
        ValueRef::Integer(n) => {
            let s = n.to_string();
            if explicit_encrypted {
                PayloadOutcome::Encrypted {
                    byte_len: s.len(),
                    sha256: hex::encode(Sha256::digest(s.as_bytes())),
                    hint: "column_flag",
                }
            } else {
                PayloadOutcome::Plaintext {
                    text: s,
                    truncated: false,
                }
            }
        }
        ValueRef::Real(n) if n.is_finite() => {
            let s = n.to_string();
            PayloadOutcome::Plaintext {
                text: s,
                truncated: false,
            }
        }
        ValueRef::Real(_) => PayloadOutcome::Empty,
        ValueRef::Blob(bytes) => {
            if bytes.is_empty() {
                return PayloadOutcome::Empty;
            }
            if explicit_encrypted {
                return PayloadOutcome::Encrypted {
                    byte_len: bytes.len(),
                    sha256: hex::encode(Sha256::digest(bytes)),
                    hint: "column_flag",
                };
            }
            match std::str::from_utf8(bytes) {
                Ok(s) if !contains_binary_control(bytes) => {
                    if let Some(hint) = detect_encrypted_text(s) {
                        PayloadOutcome::Encrypted {
                            byte_len: bytes.len(),
                            sha256: hex::encode(Sha256::digest(bytes)),
                            hint,
                        }
                    } else {
                        let (clean, truncated) = sanitize_bounded(s, max_len, !single_line);
                        PayloadOutcome::Plaintext {
                            text: clean,
                            truncated,
                        }
                    }
                }
                _ => PayloadOutcome::Encrypted {
                    byte_len: bytes.len(),
                    sha256: hex::encode(Sha256::digest(bytes)),
                    hint: "binary_payload",
                },
            }
        }
        ValueRef::Text(bytes) => {
            if bytes.is_empty() {
                return PayloadOutcome::Empty;
            }
            if explicit_encrypted {
                return PayloadOutcome::Encrypted {
                    byte_len: bytes.len(),
                    sha256: hex::encode(Sha256::digest(bytes)),
                    hint: "column_flag",
                };
            }
            if contains_binary_control(bytes) {
                return PayloadOutcome::Encrypted {
                    byte_len: bytes.len(),
                    sha256: hex::encode(Sha256::digest(bytes)),
                    hint: "control_bytes",
                };
            }
            let Ok(s) = std::str::from_utf8(bytes) else {
                return PayloadOutcome::Encrypted {
                    byte_len: bytes.len(),
                    sha256: hex::encode(Sha256::digest(bytes)),
                    hint: "non_utf8_payload",
                };
            };
            if let Some(hint) = detect_encrypted_text(s) {
                return PayloadOutcome::Encrypted {
                    byte_len: bytes.len(),
                    sha256: hex::encode(Sha256::digest(bytes)),
                    hint,
                };
            }
            let (clean, truncated) = sanitize_bounded(s, max_len, !single_line);
            PayloadOutcome::Plaintext {
                text: clean,
                truncated,
            }
        }
    }
}

fn contains_binary_control(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| b == 0 || (b < 0x20 && !matches!(b, b'\t' | b'\r' | b'\n')))
}

pub fn detect_encrypted_text(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    if trimmed.starts_with("ZWOSKEY") || lower.starts_with("zwoskey") {
        return Some("zoom_zwoskey_prefix");
    }
    if lower.starts_with("zme2e")
        || lower.starts_with("enc:")
        || lower.starts_with("aes:")
        || lower.starts_with("e2e:")
        || lower.starts_with("$zoom$")
        || lower.starts_with("$enc$")
    {
        return Some("encrypted_prefix");
    }

    if trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && (lower.contains("\"ciphertext\"")
            || lower.contains("\"encrypteddata\"")
            || lower.contains("\"enc_body\"")
            || (lower.contains("\"encrypted\":true") && lower.contains("\"iv\"")))
    {
        return Some("json_ciphertext_envelope");
    }

    // Opaque single-token high-entropy base64 ciphertext (>= 64 chars, no spaces/URLs).
    if trimmed.len() >= 64
        && !trimmed.contains(char::is_whitespace)
        && !lower.contains("://")
        && trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
    {
        let has_upper = trimmed.bytes().any(|b| b.is_ascii_uppercase());
        let has_lower = trimmed.bytes().any(|b| b.is_ascii_lowercase());
        let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
        if has_upper && has_lower && has_digit && shannon_entropy(trimmed.as_bytes()) >= 4.7 {
            return Some("high_entropy_ciphertext");
        }
    }

    None
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &count in &counts {
        if count > 0 {
            let p = f64::from(count) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn is_sensitive_kv_key(section: Option<&str>, key: &str) -> bool {
    let combined = match section {
        Some(sec) if !sec.is_empty() => format!("{sec}.{key}"),
        _ => key.to_owned(),
    };
    let lower = combined.to_ascii_lowercase();

    const SUBSTRINGS: &[&str] = &[
        "token",
        "cookie",
        "password",
        "passwd",
        "secret",
        "credential",
        "apikey",
        "api_key",
        "private_key",
        "privkey",
        "access_key",
        "session_key",
        "enc_key",
        "encrypt_key",
        "osencrypt",
        "zwoskey",
        "bearer",
        "oauth",
        "passphrase",
        "authorization",
        "refresh",
        "zm_aid",
        "zm_haid",
        "zm_tkn",
        "chat_key",
        "e2e_key",
        "master_key",
        "signing_key",
        "auth_key",
        "auth_code",
        "sso_key",
        "hmac",
    ];
    if SUBSTRINGS.iter().any(|needle| lower.contains(needle)) {
        return true;
    }

    const EXACT_TOKENS: &[&str] = &[
        "pwd",
        "jwt",
        "zak",
        "zpk",
        "auth",
        "pin",
        "key",
        "sk",
        "mk",
        "cred",
        "creds",
        "sig",
        "signature",
    ];
    for token in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if EXACT_TOKENS.contains(&token) {
            return true;
        }
    }
    false
}

pub fn is_sensitive_kv_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("bearer ") || trimmed.starts_with("ZWOSKEY") {
        return true;
    }
    // Classic three-segment JWT starting with base64url JSON header `eyJ`
    if trimmed.starts_with("eyJ") && trimmed.split('.').count() == 3 && trimmed.len() >= 40 {
        return true;
    }
    false
}

fn classify_kv_category(key: &str) -> &'static str {
    let lower = key.to_ascii_lowercase();
    if lower.contains("user")
        || lower.contains("account")
        || lower.contains("email")
        || lower.contains("jid")
        || lower.contains("profile")
    {
        "account"
    } else if lower.contains("login") || lower.contains("session") || lower.contains("sync") {
        "session"
    } else if lower.contains("version")
        || lower.contains("device")
        || lower.contains("client")
        || lower.contains("install")
        || lower.contains("update")
    {
        "client"
    } else {
        "general"
    }
}

fn is_timestamp_kv_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("last_login")
        || lower.contains("login_time")
        || lower.contains("last_sync")
        || lower.contains("update_time")
        || lower.contains("install_time")
        || lower.ends_with("_time")
        || lower.ends_with("_at")
}

fn sanitize_bounded(input: &str, max_bytes: usize, preserve_newlines: bool) -> (String, bool) {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    let mut truncated = false;
    for ch in input.chars() {
        let mapped = if ch == '\0' {
            continue;
        } else if ch.is_control() {
            if preserve_newlines && matches!(ch, '\n' | '\r' | '\t') {
                ch
            } else {
                ' '
            }
        } else {
            ch
        };
        if out.len() + mapped.len_utf8() > max_bytes {
            truncated = true;
            break;
        }
        out.push(mapped);
    }
    (out, truncated)
}

pub fn parse_timestamp_ref(
    val: Result<ValueRef<'_>, rusqlite::Error>,
) -> (Option<String>, Option<i64>) {
    match val {
        Ok(ValueRef::Integer(n)) => parse_unix_numeric(n as f64),
        Ok(ValueRef::Real(n)) if n.is_finite() => parse_unix_numeric(n),
        Ok(ValueRef::Text(bytes)) => match std::str::from_utf8(bytes) {
            Ok(s) => parse_timestamp_str(s),
            Err(_) => (None, None),
        },
        _ => (None, None),
    }
}

pub fn parse_timestamp_str(raw: &str) -> (Option<String>, Option<i64>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Ok(n) = trimmed.parse::<f64>() {
        if n.is_finite() {
            return parse_unix_numeric(n);
        }
    }
    if let Some((formatted, secs)) = parse_iso8601_utc(trimmed) {
        return (Some(formatted), Some(secs));
    }
    (None, None)
}

fn parse_unix_numeric(n: f64) -> (Option<String>, Option<i64>) {
    if !n.is_finite() || n <= 0.0 {
        return (None, None);
    }
    let total_millis: f64 = if n >= 1e16 {
        // nanoseconds -> milliseconds
        n / 1_000_000.0
    } else if n >= 1e13 {
        // microseconds -> milliseconds
        n / 1_000.0
    } else if n >= 1e10 {
        // milliseconds
        n
    } else if n >= 1e8 {
        // seconds (after ~1973)
        n * 1_000.0
    } else {
        return (None, None);
    };

    let millis_i64 = total_millis.round() as i64;
    let secs = millis_i64.div_euclid(1000);
    let sub_millis = millis_i64.rem_euclid(1000) as u32;
    if !(0..253_402_300_800).contains(&secs) {
        return (None, None);
    }
    (Some(format_unix_utc(secs, sub_millis)), Some(secs))
}

/// Converts a UTC Unix timestamp (`secs`, `sub_millis`) into an RFC 3339 string
/// using Howard Hinnant's civil-from-days algorithm.
pub fn format_unix_utc(secs: i64, sub_millis: u32) -> String {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }

    if sub_millis == 0 {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
    } else {
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{sub_millis:03}Z")
    }
}

fn parse_iso8601_utc(s: &str) -> Option<(String, i64)> {
    // Accepts YYYY-MM-DD[T| ]HH:MM:SS[.fff][Z|+00:00|-00:00]
    let bytes = s.as_bytes();
    if bytes.len() < 19 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: u32 = s[11..13].parse().ok()?;
    let minute: u32 = s[14..16].parse().ok()?;
    let second: u32 = s[17..19].parse().ok()?;

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }

    let mut rest = &s[19..];
    let mut sub_millis = 0u32;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let digits_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits_len == 0 {
            return None;
        }
        let frac = &after_dot[..digits_len];
        let mut ms_str = String::with_capacity(3);
        for ch in frac.chars().take(3) {
            ms_str.push(ch);
        }
        while ms_str.len() < 3 {
            ms_str.push('0');
        }
        sub_millis = ms_str.parse().ok()?;
        rest = &after_dot[digits_len..];
    }

    let offset_secs: i64 = if rest.is_empty() || rest == "Z" || rest == "z" {
        0
    } else if rest.len() == 6
        && matches!(rest.as_bytes()[0], b'+' | b'-')
        && rest.as_bytes()[3] == b':'
    {
        let sign = if rest.as_bytes()[0] == b'+' { 1i64 } else { -1i64 };
        let oh: i64 = rest[1..3].parse().ok()?;
        let om: i64 = rest[4..6].parse().ok()?;
        if oh > 23 || om > 59 {
            return None;
        }
        sign * (oh * 3600 + om * 60)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day)?;
    let local_secs = days * 86_400 + i64::from(hour) * 3600 + i64::from(minute) * 60 + i64::from(second);
    let utc_secs = local_secs - offset_secs;
    if !(0..253_402_300_800).contains(&utc_secs) {
        return None;
    }
    Some((format_unix_utc(utc_secs, sub_millis), utc_secs))
}

fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + u64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + (doe as i64) - 719_468)
}
