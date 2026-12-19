//! Cursor & Windsurf `state.vscdb` SQLite forensic parser.
//!
//! Safely stages the database and any same-directory non-symlink `-wal` / `-shm`
//! companions into a private `TempDir`, opens read-only with
//! `PRAGMA query_only = ON; PRAGMA trusted_schema = OFF;`, and extracts AI
//! chat/composer prompts, responses, edited files/diffs, and workspace metadata.

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseStats, ParserConfig, PluginError, base_provenance,
    check_cancelled, has_sqlite_header, source_path_string, timestamp::normalize_json_timestamp,
    truncate_utf8,
};
use rusqlite::{Connection, OpenFlags, types::ValueRef};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use tempfile::TempDir;

const MAX_REFERENCED_FILES: usize = 128;
const MAX_EDITED_FILES: usize = 128;
const MAX_DIFFS_PER_MESSAGE: usize = 32;
const MAX_DIFF_SUMMARY_BYTES: usize = 4096;
const MAX_WORKSPACE_PATHS: usize = 32;

struct StagedDb {
    _temp_dir: TempDir,
    connection: Connection,
    bytes_read: u64,
    sha256: String,
    wal_staged: bool,
}

#[derive(Debug, Clone, Default)]
struct DiffEntry {
    path: String,
    summary: String,
    truncated: bool,
}

#[derive(Debug, Clone, Default)]
struct ComposerMeta {
    composer_id: String,
    title: Option<String>,
    model: Option<String>,
    created_at: Option<String>,
    raw_created_at: Option<Value>,
    last_updated_at: Option<String>,
    mode: Option<String>,
    referenced_files: Vec<String>,
    edited_files: Vec<String>,
    diffs: Vec<DiffEntry>,
    workspace_paths: Vec<String>,
    row_id: i64,
    key: String,
}

#[derive(Debug, Clone)]
struct ExtractedMessage {
    storage_source: &'static str,
    table: &'static str,
    key: String,
    row_id: i64,
    conversation_id: String,
    conversation_title: Option<String>,
    message_id: Option<String>,
    role: String,
    text: String,
    model: Option<String>,
    timestamp: Option<String>,
    raw_timestamp: Option<Value>,
    referenced_files: Vec<String>,
    edited_files: Vec<String>,
    diffs: Vec<DiffEntry>,
    tool_name: Option<String>,
}

pub fn parse_vscdb(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    sink.progress(0, None, "Staging state.vscdb for read-only analysis")?;

    let staged = stage_and_open_vscdb(input, config, cancelled)?;
    let mut stats = ParseStats {
        bytes_read: staged.bytes_read,
        ..Default::default()
    };

    let tables = list_tables(&staged.connection)?;
    let has_cursor_kv = tables.contains("cursorDiskKV");
    let has_item_table = tables.contains("ItemTable");

    if !has_cursor_kv && !has_item_table {
        return Err(PluginError::Malformed);
    }

    let mut app = detect_app_from_path(&source_path_string(input))
        .or_else(|| detect_app_from_path(&input.staged_path.to_string_lossy()));

    let mut remaining_rows = config.max_rows;
    let mut workspace_paths: Vec<String> = Vec::new();
    let mut composer_meta: HashMap<String, ComposerMeta> = HashMap::new();
    let mut item_rows: Vec<(i64, String, String)> = Vec::new();

    if has_item_table && remaining_rows > 0 {
        let mut stmt = staged.connection.prepare(
            "SELECT rowid, key, value FROM ItemTable \
             WHERE key IN ( \
               'workbench.panel.aichat.view.aichat.chatdata', \
               'aiService.prompts', \
               'aiService.generations', \
               'composer.composerData', \
               'history.recentlyOpenedPathsList' \
             ) \
             OR key LIKE 'windsurf.%' \
             OR key LIKE 'codeium.%' \
             LIMIT ?1",
        )?;
        let limit_i64 = i64::try_from(remaining_rows).unwrap_or(i64::MAX);
        let mut rows = stmt.query([limit_i64])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            stats.rows_scanned += 1;
            remaining_rows = remaining_rows.saturating_sub(1);

            let row_id: i64 = row.get(0)?;
            let key: String = row.get(1)?;
            let Some(val_str) = extract_text_or_blob(row.get_ref(2)?) else {
                stats.warnings += 1;
                continue;
            };

            if app.is_none() {
                let lower = key.to_ascii_lowercase();
                if lower.starts_with("windsurf.") || lower.starts_with("codeium.") {
                    app = Some("Windsurf");
                }
            }

            if key == "history.recentlyOpenedPathsList" {
                match serde_json::from_str::<Value>(&val_str) {
                    Ok(v) => extract_recent_workspaces(&v, &mut workspace_paths),
                    Err(_) => stats.warnings += 1,
                }
            } else if key == "composer.composerData" {
                match serde_json::from_str::<Value>(&val_str) {
                    Ok(v) => parse_item_composer_meta(&v, row_id, &key, &mut composer_meta),
                    Err(_) => stats.warnings += 1,
                }
            } else {
                item_rows.push((row_id, key, val_str));
            }
        }
    }

    let app_name = app.unwrap_or(if has_cursor_kv { "Cursor" } else { "Cursor" });
    let mut emitted_messages: Vec<ExtractedMessage> = Vec::new();

    if has_cursor_kv && remaining_rows > 0 {
        extract_cursor_disk_kv(
            &staged.connection,
            remaining_rows,
            cancelled,
            &mut stats,
            &mut composer_meta,
            &mut emitted_messages,
        )?;
    }

    for (row_id, key, val_str) in item_rows {
        check_cancelled(cancelled)?;
        match serde_json::from_str::<Value>(&val_str) {
            Ok(v) => match key.as_str() {
                "workbench.panel.aichat.view.aichat.chatdata" => {
                    parse_aichat_chatdata(&v, row_id, &key, &mut emitted_messages);
                }
                "aiService.prompts" => {
                    parse_ai_service_prompts(&v, row_id, &key, &mut emitted_messages);
                }
                "aiService.generations" => {
                    parse_ai_service_generations(&v, row_id, &key, &mut emitted_messages);
                }
                _ => {
                    parse_windsurf_or_codeium_item(&v, row_id, &key, &mut emitted_messages);
                }
            },
            Err(_) => stats.warnings += 1,
        }
    }

    let total_messages = emitted_messages.len() as u64;
    for (idx, msg) in emitted_messages.into_iter().enumerate() {
        check_cancelled(cancelled)?;
        let (bounded_text, truncated) = truncate_utf8(&msg.text, config.max_text_bytes);
        if truncated {
            stats.truncated += 1;
        }

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!(app_name));
        attrs.insert("storage_source".into(), json!(msg.storage_source));
        attrs.insert("conversation_id".into(), json!(msg.conversation_id));
        if let Some(title) = msg.conversation_title.filter(|s| !s.is_empty()) {
            attrs.insert("conversation_title".into(), json!(title));
        }
        if let Some(mid) = msg.message_id.filter(|s| !s.is_empty()) {
            attrs.insert("message_id".into(), json!(mid));
        }
        attrs.insert("role".into(), json!(msg.role));
        attrs.insert("text".into(), json!(bounded_text));
        attrs.insert("truncated".into(), json!(truncated));
        if let Some(model) = msg.model.filter(|s| !s.is_empty()) {
            attrs.insert("model".into(), json!(model));
        }
        attrs.insert("referenced_files".into(), json!(msg.referenced_files));
        if !msg.edited_files.is_empty() {
            attrs.insert("edited_files".into(), json!(msg.edited_files));
        }
        if !msg.diffs.is_empty() {
            let diff_json: Vec<Value> = msg
                .diffs
                .into_iter()
                .map(|d| {
                    json!({
                        "path": d.path,
                        "summary": d.summary,
                        "truncated": d.truncated,
                    })
                })
                .collect();
            attrs.insert("diffs".into(), Value::Array(diff_json));
        }
        if let Some(tool) = msg.tool_name.filter(|s| !s.is_empty()) {
            attrs.insert("tool_name".into(), json!(tool));
        }
        if !workspace_paths.is_empty() {
            attrs.insert("workspace_paths".into(), json!(workspace_paths));
        }
        if let Some(raw_ts) = msg.raw_timestamp {
            attrs.insert("raw_timestamp".into(), raw_ts);
        }
        attrs.insert("wal_staged".into(), json!(staged.wal_staged));

        let mut prov = base_provenance(
            input,
            &format!("offline {app_name} state.vscdb SQLite parsing"),
            &staged.sha256,
        );
        prov.table = Some(msg.table.to_owned());
        prov.key = Some(msg.key);
        prov.row_id = Some(msg.row_id);

        sink.artifact(Artifact {
            artifact_type: "ai.message".into(),
            category: "ai".into(),
            timestamp: msg.timestamp,
            attributes: attrs,
            provenance: prov,
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;

        if idx > 0 && idx % 500 == 0 {
            sink.progress(
                idx as u64,
                Some(total_messages),
                "Extracting AI IDE messages from state.vscdb",
            )?;
        }
    }

    sink.progress(
        total_messages,
        Some(total_messages),
        "state.vscdb parsing complete",
    )?;

    Ok(stats)
}

fn extract_cursor_disk_kv(
    conn: &Connection,
    max_rows: usize,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
    composer_meta: &mut HashMap<String, ComposerMeta>,
    out: &mut Vec<ExtractedMessage>,
) -> Result<(), PluginError> {
    let mut stmt = conn.prepare(
        "SELECT rowid, key, value FROM cursorDiskKV \
         WHERE key LIKE 'composerData:%' OR key LIKE 'bubbleId:%' \
         ORDER BY rowid ASC \
         LIMIT ?1",
    )?;
    let limit_i64 = i64::try_from(max_rows).unwrap_or(i64::MAX);
    let mut rows = stmt.query([limit_i64])?;

    struct RawBubble {
        row_id: i64,
        key: String,
        composer_id: String,
        bubble_id: String,
        val: Value,
    }

    struct InlineConversation {
        row_id: i64,
        key: String,
        composer_id: String,
        bubbles: Vec<Value>,
    }

    let mut standalone_bubbles: Vec<RawBubble> = Vec::new();
    let mut inline_conversations: Vec<InlineConversation> = Vec::new();

    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        stats.rows_scanned += 1;

        let row_id: i64 = row.get(0)?;
        let key: String = row.get(1)?;
        let Some(val_str) = extract_text_or_blob(row.get_ref(2)?) else {
            stats.warnings += 1;
            continue;
        };
        let Ok(val) = serde_json::from_str::<Value>(&val_str) else {
            stats.warnings += 1;
            continue;
        };

        if let Some(cid) = key.strip_prefix("composerData:") {
            let meta = parse_composer_data_entry(cid, &val, row_id, &key);
            if let Some(conv) = val.get("conversation").and_then(Value::as_array)
                && !conv.is_empty()
            {
                inline_conversations.push(InlineConversation {
                    row_id,
                    key: key.clone(),
                    composer_id: meta.composer_id.clone(),
                    bubbles: conv.clone(),
                });
            }
            composer_meta.insert(meta.composer_id.clone(), meta);
        } else if let Some(rest) = key.strip_prefix("bubbleId:") {
            let (cid, bid) = match rest.split_once(':') {
                Some((c, b)) => (c.to_owned(), b.to_owned()),
                None => (String::from("unknown"), rest.to_owned()),
            };
            standalone_bubbles.push(RawBubble {
                row_id,
                key,
                composer_id: cid,
                bubble_id: bid,
                val,
            });
        }
    }

    // Track (composer_id, bubble_id) pairs already emitted so inline + standalone don't duplicate.
    let mut seen_bubbles: HashSet<(String, String)> = HashSet::new();
    let mut composers_with_messages: HashSet<String> = HashSet::new();
    let mut composer_diffs_attached: HashSet<String> = HashSet::new();

    for bubble in standalone_bubbles {
        check_cancelled(cancelled)?;
        let meta = composer_meta.get(&bubble.composer_id);
        let attach_composer_edits = !composer_diffs_attached.contains(&bubble.composer_id);
        if let Some(mut msg) = extract_bubble_message(
            "cursorDiskKV:bubbleId",
            "cursorDiskKV",
            bubble.row_id,
            &bubble.key,
            &bubble.composer_id,
            Some(&bubble.bubble_id),
            &bubble.val,
            meta,
            attach_composer_edits,
        ) {
            if attach_composer_edits && (!msg.edited_files.is_empty() || !msg.diffs.is_empty()) {
                composer_diffs_attached.insert(bubble.composer_id.clone());
            }
            if let Some(ref mid) = msg.message_id {
                seen_bubbles.insert((bubble.composer_id.clone(), mid.clone()));
            }
            if let Some(m) = meta
                && !m.workspace_paths.is_empty()
            {
                extend_unique(
                    &mut msg.referenced_files,
                    m.workspace_paths.iter().cloned(),
                    MAX_REFERENCED_FILES,
                );
            }
            composers_with_messages.insert(bubble.composer_id);
            out.push(msg);
        }
    }

    for conv in inline_conversations {
        check_cancelled(cancelled)?;
        let meta = composer_meta.get(&conv.composer_id);
        for (idx, b) in conv.bubbles.iter().enumerate() {
            let bid = b
                .get("bubbleId")
                .or_else(|| b.get("id"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("inline-{idx}"));
            if seen_bubbles.contains(&(conv.composer_id.clone(), bid.clone())) {
                continue;
            }
            let attach_composer_edits = !composer_diffs_attached.contains(&conv.composer_id);
            if let Some(msg) = extract_bubble_message(
                "cursorDiskKV:composerData",
                "cursorDiskKV",
                conv.row_id,
                &conv.key,
                &conv.composer_id,
                Some(&bid),
                b,
                meta,
                attach_composer_edits,
            ) {
                if attach_composer_edits && (!msg.edited_files.is_empty() || !msg.diffs.is_empty())
                {
                    composer_diffs_attached.insert(conv.composer_id.clone());
                }
                seen_bubbles.insert((conv.composer_id.clone(), bid));
                composers_with_messages.insert(conv.composer_id.clone());
                out.push(msg);
            }
        }
    }

    // If a composerData entry had diffs/edited files or title metadata without any extracted
    // bubble messages, emit a summary record so edited file/diff telemetry is preserved.
    let mut sorted_composers: BTreeMap<&String, &ComposerMeta> = BTreeMap::new();
    for (k, v) in composer_meta.iter() {
        sorted_composers.insert(k, v);
    }
    for (cid, meta) in sorted_composers {
        if composers_with_messages.contains(cid) {
            continue;
        }
        if meta.edited_files.is_empty() && meta.diffs.is_empty() && meta.title.is_none() {
            continue;
        }
        let summary_text = meta
            .title
            .clone()
            .unwrap_or_else(|| format!("Composer session {cid}"));
        out.push(ExtractedMessage {
            storage_source: "cursorDiskKV:composerData",
            table: "cursorDiskKV",
            key: meta.key.clone(),
            row_id: meta.row_id,
            conversation_id: cid.clone(),
            conversation_title: meta.title.clone(),
            message_id: None,
            role: "system".into(),
            text: summary_text,
            model: meta.model.clone(),
            timestamp: meta.last_updated_at.clone().or_else(|| meta.created_at.clone()),
            raw_timestamp: meta.raw_created_at.clone(),
            referenced_files: meta.referenced_files.clone(),
            edited_files: meta.edited_files.clone(),
            diffs: meta.diffs.clone(),
            tool_name: meta.mode.clone(),
        });
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_bubble_message(
    storage_source: &'static str,
    table: &'static str,
    row_id: i64,
    key: &str,
    composer_id: &str,
    fallback_bubble_id: Option<&str>,
    val: &Value,
    meta: Option<&ComposerMeta>,
    attach_composer_edits: bool,
) -> Option<ExtractedMessage> {
    let role = extract_role(val)?;
    let text = extract_bubble_text(val);

    let mut referenced_files = Vec::new();
    collect_file_references(val, &mut referenced_files);

    let mut edited_files = Vec::new();
    let mut diffs = Vec::new();
    collect_bubble_edits_and_diffs(val, &mut edited_files, &mut diffs);

    if attach_composer_edits && let Some(m) = meta {
        extend_unique(
            &mut edited_files,
            m.edited_files.iter().cloned(),
            MAX_EDITED_FILES,
        );
        for d in &m.diffs {
            if diffs.len() >= MAX_DIFFS_PER_MESSAGE {
                break;
            }
            if !diffs.iter().any(|existing| existing.path == d.path && existing.summary == d.summary) {
                diffs.push(d.clone());
            }
        }
        extend_unique(
            &mut referenced_files,
            m.referenced_files.iter().cloned(),
            MAX_REFERENCED_FILES,
        );
    }

    let tool_name = val
        .get("toolFormerData")
        .and_then(|t| t.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    if text.trim().is_empty() && edited_files.is_empty() && diffs.is_empty() && tool_name.is_none()
    {
        return None;
    }

    let final_text = if text.trim().is_empty() {
        if let Some(ref tool) = tool_name {
            format!("[tool invocation: {tool}]")
        } else {
            format!("[edited {} file(s)]", edited_files.len().max(diffs.len()))
        }
    } else {
        text
    };

    let raw_ts = val
        .get("createdAt")
        .or_else(|| val.get("timestamp"))
        .or_else(|| val.get("timingInfo").and_then(|t| t.get("clientRpcSendTime")))
        .cloned()
        .or_else(|| meta.and_then(|m| m.raw_created_at.clone()));

    let timestamp = raw_ts
        .as_ref()
        .and_then(normalize_json_timestamp)
        .or_else(|| meta.and_then(|m| m.created_at.clone()));

    let model = val
        .get("modelInfo")
        .and_then(|m| m.get("modelName"))
        .and_then(Value::as_str)
        .or_else(|| val.get("modelType").and_then(Value::as_str))
        .or_else(|| val.get("model").and_then(Value::as_str))
        .map(str::to_owned)
        .or_else(|| meta.and_then(|m| m.model.clone()));

    let message_id = val
        .get("bubbleId")
        .or_else(|| val.get("id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .or_else(|| fallback_bubble_id.map(str::to_owned));

    Some(ExtractedMessage {
        storage_source,
        table,
        key: key.to_owned(),
        row_id,
        conversation_id: composer_id.to_owned(),
        conversation_title: meta.and_then(|m| m.title.clone()),
        message_id,
        role,
        text: final_text,
        model,
        timestamp,
        raw_timestamp: raw_ts,
        referenced_files,
        edited_files,
        diffs,
        tool_name,
    })
}

fn parse_composer_data_entry(
    key_cid: &str,
    val: &Value,
    row_id: i64,
    key: &str,
) -> ComposerMeta {
    let composer_id = val
        .get("composerId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(key_cid)
        .to_owned();

    let title = val
        .get("name")
        .or_else(|| val.get("title"))
        .or_else(|| val.get("subtitle"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let model = val
        .get("modelConfig")
        .and_then(|m| m.get("modelName"))
        .and_then(Value::as_str)
        .or_else(|| val.get("model").and_then(Value::as_str))
        .map(str::to_owned);

    let raw_created_at = val.get("createdAt").cloned();
    let created_at = raw_created_at.as_ref().and_then(normalize_json_timestamp);
    let last_updated_at = val
        .get("lastUpdatedAt")
        .and_then(normalize_json_timestamp);

    let mode = val
        .get("unifiedMode")
        .or_else(|| val.get("mode"))
        .and_then(Value::as_str)
        .map(str::to_owned);

    let mut referenced_files = Vec::new();
    let mut edited_files = Vec::new();
    let mut diffs = Vec::new();
    let mut workspace_paths = Vec::new();

    collect_file_references(val, &mut referenced_files);

    if let Some(uris) = val.get("workspaceUris").and_then(Value::as_array) {
        for uri in uris {
            if let Some(p) = extract_uri_or_path(uri) {
                push_unique(&mut workspace_paths, p, MAX_WORKSPACE_PATHS);
            }
        }
    }

    // Extract edited files & diffs from `codeBlockData`, `originalFileStates`, `newlyCreatedFiles`.
    if let Some(obj) = val.get("codeBlockData").and_then(Value::as_object) {
        for (uri_key, blocks) in obj {
            let path = normalize_uri_string(uri_key);
            if !path.is_empty() {
                push_unique(&mut edited_files, path.clone(), MAX_EDITED_FILES);
                push_unique(&mut referenced_files, path.clone(), MAX_REFERENCED_FILES);
            }
            if let Some(block_map) = blocks.as_object() {
                for block in block_map.values() {
                    if diffs.len() >= MAX_DIFFS_PER_MESSAGE {
                        break;
                    }
                    if let Some(diff_text) = extract_diff_summary(block) {
                        let (s, trunc) = truncate_utf8(&diff_text, MAX_DIFF_SUMMARY_BYTES);
                        diffs.push(DiffEntry {
                            path: path.clone(),
                            summary: s.to_owned(),
                            truncated: trunc,
                        });
                    }
                }
            }
        }
    }

    if let Some(obj) = val.get("originalFileStates").and_then(Value::as_object) {
        for uri_key in obj.keys() {
            let path = normalize_uri_string(uri_key);
            if !path.is_empty() {
                push_unique(&mut edited_files, path.clone(), MAX_EDITED_FILES);
                push_unique(&mut referenced_files, path, MAX_REFERENCED_FILES);
            }
        }
    }

    if let Some(arr) = val.get("newlyCreatedFiles").and_then(Value::as_array) {
        for item in arr {
            if let Some(p) = extract_uri_or_path(item) {
                push_unique(&mut edited_files, p.clone(), MAX_EDITED_FILES);
                push_unique(&mut referenced_files, p, MAX_REFERENCED_FILES);
            }
        }
    }

    ComposerMeta {
        composer_id,
        title,
        model,
        created_at,
        raw_created_at,
        last_updated_at,
        mode,
        referenced_files,
        edited_files,
        diffs,
        workspace_paths,
        row_id,
        key: key.to_owned(),
    }
}

fn parse_item_composer_meta(
    val: &Value,
    row_id: i64,
    key: &str,
    composer_meta: &mut HashMap<String, ComposerMeta>,
) {
    let Some(arr) = val.get("allComposers").and_then(Value::as_array) else {
        return;
    };
    for item in arr {
        let Some(cid) = item.get("composerId").and_then(Value::as_str) else {
            continue;
        };
        if cid.is_empty() || composer_meta.contains_key(cid) {
            continue;
        }
        composer_meta.insert(
            cid.to_owned(),
            parse_composer_data_entry(cid, item, row_id, key),
        );
    }
}

fn parse_aichat_chatdata(
    val: &Value,
    row_id: i64,
    key: &str,
    out: &mut Vec<ExtractedMessage>,
) {
    let Some(tabs) = val.get("tabs").and_then(Value::as_array) else {
        return;
    };
    for (tab_idx, tab) in tabs.iter().enumerate() {
        let tab_id = tab
            .get("tabId")
            .or_else(|| tab.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("aichat-tab-{tab_idx}"));
        let title = tab
            .get("chatTitle")
            .or_else(|| tab.get("title"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        let tab_raw_ts = tab
            .get("lastSendTime")
            .or_else(|| tab.get("timestamp"))
            .cloned();
        let tab_ts = tab_raw_ts.as_ref().and_then(normalize_json_timestamp);

        let Some(bubbles) = tab.get("bubbles").and_then(Value::as_array) else {
            continue;
        };
        for (b_idx, b) in bubbles.iter().enumerate() {
            let Some(role) = extract_role(b) else {
                continue;
            };
            let text = extract_bubble_text(b);
            if text.trim().is_empty() {
                continue;
            }
            let mut referenced_files = Vec::new();
            collect_file_references(b, &mut referenced_files);
            let mut edited_files = Vec::new();
            let mut diffs = Vec::new();
            collect_bubble_edits_and_diffs(b, &mut edited_files, &mut diffs);

            let raw_ts = b
                .get("timestamp")
                .or_else(|| b.get("createdAt"))
                .cloned()
                .or_else(|| tab_raw_ts.clone());
            let timestamp = raw_ts
                .as_ref()
                .and_then(normalize_json_timestamp)
                .or_else(|| tab_ts.clone());

            let model = b
                .get("modelType")
                .or_else(|| b.get("model"))
                .and_then(Value::as_str)
                .map(str::to_owned);

            let message_id = b
                .get("id")
                .or_else(|| b.get("bubbleId"))
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| Some(format!("{tab_id}-b{b_idx}")));

            out.push(ExtractedMessage {
                storage_source: "ItemTable:aichat",
                table: "ItemTable",
                key: key.to_owned(),
                row_id,
                conversation_id: tab_id.clone(),
                conversation_title: title.clone(),
                message_id,
                role,
                text,
                model,
                timestamp,
                raw_timestamp: raw_ts,
                referenced_files,
                edited_files,
                diffs,
                tool_name: None,
            });
        }
    }
}

fn parse_ai_service_prompts(
    val: &Value,
    row_id: i64,
    key: &str,
    out: &mut Vec<ExtractedMessage>,
) {
    let Some(arr) = val.as_array() else {
        return;
    };
    for (idx, item) in arr.iter().enumerate() {
        let (text, raw_ts) = if let Some(s) = item.as_str() {
            (s.to_owned(), None)
        } else {
            let t = item
                .get("text")
                .or_else(|| item.get("prompt"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let ts = item
                .get("timestamp")
                .or_else(|| item.get("unixMs"))
                .cloned();
            (t, ts)
        };
        if text.trim().is_empty() {
            continue;
        }
        let timestamp = raw_ts.as_ref().and_then(normalize_json_timestamp);
        out.push(ExtractedMessage {
            storage_source: "ItemTable:aiService.prompts",
            table: "ItemTable",
            key: key.to_owned(),
            row_id,
            conversation_id: "aiService.prompts".into(),
            conversation_title: None,
            message_id: Some(format!("prompt-{idx}")),
            role: "user".into(),
            text,
            model: None,
            timestamp,
            raw_timestamp: raw_ts,
            referenced_files: Vec::new(),
            edited_files: Vec::new(),
            diffs: Vec::new(),
            tool_name: None,
        });
    }
}

fn parse_ai_service_generations(
    val: &Value,
    row_id: i64,
    key: &str,
    out: &mut Vec<ExtractedMessage>,
) {
    let Some(arr) = val.as_array() else {
        return;
    };
    for (idx, item) in arr.iter().enumerate() {
        let text = item
            .get("textDescription")
            .or_else(|| item.get("text"))
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if text.trim().is_empty() {
            continue;
        }
        let gen_id = item
            .get("generationUUID")
            .or_else(|| item.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let raw_ts = item
            .get("unixMs")
            .or_else(|| item.get("timestamp"))
            .cloned();
        let timestamp = raw_ts.as_ref().and_then(normalize_json_timestamp);
        let model = item
            .get("model")
            .or_else(|| item.get("modelName"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let role = match item.get("type").and_then(Value::as_str) {
            Some("composer" | "chat" | "apply" | "cmdk") => "user",
            _ => "assistant",
        };
        let mut referenced_files = Vec::new();
        collect_file_references(item, &mut referenced_files);

        out.push(ExtractedMessage {
            storage_source: "ItemTable:aiService.generations",
            table: "ItemTable",
            key: key.to_owned(),
            row_id,
            conversation_id: gen_id
                .clone()
                .unwrap_or_else(|| "aiService.generations".into()),
            conversation_title: None,
            message_id: gen_id.or_else(|| Some(format!("gen-{idx}"))),
            role: role.into(),
            text,
            model,
            timestamp,
            raw_timestamp: raw_ts,
            referenced_files,
            edited_files: Vec::new(),
            diffs: Vec::new(),
            tool_name: None,
        });
    }
}

fn parse_windsurf_or_codeium_item(
    val: &Value,
    row_id: i64,
    key: &str,
    out: &mut Vec<ExtractedMessage>,
) {
    let items: Vec<&Value> = if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else if let Some(arr) = val
        .get("messages")
        .or_else(|| val.get("conversations"))
        .or_else(|| val.get("entries"))
        .and_then(Value::as_array)
    {
        arr.iter().collect()
    } else {
        return;
    };

    for (idx, item) in items.into_iter().enumerate() {
        let Some(role) = extract_role(item) else {
            continue;
        };
        let text = extract_bubble_text(item);
        if text.trim().is_empty() {
            continue;
        }
        let raw_ts = item
            .get("timestamp")
            .or_else(|| item.get("createdAt"))
            .cloned();
        let timestamp = raw_ts.as_ref().and_then(normalize_json_timestamp);
        let conv_id = item
            .get("conversationId")
            .or_else(|| item.get("cascadeId"))
            .and_then(Value::as_str)
            .unwrap_or(key)
            .to_owned();
        let model = item
            .get("model")
            .or_else(|| item.get("modelName"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let mut referenced_files = Vec::new();
        collect_file_references(item, &mut referenced_files);

        out.push(ExtractedMessage {
            storage_source: "ItemTable:windsurf",
            table: "ItemTable",
            key: key.to_owned(),
            row_id,
            conversation_id: conv_id,
            conversation_title: None,
            message_id: item
                .get("id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| Some(format!("ws-{idx}"))),
            role,
            text,
            model,
            timestamp,
            raw_timestamp: raw_ts,
            referenced_files,
            edited_files: Vec::new(),
            diffs: Vec::new(),
            tool_name: None,
        });
    }
}

fn extract_recent_workspaces(val: &Value, workspace_paths: &mut Vec<String>) {
    let Some(entries) = val.get("entries").and_then(Value::as_array) else {
        return;
    };
    for entry in entries {
        for field in ["folderUri", "fileUri"] {
            if let Some(s) = entry.get(field).and_then(Value::as_str) {
                let norm = normalize_uri_string(s);
                if !norm.is_empty() {
                    push_unique(workspace_paths, norm, MAX_WORKSPACE_PATHS);
                }
            }
        }
        if let Some(s) = entry
            .get("workspace")
            .and_then(|w| w.get("configPath"))
            .and_then(Value::as_str)
        {
            let norm = normalize_uri_string(s);
            if !norm.is_empty() {
                push_unique(workspace_paths, norm, MAX_WORKSPACE_PATHS);
            }
        }
    }
}

fn extract_role(val: &Value) -> Option<String> {
    if let Some(t) = val.get("type") {
        if let Some(n) = t.as_i64() {
            return match n {
                1 => Some("user".into()),
                2 => Some("assistant".into()),
                3 => Some("system".into()),
                _ => None,
            };
        }
        if let Some(s) = t.as_str() {
            return match s.to_ascii_lowercase().as_str() {
                "user" | "human" | "prompt" => Some("user".into()),
                "ai" | "assistant" | "bot" | "model" => Some("assistant".into()),
                "system" => Some("system".into()),
                "tool" => Some("tool".into()),
                _ => None,
            };
        }
    }
    if let Some(s) = val
        .get("role")
        .or_else(|| val.get("sender"))
        .and_then(Value::as_str)
    {
        return match s.to_ascii_lowercase().as_str() {
            "user" | "human" => Some("user".into()),
            "ai" | "assistant" | "model" => Some("assistant".into()),
            "system" => Some("system".into()),
            "tool" => Some("tool".into()),
            _ => None,
        };
    }
    None
}

fn extract_bubble_text(val: &Value) -> String {
    for field in ["text", "rawText", "content", "prompt"] {
        if let Some(s) = val.get(field).and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return s.to_owned();
        }
    }
    if let Some(rich) = val.get("richText").and_then(Value::as_str)
        && !rich.trim().is_empty()
    {
        // Lexical JSON stored as string in newer Cursor versions.
        if let Ok(parsed) = serde_json::from_str::<Value>(rich) {
            let mut buf = String::new();
            collect_lexical_text(&parsed, &mut buf, 0);
            if !buf.trim().is_empty() {
                return buf;
            }
        }
        return rich.to_owned();
    }
    if let Some(thinking) = val.get("thinking") {
        if let Some(s) = thinking.as_str()
            && !s.trim().is_empty()
        {
            return s.to_owned();
        }
        if let Some(s) = thinking.get("text").and_then(Value::as_str)
            && !s.trim().is_empty()
        {
            return s.to_owned();
        }
    }
    String::new()
}

fn collect_lexical_text(val: &Value, out: &mut String, depth: usize) {
    if depth > 16 || out.len() > 262_144 {
        return;
    }
    if let Some(t) = val.get("text").and_then(Value::as_str) {
        out.push_str(t);
    }
    if let Some(children) = val
        .get("children")
        .or_else(|| val.get("root").and_then(|r| r.get("children")))
        .and_then(Value::as_array)
    {
        for (i, child) in children.iter().enumerate() {
            if i > 0 && child.get("type").and_then(Value::as_str) == Some("paragraph") {
                out.push('\n');
            }
            collect_lexical_text(child, out, depth + 1);
        }
    }
}

fn collect_file_references(val: &Value, out: &mut Vec<String>) {
    for key in [
        "relevantFiles",
        "recentlyViewedFiles",
        "attachedFileCodeChunksUris",
        "attachedFileCodeChunksMetadataOnly",
        "codeBlocks",
        "suggestedCodeBlocks",
        "selections",
        "fileSelections",
    ] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            for item in arr {
                if let Some(p) = extract_uri_or_path(item) {
                    push_unique(out, p, MAX_REFERENCED_FILES);
                }
            }
        }
    }

    if let Some(ctx) = val.get("context") {
        for key in ["fileSelections", "selections", "folderSelections"] {
            if let Some(arr) = ctx.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(p) = extract_uri_or_path(item) {
                        push_unique(out, p, MAX_REFERENCED_FILES);
                    }
                }
            }
        }
    }

    if let Some(tool) = val.get("toolFormerData") {
        for param_field in ["params", "rawArgs"] {
            if let Some(raw) = tool.get(param_field) {
                let parsed = if let Some(s) = raw.as_str() {
                    serde_json::from_str::<Value>(s).ok()
                } else if raw.is_object() {
                    Some(raw.clone())
                } else {
                    None
                };
                if let Some(obj) = parsed.as_ref().and_then(Value::as_object) {
                    for path_key in [
                        "target_file",
                        "relative_workspace_path",
                        "file_path",
                        "path",
                        "uri",
                    ] {
                        if let Some(p) = obj.get(path_key).and_then(extract_uri_or_path) {
                            push_unique(out, p, MAX_REFERENCED_FILES);
                        }
                    }
                }
            }
        }
    }
}

fn collect_bubble_edits_and_diffs(
    val: &Value,
    edited_files: &mut Vec<String>,
    diffs: &mut Vec<DiffEntry>,
) {
    for key in ["suggestedCodeBlocks", "codeBlocks"] {
        if let Some(arr) = val.get(key).and_then(Value::as_array) {
            for block in arr {
                let path = extract_uri_or_path(block);
                if let Some(ref p) = path
                    && (key == "suggestedCodeBlocks" || block.get("diff").is_some())
                {
                    push_unique(edited_files, p.clone(), MAX_EDITED_FILES);
                }
                if diffs.len() < MAX_DIFFS_PER_MESSAGE
                    && let Some(diff_text) = extract_diff_summary(block)
                {
                    let (s, trunc) = truncate_utf8(&diff_text, MAX_DIFF_SUMMARY_BYTES);
                    diffs.push(DiffEntry {
                        path: path.unwrap_or_else(|| "unknown".into()),
                        summary: s.to_owned(),
                        truncated: trunc,
                    });
                }
            }
        }
    }
}

fn extract_diff_summary(val: &Value) -> Option<String> {
    if let Some(diff) = val.get("diff") {
        if let Some(s) = diff.as_str()
            && !s.trim().is_empty()
        {
            return Some(s.to_owned());
        }
        if let Some(chunks) = diff.get("chunks").and_then(Value::as_array) {
            let mut lines = Vec::new();
            for chunk in chunks {
                if let Some(diff_str) = chunk.get("diffString").and_then(Value::as_str) {
                    lines.push(diff_str.to_owned());
                }
            }
            if !lines.is_empty() {
                return Some(lines.join("\n"));
            }
        }
    }
    if let Some(s) = val.get("diffString").and_then(Value::as_str)
        && !s.trim().is_empty()
    {
        return Some(s.to_owned());
    }
    None
}

fn extract_uri_or_path(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let norm = normalize_uri_string(s);
        return (!norm.is_empty()).then_some(norm);
    }
    let obj = val.as_object()?;
    for key in ["uri", "fsPath", "path", "external", "relativeWorkspacePath", "relativePath"] {
        if let Some(inner) = obj.get(key)
            && let Some(p) = extract_uri_or_path(inner)
        {
            return Some(p);
        }
    }
    None
}

fn normalize_uri_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    trimmed
        .strip_prefix("file://")
        .unwrap_or(trimmed)
        .to_owned()
}

fn push_unique(vec: &mut Vec<String>, item: String, cap: usize) {
    if vec.len() >= cap || item.is_empty() {
        return;
    }
    if !vec.iter().any(|existing| existing == &item) {
        vec.push(item);
    }
}

fn extend_unique<I: IntoIterator<Item = String>>(vec: &mut Vec<String>, iter: I, cap: usize) {
    for item in iter {
        push_unique(vec, item, cap);
    }
}

fn detect_app_from_path(path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if lower.contains("windsurf") || lower.contains("codeium") {
        Some("Windsurf")
    } else if lower.contains("cursor") {
        Some("Cursor")
    } else {
        None
    }
}

fn extract_text_or_blob(val: ValueRef<'_>) -> Option<String> {
    match val {
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => {
            std::str::from_utf8(bytes).ok().map(str::to_owned)
        }
        _ => None,
    }
}

fn list_tables(conn: &Connection) -> Result<HashSet<String>, PluginError> {
    let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'")?;
    let mut rows = stmt.query([])?;
    let mut tables = HashSet::new();
    while let Some(row) = rows.next()? {
        if let Ok(name) = row.get::<_, String>(0) {
            tables.insert(name);
        }
    }
    Ok(tables)
}

fn stage_and_open_vscdb(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
) -> Result<StagedDb, PluginError> {
    check_cancelled(cancelled)?;
    let main_meta = fs::symlink_metadata(&input.staged_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::NotFound {
            PluginError::UnsupportedInput
        } else {
            PluginError::Io(err)
        }
    })?;
    if main_meta.file_type().is_symlink() || !main_meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if main_meta.len() > config.max_sqlite_bytes {
        return Err(PluginError::InputLimit);
    }
    if !has_sqlite_header(&input.staged_path)? {
        return Err(PluginError::Malformed);
    }

    let temp_dir = tempfile::Builder::new()
        .prefix("martyrdom-ai-ide-vscdb-")
        .tempdir()?;
    let target_db = temp_dir.path().join("state.vscdb");

    let (main_bytes, sha256) = copy_bounded_and_hash(
        &input.staged_path,
        &target_db,
        config.max_sqlite_bytes,
        cancelled,
    )?;
    let mut total_bytes = main_bytes;

    let companions = discover_same_dir_companions(input, cancelled)?;
    let mut wal_staged = false;
    for (source_path, target_name) in companions {
        check_cancelled(cancelled)?;
        let remaining = config
            .max_sqlite_bytes
            .checked_sub(total_bytes)
            .ok_or(PluginError::InputLimit)?;
        let (copied, _) = copy_bounded_and_hash(
            &source_path,
            &temp_dir.path().join(target_name),
            remaining,
            cancelled,
        )?;
        total_bytes = total_bytes
            .checked_add(copied)
            .ok_or(PluginError::InputLimit)?;
        if target_name.ends_with("-wal") {
            wal_staged = true;
        }
    }

    let connection = open_readonly_connection(&target_db, wal_staged)?;
    Ok(StagedDb {
        _temp_dir: temp_dir,
        connection,
        bytes_read: total_bytes,
        sha256,
        wal_staged,
    })
}

fn open_readonly_connection(path: &Path, wal_staged: bool) -> Result<Connection, PluginError> {
    let ro_attempt = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    );
    if let Ok(conn) = ro_attempt {
        let setup = conn
            .execute_batch(
                "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
            )
            .and_then(|_| {
                conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
                    r.get::<_, i64>(0)
                })
                .map(|_| ())
            });
        if setup.is_ok() {
            return Ok(conn);
        }
        if !wal_staged {
            return Err(PluginError::Malformed);
        }
    } else if !wal_staged {
        return Err(PluginError::Malformed);
    }

    // When a `-wal` companion was staged without a `-shm` index, SQLite requires
    // write permission on our private TempDir copy solely to build the WAL index
    // before switching to strict read-only query mode. Original evidence is never touched.
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PluginError::Malformed)?;
    conn.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;")
        .map_err(|_| PluginError::Malformed)?;
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    })
    .map_err(|_| PluginError::Malformed)?;
    conn.execute_batch(
        "PRAGMA query_only = ON; PRAGMA trusted_schema = OFF; PRAGMA foreign_keys = OFF;",
    )
    .map_err(|_| PluginError::Malformed)?;
    Ok(conn)
}

fn parent_dir_canonical(path: &Path) -> Option<PathBuf> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    parent.canonicalize().ok()
}

fn discover_same_dir_companions(
    input: &InputMessage,
    cancelled: &AtomicBool,
) -> Result<Vec<(PathBuf, &'static str)>, PluginError> {
    let staged_parent = parent_dir_canonical(&input.staged_path);
    let mut candidates = Vec::new();
    for suffix in ["-wal", "-shm"] {
        let mut p: OsString = input.staged_path.as_os_str().to_owned();
        p.push(suffix);
        candidates.push(PathBuf::from(p));
    }
    for comp in &input.companions {
        candidates.push(comp.clone());
    }

    let mut seen_targets = HashSet::new();
    let mut result = Vec::new();
    for candidate in candidates {
        check_cancelled(cancelled)?;
        let meta = match fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(PluginError::Io(err)),
        };

        // Explicitly reject symlink or non-regular companion files.
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::UnsupportedInput);
        }

        // Enforce same-directory companion boundary.
        let cand_parent = parent_dir_canonical(&candidate);
        if staged_parent.is_some() && cand_parent != staged_parent {
            return Err(PluginError::UnsupportedInput);
        }

        let name = candidate
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let target_name = if name.ends_with("-wal") {
            "state.vscdb-wal"
        } else if name.ends_with("-shm") {
            "state.vscdb-shm"
        } else {
            continue;
        };

        if seen_targets.insert(target_name) {
            result.push((candidate, target_name));
        }
    }

    Ok(result)
}

fn copy_bounded_and_hash(
    src: &Path,
    dst: &Path,
    limit: u64,
    cancelled: &AtomicBool,
) -> Result<(u64, String), PluginError> {
    let mut input = File::open(src)?;
    let mut output = File::create(dst)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        check_cancelled(cancelled)?;
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(PluginError::InputLimit)?;
        if total > limit {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
        output.write_all(&buf[..n])?;
    }
    output.flush()?;
    Ok((total, hex::encode(hasher.finalize())))
}
