//! Offline forensic parser for Notion Desktop `notion.db` SQLite databases.

use crate::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseStats, ParserConfig,
    PluginError, Provenance, check_cancelled,
    sqlite_util::{
        StagedSqlite, get_bool, get_id, get_raw_text, get_text, get_timestamp, select_existing,
        table_columns, truncate_body_text,
    },
    timestamp,
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::atomic::AtomicBool,
};

#[derive(Debug, Clone)]
struct NotionSpace {
    id: String,
    name: Option<String>,
    domain: Option<String>,
    plan_type: Option<String>,
    created_at: Option<String>,
    modified_at: Option<String>,
}

#[derive(Debug, Clone)]
struct NotionUser {
    id: String,
    email: Option<String>,
    name: Option<String>,
}

impl NotionUser {
    fn display(&self) -> Option<String> {
        match (&self.name, &self.email) {
            (Some(name), Some(email)) if !name.eq_ignore_ascii_case(email) => {
                Some(format!("{name} <{email}>"))
            }
            (_, Some(email)) => Some(email.clone()),
            (Some(name), None) => Some(name.clone()),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone)]
struct NotionCollection {
    id: String,
    name: Option<String>,
    space_id: Option<String>,
}

#[derive(Debug, Clone)]
struct NotionBlock {
    id: String,
    block_type: Option<String>,
    title: Option<String>,
    extra_text: Vec<String>,
    source_url: Option<String>,
    content_ids: Vec<String>,
    parent_id: Option<String>,
    parent_table: Option<String>,
    space_id: Option<String>,
    alive: bool,
    created_at: Option<String>,
    modified_at: Option<String>,
    created_by_id: Option<String>,
    last_edited_by_id: Option<String>,
}

impl NotionBlock {
    fn is_page(&self) -> bool {
        matches!(
            self.block_type.as_deref(),
            Some("page" | "collection_view_page")
        )
    }
}

/// Detect whether `tables` looks like a Notion Desktop `notion.db` schema.
pub fn matches_schema(tables: &HashMap<String, String>) -> bool {
    tables.contains_key("block")
        && (tables.contains_key("space")
            || tables.contains_key("notion_user")
            || tables.contains_key("collection"))
}

pub fn parse_notion(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    input: &InputMessage,
    source: &str,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let mut stats = ParseStats {
        bytes_read: staged.bytes_read,
        ..ParseStats::default()
    };

    let (spaces, space_trunc) = load_spaces(staged, tables, config.max_rows_per_table, cancelled)?;
    if space_trunc {
        stats.warnings += 1;
    }

    let (users, user_trunc) = load_users(staged, tables, config.max_rows_per_table, cancelled)?;
    if user_trunc {
        stats.warnings += 1;
    }

    let (collections, coll_trunc) =
        load_collections(staged, tables, config.max_rows_per_table, cancelled)?;
    if coll_trunc {
        stats.warnings += 1;
    }

    let (blocks, block_trunc) = load_blocks(staged, tables, config.max_rows_per_table, cancelled)?;
    if block_trunc {
        stats.warnings += 1;
    }

    // Emit Notion workspace configuration summary when workspace/user/collection metadata exists.
    if !spaces.is_empty() || !users.is_empty() || !collections.is_empty() {
        check_cancelled(cancelled)?;
        let workspace_names: Vec<String> = spaces
            .values()
            .filter_map(|s| s.name.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let user_emails: Vec<String> = users
            .values()
            .filter_map(|u| u.email.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let latest_ts = spaces
            .values()
            .filter_map(|s| s.modified_at.clone().or_else(|| s.created_at.clone()))
            .max();

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("Notion"));
        attrs.insert("config_file".into(), json!("notion.db"));
        attrs.insert("recent_files".into(), json!([]));
        attrs.insert("open_files".into(), json!([]));
        attrs.insert("installed_plugins".into(), json!([]));
        attrs.insert("workspace_names".into(), json!(workspace_names));
        attrs.insert("user_emails".into(), json!(user_emails));

        let spaces_summary: Vec<Value> = spaces
            .values()
            .map(|s| {
                let mut m = Map::new();
                m.insert("id".into(), json!(s.id));
                if let Some(ref name) = s.name {
                    m.insert("name".into(), json!(name));
                }
                if let Some(ref domain) = s.domain {
                    m.insert("domain".into(), json!(domain));
                }
                if let Some(ref plan) = s.plan_type {
                    m.insert("plan_type".into(), json!(plan));
                }
                if let Some(ref ts) = s.created_at {
                    m.insert("created_at".into(), json!(ts));
                }
                if let Some(ref ts) = s.modified_at {
                    m.insert("modified_at".into(), json!(ts));
                }
                Value::Object(m)
            })
            .collect();
        if !spaces_summary.is_empty() {
            attrs.insert("spaces".into(), Value::Array(spaces_summary));
        }

        let users_summary: Vec<Value> = users
            .values()
            .map(|u| {
                let mut m = Map::new();
                m.insert("id".into(), json!(u.id));
                if let Some(ref name) = u.name {
                    m.insert("name".into(), json!(name));
                }
                if let Some(ref email) = u.email {
                    m.insert("email".into(), json!(email));
                }
                Value::Object(m)
            })
            .collect();
        if !users_summary.is_empty() {
            attrs.insert("users".into(), Value::Array(users_summary));
        }

        let collections_summary: Vec<Value> = collections
            .values()
            .map(|c| {
                let mut m = Map::new();
                m.insert("id".into(), json!(c.id));
                if let Some(ref name) = c.name {
                    m.insert("name".into(), json!(name));
                }
                if let Some(ref sid) = c.space_id {
                    m.insert("space_id".into(), json!(sid));
                }
                Value::Object(m)
            })
            .collect();
        if !collections_summary.is_empty() {
            attrs.insert("collections".into(), Value::Array(collections_summary));
        }
        if staged.wal_staged {
            attrs.insert("wal_companion_applied".into(), json!(true));
        }

        sink.artifact(Artifact {
            artifact_type: "office.workspace_config".into(),
            category: "documents".into(),
            timestamp: latest_ts,
            attributes: attrs,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input.input_id.clone(),
                app: "Notion".into(),
                table: "space,notion_user,collection".into(),
                record_id: "notion_workspace".into(),
                operation: "sqlite_parse".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: staged.sha256.clone(),
            },
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;
    }

    // Index blocks by ID and parent_id for page text reconstruction.
    let block_by_id: HashMap<&str, usize> = blocks
        .iter()
        .enumerate()
        .map(|(i, b)| (b.id.as_str(), i))
        .collect();
    let mut children_by_parent: HashMap<&str, Vec<usize>> = HashMap::new();
    for (idx, block) in blocks.iter().enumerate() {
        if let Some(ref pid) = block.parent_id {
            children_by_parent
                .entry(pid.as_str())
                .or_default()
                .push(idx);
        }
    }

    let mut folded_indices: HashSet<usize> = HashSet::new();
    let total_blocks = blocks.len() as u64;

    // Pass 1: emit all Notion pages with aggregated descendant text blocks.
    for (idx, block) in blocks.iter().enumerate() {
        check_cancelled(cancelled)?;
        if !block.is_page() {
            continue;
        }
        let mut body_lines = Vec::new();
        let mut visited = HashSet::new();
        visited.insert(idx);
        collect_child_text(
            idx,
            &blocks,
            &block_by_id,
            &children_by_parent,
            &mut visited,
            &mut folded_indices,
            &mut body_lines,
            0,
        );
        if !block.extra_text.is_empty() {
            body_lines.extend(block.extra_text.iter().cloned());
        }
        let combined_body = body_lines.join("\n");
        let (body_text, body_truncated) = truncate_body_text(&combined_body);

        let artifact = build_notion_note_artifact(
            block,
            body_text,
            body_truncated,
            &spaces,
            &users,
            &collections,
            &blocks,
            &block_by_id,
            staged,
            input,
            source,
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;

        if stats.artifacts.is_multiple_of(250) {
            sink.progress(
                (idx + 1) as u64,
                Some(total_blocks),
                "Parsing Notion blocks",
            )?;
        }
    }

    // Pass 2: emit any orphan non-page content blocks not already folded into an emitted page.
    for (idx, block) in blocks.iter().enumerate() {
        check_cancelled(cancelled)?;
        if block.is_page() || folded_indices.contains(&idx) {
            continue;
        }
        let mut parts = Vec::new();
        if let Some(ref t) = block.title {
            parts.push(t.clone());
        }
        parts.extend(block.extra_text.iter().cloned());
        if parts.is_empty() && block.source_url.is_none() {
            continue;
        }
        let combined = parts.join("\n");
        let (body_text, body_truncated) = truncate_body_text(&combined);

        let artifact = build_notion_note_artifact(
            block,
            body_text,
            body_truncated,
            &spaces,
            &users,
            &collections,
            &blocks,
            &block_by_id,
            staged,
            input,
            source,
        );
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    sink.progress(
        total_blocks,
        Some(total_blocks),
        "Notion database parsing complete",
    )?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn collect_child_text(
    parent_idx: usize,
    blocks: &[NotionBlock],
    block_by_id: &HashMap<&str, usize>,
    children_by_parent: &HashMap<&str, Vec<usize>>,
    visited: &mut HashSet<usize>,
    folded: &mut HashSet<usize>,
    out_lines: &mut Vec<String>,
    depth: usize,
) {
    if depth >= 32 {
        return;
    }
    let parent = &blocks[parent_idx];
    let mut ordered_children = Vec::new();
    let mut seen_child = HashSet::new();
    for cid in &parent.content_ids {
        if let Some(&cidx) = block_by_id.get(cid.as_str())
            && seen_child.insert(cidx)
        {
            ordered_children.push(cidx);
        }
    }
    if let Some(extra) = children_by_parent.get(parent.id.as_str()) {
        for &cidx in extra {
            if seen_child.insert(cidx) {
                ordered_children.push(cidx);
            }
        }
    }

    for cidx in ordered_children {
        if !visited.insert(cidx) {
            continue;
        }
        let child = &blocks[cidx];
        // Child pages emit their own standalone note entries.
        if child.is_page() {
            continue;
        }
        folded.insert(cidx);
        if let Some(ref text) = child.title {
            let prefix = match child.block_type.as_deref() {
                Some("header") => "# ",
                Some("sub_header") => "## ",
                Some("sub_sub_header") => "### ",
                Some("bulleted_list") => "- ",
                Some("quote") => "> ",
                _ => "",
            };
            out_lines.push(format!("{prefix}{text}"));
        }
        for line in &child.extra_text {
            out_lines.push(line.clone());
        }
        collect_child_text(
            cidx,
            blocks,
            block_by_id,
            children_by_parent,
            visited,
            folded,
            out_lines,
            depth + 1,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn build_notion_note_artifact(
    block: &NotionBlock,
    body_text: String,
    body_truncated: bool,
    spaces: &HashMap<String, NotionSpace>,
    users: &HashMap<String, NotionUser>,
    collections: &HashMap<String, NotionCollection>,
    blocks: &[NotionBlock],
    block_by_id: &HashMap<&str, usize>,
    staged: &StagedSqlite,
    input: &InputMessage,
    source: &str,
) -> Artifact {
    let effective_space_id = block.space_id.as_deref().or_else(|| {
        if block.parent_table.as_deref() == Some("collection") {
            block
                .parent_id
                .as_deref()
                .and_then(|pid| collections.get(pid))
                .and_then(|c| c.space_id.as_deref())
        } else {
            None
        }
    });
    let space_name = effective_space_id
        .and_then(|sid| spaces.get(sid))
        .and_then(|s| s.name.clone());

    let parent_label = match (block.parent_table.as_deref(), block.parent_id.as_deref()) {
        (Some("collection"), Some(pid)) => collections.get(pid).and_then(|c| c.name.clone()),
        (Some("block"), Some(pid)) => block_by_id
            .get(pid)
            .and_then(|&idx| blocks[idx].title.clone()),
        _ => None,
    };

    let folder_or_notebook = match (space_name, parent_label) {
        (Some(s), Some(p)) if !p.is_empty() && p != s => Some(format!("{s} / {p}")),
        (Some(s), _) => Some(s),
        (None, Some(p)) => Some(p),
        (None, None) => None,
    };

    let author_id = block
        .last_edited_by_id
        .as_deref()
        .or(block.created_by_id.as_deref());
    let author = author_id.map(|uid| {
        users
            .get(uid)
            .and_then(NotionUser::display)
            .unwrap_or_else(|| uid.to_owned())
    });

    let primary_ts = block
        .modified_at
        .clone()
        .or_else(|| block.created_at.clone());

    let mut attrs = Map::new();
    attrs.insert("app".into(), json!("Notion"));
    attrs.insert("note_id".into(), json!(block.id));
    if let Some(ref title) = block.title {
        attrs.insert("title".into(), json!(title));
    }
    attrs.insert("body_text".into(), json!(body_text));
    attrs.insert("body_truncated".into(), json!(body_truncated));
    if let Some(ref folder) = folder_or_notebook {
        attrs.insert("folder_or_notebook".into(), json!(folder));
    }
    if let Some(ref a) = author {
        attrs.insert("author".into(), json!(a));
    }
    if let Some(ref url) = block.source_url {
        attrs.insert("source_url".into(), json!(url));
    }
    attrs.insert("is_deleted".into(), json!(!block.alive));
    attrs.insert("is_encrypted".into(), json!(false));
    attrs.insert("is_historical_revision".into(), json!(false));
    if let Some(ref ts) = block.created_at {
        attrs.insert("created_at".into(), json!(ts));
    }
    if let Some(ref ts) = block.modified_at {
        attrs.insert("modified_at".into(), json!(ts));
    }
    if let Some(ref bt) = block.block_type {
        attrs.insert("block_type".into(), json!(bt));
    }
    if let Some(ref sid) = block.space_id {
        attrs.insert("space_id".into(), json!(sid));
    }
    if let Some(ref pid) = block.parent_id {
        attrs.insert("parent_id".into(), json!(pid));
    }
    if staged.wal_staged {
        attrs.insert("wal_companion_applied".into(), json!(true));
    }

    Artifact {
        artifact_type: "office.note_entry".into(),
        category: "documents".into(),
        timestamp: primary_ts,
        attributes: attrs,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input.input_id.clone(),
            app: "Notion".into(),
            table: "block".into(),
            record_id: block.id.clone(),
            operation: "sqlite_parse".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: staged.sha256.clone(),
        },
        sensitivity: "private".into(),
    }
}

fn load_spaces(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<String, NotionSpace>, bool), PluginError> {
    let Some(table) = tables.get("space") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let wanted = [
        "id",
        "name",
        "domain",
        "plan_type",
        "created_time",
        "last_edited_time",
        "value",
        "data",
        "record",
    ];
    let selected = select_existing(&cols, &wanted);
    if selected.is_empty() {
        return Ok((HashMap::new(), false));
    }
    let col_list = selected
        .iter()
        .map(|(_, q)| q.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {col_list} FROM \"{table}\" LIMIT {}", max_rows + 1);
    let mut stmt = staged.connection.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = HashMap::new();
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if out.len() >= max_rows {
            truncated = true;
            break;
        }
        let envelope = parse_json_envelope(row, &selected);
        let id = get_id(row, &selected, "id")
            .or_else(|| json_str(envelope.as_ref(), "id"))
            .unwrap_or_else(|| format!("space_{}", out.len() + 1));
        let name = get_text(row, &selected, "name").or_else(|| json_str(envelope.as_ref(), "name"));
        let domain =
            get_text(row, &selected, "domain").or_else(|| json_str(envelope.as_ref(), "domain"));
        let plan_type = get_text(row, &selected, "plan_type")
            .or_else(|| json_str(envelope.as_ref(), "plan_type"));
        let created_at = get_timestamp(row, &selected, "created_time")
            .or_else(|| json_ts(envelope.as_ref(), "created_time"));
        let modified_at = get_timestamp(row, &selected, "last_edited_time")
            .or_else(|| json_ts(envelope.as_ref(), "last_edited_time"));
        out.insert(
            id.clone(),
            NotionSpace {
                id,
                name,
                domain,
                plan_type,
                created_at,
                modified_at,
            },
        );
    }
    Ok((out, truncated))
}

fn load_users(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<String, NotionUser>, bool), PluginError> {
    let Some(table) = tables.get("notion_user") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let wanted = [
        "id",
        "email",
        "name",
        "given_name",
        "family_name",
        "value",
        "data",
        "record",
    ];
    let selected = select_existing(&cols, &wanted);
    if selected.is_empty() {
        return Ok((HashMap::new(), false));
    }
    let col_list = selected
        .iter()
        .map(|(_, q)| q.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {col_list} FROM \"{table}\" LIMIT {}", max_rows + 1);
    let mut stmt = staged.connection.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = HashMap::new();
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if out.len() >= max_rows {
            truncated = true;
            break;
        }
        let envelope = parse_json_envelope(row, &selected);
        let id = get_id(row, &selected, "id")
            .or_else(|| json_str(envelope.as_ref(), "id"))
            .unwrap_or_else(|| format!("user_{}", out.len() + 1));
        let email =
            get_text(row, &selected, "email").or_else(|| json_str(envelope.as_ref(), "email"));
        let explicit_name =
            get_text(row, &selected, "name").or_else(|| json_str(envelope.as_ref(), "name"));
        let given = get_text(row, &selected, "given_name")
            .or_else(|| json_str(envelope.as_ref(), "given_name"));
        let family = get_text(row, &selected, "family_name")
            .or_else(|| json_str(envelope.as_ref(), "family_name"));
        let name = explicit_name.or_else(|| match (given, family) {
            (Some(g), Some(f)) => Some(format!("{g} {f}")),
            (Some(g), None) => Some(g),
            (None, Some(f)) => Some(f),
            (None, None) => None,
        });
        out.insert(id.clone(), NotionUser { id, email, name });
    }
    Ok((out, truncated))
}

fn load_collections(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<String, NotionCollection>, bool), PluginError> {
    let Some(table) = tables.get("collection") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let wanted = ["id", "name", "space_id", "value", "data", "record"];
    let selected = select_existing(&cols, &wanted);
    if selected.is_empty() {
        return Ok((HashMap::new(), false));
    }
    let col_list = selected
        .iter()
        .map(|(_, q)| q.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {col_list} FROM \"{table}\" LIMIT {}", max_rows + 1);
    let mut stmt = staged.connection.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = HashMap::new();
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if out.len() >= max_rows {
            truncated = true;
            break;
        }
        let envelope = parse_json_envelope(row, &selected);
        let id = get_id(row, &selected, "id")
            .or_else(|| json_str(envelope.as_ref(), "id"))
            .unwrap_or_else(|| format!("collection_{}", out.len() + 1));
        let name = get_raw_text(row, &selected, "name")
            .and_then(|s| parse_rich_text_or_plain(&s))
            .or_else(|| {
                envelope
                    .as_ref()
                    .and_then(|v| v.get("name"))
                    .and_then(extract_notion_rich_text)
            });
        let space_id = get_id(row, &selected, "space_id")
            .or_else(|| json_str(envelope.as_ref(), "space_id"));
        out.insert(id.clone(), NotionCollection { id, name, space_id });
    }
    Ok((out, truncated))
}

fn load_blocks(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(Vec<NotionBlock>, bool), PluginError> {
    let Some(table) = tables.get("block") else {
        return Ok((Vec::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let wanted = [
        "id",
        "type",
        "properties",
        "content",
        "parent_id",
        "parent_table",
        "space_id",
        "alive",
        "created_time",
        "last_edited_time",
        "created_by_id",
        "last_edited_by_id",
        "format",
        "value",
        "data",
        "record",
    ];
    let selected = select_existing(&cols, &wanted);
    if selected.is_empty() {
        return Ok((Vec::new(), false));
    }
    let col_list = selected
        .iter()
        .map(|(_, q)| q.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {col_list} FROM \"{table}\" LIMIT {}", max_rows + 1);
    let mut stmt = staged.connection.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut out = Vec::new();
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if out.len() >= max_rows {
            truncated = true;
            break;
        }
        let envelope = parse_json_envelope(row, &selected);
        let id = get_id(row, &selected, "id")
            .or_else(|| json_str(envelope.as_ref(), "id"))
            .unwrap_or_else(|| format!("block_{}", out.len() + 1));
        let block_type =
            get_text(row, &selected, "type").or_else(|| json_str(envelope.as_ref(), "type"));
        let parent_id = get_id(row, &selected, "parent_id")
            .or_else(|| json_str(envelope.as_ref(), "parent_id"));
        let parent_table = get_text(row, &selected, "parent_table")
            .or_else(|| json_str(envelope.as_ref(), "parent_table"));
        let space_id = get_id(row, &selected, "space_id")
            .or_else(|| json_str(envelope.as_ref(), "space_id"));
        let alive = get_bool(row, &selected, "alive")
            .or_else(|| envelope.as_ref().and_then(|v| v.get("alive")?.as_bool()))
            .unwrap_or(true);
        let created_at = get_timestamp(row, &selected, "created_time")
            .or_else(|| json_ts(envelope.as_ref(), "created_time"));
        let modified_at = get_timestamp(row, &selected, "last_edited_time")
            .or_else(|| json_ts(envelope.as_ref(), "last_edited_time"));
        let created_by_id = get_id(row, &selected, "created_by_id")
            .or_else(|| json_str(envelope.as_ref(), "created_by_id"));
        let last_edited_by_id = get_id(row, &selected, "last_edited_by_id")
            .or_else(|| json_str(envelope.as_ref(), "last_edited_by_id"));

        let props_val = get_raw_text(row, &selected, "properties")
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .or_else(|| envelope.as_ref().and_then(|v| v.get("properties").cloned()));

        let format_val = get_raw_text(row, &selected, "format")
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .or_else(|| envelope.as_ref().and_then(|v| v.get("format").cloned()));

        let content_val = get_raw_text(row, &selected, "content")
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .or_else(|| envelope.as_ref().and_then(|v| v.get("content").cloned()));

        let content_ids = content_val
            .as_ref()
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let (title, extra_text, mut source_url) = extract_block_properties(props_val.as_ref());
        if source_url.is_none() {
            source_url = format_val
                .as_ref()
                .and_then(|f| f.get("bookmark_link").or_else(|| f.get("display_source")))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }

        out.push(NotionBlock {
            id,
            block_type,
            title,
            extra_text,
            source_url,
            content_ids,
            parent_id,
            parent_table,
            space_id,
            alive,
            created_at,
            modified_at,
            created_by_id,
            last_edited_by_id,
        });
    }
    Ok((out, truncated))
}

fn parse_json_envelope(row: &rusqlite::Row<'_>, selected: &[(&str, String)]) -> Option<Value> {
    for key in ["value", "data", "record"] {
        if let Some(raw) = get_raw_text(row, selected, key)
            && let Ok(parsed) = serde_json::from_str::<Value>(&raw)
        {
            if let Some(inner) = parsed.get("value")
                && inner.is_object()
            {
                return Some(inner.clone());
            }
            if parsed.is_object() {
                return Some(parsed);
            }
        }
    }
    None
}

fn json_str(val: Option<&Value>, key: &str) -> Option<String> {
    val?.get(key)?
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn json_ts(val: Option<&Value>, key: &str) -> Option<String> {
    val?.get(key).and_then(timestamp::normalize_json_value)
}

fn extract_block_properties(props: Option<&Value>) -> (Option<String>, Vec<String>, Option<String>) {
    let Some(obj) = props.and_then(Value::as_object) else {
        return (None, Vec::new(), None);
    };
    let title = obj.get("title").and_then(extract_notion_rich_text);
    let mut extra = Vec::new();
    for key in ["caption", "description"] {
        if let Some(text) = obj.get(key).and_then(extract_notion_rich_text) {
            extra.push(text);
        }
    }
    let source_url = obj
        .get("link")
        .or_else(|| obj.get("source"))
        .and_then(extract_notion_rich_text)
        .filter(|s| s.starts_with("http://") || s.starts_with("https://") || s.contains("://"));

    (title, extra, source_url)
}

fn parse_rich_text_or_plain(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if (trimmed.starts_with('[') || trimmed.starts_with('"'))
        && let Ok(val) = serde_json::from_str::<Value>(trimmed)
    {
        return extract_notion_rich_text(&val);
    }
    Some(trimmed.to_owned())
}

/// Extract plain UTF-8 text from Notion rich-text segments (`[["Hello"], [" world", [["b"]]]]`)
/// or a plain JSON string.
pub fn extract_notion_rich_text(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        Value::Array(segments) => {
            let mut buf = String::new();
            for seg in segments {
                match seg {
                    Value::String(s) => buf.push_str(s),
                    Value::Array(parts) => {
                        if let Some(Value::String(text)) = parts.first() {
                            buf.push_str(text);
                        }
                    }
                    _ => {}
                }
            }
            let trimmed = buf.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_owned())
            }
        }
        _ => None,
    }
}
