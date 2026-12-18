//! Offline forensic parser for Joplin desktop `database.sqlite` databases.

use crate::{
    Artifact, ArtifactSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseStats, ParserConfig,
    PluginError, Provenance, check_cancelled,
    sqlite_util::{
        StagedSqlite, get_bool, get_f64, get_i64, get_id, get_raw_text, get_text, get_timestamp,
        select_existing, table_columns, truncate_body_text, valid_nonzero_geo,
    },
};
use serde_json::{Map, Value, json};
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::atomic::AtomicBool,
};

#[derive(Debug, Clone)]
struct JoplinFolder {
    id: String,
    title: Option<String>,
    parent_id: Option<String>,
}

#[derive(Debug, Clone)]
struct JoplinResource {
    id: String,
    title: Option<String>,
    mime: Option<String>,
    filename: Option<String>,
    size: Option<i64>,
    is_encrypted: bool,
}

impl JoplinResource {
    fn to_json(&self) -> Value {
        let mut m = Map::new();
        m.insert("id".into(), json!(self.id));
        if let Some(ref title) = self.title {
            m.insert("title".into(), json!(title));
        }
        if let Some(ref mime) = self.mime {
            m.insert("mime".into(), json!(mime));
        }
        if let Some(ref filename) = self.filename {
            m.insert("filename".into(), json!(filename));
        }
        if let Some(size) = self.size {
            m.insert("size".into(), json!(size));
        }
        m.insert("is_encrypted".into(), json!(self.is_encrypted));
        Value::Object(m)
    }
}

#[derive(Debug, Clone)]
struct JoplinNoteMeta {
    title: Option<String>,
    folder_path: Option<String>,
    author: Option<String>,
    source_url: Option<String>,
}

/// Detect whether `tables` looks like a Joplin desktop `database.sqlite` schema.
pub fn matches_schema(tables: &HashMap<String, String>) -> bool {
    tables.contains_key("notes")
        && (tables.contains_key("folders")
            || tables.contains_key("revisions")
            || tables.contains_key("tags")
            || tables.contains_key("resources")
            || tables.contains_key("note_tags"))
}

pub fn parse_joplin(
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

    let (folders, f_trunc) = load_folders(staged, tables, config.max_rows_per_table, cancelled)?;
    if f_trunc {
        stats.warnings += 1;
    }

    let (tags, t_trunc) = load_tags(staged, tables, config.max_rows_per_table, cancelled)?;
    if t_trunc {
        stats.warnings += 1;
    }

    let (note_tags, nt_trunc) =
        load_note_tags(staged, tables, &tags, config.max_rows_per_table, cancelled)?;
    if nt_trunc {
        stats.warnings += 1;
    }

    let (resources, r_trunc) =
        load_resources(staged, tables, config.max_rows_per_table, cancelled)?;
    if r_trunc {
        stats.warnings += 1;
    }

    let (note_resources, nr_trunc) =
        load_note_resources(staged, tables, config.max_rows_per_table, cancelled)?;
    if nr_trunc {
        stats.warnings += 1;
    }

    let (note_meta_by_id, notes_count, n_trunc) = emit_notes(
        staged,
        tables,
        &folders,
        &note_tags,
        &resources,
        &note_resources,
        input,
        source,
        config.max_rows_per_table,
        cancelled,
        sink,
    )?;
    stats.artifacts += notes_count;
    if n_trunc {
        stats.warnings += 1;
    }

    let (rev_count, rev_trunc) = emit_revisions(
        staged,
        tables,
        &note_meta_by_id,
        input,
        source,
        config.max_rows_per_table,
        cancelled,
        sink,
    )?;
    stats.artifacts += rev_count;
    if rev_trunc {
        stats.warnings += 1;
    }

    sink.progress(
        stats.artifacts,
        Some(stats.artifacts),
        "Joplin database parsing complete",
    )?;
    Ok(stats)
}

fn load_folders(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<String, JoplinFolder>, bool), PluginError> {
    let Some(table) = tables.get("folders") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(&cols, &["id", "title", "parent_id"]);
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
        let Some(id) = get_id(row, &selected, "id") else {
            continue;
        };
        let title = get_text(row, &selected, "title");
        let parent_id = get_id(row, &selected, "parent_id");
        out.insert(
            id.clone(),
            JoplinFolder {
                id,
                title,
                parent_id,
            },
        );
    }
    Ok((out, truncated))
}

fn build_folder_path(folder_id: &str, folders: &HashMap<String, JoplinFolder>) -> Option<String> {
    let mut segments = Vec::new();
    let mut visited = HashSet::new();
    let mut current = Some(folder_id);
    while let Some(fid) = current {
        if segments.len() >= 32 || !visited.insert(fid) {
            break;
        }
        let Some(folder) = folders.get(fid) else {
            break;
        };
        if let Some(ref title) = folder.title {
            segments.push(title.as_str());
        } else {
            segments.push(folder.id.as_str());
        }
        current = folder.parent_id.as_deref();
    }
    if segments.is_empty() {
        return None;
    }
    segments.reverse();
    Some(segments.join(" / "))
}

fn load_tags(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<String, String>, bool), PluginError> {
    let Some(table) = tables.get("tags") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(&cols, &["id", "title"]);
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
        if let (Some(id), Some(title)) =
            (get_id(row, &selected, "id"), get_text(row, &selected, "title"))
        {
            out.insert(id, title);
        }
    }
    Ok((out, truncated))
}

fn load_note_tags(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    tags: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<String, BTreeSet<String>>, bool), PluginError> {
    let Some(table) = tables.get("note_tags") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(&cols, &["note_id", "tag_id"]);
    if selected.len() < 2 {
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
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut count = 0usize;
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if count >= max_rows {
            truncated = true;
            break;
        }
        count += 1;
        if let (Some(note_id), Some(tag_id)) = (
            get_id(row, &selected, "note_id"),
            get_id(row, &selected, "tag_id"),
        ) {
            let label = tags.get(&tag_id).cloned().unwrap_or(tag_id);
            out.entry(note_id).or_default().insert(label);
        }
    }
    Ok((out, truncated))
}

fn load_resources(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<String, JoplinResource>, bool), PluginError> {
    let Some(table) = tables.get("resources") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(
        &cols,
        &[
            "id",
            "title",
            "mime",
            "filename",
            "size",
            "encryption_applied",
        ],
    );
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
        let Some(id) = get_id(row, &selected, "id") else {
            continue;
        };
        let res = JoplinResource {
            id: id.clone(),
            title: get_text(row, &selected, "title"),
            mime: get_text(row, &selected, "mime"),
            filename: get_text(row, &selected, "filename"),
            size: get_i64(row, &selected, "size"),
            is_encrypted: get_bool(row, &selected, "encryption_applied").unwrap_or(false),
        };
        out.insert(id, res);
    }
    Ok((out, truncated))
}

fn load_note_resources(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<String, Vec<String>>, bool), PluginError> {
    let Some(table) = tables.get("note_resources") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(&cols, &["note_id", "resource_id"]);
    if selected.len() < 2 {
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
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    let mut count = 0usize;
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if count >= max_rows {
            truncated = true;
            break;
        }
        count += 1;
        if let (Some(note_id), Some(res_id)) = (
            get_id(row, &selected, "note_id"),
            get_id(row, &selected, "resource_id"),
        ) {
            out.entry(note_id).or_default().push(res_id);
        }
    }
    Ok((out, truncated))
}

#[allow(clippy::too_many_arguments)]
fn emit_notes(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    folders: &HashMap<String, JoplinFolder>,
    note_tags: &HashMap<String, BTreeSet<String>>,
    resources: &HashMap<String, JoplinResource>,
    note_resources: &HashMap<String, Vec<String>>,
    input: &InputMessage,
    source: &str,
    max_rows: usize,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<(HashMap<String, JoplinNoteMeta>, u64, bool), PluginError> {
    let Some(table) = tables.get("notes") else {
        return Ok((HashMap::new(), 0, false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let wanted = [
        "id",
        "parent_id",
        "title",
        "body",
        "created_time",
        "updated_time",
        "user_created_time",
        "user_updated_time",
        "deleted_time",
        "latitude",
        "longitude",
        "altitude",
        "author",
        "source_url",
        "source",
        "source_application",
        "is_todo",
        "is_conflict",
        "encryption_applied",
        "encryption_cipher_text",
    ];
    let selected = select_existing(&cols, &wanted);
    if selected.is_empty() {
        return Ok((HashMap::new(), 0, false));
    }
    let col_list = selected
        .iter()
        .map(|(_, q)| q.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {col_list} FROM \"{table}\" LIMIT {}", max_rows + 1);
    let mut stmt = staged.connection.prepare(&sql)?;
    let mut rows = stmt.query([])?;

    let mut meta_map = HashMap::new();
    let mut emitted = 0u64;
    let mut truncated = false;

    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if (emitted as usize) >= max_rows {
            truncated = true;
            break;
        }
        let note_id =
            get_id(row, &selected, "id").unwrap_or_else(|| format!("joplin_note_{}", emitted + 1));
        let parent_id = get_id(row, &selected, "parent_id");
        let title = get_text(row, &selected, "title");
        let raw_body = get_raw_text(row, &selected, "body").unwrap_or_default();
        let (body_text, body_truncated) = truncate_body_text(&raw_body);

        let created_at = get_timestamp(row, &selected, "user_created_time")
            .or_else(|| get_timestamp(row, &selected, "created_time"));
        let modified_at = get_timestamp(row, &selected, "user_updated_time")
            .or_else(|| get_timestamp(row, &selected, "updated_time"));
        let deleted_at = get_timestamp(row, &selected, "deleted_time");
        let is_deleted = deleted_at.is_some()
            || get_i64(row, &selected, "deleted_time").is_some_and(|v| v > 0);

        let cipher_present = get_text(row, &selected, "encryption_cipher_text").is_some();
        let is_encrypted = get_bool(row, &selected, "encryption_applied").unwrap_or(false)
            || (cipher_present && raw_body.trim().is_empty());

        let folder_path = parent_id
            .as_deref()
            .and_then(|pid| build_folder_path(pid, folders));
        let author = get_text(row, &selected, "author");
        let source_url = get_text(row, &selected, "source_url");
        let source_app = get_text(row, &selected, "source_application")
            .or_else(|| get_text(row, &selected, "source"));
        let is_todo = get_bool(row, &selected, "is_todo");
        let is_conflict = get_bool(row, &selected, "is_conflict");

        let geo = valid_nonzero_geo(
            get_f64(row, &selected, "latitude"),
            get_f64(row, &selected, "longitude"),
        );
        let altitude = get_f64(row, &selected, "altitude").filter(|a| *a != 0.0);

        meta_map.insert(
            note_id.clone(),
            JoplinNoteMeta {
                title: title.clone(),
                folder_path: folder_path.clone(),
                author: author.clone(),
                source_url: source_url.clone(),
            },
        );

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("Joplin"));
        attrs.insert("note_id".into(), json!(note_id));
        if let Some(ref t) = title {
            attrs.insert("title".into(), json!(t));
        }
        attrs.insert("body_text".into(), json!(body_text));
        attrs.insert("body_truncated".into(), json!(body_truncated));
        if let Some(ref folder) = folder_path {
            attrs.insert("folder_or_notebook".into(), json!(folder));
        }
        if let Some(ref a) = author {
            attrs.insert("author".into(), json!(a));
        }
        if let Some(ref url) = source_url {
            attrs.insert("source_url".into(), json!(url));
        }
        attrs.insert("is_deleted".into(), json!(is_deleted));
        attrs.insert("is_encrypted".into(), json!(is_encrypted));
        attrs.insert("is_historical_revision".into(), json!(false));
        if let Some(ref ts) = created_at {
            attrs.insert("created_at".into(), json!(ts));
        }
        if let Some(ref ts) = modified_at {
            attrs.insert("modified_at".into(), json!(ts));
        }
        if let Some(ref ts) = deleted_at {
            attrs.insert("deleted_at".into(), json!(ts));
        }
        if let Some((lat, lon)) = geo {
            attrs.insert("latitude".into(), json!(lat));
            attrs.insert("longitude".into(), json!(lon));
            if let Some(alt) = altitude {
                attrs.insert("altitude".into(), json!(alt));
            }
        }
        if let Some(todo) = is_todo
            && todo
        {
            attrs.insert("is_todo".into(), json!(true));
        }
        if let Some(conflict) = is_conflict
            && conflict
        {
            attrs.insert("is_conflict".into(), json!(true));
        }
        if let Some(ref app) = source_app {
            attrs.insert("source_application".into(), json!(app));
        }
        if let Some(tag_set) = note_tags.get(&note_id)
            && !tag_set.is_empty()
        {
            let tags_vec: Vec<&String> = tag_set.iter().collect();
            attrs.insert("tags".into(), json!(tags_vec));
        }

        // Gather associated resources from `note_resources` and inline `:/<32-hex>` references.
        let mut res_ids = Vec::new();
        let mut seen_res = HashSet::new();
        if let Some(linked) = note_resources.get(&note_id) {
            for rid in linked {
                if seen_res.insert(rid.clone()) {
                    res_ids.push(rid.clone());
                }
            }
        }
        for inline_id in extract_inline_resource_ids(&raw_body) {
            if resources.contains_key(&inline_id) && seen_res.insert(inline_id.clone()) {
                res_ids.push(inline_id);
            }
        }
        if !res_ids.is_empty() {
            let res_json: Vec<Value> = res_ids
                .iter()
                .map(|rid| {
                    resources
                        .get(rid)
                        .map(JoplinResource::to_json)
                        .unwrap_or_else(|| json!({ "id": rid }))
                })
                .collect();
            attrs.insert("resources".into(), Value::Array(res_json));
        }

        if staged.wal_staged {
            attrs.insert("wal_companion_applied".into(), json!(true));
        }

        let primary_ts = modified_at.or(created_at);

        sink.artifact(Artifact {
            artifact_type: "office.note_entry".into(),
            category: "documents".into(),
            timestamp: primary_ts,
            attributes: attrs,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input.input_id.clone(),
                app: "Joplin".into(),
                table: "notes".into(),
                record_id: note_id,
                operation: "sqlite_parse".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: staged.sha256.clone(),
            },
            sensitivity: "private".into(),
        })?;
        emitted += 1;

        if emitted.is_multiple_of(250) {
            sink.progress(emitted, None, "Parsing Joplin notes")?;
        }
    }

    Ok((meta_map, emitted, truncated))
}

#[allow(clippy::too_many_arguments)]
fn emit_revisions(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    note_meta: &HashMap<String, JoplinNoteMeta>,
    input: &InputMessage,
    source: &str,
    max_rows: usize,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<(u64, bool), PluginError> {
    let Some(table) = tables.get("revisions") else {
        return Ok((0, false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let wanted = [
        "id",
        "item_type",
        "item_id",
        "item_updated_time",
        "title_diff",
        "body_diff",
        "metadata_diff",
        "encryption_applied",
        "encryption_cipher_text",
        "created_time",
        "updated_time",
    ];
    let selected = select_existing(&cols, &wanted);
    if selected.is_empty() {
        return Ok((0, false));
    }
    let col_list = selected
        .iter()
        .map(|(_, q)| q.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!("SELECT {col_list} FROM \"{table}\" LIMIT {}", max_rows + 1);
    let mut stmt = staged.connection.prepare(&sql)?;
    let mut rows = stmt.query([])?;

    let mut emitted = 0u64;
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if (emitted as usize) >= max_rows {
            truncated = true;
            break;
        }
        // Joplin item_type == 1 is Note; skip non-note revisions when item_type is explicitly set to another type.
        if let Some(item_type) = get_i64(row, &selected, "item_type")
            && item_type != 1
        {
            continue;
        }

        let rev_id = get_id(row, &selected, "id")
            .unwrap_or_else(|| format!("joplin_revision_{}", emitted + 1));
        let item_id = get_id(row, &selected, "item_id").unwrap_or_else(|| rev_id.clone());
        let parent_meta = note_meta.get(&item_id);

        let title_diff = get_text(row, &selected, "title_diff");
        let title = title_diff
            .clone()
            .or_else(|| parent_meta.and_then(|m| m.title.clone()));

        let raw_body_diff = get_raw_text(row, &selected, "body_diff").unwrap_or_default();
        let (body_text, body_truncated) = truncate_body_text(&raw_body_diff);
        let metadata_diff = get_text(row, &selected, "metadata_diff");

        let cipher_present = get_text(row, &selected, "encryption_cipher_text").is_some();
        let is_encrypted = get_bool(row, &selected, "encryption_applied").unwrap_or(false)
            || (cipher_present && raw_body_diff.trim().is_empty());

        let created_at = get_timestamp(row, &selected, "created_time");
        let modified_at = get_timestamp(row, &selected, "item_updated_time")
            .or_else(|| get_timestamp(row, &selected, "updated_time"));
        let primary_ts = modified_at.clone().or_else(|| created_at.clone());

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("Joplin"));
        attrs.insert("note_id".into(), json!(item_id));
        attrs.insert("revision_id".into(), json!(rev_id));
        if let Some(ref t) = title {
            attrs.insert("title".into(), json!(t));
        }
        attrs.insert("body_text".into(), json!(body_text));
        attrs.insert("body_truncated".into(), json!(body_truncated));
        if let Some(folder) = parent_meta.and_then(|m| m.folder_path.as_ref()) {
            attrs.insert("folder_or_notebook".into(), json!(folder));
        }
        if let Some(author) = parent_meta.and_then(|m| m.author.as_ref()) {
            attrs.insert("author".into(), json!(author));
        }
        if let Some(url) = parent_meta.and_then(|m| m.source_url.as_ref()) {
            attrs.insert("source_url".into(), json!(url));
        }
        attrs.insert("is_deleted".into(), json!(false));
        attrs.insert("is_encrypted".into(), json!(is_encrypted));
        attrs.insert("is_historical_revision".into(), json!(true));
        if let Some(ref ts) = created_at {
            attrs.insert("created_at".into(), json!(ts));
        }
        if let Some(ref ts) = modified_at {
            attrs.insert("modified_at".into(), json!(ts));
        }
        if let Some(ref md) = metadata_diff {
            attrs.insert("metadata_diff".into(), json!(md));
        }
        if staged.wal_staged {
            attrs.insert("wal_companion_applied".into(), json!(true));
        }

        sink.artifact(Artifact {
            artifact_type: "office.note_entry".into(),
            category: "documents".into(),
            timestamp: primary_ts,
            attributes: attrs,
            provenance: Provenance {
                source: source.to_owned(),
                input_id: input.input_id.clone(),
                app: "Joplin".into(),
                table: "revisions".into(),
                record_id: rev_id,
                operation: "sqlite_parse".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: staged.sha256.clone(),
            },
            sensitivity: "private".into(),
        })?;
        emitted += 1;
    }

    Ok((emitted, truncated))
}

/// Extract 32-hex-char Joplin resource references (`:/<32hex>`) from Markdown note bodies.
fn extract_inline_resource_ids(body: &str) -> Vec<String> {
    let bytes = body.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 34 <= bytes.len() {
        if bytes[i] == b':' && bytes[i + 1] == b'/' {
            let candidate = &bytes[i + 2..i + 34];
            if candidate.iter().all(u8::is_ascii_hexdigit)
                && let Ok(s) = std::str::from_utf8(candidate)
            {
                out.push(s.to_ascii_lowercase());
                i += 34;
                continue;
            }
        }
        i += 1;
    }
    out
}
