//! Offline forensic parser for Evernote Legacy (`*.exb`) SQLite databases.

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
    collections::{BTreeSet, HashMap},
    sync::atomic::AtomicBool,
};

#[derive(Debug, Clone)]
struct EvernoteResource {
    uid: Option<i64>,
    guid: Option<String>,
    file_name: Option<String>,
    mime: Option<String>,
    size: Option<i64>,
    source_url: Option<String>,
}

impl EvernoteResource {
    fn to_json(&self) -> Value {
        let mut m = Map::new();
        if let Some(uid) = self.uid {
            m.insert("uid".into(), json!(uid));
        }
        if let Some(ref guid) = self.guid {
            m.insert("guid".into(), json!(guid));
        }
        if let Some(ref name) = self.file_name {
            m.insert("file_name".into(), json!(name));
        }
        if let Some(ref mime) = self.mime {
            m.insert("mime".into(), json!(mime));
        }
        if let Some(size) = self.size {
            m.insert("size".into(), json!(size));
        }
        if let Some(ref url) = self.source_url {
            m.insert("source_url".into(), json!(url));
        }
        Value::Object(m)
    }
}

/// Detect whether `tables` looks like an Evernote Legacy `.exb` SQLite schema.
pub fn matches_schema(tables: &HashMap<String, String>) -> bool {
    tables.contains_key("note_attr")
        || (tables.contains_key("note_content") && tables.contains_key("notebook_attr"))
}

pub fn parse_evernote(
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

    let (notebooks, nb_trunc) =
        load_notebooks(staged, tables, config.max_rows_per_table, cancelled)?;
    if nb_trunc {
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

    let (resources_by_note, r_trunc) =
        load_resources(staged, tables, config.max_rows_per_table, cancelled)?;
    if r_trunc {
        stats.warnings += 1;
    }

    let (contents_by_uid, c_trunc) =
        load_note_contents(staged, tables, config.max_rows_per_table, cancelled)?;
    if c_trunc {
        stats.warnings += 1;
    }

    let Some(table) = tables.get("note_attr") else {
        return Err(PluginError::Malformed);
    };
    let cols = table_columns(&staged.connection, table)?;
    let wanted = [
        "uid",
        "guid",
        "title",
        "notebook_uid",
        "date_created",
        "date_updated",
        "date_deleted",
        "subject_date",
        "is_deleted",
        "is_active",
        "is_encrypted",
        "author",
        "source",
        "source_url",
        "source_application",
        "latitude",
        "longitude",
        "altitude",
        "place_name",
        "content_class",
    ];
    let selected = select_existing(&cols, &wanted);
    if selected.is_empty() {
        return Err(PluginError::Malformed);
    }
    let col_list = selected
        .iter()
        .map(|(_, q)| q.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let sql = format!(
        "SELECT {col_list} FROM \"{table}\" LIMIT {}",
        config.max_rows_per_table + 1
    );
    let mut stmt = staged.connection.prepare(&sql)?;
    let mut rows = stmt.query([])?;

    let mut emitted = 0u64;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if (emitted as usize) >= config.max_rows_per_table {
            stats.warnings += 1;
            break;
        }

        let uid = get_i64(row, &selected, "uid");
        let guid = get_text(row, &selected, "guid");
        let note_id = guid
            .clone()
            .or_else(|| uid.map(|u| u.to_string()))
            .unwrap_or_else(|| format!("evernote_note_{}", emitted + 1));

        let title = get_text(row, &selected, "title");
        let notebook_name = get_i64(row, &selected, "notebook_uid")
            .and_then(|nb_uid| notebooks.get(&nb_uid).cloned());

        let created_at = get_timestamp(row, &selected, "date_created");
        let modified_at = get_timestamp(row, &selected, "date_updated");
        let deleted_at = get_timestamp(row, &selected, "date_deleted");

        let is_deleted = get_bool(row, &selected, "is_deleted").unwrap_or(false)
            || deleted_at.is_some()
            || get_i64(row, &selected, "date_deleted").is_some_and(|v| v > 0)
            || get_bool(row, &selected, "is_active") == Some(false);

        let raw_content = uid
            .and_then(|u| contents_by_uid.get(&u))
            .map(String::as_str)
            .unwrap_or("");
        let (decoded_body, has_en_crypt) = extract_enml_text(raw_content);
        let (body_text, body_truncated) = truncate_body_text(&decoded_body);
        let is_encrypted =
            get_bool(row, &selected, "is_encrypted").unwrap_or(false) || has_en_crypt;

        let author = get_text(row, &selected, "author");
        let source_url = get_text(row, &selected, "source_url");
        let source_app = get_text(row, &selected, "source_application")
            .or_else(|| get_text(row, &selected, "source"));
        let place_name = get_text(row, &selected, "place_name");
        let content_class = get_text(row, &selected, "content_class");

        let geo = valid_nonzero_geo(
            get_f64(row, &selected, "latitude"),
            get_f64(row, &selected, "longitude"),
        );
        let altitude = get_f64(row, &selected, "altitude").filter(|a| *a != 0.0);

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("Evernote"));
        attrs.insert("note_id".into(), json!(note_id));
        if let Some(u) = uid {
            attrs.insert("note_uid".into(), json!(u));
        }
        if let Some(ref t) = title {
            attrs.insert("title".into(), json!(t));
        }
        attrs.insert("body_text".into(), json!(body_text));
        attrs.insert("body_truncated".into(), json!(body_truncated));
        if let Some(ref nb) = notebook_name {
            attrs.insert("folder_or_notebook".into(), json!(nb));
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
        if let Some(ref place) = place_name {
            attrs.insert("place_name".into(), json!(place));
        }
        if let Some(ref app) = source_app {
            attrs.insert("source_application".into(), json!(app));
        }
        if let Some(ref cc) = content_class {
            attrs.insert("content_class".into(), json!(cc));
        }
        if let Some(u) = uid {
            if let Some(tag_set) = note_tags.get(&u)
                && !tag_set.is_empty()
            {
                let tags_vec: Vec<&String> = tag_set.iter().collect();
                attrs.insert("tags".into(), json!(tags_vec));
            }
            if let Some(res_list) = resources_by_note.get(&u)
                && !res_list.is_empty()
            {
                let res_json: Vec<Value> = res_list.iter().map(EvernoteResource::to_json).collect();
                attrs.insert("resources".into(), Value::Array(res_json));
            }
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
                app: "Evernote".into(),
                table: "note_attr".into(),
                record_id: note_id,
                operation: "sqlite_parse".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: staged.sha256.clone(),
            },
            sensitivity: "private".into(),
        })?;
        emitted += 1;
        stats.artifacts += 1;

        if emitted.is_multiple_of(250) {
            sink.progress(emitted, None, "Parsing Evernote notes")?;
        }
    }

    sink.progress(
        stats.artifacts,
        Some(stats.artifacts),
        "Evernote database parsing complete",
    )?;
    Ok(stats)
}

fn load_notebooks(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<i64, String>, bool), PluginError> {
    let Some(table) = tables.get("notebook_attr") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(&cols, &["uid", "name", "stack"]);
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
        let Some(uid) = get_i64(row, &selected, "uid") else {
            continue;
        };
        let name = get_text(row, &selected, "name");
        let stack = get_text(row, &selected, "stack");
        let label = match (stack, name) {
            (Some(s), Some(n)) => format!("{s} / {n}"),
            (None, Some(n)) => n,
            (Some(s), None) => s,
            (None, None) => continue,
        };
        out.insert(uid, label);
    }
    Ok((out, truncated))
}

fn load_tags(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<i64, String>, bool), PluginError> {
    let Some(table) = tables.get("tag_attr") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(&cols, &["uid", "name"]);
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
        if let (Some(uid), Some(name)) =
            (get_i64(row, &selected, "uid"), get_text(row, &selected, "name"))
        {
            out.insert(uid, name);
        }
    }
    Ok((out, truncated))
}

fn load_note_tags(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    tags: &HashMap<i64, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<i64, BTreeSet<String>>, bool), PluginError> {
    let Some(table) = tables.get("note_tags") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(&cols, &["note_uid", "tag_uid"]);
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
    let mut out: HashMap<i64, BTreeSet<String>> = HashMap::new();
    let mut count = 0usize;
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if count >= max_rows {
            truncated = true;
            break;
        }
        count += 1;
        if let (Some(note_uid), Some(tag_uid)) = (
            get_i64(row, &selected, "note_uid"),
            get_i64(row, &selected, "tag_uid"),
        ) && let Some(name) = tags.get(&tag_uid)
        {
            out.entry(note_uid).or_default().insert(name.clone());
        }
    }
    Ok((out, truncated))
}

fn load_resources(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<i64, Vec<EvernoteResource>>, bool), PluginError> {
    let Some(table) = tables.get("resource_attr") else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(
        &cols,
        &[
            "uid",
            "guid",
            "note_uid",
            "mime",
            "file_name",
            "filename",
            "data_size",
            "size",
            "source_url",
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
    let mut out: HashMap<i64, Vec<EvernoteResource>> = HashMap::new();
    let mut count = 0usize;
    let mut truncated = false;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if count >= max_rows {
            truncated = true;
            break;
        }
        count += 1;
        let Some(note_uid) = get_i64(row, &selected, "note_uid") else {
            continue;
        };
        let res = EvernoteResource {
            uid: get_i64(row, &selected, "uid"),
            guid: get_id(row, &selected, "guid"),
            file_name: get_text(row, &selected, "file_name")
                .or_else(|| get_text(row, &selected, "filename")),
            mime: get_text(row, &selected, "mime"),
            size: get_i64(row, &selected, "data_size").or_else(|| get_i64(row, &selected, "size")),
            source_url: get_text(row, &selected, "source_url"),
        };
        out.entry(note_uid).or_default().push(res);
    }
    Ok((out, truncated))
}

fn load_note_contents(
    staged: &StagedSqlite,
    tables: &HashMap<String, String>,
    max_rows: usize,
    cancelled: &AtomicBool,
) -> Result<(HashMap<i64, String>, bool), PluginError> {
    let Some(table) = tables
        .get("note_content")
        .or_else(|| tables.get("note_content_table"))
    else {
        return Ok((HashMap::new(), false));
    };
    let cols = table_columns(&staged.connection, table)?;
    let selected = select_existing(&cols, &["uid", "note_uid", "id", "content"]);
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
        let uid = get_i64(row, &selected, "uid")
            .or_else(|| get_i64(row, &selected, "note_uid"))
            .or_else(|| get_i64(row, &selected, "id"));
        let Some(uid) = uid else {
            continue;
        };
        if let Some(content) = get_raw_text(row, &selected, "content") {
            out.insert(uid, content);
        }
    }
    Ok((out, truncated))
}

/// Convert Evernote ENML/XML markup into readable plain UTF-8 text and detect `<en-crypt>` tags.
pub fn extract_enml_text(raw: &str) -> (String, bool) {
    if raw.is_empty() {
        return (String::new(), false);
    }
    let lower = raw.to_ascii_lowercase();
    let has_en_crypt = lower.contains("<en-crypt");

    if !raw.contains('<') {
        return (decode_xml_entities(raw).trim().to_owned(), has_en_crypt);
    }

    let mut out = String::with_capacity(raw.len().min(65_536));
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_crypt = false;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            // Skip XML comments <!-- ... -->
            if raw[i..].starts_with("<!--") {
                if let Some(end) = raw[i + 4..].find("-->") {
                    i += 4 + end + 3;
                    continue;
                }
                break;
            }
            if let Some(rel_end) = raw[i + 1..].find('>') {
                let tag_content = raw[i + 1..i + 1 + rel_end].trim();
                let tag_lower = tag_content.to_ascii_lowercase();
                let tag_name = tag_lower
                    .trim_start_matches('/')
                    .split(|c: char| c.is_ascii_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");

                if tag_lower.starts_with("en-crypt") {
                    in_crypt = true;
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("[encrypted content]");
                } else if tag_lower.starts_with("/en-crypt") {
                    in_crypt = false;
                } else if !in_crypt {
                    if tag_name == "en-todo" && !tag_lower.starts_with('/') {
                        let checked = tag_lower.contains("checked=\"true\"")
                            || tag_lower.contains("checked='true'");
                        out.push_str(if checked { "[x] " } else { "[ ] " });
                    } else if matches!(
                        tag_name,
                        "br" | "div" | "p" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6"
                    ) && !out.is_empty()
                        && !out.ends_with('\n')
                    {
                        out.push('\n');
                    }
                }
                i += 1 + rel_end + 1;
                continue;
            }
        }

        let next_tag = raw[i..].find('<').map_or(raw.len(), |pos| i + pos);
        if !in_crypt {
            let chunk = &raw[i..next_tag];
            let decoded = decode_xml_entities(chunk);
            out.push_str(&decoded);
        }
        i = next_tag;
    }

    // Normalize excessive consecutive blank lines and trim.
    let mut cleaned = String::with_capacity(out.len());
    let mut prev_blank = false;
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !prev_blank && !cleaned.is_empty() {
                cleaned.push('\n');
                prev_blank = true;
            }
        } else {
            if !cleaned.is_empty() && !cleaned.ends_with('\n') {
                cleaned.push('\n');
            }
            cleaned.push_str(trimmed);
            cleaned.push('\n');
            prev_blank = false;
        }
    }
    (cleaned.trim().to_owned(), has_en_crypt)
}

fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';').filter(|&pos| pos <= 12) {
            let entity = &after[..semi];
            let decoded = match entity {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
                    .ok()
                    .and_then(char::from_u32),
                s if s.starts_with('#') => s[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_enml_text_and_detects_encryption() {
        let enml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE en-note SYSTEM "http://xml.evernote.com/pub/enml2.dtd">
<en-note>
  <div>Meeting &amp; Q3 Plan</div>
  <div><en-todo checked="true"/>Send report</div>
  <div><en-todo checked="false"/>Follow up &lt;urgent&gt;</div>
</en-note>"#;
        let (text, enc) = extract_enml_text(enml);
        assert!(!enc);
        assert!(text.contains("Meeting & Q3 Plan"));
        assert!(text.contains("[x] Send report"));
        assert!(text.contains("[ ] Follow up <urgent>"));

        let enc_enml = r#"<en-note><en-crypt cipher="AES">BASE64BLOB==</en-crypt></en-note>"#;
        let (enc_text, is_enc) = extract_enml_text(enc_enml);
        assert!(is_enc);
        assert!(enc_text.contains("[encrypted content]"));
    }
}
