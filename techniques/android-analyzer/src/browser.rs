use std::sync::atomic::AtomicBool;

use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    parser::{check_cancelled, emit_artifact, emit_warning},
    provenance,
    sqlite::{Schema, column, expr, integer, open, q, string, table},
    time::add_timestamp,
};

pub fn parse_browser(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let (connection, schema, version) = open(input)?;
    let mut stats = ParseStats::default();
    if let Some(bookmarks) = table(&schema, &["bookmarks"]) {
        parse_web_table(
            &connection,
            &schema,
            bookmarks,
            input,
            config,
            cancelled,
            sink,
            &mut stats,
            version,
            true,
        )?;
    }
    if let Some(history) = table(&schema, &["history"]) {
        parse_web_table(
            &connection,
            &schema,
            history,
            input,
            config,
            cancelled,
            sink,
            &mut stats,
            version,
            false,
        )?;
    }
    if stats.artifacts == 0 {
        emit_warning(
            "PARTIAL_SCHEMA",
            "no supported browser bookmark/history rows were present",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_web_table(
    connection: &rusqlite::Connection,
    _schema: &Schema,
    table_schema: &crate::sqlite::TableSchema,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    version: Option<i64>,
    default_bookmark: bool,
) -> Result<(), PluginError> {
    if column(table_schema, &["url"]).is_none() {
        return Ok(());
    }
    let sql = format!(
        "SELECT rowid, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM {} ORDER BY rowid",
        expr(table_schema, &["url"], "url"),
        expr(table_schema, &["title"], "title"),
        expr(table_schema, &["date", "last_visit_time"], "date"),
        expr(table_schema, &["created"], "created"),
        expr(table_schema, &["modified"], "modified"),
        expr(table_schema, &["visits", "visit_count"], "visits"),
        expr(table_schema, &["bookmark"], "bookmark"),
        expr(table_schema, &["deleted"], "deleted"),
        expr(table_schema, &["folder"], "folder"),
        q(&table_schema.name)
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid = integer(row, 0)?;
        let Some(url) = string(row, 1)? else {
            continue;
        };
        if url.is_empty() {
            continue;
        }
        let title = string(row, 2)?;
        let date = integer(row, 3)?;
        let created = integer(row, 4)?;
        let modified = integer(row, 5)?;
        let visits = integer(row, 6)?;
        let bookmark_flag = integer(row, 7)?;
        let deleted = integer(row, 8)?;
        let folder = integer(row, 9)?;
        if default_bookmark && folder.is_some_and(|value| value != 0) {
            continue;
        }
        let is_bookmark = bookmark_flag
            .map(|value| value != 0)
            .unwrap_or(default_bookmark);
        let mut attributes = Map::new();
        attributes.insert("url".into(), Value::String(truncate(&url, 1_048_576)));
        if let Some(value) = title {
            attributes.insert("title".into(), Value::String(truncate(&value, 262_144)));
        }
        if let Some(value) = visits {
            attributes.insert("visit_count".into(), value.into());
        }
        if let Some(value) = deleted {
            attributes.insert("deleted".into(), Value::Bool(value != 0));
        }
        let timestamp = if is_bookmark {
            add_timestamp(&mut attributes, "created_time", created)
                .or_else(|| add_timestamp(&mut attributes, "modified_time", modified))
        } else {
            add_timestamp(&mut attributes, "last_visit_time", date)
                .or_else(|| add_timestamp(&mut attributes, "created_time", created))
        };
        if is_bookmark {
            add_timestamp(&mut attributes, "modified_time", modified);
        }
        let artifact_type = if is_bookmark {
            "web.bookmark"
        } else {
            "web.history"
        };
        emit_artifact(
            Artifact {
                artifact_type: artifact_type.into(),
                category: if is_bookmark {
                    "bookmark".into()
                } else {
                    "history".into()
                },
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some(&table_schema.name),
                    rowid.map(Value::from),
                    version,
                    None,
                ),
                sensitivity: "sensitive".into(),
            },
            artifact_type,
            input,
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        value.to_owned()
    } else {
        let mut end = max;
        while !value.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}…", &value[..end])
    }
}
