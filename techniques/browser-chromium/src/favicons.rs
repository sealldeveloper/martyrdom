use std::{
    collections::{HashMap, HashSet},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{browser_context, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    timestamp::{Encoding, add_i64_timestamp},
};

const READ_ONLY: OpenFlags = OpenFlags::SQLITE_OPEN_READ_ONLY
    .union(OpenFlags::SQLITE_OPEN_NO_MUTEX)
    .union(OpenFlags::SQLITE_OPEN_URI);

type Schema = HashMap<String, HashSet<String>>;

pub(crate) fn parse_favicons(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let connection = Connection::open_with_flags(&input.staged_path, READ_ONLY)
        .map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    let schema = discover_schema(&connection)
        .map_err(|error| PluginError::CorruptDatabase(error.to_string()))?;
    let schema_version = chromium_schema_version(&connection);
    let context = browser_context(input);
    let mut stats = ParseStats::default();

    if !has_columns(&schema, "icon_mapping", &["page_url", "icon_id"])
        || !has_columns(&schema, "favicons", &["id", "url"])
    {
        emit_warning(
            "PARTIAL_SCHEMA",
            "Favicons database had no usable icon_mapping(page_url, icon_id) and favicons(id, url) schema",
            &mut stats,
            sink,
        )?;
        warn_missing_companions(input, &mut stats, sink)?;
        return Ok(stats);
    }

    warn_missing_optional(&schema, "favicons", &["icon_type"], &mut stats, sink)?;

    let usable_bitmaps = has_columns(&schema, "favicon_bitmaps", &["icon_id"]);
    if schema.contains_key("favicon_bitmaps") && !usable_bitmaps {
        emit_warning(
            "PARTIAL_SCHEMA",
            "favicon_bitmaps lacked icon_id; emitting favicon mapping records without bitmap metadata",
            &mut stats,
            sink,
        )?;
    }
    if usable_bitmaps {
        warn_missing_optional(
            &schema,
            "favicon_bitmaps",
            &[
                "id",
                "width",
                "height",
                "last_updated",
                "last_requested",
                "image_data",
            ],
            &mut stats,
            sink,
        )?;
    }

    parse_mappings(
        &connection,
        &schema,
        schema_version,
        input,
        &context,
        usable_bitmaps,
        config,
        cancelled,
        sink,
        &mut stats,
    )?;
    warn_missing_companions(input, &mut stats, sink)?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_mappings(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    usable_bitmaps: bool,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mapping_id = id_or_rowid(schema, "icon_mapping", "m");
    let bitmap_id = id_or_rowid(schema, "favicon_bitmaps", "b");
    let bitmap_join = if usable_bitmaps {
        "LEFT JOIN favicon_bitmaps b ON b.icon_id=f.id"
    } else {
        ""
    };
    let sql = format!(
        "SELECT {mapping_id},m.page_url,f.id,f.url,{},\
         {},{},{},{},{},{},{} \
         FROM icon_mapping m JOIN favicons f ON f.id=m.icon_id \
         {bitmap_join} ORDER BY {mapping_id},{}",
        expr(schema, "favicons", "icon_type", "f"),
        if usable_bitmaps {
            bitmap_id.clone()
        } else {
            "NULL".into()
        },
        if usable_bitmaps {
            expr(schema, "favicon_bitmaps", "width", "b")
        } else {
            "NULL".into()
        },
        if usable_bitmaps {
            expr(schema, "favicon_bitmaps", "height", "b")
        } else {
            "NULL".into()
        },
        if usable_bitmaps {
            expr(schema, "favicon_bitmaps", "last_updated", "b")
        } else {
            "NULL".into()
        },
        if usable_bitmaps {
            expr(schema, "favicon_bitmaps", "last_requested", "b")
        } else {
            "NULL".into()
        },
        if usable_bitmaps && column(schema, "favicon_bitmaps", "image_data") {
            "CASE WHEN b.icon_id IS NULL THEN NULL WHEN b.image_data IS NOT NULL AND length(b.image_data)>0 THEN 1 ELSE 0 END"
        } else {
            "NULL"
        },
        if usable_bitmaps && column(schema, "favicon_bitmaps", "image_data") {
            "length(b.image_data)"
        } else {
            "NULL"
        },
        if usable_bitmaps {
            bitmap_id
        } else {
            "m.rowid".into()
        },
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let mapping_row_id: i64 = row.get(0)?;
        let page_url: Option<String> = row.get(1)?;
        let icon_id: i64 = row.get(2)?;
        let icon_url: Option<String> = row.get(3)?;
        let icon_type: Option<i64> = row.get(4)?;
        let bitmap_row_id: Option<i64> = row.get(5)?;
        let width: Option<i64> = row.get(6)?;
        let height: Option<i64> = row.get(7)?;
        let raw_last_updated: Option<i64> = row.get(8)?;
        let raw_last_requested: Option<i64> = row.get(9)?;
        let image_data_present: Option<i64> = row.get(10)?;
        let image_data_bytes: Option<i64> = row.get(11)?;

        let (Some(page_url), Some(icon_url)) = (page_url, icon_url) else {
            emit_warning(
                "MALFORMED_ROW",
                format!(
                    "favicon mapping row {mapping_row_id} had a NULL page or icon URL and was skipped"
                ),
                stats,
                sink,
            )?;
            continue;
        };

        let mut attributes = context.clone();
        attributes.insert("url".into(), Value::String(page_url.clone()));
        attributes.insert("page_url".into(), Value::String(page_url));
        attributes.insert("icon_url".into(), Value::String(icon_url));
        attributes.insert("mapping_id".into(), mapping_row_id.into());
        attributes.insert("icon_id".into(), icon_id.into());
        insert_i64(&mut attributes, "icon_type", icon_type);
        insert_i64(&mut attributes, "bitmap_id", bitmap_row_id);
        insert_i64(&mut attributes, "width", width);
        insert_i64(&mut attributes, "height", height);
        let normalized_updated = add_i64_timestamp(
            &mut attributes,
            "last_updated",
            raw_last_updated,
            "favicon_bitmaps.last_updated",
            Encoding::WebkitMicroseconds,
            Some("raw_last_updated"),
        );
        let normalized_requested = add_i64_timestamp(
            &mut attributes,
            "last_requested",
            raw_last_requested,
            "favicon_bitmaps.last_requested",
            Encoding::WebkitMicroseconds,
            Some("raw_last_requested"),
        );
        if let Some(value) = &normalized_updated {
            attributes.insert("last_updated".into(), Value::String(value.clone()));
        }
        if let Some(value) = &normalized_requested {
            attributes.insert("last_requested".into(), Value::String(value.clone()));
        }
        if let Some(present) = image_data_present {
            attributes.insert("image_data_present".into(), Value::Bool(present != 0));
        }
        insert_i64(&mut attributes, "image_data_bytes", image_data_bytes);
        attributes.insert(
            "record_kind".into(),
            Value::String(
                if bitmap_row_id.is_some() {
                    "favicon_bitmap"
                } else {
                    "favicon_mapping"
                }
                .into(),
            ),
        );

        let rowids = if let Some(bitmap_id) = bitmap_row_id {
            json!({
                "icon_mapping": mapping_row_id,
                "favicons": icon_id,
                "favicon_bitmaps": bitmap_id,
            })
        } else {
            json!({
                "icon_mapping": mapping_row_id,
                "favicons": icon_id,
            })
        };
        let table = if bitmap_row_id.is_some() {
            "icon_mapping+favicons+favicon_bitmaps"
        } else {
            "icon_mapping+favicons"
        };
        emit_artifact(
            Artifact {
                artifact_type: "web.favicon".into(),
                category: "data".into(),
                timestamp: normalized_updated.or(normalized_requested),
                attributes,
                provenance: provenance(input, Some(table), Some(rowids), schema_version, None),
                sensitivity: "private".into(),
            },
            if bitmap_row_id.is_some() {
                "favicon_bitmaps"
            } else {
                "icon_mapping"
            },
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium favicons", sink)?;
    }
    Ok(())
}

fn warn_missing_companions(
    input: &InputMessage,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let missing = input
        .companions
        .iter()
        .filter(|path| !path.exists())
        .count();
    if missing > 0 {
        emit_warning(
            "MISSING_COMPANION",
            format!("{missing} declared SQLite WAL/SHM companion files were unavailable"),
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn discover_schema(connection: &Connection) -> rusqlite::Result<Schema> {
    let mut schema = Schema::new();
    let mut statement = connection.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
    )?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for table in tables {
        if !table
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
        {
            continue;
        }
        let sql = format!("PRAGMA table_info(\"{table}\")");
        let mut columns_statement = connection.prepare(&sql)?;
        let columns = columns_statement
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<rusqlite::Result<HashSet<_>>>()?;
        schema.insert(table, columns);
    }
    Ok(schema)
}

fn chromium_schema_version(connection: &Connection) -> Option<i64> {
    connection
        .query_row("SELECT value FROM meta WHERE key='version'", [], |row| {
            let value: rusqlite::types::Value = row.get(0)?;
            Ok(match value {
                rusqlite::types::Value::Integer(value) => Some(value),
                rusqlite::types::Value::Text(value) => value.parse().ok(),
                _ => None,
            })
        })
        .optional()
        .ok()
        .flatten()
        .flatten()
        .or_else(|| {
            connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .ok()
        })
}

fn column(schema: &Schema, table: &str, name: &str) -> bool {
    schema
        .get(table)
        .is_some_and(|columns| columns.contains(name))
}

fn has_columns(schema: &Schema, table: &str, columns: &[&str]) -> bool {
    columns.iter().all(|name| column(schema, table, name))
}

fn expr(schema: &Schema, table: &str, name: &str, alias: &str) -> String {
    if column(schema, table, name) {
        format!("{alias}.\"{name}\"")
    } else {
        "NULL".into()
    }
}

fn id_or_rowid(schema: &Schema, table: &str, alias: &str) -> String {
    if column(schema, table, "id") {
        format!("{alias}.id")
    } else {
        format!("{alias}.rowid")
    }
}

fn warn_missing_optional(
    schema: &Schema,
    table: &str,
    fields: &[&str],
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let missing = fields
        .iter()
        .filter(|field| !column(schema, table, field))
        .copied()
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        emit_warning(
            "PARTIAL_SCHEMA",
            format!("{table} omitted optional columns: {}", missing.join(", ")),
            stats,
            sink,
        )?;
    }
    Ok(())
}

fn insert_i64(attributes: &mut Map<String, Value>, name: &str, value: Option<i64>) {
    if let Some(value) = value {
        attributes.insert(name.to_owned(), value.into());
    }
}
