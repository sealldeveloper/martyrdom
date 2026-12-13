use std::{collections::BTreeSet, sync::atomic::AtomicBool, time::Duration};

use rusqlite::{Connection, OpenFlags, OptionalExtension, types::Value as SqlValue};
use serde_json::{Map, Value, json};

use crate::{
    ArtifactSink,
    model::{InputMessage, ParseConfig, ParseStats, PluginError},
    util::{
        add_safe_key_attributes, add_sqlite_timestamp, cache_artifact, check_cancelled, provenance,
        warning,
    },
};

pub fn looks_like_safari_cache(input: &InputMessage) -> bool {
    input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .is_some_and(|name| name.eq_ignore_ascii_case("Cache.db"))
}

pub fn parse_cache_db(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let size = input.staged_path.metadata()?.len();
    if size > config.max_input_bytes {
        return Err(PluginError::InputTooLarge {
            actual: size,
            limit: config.max_input_bytes,
        });
    }
    let connection = Connection::open_with_flags(
        &input.staged_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_URI,
    )?;
    connection.pragma_update(None, "query_only", true)?;
    connection.pragma_update(None, "trusted_schema", false)?;
    connection.busy_timeout(Duration::from_secs(2))?;

    let response_columns = columns(&connection, "cfurl_cache_response")?;
    if !response_columns.contains("entry_ID") || !response_columns.contains("request_key") {
        return Err(PluginError::CorruptInput(
            "Safari Cache.db lacked cfurl_cache_response.entry_ID/request_key".into(),
        ));
    }
    let receiver_columns = columns(&connection, "cfurl_cache_receiver_data")?;
    let blob_columns = columns(&connection, "cfurl_cache_blob_data")?;
    let schema_version = cache_schema_version(&connection);
    let total = connection
        .query_row("SELECT count(*) FROM cfurl_cache_response", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap_or_default()
        .max(0) as u64;

    let version = optional_expr(&response_columns, "r", "version");
    let hash_value = optional_expr(&response_columns, "r", "hash_value");
    let storage_policy = optional_expr(&response_columns, "r", "storage_policy");
    let time_stamp = optional_expr(&response_columns, "r", "time_stamp");
    let partition = optional_expr(&response_columns, "r", "partition");
    let receiver_join = if receiver_columns.contains("entry_ID") {
        "LEFT JOIN cfurl_cache_receiver_data d ON d.entry_ID=r.entry_ID"
    } else {
        ""
    };
    let is_data_on_fs = optional_expr(&receiver_columns, "d", "isDataOnFS");
    let receiver_length = if receiver_columns.contains("receiver_data") {
        "length(d.receiver_data)".to_owned()
    } else {
        "NULL".into()
    };
    let blob_join = if blob_columns.contains("entry_ID") {
        "LEFT JOIN cfurl_cache_blob_data b ON b.entry_ID=r.entry_ID"
    } else {
        ""
    };
    let response_object_length = length_expr(&blob_columns, "b", "response_object");
    let request_object_length = length_expr(&blob_columns, "b", "request_object");
    let proto_props_length = length_expr(&blob_columns, "b", "proto_props");
    let user_info_length = length_expr(&blob_columns, "b", "user_info");
    let sql = format!(
        "SELECT r.entry_ID,r.request_key,{version},{hash_value},{storage_policy},{time_stamp},{partition},\
         {is_data_on_fs},{receiver_length},{response_object_length},{request_object_length},\
         {proto_props_length},{user_info_length} FROM cfurl_cache_response r \
         {receiver_join} {blob_join} ORDER BY r.entry_ID"
    );
    let selected_fields = vec![
        "cfurl_cache_response.entry_ID".into(),
        "cfurl_cache_response.request_key".into(),
        selected_field(&response_columns, "cfurl_cache_response", "version"),
        selected_field(&response_columns, "cfurl_cache_response", "hash_value"),
        selected_field(&response_columns, "cfurl_cache_response", "storage_policy"),
        selected_field(&response_columns, "cfurl_cache_response", "time_stamp"),
        selected_field(&response_columns, "cfurl_cache_response", "partition"),
        selected_field(&receiver_columns, "cfurl_cache_receiver_data", "isDataOnFS"),
        selected_length_field(
            &receiver_columns,
            "cfurl_cache_receiver_data",
            "receiver_data",
        ),
        selected_length_field(&blob_columns, "cfurl_cache_blob_data", "response_object"),
        selected_length_field(&blob_columns, "cfurl_cache_blob_data", "request_object"),
        selected_length_field(&blob_columns, "cfurl_cache_blob_data", "proto_props"),
        selected_length_field(&blob_columns, "cfurl_cache_blob_data", "user_info"),
    ];

    let mut stats = ParseStats::default();
    if receiver_columns.is_empty() || blob_columns.is_empty() {
        sink.warning(warning(
            "PARTIAL_SCHEMA",
            "Safari Cache.db omitted receiver/blob cache tables; available response rows were parsed without payload-location or serialized-object lengths",
        ))?;
        stats.warnings += 1;
    }
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let scan_limit = config
        .max_artifacts
        .saturating_mul(10)
        .clamp(10_000, 10_000_000);
    let mut scanned = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        scanned += 1;
        if scanned > scan_limit {
            sink.warning(warning(
                "ROW_SCAN_LIMIT",
                format!("Safari Cache.db exceeded the bounded {scan_limit}-row scan limit"),
            ))?;
            stats.warnings += 1;
            break;
        }
        if stats.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        let entry_id: i64 = row.get(0)?;
        let raw_request_key: SqlValue = row.get(1)?;
        let SqlValue::Text(request_key) = raw_request_key else {
            sink.warning(warning(
                "PARTIAL_ROW",
                format!("Safari cache entry {entry_id} had a non-text request key"),
            ))?;
            stats.warnings += 1;
            continue;
        };
        if request_key.is_empty() {
            continue;
        }
        if request_key.len() > 16 * 1024 {
            sink.warning(warning(
                "KEY_LIMIT",
                format!("Safari cache entry {entry_id} had an over-limit request key"),
            ))?;
            stats.warnings += 1;
            continue;
        }
        let raw_version: SqlValue = row.get(2)?;
        let raw_hash: SqlValue = row.get(3)?;
        let raw_storage_policy: SqlValue = row.get(4)?;
        let raw_time: SqlValue = row.get(5)?;
        let raw_partition: SqlValue = row.get(6)?;
        let is_data_on_fs: Option<i64> = row.get(7)?;
        let receiver_length: Option<i64> = row.get(8)?;
        let response_object_length: Option<i64> = row.get(9)?;
        let request_object_length: Option<i64> = row.get(10)?;
        let proto_props_length: Option<i64> = row.get(11)?;
        let user_info_length: Option<i64> = row.get(12)?;

        let mut attributes = Map::new();
        attributes.insert(
            "cache_format".into(),
            Value::String("safari-cache-db".into()),
        );
        attributes.insert("entry_id".into(), json!(entry_id));
        add_safe_key_attributes(&mut attributes, request_key.as_bytes());
        insert_sql_scalar(&mut attributes, "format_version", &raw_version);
        insert_sql_scalar(&mut attributes, "cache_hash", &raw_hash);
        insert_sql_scalar(&mut attributes, "storage_policy", &raw_storage_policy);
        insert_sql_scalar(&mut attributes, "partition", &raw_partition);
        if let Some(raw) = sql_scalar_string(&raw_time) {
            attributes.insert("raw_time_stamp".into(), Value::String(raw));
        }
        if let Some(value) = is_data_on_fs {
            attributes.insert("response_body_external".into(), json!(value != 0));
        }
        if let Some(length) = receiver_length.filter(|value| *value >= 0) {
            if is_data_on_fs.unwrap_or_default() == 0 {
                attributes.insert("response_body_size".into(), json!(length));
                attributes.insert("response_body_present".into(), json!(length > 0));
            } else {
                attributes.insert("receiver_reference_length".into(), json!(length));
                attributes.insert("response_body_present".into(), Value::Bool(true));
            }
        }
        for (key, value) in [
            ("response_object_size", response_object_length),
            ("request_object_size", request_object_length),
            ("protocol_properties_size", proto_props_length),
            ("user_info_size", user_info_length),
        ] {
            if let Some(value) = value.filter(|value| *value >= 0) {
                attributes.insert(key.into(), json!(value));
            }
        }
        attributes.insert("payload_bytes_emitted".into(), Value::Bool(false));
        let timestamp = add_sqlite_timestamp(
            &mut attributes,
            "response_time",
            "cfurl_cache_response.time_stamp",
            &raw_time,
        );
        let artifact = cache_artifact(
            input,
            "safari",
            "Safari",
            timestamp,
            attributes,
            provenance(
                input,
                "safari-cache-db",
                None,
                None,
                Some("cfurl_cache_response+cfurl_cache_receiver_data+cfurl_cache_blob_data"),
                Some(json!(entry_id)),
                schema_version,
                selected_fields.clone(),
            ),
        );
        sink.artifact(artifact)?;
        stats.record("safari-cache-db");
        if stats.artifacts.is_multiple_of(config.progress_interval) {
            sink.progress(
                stats.artifacts,
                Some(total),
                "Parsing Safari Cache.db metadata",
            )?;
        }
    }
    sink.progress(
        stats.artifacts,
        Some(total),
        "Parsed Safari Cache.db metadata",
    )?;
    Ok(stats)
}

fn columns(connection: &Connection, table: &str) -> Result<BTreeSet<String>, PluginError> {
    if !table_exists(connection, table)? {
        return Ok(BTreeSet::new());
    }
    let mut statement = connection.prepare(&format!("PRAGMA table_info({})", quote(table)))?;
    let mut result = BTreeSet::new();
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    for name in rows.take(crate::model::HARD_MAX_SQL_COLUMNS) {
        result.insert(name?);
    }
    Ok(result)
}

fn table_exists(connection: &Connection, table: &str) -> Result<bool, PluginError> {
    Ok(connection
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn cache_schema_version(connection: &Connection) -> Option<i64> {
    if table_exists(connection, "cfurl_cache_schema_version").ok()? {
        connection
            .query_row(
                "SELECT schema_version FROM cfurl_cache_schema_version LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .ok()
            .flatten()
    } else {
        connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .ok()
    }
}

fn optional_expr(columns: &BTreeSet<String>, alias: &str, column: &str) -> String {
    if columns.contains(column) {
        format!("{alias}.{}", quote(column))
    } else {
        "NULL".into()
    }
}

fn length_expr(columns: &BTreeSet<String>, alias: &str, column: &str) -> String {
    if columns.contains(column) {
        format!("length({alias}.{})", quote(column))
    } else {
        "NULL".into()
    }
}

fn selected_field(columns: &BTreeSet<String>, table: &str, column: &str) -> String {
    if columns.contains(column) {
        format!("{table}.{column}")
    } else {
        format!("{table}.{column}(absent)")
    }
}

fn selected_length_field(columns: &BTreeSet<String>, table: &str, column: &str) -> String {
    if columns.contains(column) {
        format!("length({table}.{column})")
    } else {
        format!("{table}.{column}(absent)")
    }
}

fn sql_scalar_string(value: &SqlValue) -> Option<String> {
    match value {
        SqlValue::Integer(value) => Some(value.to_string()),
        SqlValue::Real(value) if value.is_finite() => Some(value.to_string()),
        SqlValue::Text(value) if value.len() <= 16 * 1024 => Some(value.clone()),
        _ => None,
    }
}

fn insert_sql_scalar(attributes: &mut Map<String, Value>, key: &str, value: &SqlValue) {
    let value = match value {
        SqlValue::Null | SqlValue::Blob(_) => None,
        SqlValue::Integer(value) => Some(json!(value)),
        SqlValue::Real(value) => serde_json::Number::from_f64(*value).map(Value::Number),
        SqlValue::Text(value) if value.len() <= 16 * 1024 => Some(Value::String(value.clone())),
        SqlValue::Text(_) => None,
    };
    if let Some(value) = value {
        attributes.insert(key.into(), value);
    }
}

fn quote(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}
