use crate::parser::{check_cancelled, emit_artifact, emit_warning};
use crate::sqlite::{column, integer, open, q, string, table};
use crate::time::add_timestamp;
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, provenance,
};
use serde_json::{Map, Value};
use std::{collections::BTreeMap, sync::atomic::AtomicBool};

pub fn parse_health(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let db = open(input)?;
    let mut stats = ParseStats::default();
    let apps = load_apps(&db.connection, &db.schema)?;
    let devices = load_devices(&db.connection, &db.schema)?;
    let mut tables = db
        .schema
        .values()
        .filter(|t| t.name.to_ascii_lowercase().ends_with("_record_table"))
        .collect::<Vec<_>>();
    tables.sort_by(|a, b| a.name.cmp(&b.name));
    let mut supported = 0u64;
    for t in tables {
        check_cancelled(cancelled)?;
        if stats.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        if column(t, &["row_id", "_id"]).is_none()
            || (column(t, &["time"]).is_none() && column(t, &["start_time"]).is_none())
        {
            continue;
        }
        supported += 1;
        let child = ParseConfig {
            max_artifacts: config.max_artifacts,
            ..config
        };
        parse_table(
            &db.connection,
            t,
            input,
            child,
            cancelled,
            sink,
            &mut stats,
            db.version,
            &apps,
            &devices,
        )?;
    }
    if supported == 0 {
        emit_warning(
            "PARTIAL_SCHEMA",
            "Health Connect database contained no recognized record tables",
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}
fn load_apps(
    conn: &rusqlite::Connection,
    schema: &crate::sqlite::Schema,
) -> Result<BTreeMap<i64, (Option<String>, Option<String>)>, PluginError> {
    let mut out = BTreeMap::new();
    let Some(t) = table(schema, &["application_info_table"]) else {
        return Ok(out);
    };
    let Some(id) = column(t, &["row_id"]) else {
        return Ok(out);
    };
    let package = column(t, &["package_name"])
        .map(q)
        .unwrap_or_else(|| "NULL".into());
    let name = column(t, &["app_name"])
        .map(q)
        .unwrap_or_else(|| "NULL".into());
    let sql = format!(
        "SELECT {}, {}, {} FROM {}",
        q(id),
        package,
        name,
        q(&t.name)
    );
    let mut st = conn.prepare(&sql)?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        if let Some(id) = integer(r, 0)? {
            out.insert(id, (string(r, 1)?, string(r, 2)?));
        }
    }
    Ok(out)
}
fn load_devices(
    conn: &rusqlite::Connection,
    schema: &crate::sqlite::Schema,
) -> Result<BTreeMap<i64, Map<String, Value>>, PluginError> {
    let mut out = BTreeMap::new();
    let Some(t) = table(schema, &["device_info_table"]) else {
        return Ok(out);
    };
    let Some(id) = column(t, &["row_id"]) else {
        return Ok(out);
    };
    let mut names = vec![id.to_owned()];
    for candidate in ["manufacturer", "model", "device_type"] {
        if let Some(c) = column(t, &[candidate]) {
            names.push(c.into())
        } else {
            names.push(String::new())
        }
    }
    let exprs = names
        .iter()
        .map(|n| if n.is_empty() { "NULL".into() } else { q(n) })
        .collect::<Vec<String>>();
    let sql = format!("SELECT {} FROM {}", exprs.join(","), q(&t.name));
    let mut st = conn.prepare(&sql)?;
    let mut rows = st.query([])?;
    while let Some(r) = rows.next()? {
        if let Some(id) = integer(r, 0)? {
            let mut m = Map::new();
            for (i, key) in ["manufacturer", "model", "device_type"].iter().enumerate() {
                if let Some(v) = crate::sqlite::value(r, i + 1)? {
                    m.insert((*key).into(), v);
                }
            }
            out.insert(id, m);
        }
    }
    Ok(out)
}
#[allow(clippy::too_many_arguments)]
fn parse_table(
    conn: &rusqlite::Connection,
    t: &crate::sqlite::TableSchema,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    version: Option<i64>,
    apps: &BTreeMap<i64, (Option<String>, Option<String>)>,
    devices: &BTreeMap<i64, Map<String, Value>>,
) -> Result<(), PluginError> {
    let excluded = [
        "uuid",
        "dedupe_hash",
        "planned_exercise_session_id",
        "completed_session_id",
    ];
    let mut cols = t
        .columns
        .values()
        .filter(|name| !excluded.contains(&name.to_ascii_lowercase().as_str()))
        .filter(|name| {
            !t.types
                .get(&name.to_ascii_lowercase())
                .is_some_and(|ty| ty.to_ascii_uppercase().contains("BLOB"))
        })
        .cloned()
        .collect::<Vec<_>>();
    cols.sort();
    cols.truncate(96);
    let cols_lower = cols
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect::<Vec<_>>();
    let sql = format!(
        "SELECT {} FROM {}",
        cols.iter().map(|c| q(c)).collect::<Vec<_>>().join(","),
        q(&t.name)
    );
    let mut st = conn.prepare(&sql)?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let mut raw = Map::new();
        for (i, lower_name) in cols_lower.iter().enumerate() {
            if let Some(v) = crate::sqlite::value(row, i)? {
                raw.insert(lower_name.clone(), v);
            }
        }
        let rowid = raw
            .get("row_id")
            .or_else(|| raw.get("_id"))
            .and_then(Value::as_i64);
        let app_id = raw.get("app_info_id").and_then(Value::as_i64);
        let device_id = raw.get("device_info_id").and_then(Value::as_i64);
        let start = raw
            .get("time")
            .or_else(|| raw.get("start_time"))
            .and_then(Value::as_i64);
        let end = raw.get("end_time").and_then(Value::as_i64);
        let modified = raw.get("last_modified_time").and_then(Value::as_i64);
        let mut a = Map::new();
        a.insert(
            "record_type".into(),
            Value::String(t.name.trim_end_matches("_record_table").into()),
        );
        a.insert("source_table".into(), Value::String(t.name.clone()));
        if let Some(id) = app_id {
            a.insert("app_info_id".into(), id.into());
            if let Some((package, name)) = apps.get(&id) {
                if let Some(v) = package {
                    a.insert("package_name".into(), Value::String(v.clone()));
                }
                if let Some(v) = name {
                    a.insert("application_name".into(), Value::String(v.clone()));
                }
            }
        }
        if let Some(id) = device_id {
            a.insert("device_info_id".into(), id.into());
            if let Some(v) = devices.get(&id) {
                a.insert("device".into(), Value::Object(v.clone()));
            }
        }
        for key in [
            "recording_method",
            "start_zone_offset",
            "end_zone_offset",
            "zone_offset",
            "local_date",
            "client_record_id",
            "client_record_version",
        ] {
            if let Some(v) = raw.remove(key) {
                a.insert(key.into(), v);
            }
        }
        let timestamp = if raw.contains_key("time") {
            add_timestamp(&mut a, "time", start)
        } else {
            add_timestamp(&mut a, "start_time", start)
        };
        add_timestamp(&mut a, "end_time", end);
        add_timestamp(&mut a, "last_modified_time", modified);
        for key in [
            "row_id",
            "_id",
            "app_info_id",
            "device_info_id",
            "time",
            "start_time",
            "end_time",
            "last_modified_time",
        ] {
            raw.remove(key);
        }
        if !raw.is_empty() {
            a.insert("measurements".into(), Value::Object(raw));
        }
        a.insert("measurement_semantics".into(),Value::String("Column names and numeric values are preserved from Health Connect; units/enumeration labels are not guessed".into()));
        emit_artifact(
            Artifact {
                artifact_type: "mobile.health_record".into(),
                category: "health".into(),
                timestamp,
                attributes: a,
                provenance: provenance(input, Some(&t.name), rowid.map(Value::from), version, None),
                sensitivity: "restricted".into(),
            },
            "mobile.health_record",
            input,
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}
