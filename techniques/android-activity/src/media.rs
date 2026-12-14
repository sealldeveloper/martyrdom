use crate::parser::{check_cancelled, emit_artifact, emit_warning};
use crate::sqlite::{column, integer, open, q, table};
use crate::time::add_timestamp;
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, provenance,
};
use serde_json::{Map, Value};
use std::sync::atomic::AtomicBool;

pub fn parse_media(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let db = open(input)?;
    let mut stats = ParseStats::default();
    let Some(t) = table(&db.schema, &["files"]) else {
        emit_warning(
            "PARTIAL_SCHEMA",
            "media database omitted files table",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    };
    let fields: [(&[&str], &str); 24] = [
        (&["_id"], "id"),
        (&["_data"], "path"),
        (&["relative_path"], "relative_path"),
        (&["_display_name"], "display_name"),
        (&["title"], "title"),
        (&["_size"], "size_bytes"),
        (&["mime_type"], "mime_type"),
        (&["media_type"], "media_type"),
        (&["owner_package_name"], "owner_package_name"),
        (&["volume_name"], "volume_name"),
        (&["bucket_display_name"], "bucket_display_name"),
        (&["date_added"], "date_added"),
        (&["date_modified"], "date_modified"),
        (&["datetaken"], "date_taken"),
        (&["width"], "width"),
        (&["height"], "height"),
        (&["duration"], "duration_ms"),
        (&["orientation"], "orientation"),
        (&["latitude"], "latitude"),
        (&["longitude"], "longitude"),
        (&["is_pending"], "is_pending"),
        (&["is_trashed"], "is_trashed"),
        (&["is_favorite"], "is_favorite"),
        (&["download_uri"], "download_uri"),
    ];
    let exprs = fields
        .iter()
        .map(|(cs, a)| {
            column(t, cs)
                .map(q)
                .unwrap_or_else(|| format!("NULL AS {}", q(a)))
        })
        .collect::<Vec<_>>();
    let sql = format!("SELECT rowid, {} FROM {}", exprs.join(", "), q(&t.name));
    let mut st = db.connection.prepare(&sql)?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid = integer(row, 0)?;
        let mut a = Map::new();
        for (i, (_, alias)) in fields.iter().enumerate() {
            if let Some(v) = crate::sqlite::value(row, i + 1)? {
                a.insert((*alias).into(), v);
            }
        }
        let taken = a.get("date_taken").and_then(Value::as_i64);
        let modified = a.get("date_modified").and_then(Value::as_i64);
        let added = a.get("date_added").and_then(Value::as_i64);
        let timestamp = add_timestamp(&mut a, "date_taken", taken)
            .or_else(|| add_timestamp(&mut a, "date_modified", modified))
            .or_else(|| add_timestamp(&mut a, "date_added", added));
        if taken.is_some() {
            if modified.is_some() {
                add_timestamp(&mut a, "date_modified", modified);
            }
            if added.is_some() {
                add_timestamp(&mut a, "date_added", added);
            }
        } else if modified.is_some() && added.is_some() {
            add_timestamp(&mut a, "date_added", added);
        }
        a.insert("payload_emitted".into(), Value::Bool(false));
        emit_artifact(
            Artifact {
                artifact_type: "media.file_record".into(),
                category: "media".into(),
                timestamp,
                attributes: a,
                provenance: provenance(
                    input,
                    Some(&t.name),
                    rowid.map(Value::from),
                    db.version,
                    None,
                ),
                sensitivity: "normal".into(),
            },
            "media.file_record",
            input,
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}
