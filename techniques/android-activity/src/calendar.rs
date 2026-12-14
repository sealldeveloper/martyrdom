use crate::parser::{check_cancelled, emit_artifact, emit_warning};
use crate::sqlite::{column, integer, open, q, table};
use crate::time::add_timestamp;
use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError, provenance,
};
use serde_json::{Map, Value};
use std::sync::atomic::AtomicBool;

pub fn parse_calendar(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let db = open(input)?;
    let mut stats = ParseStats::default();
    let Some(events) = table(&db.schema, &["Events", "view_events"]) else {
        emit_warning(
            "PARTIAL_SCHEMA",
            "calendar database omitted Events/view_events",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    };
    parse_events(
        &db.connection,
        events,
        input,
        config,
        cancelled,
        sink,
        &mut stats,
        db.version,
    )?;
    if stats.artifacts < config.max_artifacts {
        if let Some(calendars) = table(&db.schema, &["Calendars"]) {
            parse_calendars(
                &db.connection,
                calendars,
                input,
                config,
                cancelled,
                sink,
                &mut stats,
                db.version,
            )?;
        }
    }
    if stats.artifacts < config.max_artifacts {
        if let Some(reminders) = table(&db.schema, &["Reminders"]) {
            parse_reminders(
                &db.connection,
                reminders,
                input,
                config,
                cancelled,
                sink,
                &mut stats,
                db.version,
            )?;
        }
    }
    Ok(stats)
}
fn col(table: &crate::sqlite::TableSchema, candidates: &[&str], alias: &str) -> String {
    column(table, candidates)
        .map(q)
        .unwrap_or_else(|| format!("NULL AS {}", q(alias)))
}
fn put(attrs: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(v) = value {
        attrs.insert(key.into(), v);
    }
}
fn parse_events(
    conn: &rusqlite::Connection,
    t: &crate::sqlite::TableSchema,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    version: Option<i64>,
) -> Result<(), PluginError> {
    let fields: [(&[&str], &str); 17] = [
        (&["_id"], "id"),
        (&["calendar_id"], "calendar_id"),
        (&["title"], "title"),
        (&["eventLocation"], "location"),
        (&["description"], "description"),
        (&["dtstart"], "start"),
        (&["dtend"], "end"),
        (&["duration"], "duration"),
        (&["eventTimezone"], "event_timezone"),
        (&["eventEndTimezone"], "end_timezone"),
        (&["allDay"], "all_day"),
        (&["rrule"], "recurrence_rule"),
        (&["rdate"], "recurrence_dates"),
        (&["exdate"], "exception_dates"),
        (&["organizer"], "organizer"),
        (&["deleted"], "deleted"),
        (&["lastSynced"], "last_synced"),
    ];
    let sql = format!(
        "SELECT rowid, {} FROM {}",
        fields
            .iter()
            .map(|(c, a)| col(t, c, a))
            .collect::<Vec<_>>()
            .join(", "),
        q(&t.name)
    );
    let mut st = conn.prepare(&sql)?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid = integer(row, 0)?;
        let mut a = Map::new();
        a.insert("record_kind".into(), Value::String("event".into()));
        for (i, (_, alias)) in fields.iter().enumerate() {
            put(&mut a, alias, crate::sqlite::value(row, i + 1)?)
        }
        let start = a.get("start").and_then(Value::as_i64);
        let timestamp = add_timestamp(&mut a, "start", start);
        let end = a.get("end").and_then(Value::as_i64);
        add_timestamp(&mut a, "end", end);
        let sync = a.get("last_synced").and_then(Value::as_i64);
        add_timestamp(&mut a, "last_synced", sync);
        a.insert("timestamp_interpretation".into(),Value::String("Android Calendar epoch values are normalized as UTC instants; event timezone and all-day flags are retained without reinterpretation".into()));
        emit_artifact(
            Artifact {
                artifact_type: "mobile.calendar_event".into(),
                category: "calendar".into(),
                timestamp,
                attributes: a,
                provenance: provenance(input, Some(&t.name), rowid.map(Value::from), version, None),
                sensitivity: "sensitive".into(),
            },
            "mobile.calendar_event",
            input,
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}
fn parse_calendars(
    conn: &rusqlite::Connection,
    t: &crate::sqlite::TableSchema,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    version: Option<i64>,
) -> Result<(), PluginError> {
    let fields: [(&[&str], &str); 10] = [
        (&["_id"], "calendar_id"),
        (&["name"], "name"),
        (&["calendar_displayName"], "display_name"),
        (&["account_name"], "account_name"),
        (&["account_type"], "account_type"),
        (&["ownerAccount"], "owner_account"),
        (&["calendar_location"], "location"),
        (&["calendar_timezone"], "timezone"),
        (&["visible"], "visible"),
        (&["deleted"], "deleted"),
    ];
    let sql = format!(
        "SELECT rowid, {} FROM {}",
        fields
            .iter()
            .map(|(c, a)| col(t, c, a))
            .collect::<Vec<_>>()
            .join(", "),
        q(&t.name)
    );
    let mut st = conn.prepare(&sql)?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid = integer(row, 0)?;
        let mut a = Map::new();
        a.insert("record_kind".into(), Value::String("calendar".into()));
        for (i, (_, alias)) in fields.iter().enumerate() {
            put(&mut a, alias, crate::sqlite::value(row, i + 1)?)
        }
        emit_artifact(
            Artifact {
                artifact_type: "mobile.calendar_event".into(),
                category: "calendar".into(),
                timestamp: None,
                attributes: a,
                provenance: provenance(input, Some(&t.name), rowid.map(Value::from), version, None),
                sensitivity: "sensitive".into(),
            },
            "mobile.calendar_event",
            input,
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}
fn parse_reminders(
    conn: &rusqlite::Connection,
    t: &crate::sqlite::TableSchema,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    version: Option<i64>,
) -> Result<(), PluginError> {
    let sql = format!(
        "SELECT rowid, {}, {}, {}, {} FROM {}",
        col(t, &["_id"], "id"),
        col(t, &["event_id"], "event_id"),
        col(t, &["minutes"], "minutes"),
        col(t, &["method"], "method"),
        q(&t.name)
    );
    let mut st = conn.prepare(&sql)?;
    let mut rows = st.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let rowid = integer(row, 0)?;
        let mut a = Map::new();
        a.insert("record_kind".into(), Value::String("reminder".into()));
        put(&mut a, "id", crate::sqlite::value(row, 1)?);
        put(&mut a, "event_id", crate::sqlite::value(row, 2)?);
        put(&mut a, "minutes_before", crate::sqlite::value(row, 3)?);
        put(&mut a, "method", crate::sqlite::value(row, 4)?);
        emit_artifact(
            Artifact {
                artifact_type: "mobile.calendar_event".into(),
                category: "calendar".into(),
                timestamp: None,
                attributes: a,
                provenance: provenance(input, Some(&t.name), rowid.map(Value::from), version, None),
                sensitivity: "sensitive".into(),
            },
            "mobile.calendar_event",
            input,
            config,
            stats,
            sink,
        )?;
    }
    Ok(())
}
