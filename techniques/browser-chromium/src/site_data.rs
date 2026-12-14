use std::sync::{Arc, atomic::AtomicBool};

use rusqlite::Connection;
use serde_json::{Map, Value};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{browser_context, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    sqlite::{
        Schema, expr, has_columns, insert_bool_i64, insert_i64, insert_string, open,
        warn_missing_companions, warn_missing_optional,
    },
    timestamp::{Encoding, add_i64_timestamp},
};

pub(crate) fn parse_top_sites(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (connection, schema, schema_version) = open(input)?;
    let mut stats = ParseStats::default();
    if !has_columns(&schema, "top_sites", &["url"]) {
        emit_warning(
            "PARTIAL_SCHEMA",
            "Top Sites database had no usable top_sites(url) schema",
            &mut stats,
            sink,
        )?;
    } else {
        warn_missing_optional(
            &schema,
            "top_sites",
            &["url_rank", "title"],
            &mut stats,
            sink,
        )?;
        let sql = format!(
            "SELECT t.rowid,t.url,{},{} FROM top_sites t ORDER BY {} ASC,t.rowid",
            expr(&schema, "top_sites", "url_rank", "t"),
            expr(&schema, "top_sites", "title", "t"),
            expr(&schema, "top_sites", "url_rank", "t"),
        );
        let context = browser_context(input);
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            let id: i64 = row.get(0)?;
            let url: Option<String> = row.get(1)?;
            let Some(url) = url.filter(|value| !value.is_empty()) else {
                continue;
            };
            let mut attributes = context.clone();
            attributes.insert("url".into(), Value::String(url));
            insert_i64(&mut attributes, "url_rank", row.get(2)?);
            insert_string(&mut attributes, "title", row.get(3)?);
            attributes.insert(
                "record_kind".into(),
                Value::String("frecency_ranking".into()),
            );
            emit_artifact(
                Artifact {
                    artifact_type: "web.top_site".into(),
                    category: "data".into(),
                    timestamp: None,
                    attributes,
                    provenance: provenance(
                        input,
                        Some("top_sites"),
                        Some(id.into()),
                        schema_version,
                        None,
                    ),
                    sensitivity: "private".into(),
                },
                "top_sites",
                config,
                &mut stats,
                sink,
            )?;
            maybe_progress(&stats, config, "Parsing Chromium top sites", sink)?;
        }
    }
    warn_missing_companions(input, &mut stats, sink)?;
    Ok(stats)
}

pub(crate) fn parse_shortcuts(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (connection, schema, schema_version) = open(input)?;
    let mut stats = ParseStats::default();
    if !has_columns(&schema, "omni_box_shortcuts", &["text"]) {
        emit_warning(
            "PARTIAL_SCHEMA",
            "Shortcuts database had no usable omni_box_shortcuts(text) schema",
            &mut stats,
            sink,
        )?;
    } else {
        let fields = [
            "fill_into_edit",
            "url",
            "contents",
            "last_access_time",
            "number_of_hits",
            "description",
            "keyword",
        ];
        warn_missing_optional(&schema, "omni_box_shortcuts", &fields, &mut stats, sink)?;
        let selected = fields
            .iter()
            .map(|field| expr(&schema, "omni_box_shortcuts", field, "s"))
            .collect::<Vec<_>>()
            .join(",");
        let sql =
            format!("SELECT s.rowid,s.text,{selected} FROM omni_box_shortcuts s ORDER BY s.rowid");
        let context = browser_context(input);
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancelled(cancelled)?;
            let id: i64 = row.get(0)?;
            let text: Option<String> = row.get(1)?;
            let Some(text) = text.filter(|value| !value.is_empty()) else {
                continue;
            };
            let raw_last_access: Option<i64> = row.get(5)?;
            let mut attributes = context.clone();
            attributes.insert("name".into(), Value::String(text.clone()));
            attributes.insert("typed_text".into(), Value::String(text));
            insert_string(&mut attributes, "fill_into_edit", row.get(2)?);
            insert_string(&mut attributes, "url", row.get(3)?);
            insert_string(&mut attributes, "contents", row.get(4)?);
            let timestamp = add_i64_timestamp(
                &mut attributes,
                "last_access",
                raw_last_access,
                "omni_box_shortcuts.last_access_time",
                Encoding::WebkitMicroseconds,
                Some("raw_last_access_time"),
            );
            if let Some(value) = &timestamp {
                attributes.insert("last_access_time".into(), Value::String(value.clone()));
            }
            insert_i64(&mut attributes, "number_of_hits", row.get(6)?);
            insert_string(&mut attributes, "description", row.get(7)?);
            insert_string(&mut attributes, "keyword", row.get(8)?);
            emit_artifact(
                Artifact {
                    artifact_type: "web.shortcut".into(),
                    category: "data".into(),
                    timestamp,
                    attributes,
                    provenance: provenance(
                        input,
                        Some("omni_box_shortcuts"),
                        Some(id.into()),
                        schema_version,
                        None,
                    ),
                    sensitivity: "private".into(),
                },
                "omni_box_shortcuts",
                config,
                &mut stats,
                sink,
            )?;
            maybe_progress(&stats, config, "Parsing Chromium shortcuts", sink)?;
        }
    }
    warn_missing_companions(input, &mut stats, sink)?;
    Ok(stats)
}

pub(crate) fn parse_media_history(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (connection, schema, schema_version) = open(input)?;
    let context = browser_context(input);
    let mut stats = ParseStats::default();
    let mut supported = false;
    if has_columns(&schema, "playback", &["url"]) {
        supported = true;
        parse_media_table(
            &connection,
            &schema,
            "playback",
            "playback",
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if has_columns(&schema, "playbackSession", &["url"]) {
        supported = true;
        parse_media_table(
            &connection,
            &schema,
            "playbackSession",
            "session",
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if has_columns(&schema, "origin", &["origin"]) {
        supported = true;
        parse_media_table(
            &connection,
            &schema,
            "origin",
            "origin",
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if !supported {
        emit_warning(
            "PARTIAL_SCHEMA",
            "Media History database had no supported playback, playbackSession, or origin tables",
            &mut stats,
            sink,
        )?;
    }
    warn_missing_companions(input, &mut stats, sink)?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_media_table(
    connection: &Connection,
    schema: &Schema,
    table: &str,
    record_kind: &str,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let url_column = if table == "origin" { "origin" } else { "url" };
    let fields: &[&str] = match table {
        "playback" => &[
            "watch_time_s",
            "has_video",
            "has_audio",
            "last_updated_time_s",
        ],
        "playbackSession" => &[
            "duration_ms",
            "position_ms",
            "title",
            "source_title",
            "last_updated_time_s",
        ],
        _ => &["aggregate_watchtime_audio_video_s", "last_updated_time_s"],
    };
    warn_missing_optional(schema, table, fields, stats, sink)?;
    let selected = fields
        .iter()
        .map(|field| expr(schema, table, field, "m"))
        .collect::<Vec<_>>()
        .join(",");
    let sql =
        format!("SELECT m.rowid,m.\"{url_column}\",{selected} FROM \"{table}\" m ORDER BY m.rowid");
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let url: Option<String> = row.get(1)?;
        let Some(url) = url.filter(|value| !value.is_empty()) else {
            continue;
        };
        let raw_time_index = fields.len() + 1;
        let raw_time: Option<i64> = row.get(raw_time_index)?;
        let mut attributes = context.clone();
        attributes.insert("url".into(), Value::String(url.clone()));
        if table == "origin" {
            attributes.insert("origin".into(), Value::String(url));
        }
        attributes.insert("record_kind".into(), Value::String(record_kind.into()));
        match table {
            "playback" => {
                insert_i64(&mut attributes, "watch_time_s", row.get(2)?);
                insert_bool_i64(&mut attributes, "has_video", row.get(3)?);
                insert_bool_i64(&mut attributes, "has_audio", row.get(4)?);
            }
            "playbackSession" => {
                insert_i64(&mut attributes, "duration_ms", row.get(2)?);
                insert_i64(&mut attributes, "position_ms", row.get(3)?);
                insert_string(&mut attributes, "title", row.get(4)?);
                insert_string(&mut attributes, "source_title", row.get(5)?);
            }
            _ => {
                insert_i64(
                    &mut attributes,
                    "aggregate_watchtime_audio_video_s",
                    row.get(2)?,
                );
            }
        }
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "last_updated",
            raw_time,
            &format!("{table}.last_updated_time_s"),
            Encoding::WebkitSeconds,
            Some("raw_last_updated_time_s"),
        );
        if let Some(value) = &timestamp {
            attributes.insert("last_updated_time".into(), Value::String(value.clone()));
        }
        emit_artifact(
            Artifact {
                artifact_type: "web.media_history".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: provenance(input, Some(table), Some(id.into()), schema_version, None),
                sensitivity: "private".into(),
            },
            table,
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium media history", sink)?;
    }
    Ok(())
}
