use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

mod asn1;
pub mod browser_profile;
mod nss;
mod profile;
mod xpi;

pub use browser_profile::installed_xpi_path;
pub use xpi::parse_xpi;

pub use profile::{
    LoginDecryptConfig, parse_content_preferences, parse_cookies, parse_extensions,
    parse_formhistory, parse_legacy_downloads, parse_logins_json, parse_permissions,
    parse_preferences, parse_session, parse_signons, parse_web_storage,
};

pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Provenance {
    pub table: String,
    pub rowid: Value,
    pub schema_version: i64,
    pub columns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParseWarning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq)]
pub struct ParseResult {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<ParseWarning>,
}

#[derive(Debug, Clone)]
pub struct ParseLimits {
    pub max_artifacts: usize,
    pub max_input_bytes: u64,
}

impl Default for ParseLimits {
    fn default() -> Self {
        Self {
            max_artifacts: 1_000_000,
            max_input_bytes: 4 * 1024 * 1024 * 1024,
        }
    }
}

pub fn parse_places(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let metadata = path
        .metadata()
        .with_context(|| format!("stat staged Firefox database {}", path.display()))?;
    if metadata.len() > limits.max_input_bytes {
        bail!(
            "staged Firefox database is {} bytes, over the {} byte parser limit",
            metadata.len(),
            limits.max_input_bytes
        );
    }
    if cancelled.load(Ordering::Relaxed) {
        bail!("cancelled");
    }

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(path, flags)
        .with_context(|| format!("open staged Firefox database {} read-only", path.display()))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.busy_timeout(std::time::Duration::from_secs(2))?;
    let schema_version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .unwrap_or_default();

    let mut result = ParseResult::default();
    progress(0, None, "Discovering Firefox schema");
    parse_history(
        &connection,
        schema_version,
        limits,
        cancelled,
        &mut result,
        &mut progress,
    )?;
    parse_bookmarks(
        &connection,
        schema_version,
        limits,
        cancelled,
        &mut result,
        &mut progress,
    )?;
    parse_downloads(
        &connection,
        schema_version,
        limits,
        cancelled,
        &mut result,
        &mut progress,
    )?;
    parse_legacy_favicons(
        &connection,
        schema_version,
        limits,
        cancelled,
        &mut result,
        &mut progress,
    )?;
    Ok(result)
}

pub fn parse_favicons(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let metadata = path
        .metadata()
        .with_context(|| format!("stat staged Firefox favicon database {}", path.display()))?;
    if metadata.len() > limits.max_input_bytes {
        bail!(
            "staged Firefox favicon database is {} bytes, over the {} byte parser limit",
            metadata.len(),
            limits.max_input_bytes
        );
    }
    check_cancel(cancelled)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(path, flags).with_context(|| {
        format!(
            "open staged Firefox favicon database {} read-only",
            path.display()
        )
    })?;
    connection.pragma_update(None, "query_only", true)?;
    connection.busy_timeout(std::time::Duration::from_secs(2))?;
    let schema_version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .unwrap_or_default();

    let mut result = ParseResult::default();
    progress(0, None, "Discovering Firefox favicon schema");
    parse_modern_favicons(
        &connection,
        schema_version,
        limits,
        cancelled,
        &mut result,
        &mut progress,
    )?;
    Ok(result)
}

fn parse_history(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    let places = columns(connection, "moz_places")?;
    if !places.contains("id") || !places.contains("url") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_places was absent or lacked id/url; Firefox history was skipped",
        ));
        return Ok(());
    }
    let visits = columns(connection, "moz_historyvisits")?;
    if visits.contains("id") && visits.contains("place_id") {
        let total = table_count(connection, "moz_historyvisits")?;
        let sql = format!(
            "SELECT hv.id, p.id, p.url, {}, {}, {}, {}, {}, {}, {}, {} \
             FROM moz_historyvisits hv JOIN moz_places p ON p.id=hv.place_id \
             ORDER BY hv.id",
            column_expr(&places, "p", "title"),
            column_expr(&visits, "hv", "visit_date"),
            column_expr(&visits, "hv", "visit_type"),
            column_expr(&visits, "hv", "from_visit"),
            column_expr(&visits, "hv", "session"),
            column_expr(&visits, "hv", "source"),
            column_expr(&places, "p", "guid"),
            column_expr(&places, "p", "last_visit_date"),
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        let mut completed = 0_u64;
        while let Some(row) = rows.next()? {
            check_cancel(cancelled)?;
            if output_full(result, limits) {
                return Ok(());
            }
            let visit_id: i64 = row.get(0)?;
            let place_id: i64 = row.get(1)?;
            let url: String = row.get(2)?;
            let title: Option<String> = row.get(3)?;
            let raw_visit: Option<i64> = row.get(4)?;
            let visit_type: Option<i64> = row.get(5)?;
            let from_visit: Option<i64> = row.get(6)?;
            let session: Option<i64> = row.get(7)?;
            let source: Option<i64> = row.get(8)?;
            let guid: Option<String> = row.get(9)?;
            let raw_last_visit: Option<i64> = row.get(10)?;
            let raw_timestamp = raw_visit.or(raw_last_visit);
            let mut attributes = Map::new();
            attributes.insert("url".into(), Value::String(url));
            insert_option(&mut attributes, "title", title);
            insert_option(&mut attributes, "visit_type", visit_type);
            insert_option(&mut attributes, "from_visit", from_visit);
            insert_option(&mut attributes, "session", session);
            insert_option(&mut attributes, "source", source);
            insert_option(&mut attributes, "place_guid", guid);
            attributes.insert("place_id".into(), json!(place_id));
            if let Some(raw_timestamp) = raw_timestamp {
                attributes.insert(
                    "raw_prtime".into(),
                    Value::String(raw_timestamp.to_string()),
                );
            }
            insert_raw_timestamp(
                &mut attributes,
                "raw_visit_date_prtime",
                "visit",
                raw_visit,
                "moz_historyvisits.visit_date",
                "prtime",
                "microseconds",
                "microsecond",
                "UTC",
                raw_visit.and_then(prtime_to_utc),
            );
            insert_raw_timestamp(
                &mut attributes,
                "raw_last_visit_date_prtime",
                "placeLastVisit",
                raw_last_visit,
                "moz_places.last_visit_date",
                "prtime",
                "microseconds",
                "microsecond",
                "UTC",
                raw_last_visit.and_then(prtime_to_utc),
            );
            result.artifacts.push(Artifact {
                artifact_type: "web.history".into(),
                category: "data".into(),
                timestamp: raw_timestamp.and_then(prtime_to_utc),
                attributes,
                provenance: Provenance {
                    table: "moz_historyvisits+moz_places".into(),
                    rowid: json!(visit_id),
                    schema_version,
                    columns: selected_columns(&[
                        (&visits, "visit_date"),
                        (&visits, "visit_type"),
                        (&visits, "from_visit"),
                        (&visits, "session"),
                        (&visits, "source"),
                        (&places, "url"),
                        (&places, "title"),
                        (&places, "guid"),
                        (&places, "last_visit_date"),
                    ]),
                },
                sensitivity: "private".into(),
            });
            completed += 1;
            if completed % 500 == 0 {
                progress(completed, Some(total), "Parsing Firefox visits");
            }
        }
        progress(completed, Some(total), "Parsed Firefox visits");
    } else if places.contains("last_visit_date") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_historyvisits was unavailable; emitted last-visit summaries from moz_places",
        ));
        let sql = format!(
            "SELECT id, url, {}, last_visit_date, {} FROM moz_places \
             WHERE last_visit_date IS NOT NULL ORDER BY id",
            column_expr(&places, "moz_places", "title"),
            column_expr(&places, "moz_places", "guid")
        );
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancel(cancelled)?;
            if output_full(result, limits) {
                return Ok(());
            }
            let place_id: i64 = row.get(0)?;
            let url: String = row.get(1)?;
            let title: Option<String> = row.get(2)?;
            let raw_timestamp: i64 = row.get(3)?;
            let guid: Option<String> = row.get(4)?;
            let mut attributes = Map::new();
            attributes.insert("url".into(), Value::String(url));
            insert_option(&mut attributes, "title", title);
            insert_option(&mut attributes, "place_guid", guid);
            attributes.insert("place_id".into(), json!(place_id));
            attributes.insert(
                "raw_prtime".into(),
                Value::String(raw_timestamp.to_string()),
            );
            insert_raw_timestamp(
                &mut attributes,
                "raw_last_visit_date_prtime",
                "placeLastVisit",
                Some(raw_timestamp),
                "moz_places.last_visit_date",
                "prtime",
                "microseconds",
                "microsecond",
                "UTC",
                prtime_to_utc(raw_timestamp),
            );
            attributes.insert("summary_only".into(), Value::Bool(true));
            result.artifacts.push(Artifact {
                artifact_type: "web.history".into(),
                category: "data".into(),
                timestamp: prtime_to_utc(raw_timestamp),
                attributes,
                provenance: Provenance {
                    table: "moz_places".into(),
                    rowid: json!(place_id),
                    schema_version,
                    columns: selected_columns(&[
                        (&places, "url"),
                        (&places, "title"),
                        (&places, "last_visit_date"),
                        (&places, "guid"),
                    ]),
                },
                sensitivity: "private".into(),
            });
        }
    } else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "Firefox history timestamps were unavailable",
        ));
    }
    Ok(())
}

fn parse_bookmarks(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    let bookmarks = columns(connection, "moz_bookmarks")?;
    if !bookmarks.contains("id") || !bookmarks.contains("type") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_bookmarks was absent or lacked id/type; bookmarks were skipped",
        ));
        return Ok(());
    }
    let places = columns(connection, "moz_places")?;
    let can_join_places =
        bookmarks.contains("fk") && places.contains("id") && places.contains("url");
    let url_expr = if can_join_places { "p.url" } else { "NULL" };
    let join = if can_join_places {
        "LEFT JOIN moz_places p ON p.id=b.fk"
    } else {
        ""
    };
    let sql = format!(
        "SELECT b.id, {}, {}, {}, {}, {}, {}, {}, {} \
         FROM moz_bookmarks b {join} WHERE b.type=1 ORDER BY b.id",
        column_expr(&bookmarks, "b", "title"),
        column_expr(&bookmarks, "b", "parent"),
        column_expr(&bookmarks, "b", "position"),
        column_expr(&bookmarks, "b", "dateAdded"),
        column_expr(&bookmarks, "b", "lastModified"),
        column_expr(&bookmarks, "b", "guid"),
        column_expr(&bookmarks, "b", "fk"),
        url_expr,
    );
    let total = connection
        .query_row(
            "SELECT count(*) FROM moz_bookmarks WHERE type=1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or_default()
        .max(0) as u64;
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(result, limits) {
            return Ok(());
        }
        let id: i64 = row.get(0)?;
        let title: Option<String> = row.get(1)?;
        let parent: Option<i64> = row.get(2)?;
        let position: Option<i64> = row.get(3)?;
        let raw_added: Option<i64> = row.get(4)?;
        let raw_modified: Option<i64> = row.get(5)?;
        let guid: Option<String> = row.get(6)?;
        let place_id: Option<i64> = row.get(7)?;
        let url: Option<String> = row.get(8)?;
        let mut attributes = Map::new();
        insert_option(&mut attributes, "url", url);
        insert_option(&mut attributes, "title", title);
        insert_option(&mut attributes, "parent_id", parent);
        insert_option(&mut attributes, "position", position);
        insert_option(&mut attributes, "place_id", place_id);
        insert_option(&mut attributes, "bookmark_guid", guid);
        insert_raw_timestamp(
            &mut attributes,
            "raw_date_added_prtime",
            "dateAdded",
            raw_added,
            "moz_bookmarks.dateAdded",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            raw_added.and_then(prtime_to_utc),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_last_modified_prtime",
            "lastModified",
            raw_modified,
            "moz_bookmarks.lastModified",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            raw_modified.and_then(prtime_to_utc),
        );
        result.artifacts.push(Artifact {
            artifact_type: "web.bookmark".into(),
            category: "data".into(),
            timestamp: raw_added.or(raw_modified).and_then(prtime_to_utc),
            attributes,
            provenance: Provenance {
                table: if can_join_places {
                    "moz_bookmarks+moz_places".into()
                } else {
                    "moz_bookmarks".into()
                },
                rowid: json!(id),
                schema_version,
                columns: selected_columns(&[
                    (&bookmarks, "title"),
                    (&bookmarks, "parent"),
                    (&bookmarks, "position"),
                    (&bookmarks, "dateAdded"),
                    (&bookmarks, "lastModified"),
                    (&bookmarks, "guid"),
                    (&bookmarks, "fk"),
                    (&places, "url"),
                ]),
            },
            sensitivity: "private".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing Firefox bookmarks");
        }
    }
    if completed > 0 {
        progress(completed, Some(total), "Parsed Firefox bookmarks");
    }
    Ok(())
}

fn parse_downloads(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    let annos = columns(connection, "moz_annos")?;
    let attrs = columns(connection, "moz_anno_attributes")?;
    let places = columns(connection, "moz_places")?;
    let supported = annos.contains("place_id")
        && annos.contains("anno_attribute_id")
        && annos.contains("content")
        && attrs.contains("id")
        && attrs.contains("name")
        && places.contains("id")
        && places.contains("url");
    if !supported {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "Firefox download annotations were unavailable; downloads were skipped",
        ));
        return Ok(());
    }
    let sql = format!(
        "SELECT p.id, p.url, MIN(a.id), \
         MAX(CASE WHEN aa.name='downloads/destinationFileURI' THEN a.content END), \
         MAX(CASE WHEN aa.name='downloads/metaData' THEN a.content END), \
         MAX({}), MAX({}) \
         FROM moz_annos a \
         JOIN moz_anno_attributes aa ON aa.id=a.anno_attribute_id \
         JOIN moz_places p ON p.id=a.place_id \
         WHERE aa.name IN ('downloads/destinationFileURI','downloads/metaData') \
         GROUP BY p.id,p.url ORDER BY p.id",
        column_expr(&annos, "a", "dateAdded"),
        column_expr(&annos, "a", "lastModified"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(result, limits) {
            return Ok(());
        }
        let place_id: i64 = row.get(0)?;
        let source_url: String = row.get(1)?;
        let annotation_id: i64 = row.get(2)?;
        let destination: Option<String> = row.get(3)?;
        let metadata: Option<String> = row.get(4)?;
        let raw_added: Option<i64> = row.get(5)?;
        let raw_modified: Option<i64> = row.get(6)?;
        let mut attributes = Map::new();
        attributes.insert("source_url".into(), Value::String(source_url));
        insert_option(&mut attributes, "destination_uri", destination);
        if let Some(metadata) = metadata {
            attributes.insert("raw_metadata".into(), Value::String(metadata.clone()));
            if let Ok(Value::Object(parsed)) = serde_json::from_str::<Value>(&metadata) {
                for key in ["state", "fileSize", "currBytes", "maxBytes"] {
                    if let Some(value) = parsed.get(key) {
                        attributes.insert(format!("metadata_{key}"), value.clone());
                    }
                }
                let raw_end = parsed.get("endTime").and_then(Value::as_i64);
                let end_at = raw_end.and_then(milliseconds_to_utc);
                insert_raw_timestamp(
                    &mut attributes,
                    "raw_metadata_end_time_ms",
                    "downloadEnd",
                    raw_end,
                    "downloads/metaData.endTime",
                    "unix",
                    "milliseconds",
                    "millisecond",
                    "UTC",
                    end_at.clone(),
                );
                insert_option(&mut attributes, "ended_at", end_at);
            }
        }
        attributes.insert("place_id".into(), json!(place_id));
        insert_raw_timestamp(
            &mut attributes,
            "raw_date_added_prtime",
            "annotationDateAdded",
            raw_added,
            "moz_annos.dateAdded",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            raw_added.and_then(prtime_to_utc),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_last_modified_prtime",
            "annotationLastModified",
            raw_modified,
            "moz_annos.lastModified",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            raw_modified.and_then(prtime_to_utc),
        );
        result.artifacts.push(Artifact {
            artifact_type: "web.download".into(),
            category: "data".into(),
            timestamp: raw_added.or(raw_modified).and_then(prtime_to_utc),
            attributes,
            provenance: Provenance {
                table: "moz_annos+moz_anno_attributes+moz_places".into(),
                rowid: json!(annotation_id),
                schema_version,
                columns: selected_columns(&[
                    (&annos, "content"),
                    (&annos, "dateAdded"),
                    (&annos, "lastModified"),
                    (&attrs, "name"),
                    (&places, "url"),
                ]),
            },
            sensitivity: "private".into(),
        });
        completed += 1;
    }
    if completed > 0 {
        progress(completed, Some(completed), "Parsed Firefox downloads");
    }
    Ok(())
}

fn parse_modern_favicons(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    let icons = columns(connection, "moz_icons")?;
    let pages = columns(connection, "moz_pages_w_icons")?;
    let mappings = columns(connection, "moz_icons_to_pages")?;
    if !icons.contains("id") || !icons.contains("icon_url") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_icons was absent or lacked id/icon_url; Firefox favicons were skipped",
        ));
        return Ok(());
    }

    let can_join_pages = pages.contains("id")
        && pages.contains("page_url")
        && mappings.contains("page_id")
        && mappings.contains("icon_id");
    if !can_join_pages {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "Firefox page/icon association tables were incomplete; emitted standalone moz_icons rows",
        ));
        return parse_standalone_modern_favicons(
            connection,
            schema_version,
            &icons,
            limits,
            cancelled,
            result,
            progress,
        );
    }

    let total = connection
        .query_row(
            "SELECT count(*) FROM moz_icons i LEFT JOIN moz_icons_to_pages m ON m.icon_id=i.id",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or_default()
        .max(0) as u64;
    let sql = format!(
        "SELECT m.page_id, i.id, p.page_url, i.icon_url, {}, {}, {}, {}, {}, {}, {}, {}, {} \
         FROM moz_icons i \
         LEFT JOIN moz_icons_to_pages m ON m.icon_id=i.id \
         LEFT JOIN moz_pages_w_icons p ON p.id=m.page_id \
         ORDER BY i.id,m.page_id",
        column_expr(&icons, "i", "width"),
        column_expr(&icons, "i", "height"),
        column_expr(&icons, "i", "color"),
        column_expr(&icons, "i", "root"),
        column_expr(&icons, "i", "flags"),
        column_expr(&icons, "i", "fixed_icon_url_hash"),
        column_expr(&icons, "i", "expire_ms"),
        column_expr(&mappings, "m", "expire_ms"),
        data_size_expr(&icons, "i"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(result, limits) {
            return Ok(());
        }
        let page_id: Option<i64> = row.get(0)?;
        let icon_id: i64 = row.get(1)?;
        let page_url: Option<String> = row.get(2)?;
        let icon_url: String = row.get(3)?;
        let width: Option<i64> = row.get(4)?;
        let height: Option<i64> = row.get(5)?;
        let color: Option<i64> = row.get(6)?;
        let root: Option<i64> = row.get(7)?;
        let flags: Option<i64> = row.get(8)?;
        let fixed_hash: Option<i64> = row.get(9)?;
        let raw_icon_expire: Option<i64> = row.get(10)?;
        let raw_mapping_expire: Option<i64> = row.get(11)?;
        let data_size: Option<i64> = row.get(12)?;
        let icon_expires_at = raw_icon_expire.and_then(milliseconds_to_utc);
        let page_icon_expires_at = raw_mapping_expire.and_then(milliseconds_to_utc);
        let expires_at = page_icon_expires_at
            .clone()
            .or_else(|| icon_expires_at.clone());

        let mut attributes = Map::new();
        attributes.insert(
            "url".into(),
            Value::String(page_url.clone().unwrap_or_else(|| icon_url.clone())),
        );
        insert_option(&mut attributes, "page_url", page_url);
        attributes.insert("icon_url".into(), Value::String(icon_url));
        insert_option(&mut attributes, "page_id", page_id);
        attributes.insert("icon_id".into(), json!(icon_id));
        insert_option(&mut attributes, "width", width);
        insert_option(&mut attributes, "height", height);
        insert_option(&mut attributes, "color", color);
        if let Some(root) = root {
            attributes.insert("root".into(), Value::Bool(root != 0));
        }
        insert_option(&mut attributes, "flags", flags);
        insert_option(&mut attributes, "fixed_icon_url_hash", fixed_hash);
        insert_raw_timestamp(
            &mut attributes,
            "raw_icon_expire_ms",
            "iconExpiry",
            raw_icon_expire,
            "moz_icons.expire_ms",
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            icon_expires_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_page_icon_expire_ms",
            "pageIconExpiry",
            raw_mapping_expire,
            "moz_icons_to_pages.expire_ms",
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            page_icon_expires_at.clone(),
        );
        insert_option(&mut attributes, "icon_expires_at", icon_expires_at);
        insert_option(
            &mut attributes,
            "page_icon_expires_at",
            page_icon_expires_at,
        );
        insert_option(&mut attributes, "expires_at", expires_at.clone());
        if icons.contains("data") {
            attributes.insert("data_present".into(), Value::Bool(data_size.is_some()));
            insert_option(&mut attributes, "data_size", data_size);
        }

        result.artifacts.push(Artifact {
            artifact_type: "web.favicon".into(),
            category: "data".into(),
            timestamp: expires_at,
            attributes,
            provenance: Provenance {
                table: "moz_icons+moz_icons_to_pages+moz_pages_w_icons".into(),
                rowid: page_id
                    .map(|page_id| json!({"page_id":page_id,"icon_id":icon_id}))
                    .unwrap_or_else(|| json!(icon_id)),
                schema_version,
                columns: qualified_selected_columns(&[
                    (&icons, "moz_icons", "id"),
                    (&icons, "moz_icons", "icon_url"),
                    (&icons, "moz_icons", "fixed_icon_url_hash"),
                    (&icons, "moz_icons", "width"),
                    (&icons, "moz_icons", "height"),
                    (&icons, "moz_icons", "root"),
                    (&icons, "moz_icons", "color"),
                    (&icons, "moz_icons", "expire_ms"),
                    (&icons, "moz_icons", "flags"),
                    (&icons, "moz_icons", "data"),
                    (&mappings, "moz_icons_to_pages", "page_id"),
                    (&mappings, "moz_icons_to_pages", "icon_id"),
                    (&mappings, "moz_icons_to_pages", "expire_ms"),
                    (&pages, "moz_pages_w_icons", "id"),
                    (&pages, "moz_pages_w_icons", "page_url"),
                ]),
            },
            sensitivity: "private".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing Firefox favicons");
        }
    }
    progress(completed, Some(total), "Parsed Firefox favicons");
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_standalone_modern_favicons(
    connection: &Connection,
    schema_version: i64,
    icons: &BTreeSet<String>,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    let total = table_count(connection, "moz_icons")?;
    let sql = format!(
        "SELECT i.id, i.icon_url, {}, {}, {}, {}, {}, {}, {}, {} \
         FROM moz_icons i ORDER BY i.id",
        column_expr(icons, "i", "width"),
        column_expr(icons, "i", "height"),
        column_expr(icons, "i", "color"),
        column_expr(icons, "i", "root"),
        column_expr(icons, "i", "flags"),
        column_expr(icons, "i", "fixed_icon_url_hash"),
        column_expr(icons, "i", "expire_ms"),
        data_size_expr(icons, "i"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(result, limits) {
            return Ok(());
        }
        let icon_id: i64 = row.get(0)?;
        let icon_url: String = row.get(1)?;
        let width: Option<i64> = row.get(2)?;
        let height: Option<i64> = row.get(3)?;
        let color: Option<i64> = row.get(4)?;
        let root: Option<i64> = row.get(5)?;
        let flags: Option<i64> = row.get(6)?;
        let fixed_hash: Option<i64> = row.get(7)?;
        let raw_expire: Option<i64> = row.get(8)?;
        let data_size: Option<i64> = row.get(9)?;
        let expires_at = raw_expire.and_then(milliseconds_to_utc);

        let mut attributes = Map::new();
        attributes.insert("url".into(), Value::String(icon_url.clone()));
        attributes.insert("icon_url".into(), Value::String(icon_url));
        attributes.insert("icon_id".into(), json!(icon_id));
        insert_option(&mut attributes, "width", width);
        insert_option(&mut attributes, "height", height);
        insert_option(&mut attributes, "color", color);
        if let Some(root) = root {
            attributes.insert("root".into(), Value::Bool(root != 0));
        }
        insert_option(&mut attributes, "flags", flags);
        insert_option(&mut attributes, "fixed_icon_url_hash", fixed_hash);
        insert_raw_timestamp(
            &mut attributes,
            "raw_icon_expire_ms",
            "iconExpiry",
            raw_expire,
            "moz_icons.expire_ms",
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            expires_at.clone(),
        );
        insert_option(&mut attributes, "icon_expires_at", expires_at.clone());
        insert_option(&mut attributes, "expires_at", expires_at.clone());
        if icons.contains("data") {
            attributes.insert("data_present".into(), Value::Bool(data_size.is_some()));
            insert_option(&mut attributes, "data_size", data_size);
        }

        result.artifacts.push(Artifact {
            artifact_type: "web.favicon".into(),
            category: "data".into(),
            timestamp: expires_at,
            attributes,
            provenance: Provenance {
                table: "moz_icons".into(),
                rowid: json!(icon_id),
                schema_version,
                columns: qualified_selected_columns(&[
                    (icons, "moz_icons", "id"),
                    (icons, "moz_icons", "icon_url"),
                    (icons, "moz_icons", "fixed_icon_url_hash"),
                    (icons, "moz_icons", "width"),
                    (icons, "moz_icons", "height"),
                    (icons, "moz_icons", "root"),
                    (icons, "moz_icons", "color"),
                    (icons, "moz_icons", "expire_ms"),
                    (icons, "moz_icons", "flags"),
                    (icons, "moz_icons", "data"),
                ]),
            },
            sensitivity: "private".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(
                completed,
                Some(total),
                "Parsing standalone Firefox favicons",
            );
        }
    }
    progress(completed, Some(total), "Parsed standalone Firefox favicons");
    Ok(())
}

fn parse_legacy_favicons(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    let favicons = columns(connection, "moz_favicons")?;
    let places = columns(connection, "moz_places")?;
    if favicons.is_empty() {
        if places.contains("favicon_id") {
            result.warnings.push(warning(
                "PARTIAL_SCHEMA",
                "moz_places referenced favicon_id but moz_favicons was absent",
            ));
        }
        return Ok(());
    }
    if !favicons.contains("id") || !favicons.contains("url") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_favicons lacked id/url; legacy Firefox favicons were skipped",
        ));
        return Ok(());
    }

    let can_join_places =
        places.contains("id") && places.contains("url") && places.contains("favicon_id");
    if !can_join_places {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_places could not be joined by favicon_id; emitted standalone legacy favicon rows",
        ));
    }
    let (join, place_id, page_url) = if can_join_places {
        (
            "LEFT JOIN moz_places p ON p.favicon_id=f.id",
            "p.id",
            "p.url",
        )
    } else {
        ("", "NULL", "NULL")
    };
    let sql = format!(
        "SELECT {place_id}, {page_url}, f.id, f.url, {}, {}, {}, {}, {} \
         FROM moz_favicons f {join} ORDER BY f.id,{place_id}",
        column_expr(&favicons, "f", "mime_type"),
        column_expr(&favicons, "f", "expiration"),
        column_expr(&favicons, "f", "guid"),
        column_expr(&favicons, "f", "width"),
        data_size_expr(&favicons, "f"),
    );
    let total = connection
        .query_row(
            if can_join_places {
                "SELECT count(*) FROM moz_favicons f LEFT JOIN moz_places p ON p.favicon_id=f.id"
            } else {
                "SELECT count(*) FROM moz_favicons"
            },
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap_or_default()
        .max(0) as u64;
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(result, limits) {
            return Ok(());
        }
        let place_id: Option<i64> = row.get(0)?;
        let page_url: Option<String> = row.get(1)?;
        let favicon_id: i64 = row.get(2)?;
        let icon_url: String = row.get(3)?;
        let mime_type: Option<String> = row.get(4)?;
        let raw_expiration: Option<i64> = row.get(5)?;
        let guid: Option<String> = row.get(6)?;
        let width: Option<i64> = row.get(7)?;
        let data_size: Option<i64> = row.get(8)?;
        let expires_at = raw_expiration.and_then(prtime_to_utc);

        let mut attributes = Map::new();
        attributes.insert(
            "url".into(),
            Value::String(page_url.clone().unwrap_or_else(|| icon_url.clone())),
        );
        insert_option(&mut attributes, "page_url", page_url);
        attributes.insert("icon_url".into(), Value::String(icon_url));
        insert_option(&mut attributes, "place_id", place_id);
        attributes.insert("favicon_id".into(), json!(favicon_id));
        insert_option(&mut attributes, "mime_type", mime_type);
        insert_option(&mut attributes, "guid", guid);
        insert_option(&mut attributes, "width", width);
        insert_raw_timestamp(
            &mut attributes,
            "raw_expiration_prtime",
            "expiry",
            raw_expiration,
            "moz_favicons.expiration",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            expires_at.clone(),
        );
        insert_option(&mut attributes, "expires_at", expires_at.clone());
        if favicons.contains("data") {
            attributes.insert("data_present".into(), Value::Bool(data_size.is_some()));
            insert_option(&mut attributes, "data_size", data_size);
        }

        result.artifacts.push(Artifact {
            artifact_type: "web.favicon".into(),
            category: "data".into(),
            timestamp: expires_at,
            attributes,
            provenance: Provenance {
                table: if can_join_places {
                    "moz_favicons+moz_places".into()
                } else {
                    "moz_favicons".into()
                },
                rowid: place_id
                    .map(|place_id| json!({"place_id":place_id,"favicon_id":favicon_id}))
                    .unwrap_or_else(|| json!(favicon_id)),
                schema_version,
                columns: qualified_selected_columns(&[
                    (&favicons, "moz_favicons", "id"),
                    (&favicons, "moz_favicons", "url"),
                    (&favicons, "moz_favicons", "mime_type"),
                    (&favicons, "moz_favicons", "expiration"),
                    (&favicons, "moz_favicons", "guid"),
                    (&favicons, "moz_favicons", "width"),
                    (&favicons, "moz_favicons", "data"),
                    (&places, "moz_places", "id"),
                    (&places, "moz_places", "url"),
                    (&places, "moz_places", "favicon_id"),
                ]),
            },
            sensitivity: "private".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing legacy Firefox favicons");
        }
    }
    if completed > 0 {
        progress(completed, Some(total), "Parsed legacy Firefox favicons");
    }
    Ok(())
}

fn columns(connection: &Connection, table: &str) -> Result<BTreeSet<String>> {
    if !table_exists(connection, table)? {
        return Ok(BTreeSet::new());
    }
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn table_exists(connection: &Connection, table: &str) -> Result<bool> {
    Ok(connection
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn table_count(connection: &Connection, table: &str) -> Result<u64> {
    let count = connection.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
        row.get::<_, i64>(0)
    })?;
    Ok(count.max(0) as u64)
}

fn column_expr(columns: &BTreeSet<String>, alias: &str, name: &str) -> String {
    if columns.contains(name) {
        format!("{alias}.\"{name}\"")
    } else {
        "NULL".into()
    }
}

fn data_size_expr(columns: &BTreeSet<String>, alias: &str) -> String {
    if columns.contains("data") {
        format!("length({alias}.\"data\")")
    } else {
        "NULL".into()
    }
}

fn qualified_selected_columns(entries: &[(&BTreeSet<String>, &str, &str)]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|(columns, table, name)| {
            columns.contains(*name).then(|| format!("{table}.{name}"))
        })
        .collect()
}

fn selected_columns(entries: &[(&BTreeSet<String>, &str)]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|(columns, name)| columns.contains(*name).then(|| (*name).to_owned()))
        .collect()
}

fn insert_option<T: Serialize>(attributes: &mut Map<String, Value>, key: &str, value: Option<T>) {
    if let Some(value) = value.and_then(|value| serde_json::to_value(value).ok()) {
        attributes.insert(key.to_owned(), value);
    }
}

pub(crate) fn insert_raw_timestamp(
    attributes: &mut Map<String, Value>,
    legacy_key: &str,
    semantic_key: &str,
    raw: Option<i64>,
    source_field: &str,
    epoch: &str,
    unit: &str,
    precision: &str,
    timezone: &str,
    normalized_utc: Option<String>,
) {
    let Some(raw) = raw else {
        return;
    };
    let raw = raw.to_string();
    attributes.insert(legacy_key.to_owned(), Value::String(raw.clone()));
    let timestamps = attributes
        .entry("timestamps")
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(timestamps) = timestamps else {
        return;
    };
    let mut timestamp = Map::new();
    timestamp.insert("raw".into(), Value::String(raw));
    timestamp.insert("sourceField".into(), Value::String(source_field.into()));
    timestamp.insert("epoch".into(), Value::String(epoch.into()));
    timestamp.insert("unit".into(), Value::String(unit.into()));
    timestamp.insert("precision".into(), Value::String(precision.into()));
    timestamp.insert("timezone".into(), Value::String(timezone.into()));
    if let Some(normalized_utc) = normalized_utc {
        timestamp.insert("normalizedUtc".into(), Value::String(normalized_utc));
    }
    timestamps.insert(semantic_key.into(), Value::Object(timestamp));
}

fn prtime_to_utc(raw: i64) -> Option<String> {
    let seconds = raw.div_euclid(1_000_000);
    let micros = raw.rem_euclid(1_000_000) as u32;
    DateTime::<Utc>::from_timestamp(seconds, micros * 1_000)
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Micros, true))
}

fn milliseconds_to_utc(raw: i64) -> Option<String> {
    (raw > 0)
        .then(|| DateTime::<Utc>::from_timestamp_millis(raw))
        .flatten()
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

fn warning(code: &str, message: &str) -> ParseWarning {
    ParseWarning {
        code: code.into(),
        message: message.into(),
    }
}

fn check_cancel(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        bail!("cancelled");
    }
    Ok(())
}

fn output_full(result: &mut ParseResult, limits: &ParseLimits) -> bool {
    if result.artifacts.len() < limits.max_artifacts {
        return false;
    }
    if !result
        .warnings
        .iter()
        .any(|warning| warning.code == "OUTPUT_LIMIT")
    {
        result.warnings.push(warning(
            "OUTPUT_LIMIT",
            "artifact output limit reached; remaining rows were not emitted",
        ));
    }
    true
}

pub fn artifact_counts(result: &ParseResult) -> HashMap<&str, usize> {
    let mut counts = HashMap::new();
    for artifact in &result.artifacts {
        *counts.entry(artifact.artifact_type.as_str()).or_default() += 1;
    }
    counts
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;

    fn parse(path: &Path) -> ParseResult {
        parse_places(
            path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap()
    }

    #[test]
    fn parses_current_places_schema_with_download_annotations() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("places.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=74;
             CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT NOT NULL,title TEXT,last_visit_date INTEGER,guid TEXT);
             CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY,from_visit INTEGER,place_id INTEGER,visit_date INTEGER,visit_type INTEGER,session INTEGER,source INTEGER);
             CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,type INTEGER,fk INTEGER,parent INTEGER,position INTEGER,title TEXT,dateAdded INTEGER,lastModified INTEGER,guid TEXT);
             CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY,name TEXT);
             CREATE TABLE moz_annos(id INTEGER PRIMARY KEY,place_id INTEGER,anno_attribute_id INTEGER,content TEXT,dateAdded INTEGER,lastModified INTEGER);
             INSERT INTO moz_places VALUES(1,'https://example.test/','Example',1700000000000000,'place-guid');
             INSERT INTO moz_historyvisits VALUES(11,0,1,1700000000123456,1,7,0);
             INSERT INTO moz_bookmarks VALUES(21,1,1,2,0,'Saved',1700000001000000,1700000002000000,'bookmark-guid');
             INSERT INTO moz_anno_attributes VALUES(31,'downloads/destinationFileURI'),(32,'downloads/metaData');
             INSERT INTO moz_annos VALUES(41,1,31,'file:///tmp/report.pdf',1700000003000000,1700000004000000);
             INSERT INTO moz_annos VALUES(42,1,32,'{\"state\":1,\"fileSize\":99}',1700000003000000,1700000004000000);",
        )
        .unwrap();
        drop(db);

        let parsed = parse(&path);
        let counts = artifact_counts(&parsed);
        assert_eq!(counts.get("web.history"), Some(&1));
        assert_eq!(counts.get("web.bookmark"), Some(&1));
        assert_eq!(counts.get("web.download"), Some(&1));
        assert_eq!(
            parsed.artifacts[0].timestamp.as_deref(),
            Some("2023-11-14T22:13:20.123456Z")
        );
        let expected: Value =
            serde_json::from_str(include_str!("../tests/fixtures/current_expected.json")).unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
    }

    #[test]
    fn parses_legacy_places_summary_and_partial_bookmarks() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("places.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=31;
             CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT NOT NULL,title TEXT,last_visit_date INTEGER);
             CREATE TABLE moz_bookmarks(id INTEGER PRIMARY KEY,type INTEGER,fk INTEGER,title TEXT,dateAdded INTEGER);
             INSERT INTO moz_places VALUES(1,'https://legacy.test/','Legacy',946684800000000);
             INSERT INTO moz_bookmarks VALUES(5,1,1,'Legacy saved',946684801000000);",
        )
        .unwrap();
        drop(db);

        let parsed = parse(&path);
        assert!(
            parsed
                .warnings
                .iter()
                .any(|item| item.code == "PARTIAL_SCHEMA")
        );
        let expected: Value =
            serde_json::from_str(include_str!("../tests/fixtures/legacy_expected.json")).unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
    }

    #[test]
    fn parses_modern_favicon_schema_without_reading_blob_bytes() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("favicons.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=65;
             CREATE TABLE moz_icons(
               id INTEGER PRIMARY KEY,
               icon_url TEXT NOT NULL,
               fixed_icon_url_hash INTEGER NOT NULL,
               width INTEGER NOT NULL DEFAULT 0,
               root INTEGER NOT NULL DEFAULT 0,
               color INTEGER,
               expire_ms INTEGER NOT NULL DEFAULT 0,
               flags INTEGER NOT NULL DEFAULT 0,
               data BLOB
             );
             CREATE TABLE moz_pages_w_icons(
               id INTEGER PRIMARY KEY,
               page_url TEXT NOT NULL,
               page_url_hash INTEGER NOT NULL
             );
             CREATE TABLE moz_icons_to_pages(
               page_id INTEGER NOT NULL,
               icon_id INTEGER NOT NULL,
               expire_ms INTEGER NOT NULL DEFAULT 0,
               PRIMARY KEY(page_id,icon_id)
             ) WITHOUT ROWID;
             INSERT INTO moz_icons VALUES(
               7,'https://example.test/favicon.ico',123,32,1,1122867,
               1700000000123,5,X'89504E47'
             );
             INSERT INTO moz_pages_w_icons VALUES(3,'https://example.test/account',456);
             INSERT INTO moz_icons_to_pages VALUES(3,7,1700000000456);",
        )
        .unwrap();
        drop(db);

        let parsed = parse_favicons(
            &path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert!(parsed.warnings.is_empty());
        assert_eq!(artifact_counts(&parsed).get("web.favicon"), Some(&1));
        assert!(
            !serde_json::to_string(&parsed.artifacts)
                .unwrap()
                .contains("89504E47")
        );
        let expected: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/favicons_current_expected.json"
        ))
        .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
    }

    #[test]
    fn parses_partial_modern_favicon_schema_as_standalone_icons() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("favicons.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=41;
             CREATE TABLE moz_icons(id INTEGER PRIMARY KEY,icon_url TEXT NOT NULL,data BLOB);
             INSERT INTO moz_icons VALUES(9,'https://partial.test/icon.svg',X'');",
        )
        .unwrap();
        drop(db);

        let parsed = parse_favicons(
            &path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert!(
            parsed
                .warnings
                .iter()
                .any(|item| item.code == "PARTIAL_SCHEMA")
        );
        let expected: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/favicons_partial_expected.json"
        ))
        .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
    }

    #[test]
    fn parses_legacy_places_favicon_links() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("places.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=23;
             CREATE TABLE moz_places(
               id INTEGER PRIMARY KEY,
               url TEXT NOT NULL,
               favicon_id INTEGER
             );
             CREATE TABLE moz_favicons(
               id INTEGER PRIMARY KEY,
               url TEXT NOT NULL,
               data BLOB,
               mime_type TEXT,
               expiration INTEGER,
               guid TEXT
             );
             INSERT INTO moz_favicons VALUES(
               8,'https://legacy.test/favicon.ico',X'010203','image/png',
               1700000000123456,'favicon-guid'
             );
             INSERT INTO moz_places VALUES(4,'https://legacy.test/private',8);",
        )
        .unwrap();
        drop(db);

        let parsed = parse(&path);
        assert_eq!(artifact_counts(&parsed).get("web.favicon"), Some(&1));
        assert!(
            !serde_json::to_string(&parsed.artifacts)
                .unwrap()
                .contains("010203")
        );
        let favicons = parsed
            .artifacts
            .into_iter()
            .filter(|artifact| artifact.artifact_type == "web.favicon")
            .collect::<Vec<_>>();
        let expected: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/favicons_legacy_expected.json"
        ))
        .unwrap();
        assert_eq!(serde_json::to_value(favicons).unwrap(), expected);
    }

    #[test]
    fn rejects_malformed_sqlite_and_honors_cancellation_and_output_limit() {
        let temp = tempdir().unwrap();
        let malformed = temp.path().join("places.sqlite");
        std::fs::write(&malformed, b"not sqlite").unwrap();
        assert!(
            parse_places(
                &malformed,
                &ParseLimits::default(),
                &AtomicBool::new(false),
                |_, _, _| {}
            )
            .is_err()
        );
        assert!(
            parse_favicons(
                &malformed,
                &ParseLimits::default(),
                &AtomicBool::new(false),
                |_, _, _| {}
            )
            .is_err()
        );

        let cancelled = AtomicBool::new(true);
        assert!(
            parse_places(
                &malformed,
                &ParseLimits::default(),
                &cancelled,
                |_, _, _| {}
            )
            .unwrap_err()
            .to_string()
            .contains("cancelled")
        );
        assert!(
            parse_favicons(
                &malformed,
                &ParseLimits::default(),
                &cancelled,
                |_, _, _| {}
            )
            .unwrap_err()
            .to_string()
            .contains("cancelled")
        );

        let path = temp.path().join("limited.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE moz_places(id INTEGER PRIMARY KEY,url TEXT,last_visit_date INTEGER);
             INSERT INTO moz_places VALUES(1,'https://one.test',1),(2,'https://two.test',2);",
        )
        .unwrap();
        drop(db);
        let parsed = parse_places(
            &path,
            &ParseLimits {
                max_artifacts: 1,
                max_input_bytes: 1024 * 1024,
            },
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        assert!(
            parsed
                .warnings
                .iter()
                .any(|item| item.code == "OUTPUT_LIMIT")
        );
    }
}
