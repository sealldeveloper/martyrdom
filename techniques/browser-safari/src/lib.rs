use std::{
    collections::{BTreeSet, HashMap},
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, bail};
use plist::{Dictionary, Value as PlistValue};
use rusqlite::{Connection, OpenFlags, OptionalExtension, types::Value as SqlValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use timestamp::{add_plist_timestamp, add_sqlite_safari_timestamp};

mod binarycookies;
mod profile_plists;
mod profile_sqlite;
mod timestamp;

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
            max_artifacts: (isize::MAX - 1) as usize,
            max_input_bytes: (i64::MAX - 1) as u64,
        }
    }
}

pub fn parse_input(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    match input_kind(name) {
        Some(InputKind::History) => parse_history(path, limits, cancelled, progress),
        Some(InputKind::Bookmarks) => parse_bookmarks(path, limits, cancelled, progress),
        Some(InputKind::Downloads) => {
            profile_plists::parse_downloads(path, limits, cancelled, progress)
        }
        Some(InputKind::Cookies) => {
            binarycookies::parse_binary_cookies(path, limits, cancelled, progress)
        }
        Some(InputKind::TopSites) => {
            profile_plists::parse_top_sites(path, limits, cancelled, progress)
        }
        Some(InputKind::SessionPlist) => {
            profile_plists::parse_session_plist(path, limits, cancelled, progress)
        }
        Some(InputKind::SessionDatabase) => {
            profile_sqlite::parse_session_database(path, limits, cancelled, progress)
        }
        Some(InputKind::Favicons) => {
            profile_sqlite::parse_favicon_database(path, limits, cancelled, progress)
        }
        Some(InputKind::Preferences) => {
            profile_plists::parse_preferences(path, limits, cancelled, progress)
        }
        Some(InputKind::Observations) => {
            profile_sqlite::parse_observations_database(path, limits, cancelled, progress)
        }
        None => bail!("unsupported Safari input basename {name:?}"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    History,
    Bookmarks,
    Downloads,
    Cookies,
    TopSites,
    SessionPlist,
    SessionDatabase,
    Favicons,
    Preferences,
    Observations,
}

fn input_kind(name: &str) -> Option<InputKind> {
    match name.to_ascii_lowercase().as_str() {
        "history.db" => Some(InputKind::History),
        "bookmarks.plist" => Some(InputKind::Bookmarks),
        "downloads.plist" => Some(InputKind::Downloads),
        "cookies.binarycookies" => Some(InputKind::Cookies),
        "topsites.plist" | "frequentlyvisitedsites.plist" => Some(InputKind::TopSites),
        "lastsession.plist" | "recentlyclosedtabs.plist" => Some(InputKind::SessionPlist),
        "browserstate.db" | "safaritabs.db" | "cloudtabs.db" => Some(InputKind::SessionDatabase),
        "webpageicons.db" => Some(InputKind::Favicons),
        "com.apple.safari.plist" | "safaripreferences.plist" => Some(InputKind::Preferences),
        "observations.db" => Some(InputKind::Observations),
        _ => None,
    }
}

pub fn parse_history(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    validate_input(path, limits, cancelled)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(path, flags)
        .with_context(|| format!("open staged Safari history {} read-only", path.display()))?;
    connection.pragma_update(None, "query_only", true)?;
    connection.busy_timeout(std::time::Duration::from_secs(2))?;
    let schema_version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .unwrap_or_default();
    let items = columns(&connection, "history_items")?;
    let visits = columns(&connection, "history_visits")?;
    let mut result = ParseResult::default();
    progress(0, None, "Discovering Safari history schema");

    if !items.contains("id") || !items.contains("url") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "history_items was absent or lacked id/url; Safari history was skipped",
        ));
        return Ok(result);
    }

    if visits.contains("id") && visits.contains("history_item") {
        let total = table_count(&connection, "history_visits")?;
        let sql = format!(
            "SELECT v.id, i.id, i.url, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} \
             FROM history_visits v JOIN history_items i ON i.id=v.history_item \
             ORDER BY v.id",
            column_expr(&items, "i", "title"),
            column_expr(&visits, "v", "visit_time"),
            column_expr(&visits, "v", "load_successful"),
            column_expr(&visits, "v", "http_non_get"),
            column_expr(&visits, "v", "synthetic"),
            column_expr(&visits, "v", "redirect_source"),
            column_expr(&visits, "v", "redirect_destination"),
            column_expr(&visits, "v", "origin"),
            column_expr(&items, "i", "visit_count"),
            column_expr(&items, "i", "domain_expansion"),
            column_expr(&items, "i", "status_code"),
        );
        let provenance_columns = selected_columns(&[
            (&visits, "visit_time"),
            (&visits, "load_successful"),
            (&visits, "http_non_get"),
            (&visits, "synthetic"),
            (&visits, "redirect_source"),
            (&visits, "redirect_destination"),
            (&visits, "origin"),
            (&items, "url"),
            (&items, "title"),
            (&items, "visit_count"),
            (&items, "domain_expansion"),
            (&items, "status_code"),
        ]);
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        let mut completed = 0_u64;
        while let Some(row) = rows.next()? {
            check_cancel(cancelled)?;
            if output_full(&mut result, limits) {
                break;
            }
            let visit_id: i64 = row.get(0)?;
            let item_id: i64 = row.get(1)?;
            let url: String = row.get(2)?;
            let title: Option<String> = row.get(3)?;
            let raw_visit_time: SqlValue = row.get(4)?;
            let load_successful: Option<i64> = row.get(5)?;
            let http_non_get: Option<i64> = row.get(6)?;
            let synthetic: Option<i64> = row.get(7)?;
            let redirect_source: Option<i64> = row.get(8)?;
            let redirect_destination: Option<i64> = row.get(9)?;
            let origin: Option<i64> = row.get(10)?;
            let visit_count: Option<i64> = row.get(11)?;
            let domain_expansion: Option<String> = row.get(12)?;
            let status_code: Option<i64> = row.get(13)?;
            let mut attributes = Map::new();
            attributes.insert("url".into(), Value::String(url));
            insert_option(&mut attributes, "title", title);
            attributes.insert("history_item_id".into(), json!(item_id));
            let timestamp = add_sqlite_safari_timestamp(
                &mut attributes,
                "visit",
                Some(&raw_visit_time),
                "history_visits.visit_time",
                Some("raw_cfabsolute_time"),
            );
            if let Some(value) = &timestamp {
                attributes.insert("visit_time".into(), Value::String(value.clone()));
            }
            insert_option(&mut attributes, "load_successful", load_successful);
            insert_option(&mut attributes, "http_non_get", http_non_get);
            insert_option(&mut attributes, "synthetic", synthetic);
            insert_option(&mut attributes, "redirect_source", redirect_source);
            insert_option(
                &mut attributes,
                "redirect_destination",
                redirect_destination,
            );
            insert_option(&mut attributes, "origin", origin);
            insert_option(&mut attributes, "visit_count", visit_count);
            insert_option(&mut attributes, "domain_expansion", domain_expansion);
            insert_option(&mut attributes, "status_code", status_code);
            result.artifacts.push(Artifact {
                artifact_type: "web.history".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: Provenance {
                    table: "history_visits+history_items".into(),
                    rowid: json!(visit_id),
                    schema_version,
                    columns: provenance_columns.clone(),
                },
                sensitivity: "private".into(),
            });
            completed += 1;
            if completed % 500 == 0 {
                progress(completed, Some(total), "Parsing Safari visits");
            }
        }
        progress(completed, Some(total), "Parsed Safari visits");
    } else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "history_visits was unavailable; emitted item summaries without visit timestamps",
        ));
        let sql = format!(
            "SELECT id,url,{}, {}, {} FROM history_items ORDER BY id",
            column_expr(&items, "history_items", "title"),
            column_expr(&items, "history_items", "visit_count"),
            column_expr(&items, "history_items", "domain_expansion"),
        );
        let provenance_columns = selected_columns(&[
            (&items, "url"),
            (&items, "title"),
            (&items, "visit_count"),
            (&items, "domain_expansion"),
        ]);
        let mut statement = connection.prepare(&sql)?;
        let mut rows = statement.query([])?;
        while let Some(row) = rows.next()? {
            check_cancel(cancelled)?;
            if output_full(&mut result, limits) {
                break;
            }
            let id: i64 = row.get(0)?;
            let url: String = row.get(1)?;
            let title: Option<String> = row.get(2)?;
            let visit_count: Option<i64> = row.get(3)?;
            let domain_expansion: Option<String> = row.get(4)?;
            let mut attributes = Map::new();
            attributes.insert("url".into(), Value::String(url));
            insert_option(&mut attributes, "title", title);
            insert_option(&mut attributes, "visit_count", visit_count);
            insert_option(&mut attributes, "domain_expansion", domain_expansion);
            attributes.insert("summary_only".into(), Value::Bool(true));
            result.artifacts.push(Artifact {
                artifact_type: "web.history".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: Provenance {
                    table: "history_items".into(),
                    rowid: json!(id),
                    schema_version,
                    columns: provenance_columns.clone(),
                },
                sensitivity: "private".into(),
            });
        }
    }
    Ok(result)
}

pub fn parse_bookmarks(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    validate_input(path, limits, cancelled)?;
    let root = PlistValue::from_file(path)
        .with_context(|| format!("parse staged Safari bookmarks {}", path.display()))?;
    let root = root
        .as_dictionary()
        .context("Safari Bookmarks.plist root was not a dictionary")?;
    let mut result = ParseResult::default();
    let mut sequence = 0_i64;
    progress(0, None, "Parsing Safari bookmarks");
    walk_bookmark_dictionary(
        root,
        "$",
        &mut Vec::new(),
        &mut sequence,
        limits,
        cancelled,
        &mut result,
        &mut progress,
    )?;
    if result.artifacts.is_empty() {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "Bookmarks.plist contained no recognized URL bookmark leaves",
        ));
    }
    progress(
        result.artifacts.len() as u64,
        Some(result.artifacts.len() as u64),
        "Parsed Safari bookmarks",
    );
    Ok(result)
}

#[allow(clippy::too_many_arguments)]
fn walk_bookmark_dictionary(
    dictionary: &Dictionary,
    plist_path: &str,
    folders: &mut Vec<String>,
    sequence: &mut i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    result: &mut ParseResult,
    progress: &mut impl FnMut(u64, Option<u64>, &str),
) -> Result<()> {
    check_cancel(cancelled)?;
    if output_full(result, limits) {
        return Ok(());
    }
    let item_type = dictionary
        .get("WebBookmarkType")
        .and_then(PlistValue::as_string)
        .unwrap_or_default();
    if item_type == "WebBookmarkTypeLeaf" {
        if let Some(url) = dictionary.get("URLString").and_then(PlistValue::as_string) {
            *sequence += 1;
            let title = bookmark_title(dictionary);
            let mut attributes = Map::new();
            attributes.insert("url".into(), Value::String(url.to_owned()));
            insert_option(&mut attributes, "title", title);
            if !folders.is_empty() {
                attributes.insert("folder_path".into(), json!(folders));
            }
            for (source, destination) in [
                ("WebBookmarkUUID", "bookmark_uuid"),
                ("WebBookmarkIdentifier", "bookmark_identifier"),
            ] {
                if let Some(value) = dictionary.get(source).and_then(plist_scalar_to_json) {
                    attributes.insert(destination.into(), value);
                }
            }
            let (raw_added, source_field) = if let Some(value) = dictionary.get("DateAdded") {
                (Some(value), format!("{plist_path}.DateAdded"))
            } else {
                (
                    dictionary
                        .get("ReadingList")
                        .and_then(PlistValue::as_dictionary)
                        .and_then(|value| value.get("DateAdded")),
                    format!("{plist_path}.ReadingList.DateAdded"),
                )
            };
            let timestamp = add_plist_timestamp(
                &mut attributes,
                "added",
                raw_added,
                &source_field,
                Some("raw_date_added"),
            );
            for (key, value) in dictionary {
                if key != "DateAdded" && timestamp_like_key(key) {
                    add_plist_timestamp(
                        &mut attributes,
                        &normalized_plist_key(key),
                        Some(value),
                        &format!("{plist_path}.{}", escape_plist_path_key(key)),
                        None,
                    );
                }
            }
            if let Some(reading_list) = dictionary
                .get("ReadingList")
                .and_then(PlistValue::as_dictionary)
            {
                for (key, value) in reading_list {
                    if key != "DateAdded" && timestamp_like_key(key) {
                        add_plist_timestamp(
                            &mut attributes,
                            &format!("reading_list_{}", normalized_plist_key(key)),
                            Some(value),
                            &format!("{plist_path}.ReadingList.{}", escape_plist_path_key(key)),
                            None,
                        );
                    }
                }
            }
            attributes.insert("plist_path".into(), Value::String(plist_path.to_owned()));
            let mut provenance_columns = dictionary.keys().cloned().collect::<Vec<_>>();
            provenance_columns.sort();
            result.artifacts.push(Artifact {
                artifact_type: "web.bookmark".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: Provenance {
                    table: "Bookmarks.plist".into(),
                    rowid: json!(*sequence),
                    schema_version: 0,
                    columns: provenance_columns,
                },
                sensitivity: "private".into(),
            });
            if *sequence % 500 == 0 {
                progress(*sequence as u64, None, "Parsing Safari bookmarks");
            }
        }
        return Ok(());
    }

    let folder_title = bookmark_title(dictionary);
    if let Some(title) = folder_title.as_ref() {
        folders.push(title.clone());
    }
    if let Some(children) = dictionary.get("Children").and_then(PlistValue::as_array) {
        for (index, child) in children.iter().enumerate() {
            if let Some(child) = child.as_dictionary() {
                let child_path = format!("{plist_path}.Children[{index}]");
                walk_bookmark_dictionary(
                    child,
                    &child_path,
                    folders,
                    sequence,
                    limits,
                    cancelled,
                    result,
                    progress,
                )?;
                if output_full(result, limits) {
                    break;
                }
            }
        }
    }
    if folder_title.is_some() {
        folders.pop();
    }
    Ok(())
}

fn timestamp_like_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "time", "date", "modified", "created", "accessed", "closed", "visited", "expiry", "expires",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

fn normalized_plist_key(value: &str) -> String {
    let mut output = String::new();
    for (index, character) in value.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                output.push('_');
            }
            output.push(character.to_ascii_lowercase());
        } else if character.is_ascii_alphanumeric() {
            output.push(character.to_ascii_lowercase());
        } else if !output.ends_with('_') {
            output.push('_');
        }
    }
    output.trim_matches('_').to_owned()
}

fn escape_plist_path_key(key: &str) -> String {
    key.replace('\\', "\\\\").replace('.', "\\.")
}

fn bookmark_title(dictionary: &Dictionary) -> Option<String> {
    dictionary
        .get("URIDictionary")
        .and_then(PlistValue::as_dictionary)
        .and_then(|value| value.get("title"))
        .and_then(PlistValue::as_string)
        .or_else(|| dictionary.get("Title").and_then(PlistValue::as_string))
        .map(str::to_owned)
}

pub(crate) fn plist_scalar_to_json(value: &PlistValue) -> Option<Value> {
    match value {
        PlistValue::Boolean(value) => Some(Value::Bool(*value)),
        PlistValue::String(value) => Some(Value::String(value.clone())),
        PlistValue::Real(value) => serde_json::Number::from_f64(*value).map(Value::Number),
        PlistValue::Integer(value) => value
            .as_signed()
            .map(|value| json!(value))
            .or_else(|| value.as_unsigned().map(|value| json!(value))),
        PlistValue::Date(value) => Some(Value::String(value.to_xml_format())),
        PlistValue::Uid(value) => Some(json!(value.get())),
        _ => None,
    }
}

pub(crate) fn validate_input(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        bail!("cancelled");
    }
    let metadata = path
        .metadata()
        .with_context(|| format!("stat staged Safari input {}", path.display()))?;
    if metadata.len() > limits.max_input_bytes {
        bail!(
            "staged Safari input is {} bytes, over the {} byte parser limit",
            metadata.len(),
            limits.max_input_bytes
        );
    }
    Ok(())
}

pub(crate) fn columns(connection: &Connection, table: &str) -> Result<BTreeSet<String>> {
    if !table_exists(connection, table)? {
        return Ok(BTreeSet::new());
    }
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    Ok(rows.filter_map(Result::ok).collect())
}

pub(crate) fn table_exists(connection: &Connection, table: &str) -> Result<bool> {
    Ok(connection
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

pub(crate) fn table_count(connection: &Connection, table: &str) -> Result<u64> {
    let count = connection.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
        row.get::<_, i64>(0)
    })?;
    Ok(count.max(0) as u64)
}

pub(crate) fn column_expr(columns: &BTreeSet<String>, alias: &str, name: &str) -> String {
    if columns.contains(name) {
        format!("{alias}.\"{name}\"")
    } else {
        "NULL".into()
    }
}

pub(crate) fn selected_columns(entries: &[(&BTreeSet<String>, &str)]) -> Vec<String> {
    entries
        .iter()
        .filter_map(|(columns, name)| columns.contains(*name).then(|| (*name).to_owned()))
        .collect()
}

pub(crate) fn insert_option<T: Serialize>(
    attributes: &mut Map<String, Value>,
    key: &str,
    value: Option<T>,
) {
    if let Some(value) = value.and_then(|value| serde_json::to_value(value).ok()) {
        attributes.insert(key.to_owned(), value);
    }
}

pub(crate) fn warning(code: &str, message: &str) -> ParseWarning {
    ParseWarning {
        code: code.into(),
        message: message.into(),
    }
}

pub(crate) fn check_cancel(cancelled: &AtomicBool) -> Result<()> {
    if cancelled.load(Ordering::Relaxed) {
        bail!("cancelled");
    }
    Ok(())
}

pub(crate) fn output_full(result: &mut ParseResult, limits: &ParseLimits) -> bool {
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
    use plist::Value as PlistValue;
    use rusqlite::Connection;
    use std::sync::atomic::AtomicBool;
    use tempfile::tempdir;

    fn parse(path: &Path) -> ParseResult {
        parse_input(
            path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap()
    }

    #[test]
    fn dispatches_every_manifest_basename_ascii_case_insensitively() {
        for (name, expected) in [
            ("hIsToRy.Db", InputKind::History),
            ("bOoKmArKs.PlIsT", InputKind::Bookmarks),
            ("dOwNlOaDs.PlIsT", InputKind::Downloads),
            ("cOoKiEs.BiNaRyCoOkIeS", InputKind::Cookies),
            ("tOpSiTeS.PlIsT", InputKind::TopSites),
            ("fReQuEnTlYvIsItEdSiTeS.pLiSt", InputKind::TopSites),
            ("lAsTsEsSiOn.PlIsT", InputKind::SessionPlist),
            ("rEcEnTlYcLoSeDtAbS.pLiSt", InputKind::SessionPlist),
            ("bRoWsErStAtE.dB", InputKind::SessionDatabase),
            ("sAfArItAbS.dB", InputKind::SessionDatabase),
            ("cLoUdTaBs.Db", InputKind::SessionDatabase),
            ("wEbPaGeIcOnS.dB", InputKind::Favicons),
            ("cOm.ApPlE.sAfArI.pLiSt", InputKind::Preferences),
            ("sAfArIpReFeReNcEs.PlIsT", InputKind::Preferences),
            ("oBsErVaTiOnS.dB", InputKind::Observations),
        ] {
            assert_eq!(input_kind(name), Some(expected), "failed for {name}");
        }
        assert_eq!(input_kind("not-safari.dat"), None);
    }

    #[test]
    fn parses_current_history_schema() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("History.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=8;
             CREATE TABLE history_items(id INTEGER PRIMARY KEY,url TEXT,title TEXT,visit_count INTEGER,domain_expansion TEXT,status_code INTEGER);
             CREATE TABLE history_visits(id INTEGER PRIMARY KEY,history_item INTEGER,visit_time REAL,load_successful INTEGER,http_non_get INTEGER,synthetic INTEGER,redirect_source INTEGER,redirect_destination INTEGER,origin INTEGER);
             INSERT INTO history_items VALUES(1,'https://example.test/','Example',3,'example.test',200);
             INSERT INTO history_visits VALUES(11,1,0.25,1,0,0,NULL,NULL,4);",
        )
        .unwrap();
        drop(db);
        let parsed = parse(&path);
        let expected: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/current_history_expected.json"
        ))
        .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);
    }

    #[test]
    fn parses_legacy_history_variant_and_item_only_partial_schema() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("History.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=3;
             CREATE TABLE history_items(id INTEGER PRIMARY KEY,url TEXT,visit_count INTEGER);
             CREATE TABLE history_visits(id INTEGER PRIMARY KEY,history_item INTEGER,visit_time REAL);
             INSERT INTO history_items VALUES(2,'https://legacy.test/',1);
             INSERT INTO history_visits VALUES(12,2,60.0);",
        )
        .unwrap();
        drop(db);
        let parsed = parse(&path);
        let expected: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/legacy_history_expected.json"
        ))
        .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);

        let item_path = temp.path().join("item-only.db");
        let db = Connection::open(&item_path).unwrap();
        db.execute_batch(
            "CREATE TABLE history_items(id INTEGER PRIMARY KEY,url TEXT,title TEXT,visit_count INTEGER);
             INSERT INTO history_items VALUES(1,'https://summary.test/','Summary',2);",
        )
        .unwrap();
        drop(db);
        let result = parse_history(
            &item_path,
            &ParseLimits::default(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(result.artifacts.len(), 1);
        assert!(
            result
                .warnings
                .iter()
                .any(|item| item.code == "PARTIAL_SCHEMA")
        );
    }

    #[test]
    fn parses_xml_and_binary_bookmark_plists() {
        let temp = tempdir().unwrap();
        let xml_path = temp.path().join("Bookmarks.plist");
        std::fs::write(
            &xml_path,
            include_bytes!("../tests/fixtures/Bookmarks.plist"),
        )
        .unwrap();
        let parsed = parse(&xml_path);
        let expected: Value =
            serde_json::from_str(include_str!("../tests/fixtures/bookmarks_expected.json"))
                .unwrap();
        assert_eq!(serde_json::to_value(&parsed.artifacts).unwrap(), expected);

        let root = PlistValue::from_file(&xml_path).unwrap();
        let binary_dir = temp.path().join("binary");
        std::fs::create_dir(&binary_dir).unwrap();
        let binary_path = binary_dir.join("Bookmarks.plist");
        root.to_file_binary(&binary_path).unwrap();
        let binary = parse(&binary_path);
        assert_eq!(binary.artifacts.len(), 1);
        assert_eq!(
            binary.artifacts[0].attributes["url"],
            "https://bookmark.test/"
        );
    }

    #[test]
    fn rejects_malformed_inputs_honors_cancellation_and_limits() {
        let temp = tempdir().unwrap();
        let malformed = temp.path().join("Bookmarks.plist");
        std::fs::write(&malformed, b"not a plist").unwrap();
        assert!(
            parse_input(
                &malformed,
                &ParseLimits::default(),
                &AtomicBool::new(false),
                |_, _, _| {}
            )
            .is_err()
        );

        assert!(
            parse_input(
                &malformed,
                &ParseLimits::default(),
                &AtomicBool::new(true),
                |_, _, _| {}
            )
            .unwrap_err()
            .to_string()
            .contains("cancelled")
        );

        let fixture_dir = temp.path().join("limited");
        std::fs::create_dir(&fixture_dir).unwrap();
        let fixture = fixture_dir.join("Bookmarks.plist");
        std::fs::write(
            &fixture,
            include_bytes!("../tests/fixtures/Bookmarks.plist"),
        )
        .unwrap();
        let parsed = parse_input(
            &fixture,
            &ParseLimits {
                max_artifacts: 1,
                max_input_bytes: 1024 * 1024,
            },
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
    }
}
