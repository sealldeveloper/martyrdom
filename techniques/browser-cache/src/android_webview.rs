use std::{collections::BTreeSet, sync::atomic::AtomicBool, time::Duration};

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{Map, Value, json};

use crate::{
    ArtifactSink,
    model::{InputMessage, ParseConfig, ParseStats, PluginError},
    util::{
        add_safe_key_attributes, add_timestamp, cache_artifact, check_cancelled, parse_http_date,
        provenance, source_basename, source_name, unix_millis_to_utc, warning,
    },
};

pub fn looks_like_android_webview_cache(input: &InputMessage) -> bool {
    let base = source_basename(input);
    if base.eq_ignore_ascii_case("webviewCache.db") {
        return true;
    }
    let source = source_name(input).replace('\\', "/").to_ascii_lowercase();
    source.ends_with("/webviewcache.db")
}

pub fn parse_android_webview_cache(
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

    let cols = columns(&connection, "cache")?;
    if !cols.contains("url") {
        let mut stats = ParseStats::default();
        sink.warning(warning(
            "PARTIAL_SCHEMA",
            "webviewCache.db lacked a cache(url) table; Android WebView cache was skipped",
        ))?;
        stats.warnings += 1;
        return Ok(stats);
    }

    let schema_version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .ok();
    let id_col = if cols.contains("_id") {
        "\"_id\""
    } else {
        "rowid"
    };
    let optional = [
        "filepath",
        "lastmodify",
        "etag",
        "expires",
        "expiresstring",
        "mimetype",
        "encoding",
        "httpstatus",
        "location",
        "contentlength",
        "contentdisposition",
    ];
    let mut select = vec![id_col.to_owned(), "\"url\"".to_owned()];
    let mut fields = vec!["cache._id".to_owned(), "cache.url".to_owned()];
    for col in optional {
        if cols.contains(col) {
            select.push(format!("\"{col}\""));
            fields.push(format!("cache.{col}"));
        } else {
            select.push("NULL".into());
        }
    }
    let sql = format!("SELECT {} FROM cache ORDER BY {id_col}", select.join(", "));
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut stats = ParseStats::default();

    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        if stats.artifacts >= config.max_artifacts {
            return Err(PluginError::ArtifactLimit(config.max_artifacts));
        }
        let rowid: i64 = row.get(0)?;
        let url: Option<String> = row.get(1)?;
        let Some(url) = url.filter(|v| !v.trim().is_empty()) else {
            continue;
        };
        let filepath: Option<String> = row.get(2)?;
        let lastmodify: Option<String> = row.get(3)?;
        let etag: Option<String> = row.get(4)?;
        let expires: Option<i64> = row.get(5)?;
        let expiresstring: Option<String> = row.get(6)?;
        let mimetype: Option<String> = row.get(7)?;
        let encoding: Option<String> = row.get(8)?;
        let httpstatus: Option<i64> = row.get(9)?;
        let location: Option<String> = row.get(10)?;
        let contentlength: Option<i64> = row.get(11)?;
        let contentdisposition: Option<String> = row.get(12)?;

        let mut attributes = Map::new();
        attributes.insert(
            "cache_format".into(),
            Value::String("android_webview_cache".into()),
        );
        if add_safe_key_attributes(&mut attributes, url.as_bytes()).is_none() {
            attributes.insert("url".into(), Value::String(url));
        }
        if let Some(v) = filepath.filter(|s| !s.is_empty()) {
            attributes.insert("cached_filename".into(), Value::String(v));
        }
        if let Some(v) = etag.filter(|s| !s.is_empty()) {
            attributes.insert("etag".into(), Value::String(v));
        }
        if let Some(v) = mimetype.filter(|s| !s.is_empty()) {
            attributes.insert("mime_type".into(), Value::String(v));
        }
        if let Some(v) = encoding.filter(|s| !s.is_empty()) {
            attributes.insert("content_encoding".into(), Value::String(v));
        }
        if let Some(v) = httpstatus {
            attributes.insert("status_code".into(), json!(v));
        }
        if let Some(v) = location.filter(|s| !s.is_empty()) {
            attributes.insert("redirect_url".into(), Value::String(v));
        }
        if let Some(v) = contentlength.filter(|&n| n >= 0) {
            attributes.insert("content_length".into(), json!(v));
        }
        if let Some(v) = contentdisposition.filter(|s| !s.is_empty()) {
            attributes.insert("content_disposition".into(), Value::String(v));
        }

        let mut last_mod_utc = None;
        if let Some(raw_lm) = lastmodify.filter(|s| !s.is_empty()) {
            last_mod_utc = parse_http_date(&raw_lm);
            attributes.insert("last_modified_header".into(), Value::String(raw_lm.clone()));
            add_timestamp(
                &mut attributes,
                "last_modified",
                raw_lm,
                "cache.lastmodify",
                "http-date",
                "text",
                "second",
                "UTC",
                last_mod_utc.clone(),
                None,
            );
        }

        let mut expires_utc = None;
        if let Some(raw_exp) = expires.filter(|&v| v > 0) {
            expires_utc = unix_millis_to_utc(raw_exp);
            add_timestamp(
                &mut attributes,
                "expires",
                raw_exp.to_string(),
                "cache.expires",
                "unix",
                "milliseconds",
                "millisecond",
                "UTC",
                expires_utc.clone(),
                None,
            );
            if let Some(v) = &expires_utc {
                attributes.insert("expires".into(), Value::String(v.clone()));
            }
        }
        if let Some(exp_str) = expiresstring.filter(|s| !s.is_empty()) {
            attributes.insert("expires_header".into(), Value::String(exp_str));
        }

        let timestamp = last_mod_utc.or(expires_utc);
        let prov = provenance(
            input,
            "android_webview_cache",
            None,
            None,
            Some("cache"),
            Some(json!(rowid)),
            schema_version,
            fields.clone(),
        );
        sink.artifact(cache_artifact(
            input,
            "android_webview",
            "Android WebView",
            timestamp,
            attributes,
            prov,
        ))?;
        stats.record("android_webview_cache");
        if stats.artifacts.is_multiple_of(config.progress_interval) {
            sink.progress(stats.artifacts, None, "Parsing Android WebView cache")?;
        }
    }

    Ok(stats)
}

fn columns(connection: &Connection, table: &str) -> Result<BTreeSet<String>, PluginError> {
    let exists = connection
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            [table],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    if !exists {
        return Ok(BTreeSet::new());
    }
    let mut statement = connection.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
    Ok(rows.filter_map(Result::ok).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CollectingSink;
    use tempfile::tempdir;

    #[test]
    fn parses_android_webview_cache_table() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("webviewCache.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE cache(
                _id INTEGER PRIMARY KEY,
                url TEXT,
                filepath TEXT,
                lastmodify TEXT,
                etag TEXT,
                expires INTEGER,
                expiresstring TEXT,
                mimetype TEXT,
                encoding TEXT,
                httpstatus INTEGER,
                location TEXT,
                contentlength INTEGER,
                contentdisposition TEXT
             );
             INSERT INTO cache VALUES(
                1,
                'https://cdn.example.test/app.js',
                '9bde6717',
                'Thu, 28 Mar 2013 09:48:18 GMT',
                '\"abc123\"',
                1364464098000,
                'Thu, 28 Mar 2013 09:48:18 GMT',
                'application/javascript',
                '',
                200,
                NULL,
                1821,
                NULL
             );",
        )
        .unwrap();
        drop(db);

        let mut metadata = Map::new();
        metadata.insert(
            "source_path".into(),
            Value::String("/data/data/com.android.browser/databases/webviewCache.db".into()),
        );
        let input = InputMessage {
            input_id: "wv-cache-1".into(),
            object_id: None,
            staged_path: path,
            companions: Vec::new(),
            metadata,
        };
        let mut sink = CollectingSink::default();
        let stats = parse_android_webview_cache(
            &input,
            ParseConfig::default(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 1);
        let a = &sink.artifacts[0];
        assert_eq!(a.artifact_type, "web.cache");
        assert_eq!(a.attributes["url"], "https://cdn.example.test/app.js");
        assert_eq!(a.attributes["cached_filename"], "9bde6717");
        assert_eq!(a.attributes["status_code"], 200);
        assert_eq!(a.attributes["content_length"], 1821);
        assert_eq!(a.attributes["mime_type"], "application/javascript");
        assert_eq!(a.attributes["browser"], "Android WebView");
        assert_eq!(a.timestamp.as_deref(), Some("2013-03-28T09:48:18Z"));
    }
}
