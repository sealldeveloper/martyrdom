use std::sync::{Arc, atomic::AtomicBool};

use rusqlite::Connection;
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    model::{browser_context, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    sqlite::{
        Schema, expr, has_columns, insert_bool_i64, insert_string, open, warn_missing_companions,
    },
    timestamp::{Encoding, add_i64_timestamp},
};

pub(crate) fn parse_android_webview(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (connection, schema, schema_version) = open(input)?;
    let mut stats = ParseStats::default();
    let mut context = browser_context(input);
    context.insert("browser_family".into(), Value::String("android_webview".into()));
    context.insert("browser".into(), Value::String("Android WebView".into()));

    let mut parsed_any_table = false;
    if has_columns(&schema, "cookies", &["name", "domain"]) {
        parsed_any_table = true;
        parse_cookies_table(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if has_columns(&schema, "formdata", &["name", "value"]) {
        parsed_any_table = true;
        parse_formdata_table(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if has_columns(&schema, "httpauth", &["host"]) {
        parsed_any_table = true;
        parse_httpauth_table(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    if has_columns(&schema, "password", &["host"]) {
        parsed_any_table = true;
        parse_password_table(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }

    if !parsed_any_table {
        emit_warning(
            "PARTIAL_SCHEMA",
            "webview.db contained none of the recognized Android WebView tables (cookies, formdata, httpauth, password)",
            &mut stats,
            sink,
        )?;
    }
    warn_missing_companions(input, &mut stats, sink)?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_cookies_table(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let id_col = if has_columns(schema, "cookies", &["_id"]) {
        "c.\"_id\""
    } else {
        "c.rowid"
    };
    let sql = format!(
        "SELECT {id_col},{},{},{},{},{},{} FROM cookies c ORDER BY {id_col}",
        expr(schema, "cookies", "name", "c"),
        expr(schema, "cookies", "value", "c"),
        expr(schema, "cookies", "domain", "c"),
        expr(schema, "cookies", "path", "c"),
        expr(schema, "cookies", "expires", "c"),
        expr(schema, "cookies", "secure", "c"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let name: Option<String> = row.get(1)?;
        let value: Option<String> = row.get(2)?;
        let domain: Option<String> = row.get(3)?;
        let path: Option<String> = row.get(4)?;
        let raw_expires: Option<i64> = row.get(5)?;
        let secure: Option<i64> = row.get(6)?;
        let (Some(domain), Some(name)) = (domain, name) else {
            continue;
        };

        let mut attributes = context.clone();
        attributes.insert("host".into(), Value::String(domain.clone()));
        attributes.insert("domain".into(), Value::String(domain));
        attributes.insert("name".into(), Value::String(name));
        insert_string(&mut attributes, "path", path);
        attributes.insert(
            "cookie_store".into(),
            Value::String("android_webview".into()),
        );
        insert_bool_i64(&mut attributes, "is_secure", secure);
        let expires_utc = add_i64_timestamp(
            &mut attributes,
            "expiry",
            raw_expires.filter(|&v| v > 0),
            "cookies.expires",
            Encoding::UnixMilliseconds,
            Some("raw_expires"),
        );
        if let Some(exp) = &expires_utc {
            attributes.insert("expires".into(), Value::String(exp.clone()));
        }
        if let Some(val) = value {
            attributes.insert("plaintext_value_present".into(), Value::Bool(true));
            attributes.insert("plaintext_value_bytes".into(), json!(val.len()));
            attributes.insert("value".into(), Value::String(val));
            attributes.insert("secret_fields".into(), json!(["value"]));
        } else {
            attributes.insert("plaintext_value_present".into(), Value::Bool(false));
        }

        emit_artifact(
            Artifact {
                artifact_type: "web.cookie".into(),
                category: "data".into(),
                timestamp: expires_utc,
                attributes,
                provenance: provenance(
                    input,
                    Some("cookies"),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: "highly_sensitive".into(),
            },
            "cookies",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Android WebView cookies", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_formdata_table(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let id_col = if has_columns(schema, "formdata", &["_id"]) {
        "f.\"_id\""
    } else {
        "f.rowid"
    };
    let has_formurl = has_columns(schema, "formurl", &["_id", "url"])
        && has_columns(schema, "formdata", &["urlid"]);
    let sql = if has_formurl {
        format!(
            "SELECT {id_col},f.\"name\",f.\"value\",u.\"url\" FROM formdata f LEFT JOIN formurl u ON u.\"_id\"=f.\"urlid\" ORDER BY {id_col}"
        )
    } else {
        format!("SELECT {id_col},f.\"name\",f.\"value\",NULL FROM formdata f ORDER BY {id_col}")
    };
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let name: Option<String> = row.get(1)?;
        let value: Option<String> = row.get(2)?;
        let url: Option<String> = row.get(3)?;
        let Some(name) = name else {
            continue;
        };

        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("formdata".into()));
        attributes.insert("name".into(), Value::String(name.clone()));
        attributes.insert("field_name".into(), Value::String(name));
        insert_string(&mut attributes, "value", value);
        insert_string(&mut attributes, "url", url);

        emit_artifact(
            Artifact {
                artifact_type: "web.autofill".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    input,
                    Some(if has_formurl {
                        "formdata+formurl"
                    } else {
                        "formdata"
                    }),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: "private".into(),
            },
            "formdata",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Android WebView form data", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_httpauth_table(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let id_col = if has_columns(schema, "httpauth", &["_id"]) {
        "h.\"_id\""
    } else {
        "h.rowid"
    };
    let sql = format!(
        "SELECT {id_col},{},{},{},{} FROM httpauth h ORDER BY {id_col}",
        expr(schema, "httpauth", "host", "h"),
        expr(schema, "httpauth", "realm", "h"),
        expr(schema, "httpauth", "username", "h"),
        expr(schema, "httpauth", "password", "h"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let host: Option<String> = row.get(1)?;
        let realm: Option<String> = row.get(2)?;
        let username: Option<String> = row.get(3)?;
        let password: Option<String> = row.get(4)?;
        let Some(host) = host else {
            continue;
        };

        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("httpauth".into()));
        attributes.insert("origin_url".into(), Value::String(host.clone()));
        attributes.insert("host".into(), Value::String(host));
        insert_string(&mut attributes, "signon_realm", realm);
        insert_string(&mut attributes, "username", username);
        let has_pw = password.as_ref().is_some_and(|s| !s.is_empty());
        attributes.insert("password_value_present".into(), Value::Bool(has_pw));
        if let Some(pw) = password.filter(|s| !s.is_empty()) {
            attributes.insert("password_value_bytes".into(), json!(pw.len()));
            attributes.insert("password".into(), Value::String(pw));
            attributes.insert("secret_fields".into(), json!(["password"]));
        }

        emit_artifact(
            Artifact {
                artifact_type: "web.login".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    input,
                    Some("httpauth"),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: if has_pw {
                    "highly_sensitive"
                } else {
                    "private"
                }
                .into(),
            },
            "httpauth",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Android WebView HTTP auth", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_password_table(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let id_col = if has_columns(schema, "password", &["_id"]) {
        "p.\"_id\""
    } else {
        "p.rowid"
    };
    let sql = format!(
        "SELECT {id_col},{},{},{} FROM password p ORDER BY {id_col}",
        expr(schema, "password", "host", "p"),
        expr(schema, "password", "username", "p"),
        expr(schema, "password", "password", "p"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let host: Option<String> = row.get(1)?;
        let username: Option<String> = row.get(2)?;
        let password: Option<String> = row.get(3)?;
        let Some(host) = host else {
            continue;
        };

        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("login".into()));
        attributes.insert("origin_url".into(), Value::String(host.clone()));
        attributes.insert("host".into(), Value::String(host));
        insert_string(&mut attributes, "username", username);
        let has_pw = password.as_ref().is_some_and(|s| !s.is_empty());
        attributes.insert("password_value_present".into(), Value::Bool(has_pw));
        if let Some(pw) = password.filter(|s| !s.is_empty()) {
            attributes.insert("password_value_bytes".into(), json!(pw.len()));
            attributes.insert("password".into(), Value::String(pw));
            attributes.insert("secret_fields".into(), json!(["password"]));
        }

        emit_artifact(
            Artifact {
                artifact_type: "web.login".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(
                    input,
                    Some("password"),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: if has_pw {
                    "highly_sensitive"
                } else {
                    "private"
                }
                .into(),
            },
            "password",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Android WebView passwords", sink)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CollectingSink;
    use tempfile::tempdir;

    #[test]
    fn parses_android_webview_cookies_formdata_httpauth_and_password() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("webview.db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "CREATE TABLE cookies(_id INTEGER PRIMARY KEY, name TEXT, value TEXT, domain TEXT, path TEXT, expires INTEGER, secure INTEGER);
             CREATE TABLE formurl(_id INTEGER PRIMARY KEY, url TEXT);
             CREATE TABLE formdata(_id INTEGER PRIMARY KEY, urlid INTEGER, name TEXT, value TEXT);
             CREATE TABLE httpauth(_id INTEGER PRIMARY KEY, host TEXT, realm TEXT, username TEXT, password TEXT);
             CREATE TABLE password(_id INTEGER PRIMARY KEY, host TEXT, username TEXT, password TEXT);
             INSERT INTO cookies VALUES(1,'sid','abc123','.example.test','/',1394031884000,1);
             INSERT INTO formurl VALUES(1,'https://login.example.test/reset');
             INSERT INTO formdata VALUES(1,1,'email','alice@example.test');
             INSERT INTO httpauth VALUES(1,'intranet.example.test','Admin','admin','authpass');
             INSERT INTO password VALUES(1,'https://login.example.test','alice','secretpw');",
        )
        .unwrap();
        drop(db);

        let mut metadata = Map::new();
        metadata.insert(
            "source_path".into(),
            Value::String("/data/data/com.android.browser/databases/webview.db".into()),
        );
        let input = InputMessage {
            input_id: "wv-1".into(),
            object_id: None,
            staged_path: path,
            companions: Vec::new(),
            metadata,
        };
        let mut sink = CollectingSink::default();
        let stats = crate::parse_input(
            &input,
            ParseConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 4);
        assert!(sink.artifacts.iter().any(|a| {
            a.artifact_type == "web.cookie"
                && a.attributes["name"] == "sid"
                && a.attributes["domain"] == ".example.test"
                && a.attributes["is_secure"] == true
                && a.timestamp.as_deref() == Some("2014-03-05T15:04:44.000000Z")
        }));
        assert!(sink.artifacts.iter().any(|a| {
            a.artifact_type == "web.autofill"
                && a.attributes["field_name"] == "email"
                && a.attributes["value"] == "alice@example.test"
                && a.attributes["url"] == "https://login.example.test/reset"
        }));
        assert!(sink.artifacts.iter().any(|a| {
            a.artifact_type == "web.login"
                && a.attributes["record_kind"] == "httpauth"
                && a.attributes["username"] == "admin"
                && a.attributes["signon_realm"] == "Admin"
        }));
        assert!(sink.artifacts.iter().any(|a| {
            a.artifact_type == "web.login"
                && a.attributes["record_kind"] == "login"
                && a.attributes["username"] == "alice"
        }));
    }
}
