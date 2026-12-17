use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};

use rusqlite::{Connection, OpenFlags};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use crate::{
    decrypt::{DecryptFailure, PreparedDecryptor},
    input::{App, ValidatedInput, profile_path, source_path},
    model::{
        Artifact, ArtifactSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats,
        PluginError, RunSecrets,
    },
    parser::{check_cancelled, emit_artifact, emit_warning},
};

const MAX_ENCRYPTED_OVERHEAD: usize = 128;

pub fn parse_sqlite_store(
    input: &InputMessage,
    validated: &ValidatedInput,
    config: ParseConfig,
    secrets: &RunSecrets,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (_temp, connection) = open_sqlite_readonly(
        input,
        validated.sqlite_wal.as_deref(),
        validated.sqlite_shm.as_deref(),
    )?;
    connection
        .execute_batch("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF;")
        .map_err(|_| PluginError::CorruptDatabase)?;
    let schema = load_schema(&connection)?;
    let version = schema_version(&connection, &schema);
    let decryptor = PreparedDecryptor::new(input, secrets);
    match validated.classification.kind {
        crate::input::Kind::Cookies => parse_cookies(
            input,
            validated.classification.app,
            &connection,
            &schema,
            version,
            &decryptor,
            config,
            cancelled,
            sink,
        ),
        crate::input::Kind::Logins => parse_logins(
            input,
            validated.classification.app,
            &connection,
            &schema,
            version,
            &decryptor,
            config,
            cancelled,
            sink,
        ),
        _ => Err(PluginError::UnsupportedInput(
            "non-SQLite kind reached SQLite parser".into(),
        )),
    }
}

fn open_sqlite_readonly(
    input: &InputMessage,
    wal: Option<&Path>,
    shm: Option<&Path>,
) -> Result<(Option<TempDir>, Connection), PluginError> {
    if wal.is_none()
        && shm.is_none()
        && let Some(uri) = sqlite_immutable_uri(&input.staged_path)
    {
        let connection = Connection::open_with_flags(
            uri,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_URI
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|_| PluginError::CorruptDatabase)?;
        return Ok((None, connection));
    }
    let (temp, database) = copy_sqlite_group(input, wal, shm)?;
    let connection = Connection::open_with_flags(
        &database,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| PluginError::CorruptDatabase)?;
    Ok((Some(temp), connection))
}

fn sqlite_immutable_uri(path: &Path) -> Option<String> {
    let raw = path.to_str()?;
    let mut encoded = String::with_capacity(raw.len() + 32);
    encoded.push_str("file:");
    for byte in raw.bytes() {
        match byte {
            b'?' => encoded.push_str("%3F"),
            b'#' => encoded.push_str("%23"),
            b'%' => encoded.push_str("%25"),
            b'\\' if cfg!(windows) => encoded.push('/'),
            _ => encoded.push(byte as char),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    Some(encoded)
}

fn copy_sqlite_group(
    input: &InputMessage,
    wal: Option<&Path>,
    shm: Option<&Path>,
) -> Result<(TempDir, PathBuf), PluginError> {
    let temp = tempfile::Builder::new()
        .prefix("martyrdom-electron-sqlite-")
        .tempdir()?;
    let basename = input
        .staged_path
        .file_name()
        .and_then(|v| v.to_str())
        .ok_or_else(|| PluginError::UnsafeCompanions("primary filename is not UTF-8".into()))?;
    let database = temp.path().join(basename);
    fs::copy(&input.staged_path, &database)?;
    if let Some(wal) = wal {
        fs::copy(wal, temp.path().join(format!("{basename}-wal")))?;
    }
    if let Some(shm) = shm {
        fs::copy(shm, temp.path().join(format!("{basename}-shm")))?;
    }
    Ok((temp, database))
}

type Schema = HashMap<String, HashSet<String>>;

fn load_schema(connection: &Connection) -> Result<Schema, PluginError> {
    let mut schema = Schema::new();
    let mut tables = connection
        .prepare(
            "SELECT name FROM sqlite_master WHERE type='table' AND length(name)<=256 ORDER BY name",
        )
        .map_err(|_| PluginError::CorruptDatabase)?;
    let names = tables
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| PluginError::CorruptDatabase)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| PluginError::CorruptDatabase)?;
    if names.len() > 4096 {
        return Err(PluginError::CorruptDatabase);
    }
    for table in names {
        if !safe_identifier(&table) {
            continue;
        }
        let mut statement = connection
            .prepare(&format!(
                "PRAGMA table_info(\"{}\")",
                table.replace('"', "\"\"")
            ))
            .map_err(|_| PluginError::CorruptDatabase)?;
        let columns = statement
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|_| PluginError::CorruptDatabase)?
            .collect::<Result<HashSet<_>, _>>()
            .map_err(|_| PluginError::CorruptDatabase)?;
        schema.insert(table, columns);
    }
    Ok(schema)
}

fn safe_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ' ' || c == '-')
}

fn has(schema: &Schema, table: &str, column: &str) -> bool {
    schema
        .get(table)
        .is_some_and(|columns| columns.contains(column))
}

fn expr(schema: &Schema, table: &str, column: &str, alias: &str) -> String {
    if has(schema, table, column) {
        format!("{alias}.\"{column}\"")
    } else {
        "NULL".into()
    }
}

fn bounded_text_expr(schema: &Schema, table: &str, column: &str, alias: &str) -> String {
    if has(schema, table, column) {
        format!(
            "CASE WHEN length(CAST({alias}.\"{column}\" AS BLOB))<=65536 THEN CAST({alias}.\"{column}\" AS TEXT) ELSE NULL END"
        )
    } else {
        "NULL".into()
    }
}

fn bounded_blob(schema: &Schema, table: &str, column: &str, alias: &str, maximum: usize) -> String {
    if has(schema, table, column) {
        format!(
            "CASE WHEN length(CAST({alias}.\"{column}\" AS BLOB))<={maximum} THEN CAST({alias}.\"{column}\" AS BLOB) ELSE NULL END"
        )
    } else {
        "NULL".into()
    }
}

fn blob_length(schema: &Schema, table: &str, column: &str, alias: &str) -> String {
    if has(schema, table, column) {
        format!("length(CAST({alias}.\"{column}\" AS BLOB))")
    } else {
        "NULL".into()
    }
}

fn schema_version(connection: &Connection, schema: &Schema) -> Option<i64> {
    if !has(schema, "meta", "key") || !has(schema, "meta", "value") {
        return None;
    }
    connection
        .query_row(
            "SELECT CAST(value AS INTEGER) FROM meta WHERE key='version' LIMIT 1",
            [],
            |row| row.get(0),
        )
        .ok()
}

#[allow(clippy::too_many_arguments)]
fn parse_cookies(
    input: &InputMessage,
    app: App,
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    decryptor: &PreparedDecryptor,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut stats = ParseStats::default();
    if !has(schema, "cookies", "host_key") || !has(schema, "cookies", "name") {
        emit_warning(
            input,
            "PARTIAL_SCHEMA",
            "Electron Cookies database had no usable cookies(host_key,name) schema",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }
    let maximum = config.max_secret_bytes;
    let encrypted_max = maximum.saturating_add(MAX_ENCRYPTED_OVERHEAD);
    let sql = format!(
        "SELECT c.rowid,{},{},{},{},{},{},{},{},{},{} FROM cookies c ORDER BY c.rowid LIMIT {}",
        bounded_text_expr(schema, "cookies", "host_key", "c"),
        bounded_text_expr(schema, "cookies", "name", "c"),
        bounded_text_expr(schema, "cookies", "path", "c"),
        expr(schema, "cookies", "creation_utc", "c"),
        expr(schema, "cookies", "expires_utc", "c"),
        bounded_blob(schema, "cookies", "value", "c", maximum),
        blob_length(schema, "cookies", "value", "c"),
        bounded_blob(schema, "cookies", "encrypted_value", "c", encrypted_max),
        blob_length(schema, "cookies", "encrypted_value", "c"),
        expr(schema, "cookies", "is_secure", "c"),
        config.max_records.saturating_add(1)
    );
    let mut statement = connection
        .prepare(&sql)
        .map_err(|_| PluginError::CorruptDatabase)?;
    let mut rows = statement
        .query([])
        .map_err(|_| PluginError::CorruptDatabase)?;
    let mut warned = HashSet::new();
    let profile = profile_path(input, app);
    let store = cookie_store(input);
    let source = source_path(input);
    while let Some(row) = rows.next().map_err(|_| PluginError::CorruptDatabase)? {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let rowid: i64 = row.get(0).map_err(|_| PluginError::CorruptDatabase)?;
        let host: Option<String> = row.get(1).map_err(|_| PluginError::CorruptDatabase)?;
        let name: Option<String> = row.get(2).map_err(|_| PluginError::CorruptDatabase)?;
        let (Some(host), Some(name)) = (bounded_text(host), bounded_text(name)) else {
            emit_warning(
                input,
                "MALFORMED_ROW",
                "A cookie row with a missing or oversized host/name was skipped",
                &mut stats,
                sink,
            )?;
            continue;
        };
        let plaintext: Option<Vec<u8>> = row.get(6).map_err(|_| PluginError::CorruptDatabase)?;
        let plaintext_bytes: Option<i64> = row.get(7).map_err(|_| PluginError::CorruptDatabase)?;
        let encrypted: Option<Vec<u8>> = row.get(8).map_err(|_| PluginError::CorruptDatabase)?;
        let encrypted_bytes: Option<i64> = row.get(9).map_err(|_| PluginError::CorruptDatabase)?;
        let mut attributes = base_attributes(app, &profile, store);
        attributes.insert("host".into(), json!(host));
        attributes.insert("name".into(), json!(name));
        insert_text(
            &mut attributes,
            "path",
            row.get(3).map_err(|_| PluginError::CorruptDatabase)?,
        );
        insert_i64(
            &mut attributes,
            "raw_creation_utc",
            row.get(4).map_err(|_| PluginError::CorruptDatabase)?,
        );
        insert_i64(
            &mut attributes,
            "raw_expires_utc",
            row.get(5).map_err(|_| PluginError::CorruptDatabase)?,
        );
        insert_bool(
            &mut attributes,
            "is_secure",
            row.get(10).map_err(|_| PluginError::CorruptDatabase)?,
        );
        insert_i64(&mut attributes, "plaintext_value_bytes", plaintext_bytes);
        insert_i64(&mut attributes, "encrypted_value_bytes", encrypted_bytes);
        let mut emitted = false;
        if plaintext_bytes.unwrap_or(0) > 0 {
            if let Some(value) = plaintext {
                if let Ok(value) = String::from_utf8(value) {
                    attributes.insert("value".into(), json!(value));
                    attributes.insert("secret_fields".into(), json!(["value"]));
                    attributes.insert("value_state".into(), json!("plaintext"));
                    emitted = true;
                } else {
                    attributes.insert("value_state".into(), json!("invalid_utf8"));
                }
            } else {
                attributes.insert("value_state".into(), json!("exceeds_safe_limit"));
            }
        } else if encrypted_bytes.unwrap_or(0) > 0 {
            if let Some(encrypted) = encrypted {
                match decryptor.decrypt_oscrypt(&encrypted) {
                    Ok(mut value) => {
                        let digest = Sha256::digest(host.as_bytes());
                        let host_bound = value.plaintext.len() >= digest.len()
                            && value.plaintext[..digest.len()] == digest[..];
                        if schema_version.is_some_and(|version| version >= 24) && !host_bound {
                            record_failure(
                                input,
                                DecryptFailure::AuthenticationFailed,
                                &mut attributes,
                                &mut warned,
                                &mut stats,
                                sink,
                            )?;
                        } else if schema_version.is_none() && !host_bound {
                            attributes
                                .insert("decryption_state".into(), json!("schema_version_unknown"));
                            emit_warning_once(
                                input,
                                "COOKIE_SCHEMA_VERSION_UNKNOWN",
                                "Cookie plaintext was withheld because schema version and host binding could not be verified",
                                &mut warned,
                                DecryptFailure::AuthenticationFailed,
                                &mut stats,
                                sink,
                            )?;
                        } else {
                            if host_bound {
                                value.plaintext.drain(..digest.len());
                            }
                            attributes.insert("decryption_method".into(), json!(value.method));
                            attributes.insert(
                                "decryption_authenticated".into(),
                                json!(value.authenticated || host_bound),
                            );
                            if value.plaintext.len() <= maximum {
                                if let Ok(value) = std::str::from_utf8(&value.plaintext) {
                                    attributes.insert("value".into(), json!(value));
                                    attributes.insert("secret_fields".into(), json!(["value"]));
                                    attributes
                                        .insert("decryption_state".into(), json!("decrypted"));
                                    emitted = true;
                                } else {
                                    attributes
                                        .insert("decryption_state".into(), json!("invalid_utf8"));
                                }
                            } else {
                                attributes
                                    .insert("decryption_state".into(), json!("exceeds_safe_limit"));
                            }
                        }
                    }
                    Err(failure) => record_failure(
                        input,
                        failure,
                        &mut attributes,
                        &mut warned,
                        &mut stats,
                        sink,
                    )?,
                }
            } else {
                attributes.insert(
                    "decryption_state".into(),
                    json!("encrypted_value_exceeds_safe_limit"),
                );
            }
        }
        emit_artifact(
            input,
            Artifact {
                artifact_type: "web.cookie".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(&source, "cookies", Some(rowid), schema_version),
                sensitivity: if emitted { "secret" } else { "private" }.into(),
            },
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_logins(
    input: &InputMessage,
    app: App,
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    decryptor: &PreparedDecryptor,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut stats = ParseStats::default();
    if !has(schema, "logins", "origin_url") {
        emit_warning(
            input,
            "PARTIAL_SCHEMA",
            "Electron Login Data database had no usable logins(origin_url) schema",
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }
    let encrypted_max = config
        .max_secret_bytes
        .saturating_add(MAX_ENCRYPTED_OVERHEAD);
    let sql = format!(
        "SELECT l.rowid,{},{},{},{},{},{},{} FROM logins l ORDER BY l.rowid LIMIT {}",
        bounded_text_expr(schema, "logins", "origin_url", "l"),
        bounded_text_expr(schema, "logins", "action_url", "l"),
        bounded_text_expr(schema, "logins", "username_value", "l"),
        bounded_text_expr(schema, "logins", "signon_realm", "l"),
        bounded_blob(schema, "logins", "password_value", "l", encrypted_max),
        blob_length(schema, "logins", "password_value", "l"),
        expr(schema, "logins", "date_created", "l"),
        config.max_records.saturating_add(1)
    );
    let mut statement = connection
        .prepare(&sql)
        .map_err(|_| PluginError::CorruptDatabase)?;
    let mut rows = statement
        .query([])
        .map_err(|_| PluginError::CorruptDatabase)?;
    let mut warned = HashSet::new();
    let profile = profile_path(input, app);
    let source = source_path(input);
    while let Some(row) = rows.next().map_err(|_| PluginError::CorruptDatabase)? {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let rowid: i64 = row.get(0).map_err(|_| PluginError::CorruptDatabase)?;
        let origin: Option<String> = row.get(1).map_err(|_| PluginError::CorruptDatabase)?;
        let Some(origin) = bounded_text(origin) else {
            emit_warning(
                input,
                "MALFORMED_ROW",
                "A login row with a missing or oversized origin was skipped",
                &mut stats,
                sink,
            )?;
            continue;
        };
        let encrypted: Option<Vec<u8>> = row.get(5).map_err(|_| PluginError::CorruptDatabase)?;
        let encrypted_bytes: Option<i64> = row.get(6).map_err(|_| PluginError::CorruptDatabase)?;
        let mut attributes = base_attributes(app, &profile, "login_data");
        attributes.insert("record_kind".into(), json!("login"));
        attributes.insert("origin_url".into(), json!(origin));
        insert_text(
            &mut attributes,
            "action_url",
            row.get(2).map_err(|_| PluginError::CorruptDatabase)?,
        );
        insert_text(
            &mut attributes,
            "username",
            row.get(3).map_err(|_| PluginError::CorruptDatabase)?,
        );
        insert_text(
            &mut attributes,
            "signon_realm",
            row.get(4).map_err(|_| PluginError::CorruptDatabase)?,
        );
        insert_i64(&mut attributes, "password_value_bytes", encrypted_bytes);
        insert_i64(
            &mut attributes,
            "raw_date_created",
            row.get(7).map_err(|_| PluginError::CorruptDatabase)?,
        );
        let mut emitted = false;
        if encrypted_bytes.unwrap_or(0) > 0 {
            if let Some(encrypted) = encrypted {
                match decryptor.decrypt_oscrypt(&encrypted) {
                    Ok(value) => {
                        attributes.insert("decryption_method".into(), json!(value.method));
                        attributes.insert(
                            "decryption_authenticated".into(),
                            json!(value.authenticated),
                        );
                        if value.plaintext.len() <= config.max_secret_bytes {
                            if let Ok(value) = std::str::from_utf8(&value.plaintext) {
                                attributes.insert("password".into(), json!(value));
                                attributes.insert("secret_fields".into(), json!(["password"]));
                                attributes.insert("decryption_state".into(), json!("decrypted"));
                                emitted = true;
                            } else {
                                attributes.insert("decryption_state".into(), json!("invalid_utf8"));
                            }
                        } else {
                            attributes
                                .insert("decryption_state".into(), json!("exceeds_safe_limit"));
                        }
                    }
                    Err(failure) => record_failure(
                        input,
                        failure,
                        &mut attributes,
                        &mut warned,
                        &mut stats,
                        sink,
                    )?,
                }
            } else {
                attributes.insert(
                    "decryption_state".into(),
                    json!("encrypted_value_exceeds_safe_limit"),
                );
            }
        }
        emit_artifact(
            input,
            Artifact {
                artifact_type: "web.login".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: provenance(&source, "logins", Some(rowid), schema_version),
                sensitivity: if emitted { "secret" } else { "private" }.into(),
            },
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn bounded_text(value: Option<String>) -> Option<String> {
    value.filter(|value| value.len() <= 64 * 1024)
}
fn insert_text(attributes: &mut Map<String, Value>, name: &str, value: Option<String>) {
    if let Some(value) = bounded_text(value) {
        attributes.insert(name.into(), json!(value));
    }
}
fn insert_i64(attributes: &mut Map<String, Value>, name: &str, value: Option<i64>) {
    if let Some(value) = value {
        attributes.insert(name.into(), json!(value));
    }
}
fn insert_bool(attributes: &mut Map<String, Value>, name: &str, value: Option<i64>) {
    if let Some(value) = value {
        attributes.insert(name.into(), json!(value != 0));
    }
}

fn base_attributes(app: App, profile: &str, store: &str) -> Map<String, Value> {
    let mut attributes = Map::new();
    attributes.insert("app".into(), json!(app.as_str()));
    attributes.insert("browser_family".into(), json!("electron_chromium"));
    attributes.insert("profile_path".into(), json!(profile));
    attributes.insert("source_store".into(), json!(store));
    attributes
}

fn cookie_store(input: &InputMessage) -> &'static str {
    let name = input
        .staged_path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    if name.eq_ignore_ascii_case("Network Cookies")
        || source_path(input)
            .to_ascii_lowercase()
            .contains("/network/cookies")
    {
        "network_cookies"
    } else {
        "cookies"
    }
}

fn provenance(
    source: &str,
    table: &str,
    rowid: Option<i64>,
    schema_version: Option<i64>,
) -> Value {
    json!({"source":source,"table":table,"rowid":rowid,"schemaVersion":schema_version,"parser":PLUGIN_ID,"parserVersion":PLUGIN_VERSION,"locator":"sqlite_row"})
}

fn record_failure(
    input: &InputMessage,
    failure: DecryptFailure,
    attributes: &mut Map<String, Value>,
    warned: &mut HashSet<DecryptFailure>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    attributes.insert("decryption_state".into(), json!(failure.state()));
    if warned.insert(failure) {
        if let Some((code, message)) = failure.warning() {
            emit_warning(input, code, message, stats, sink)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_warning_once(
    input: &InputMessage,
    code: &str,
    message: &str,
    warned: &mut HashSet<DecryptFailure>,
    key: DecryptFailure,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if warned.insert(key) {
        emit_warning(input, code, message, stats, sink)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{CollectingSink, ElectronPlatform};
    use aes::Aes128;
    use cbc::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
    use pbkdf2::pbkdf2_hmac;
    use sha1::Sha1;
    use zeroize::Zeroizing;

    fn setup_cookie(
        plaintext: &str,
        encrypted: &[u8],
    ) -> (tempfile::TempDir, InputMessage, ValidatedInput) {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("Cookies");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE meta(key TEXT,value INTEGER); INSERT INTO meta VALUES('version',23); CREATE TABLE cookies(host_key TEXT,name TEXT,path TEXT,creation_utc INTEGER,expires_utc INTEGER,value TEXT,encrypted_value BLOB,is_secure INTEGER);").unwrap();
        conn.execute(
            "INSERT INTO cookies VALUES('.example.test','sid','/',1,2,?1,?2,1)",
            rusqlite::params![plaintext, encrypted],
        )
        .unwrap();
        drop(conn);
        let local = dir.path().join("Local State");
        fs::write(&local, b"{}").unwrap();
        let input = InputMessage {
            input_id: "cookie".into(),
            object_id: None,
            staged_path: db,
            companions: vec![local.clone()],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("/home/a/.config/discord/Cookies"),
            )]),
        };
        let validated = ValidatedInput {
            classification: crate::input::Classification {
                app: App::Discord,
                kind: crate::input::Kind::Cookies,
            },
            local_state: local,
            sqlite_wal: None,
            sqlite_shm: None,
            leveldb_members: vec![],
            signal_db: None,
            signal_db_wal: None,
            signal_db_shm: None,
            total_bytes: 0,
        };
        (dir, input, validated)
    }

    #[test]
    fn plaintext_cookie_is_declared_secret() {
        let (_dir, input, validated) = setup_cookie("synthetic-cookie-value", &[]);
        let mut sink = CollectingSink::default();
        let stats = parse_sqlite_store(
            &input,
            &validated,
            ParseConfig::default(),
            &RunSecrets::default(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 1);
        let artifact = &sink.artifacts[0].1;
        assert_eq!(artifact.attributes["secret_fields"], json!(["value"]));
        assert_eq!(artifact.sensitivity, "secret");
        assert!(!artifact.attributes.contains_key("encrypted_value"));
    }

    fn linux_v11(plaintext: &[u8]) -> Vec<u8> {
        let mut key = [0_u8; 16];
        pbkdf2_hmac::<Sha1>(b"safe", b"saltysalt", 1, &mut key);
        let mut encrypted = b"v11".to_vec();
        encrypted.extend(
            cbc::Encryptor::<Aes128>::new_from_slices(&key, &[b' '; 16])
                .unwrap()
                .encrypt_padded_vec_mut::<Pkcs7>(plaintext),
        );
        encrypted
    }

    fn linux_secrets() -> RunSecrets {
        RunSecrets {
            decrypt: true,
            platform: ElectronPlatform::Linux,
            safe_storage_password: Zeroizing::new("safe".into()),
            ..RunSecrets::default()
        }
    }

    #[test]
    fn linux_v11_login_style_crypto_is_bounded() {
        let encrypted = linux_v11(b"synthetic-secret");
        let (_dir, input, _validated) = setup_cookie("", &encrypted);
        let decryptor = PreparedDecryptor::new(&input, &linux_secrets());
        assert_eq!(
            decryptor
                .decrypt_oscrypt(&encrypted)
                .unwrap()
                .plaintext
                .as_slice(),
            b"synthetic-secret"
        );
    }

    #[test]
    fn encrypted_login_database_emits_only_declared_password_plaintext() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("Login Data");
        let connection = Connection::open(&db).unwrap();
        connection.execute_batch("CREATE TABLE meta(key TEXT,value INTEGER); INSERT INTO meta VALUES('version',43); CREATE TABLE logins(origin_url TEXT,action_url TEXT,username_value TEXT,signon_realm TEXT,password_value BLOB,date_created INTEGER);").unwrap();
        let encrypted = linux_v11(b"synthetic-login-password");
        connection.execute("INSERT INTO logins VALUES('https://example.test','https://example.test/login','alice','https://example.test',?1,1)",[encrypted]).unwrap();
        drop(connection);
        let local = dir.path().join("Local State");
        fs::write(&local, b"{}").unwrap();
        let input = InputMessage {
            input_id: "login".into(),
            object_id: None,
            staged_path: db,
            companions: vec![local.clone()],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("/home/a/.config/Slack/Login Data"),
            )]),
        };
        let validated = ValidatedInput {
            classification: crate::input::Classification {
                app: App::Slack,
                kind: crate::input::Kind::Logins,
            },
            local_state: local,
            sqlite_wal: None,
            sqlite_shm: None,
            leveldb_members: vec![],
            signal_db: None,
            signal_db_wal: None,
            signal_db_shm: None,
            total_bytes: 0,
        };
        let mut sink = CollectingSink::default();
        parse_sqlite_store(
            &input,
            &validated,
            ParseConfig::default(),
            &linux_secrets(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        let artifact = &sink.artifacts[0].1;
        assert_eq!(artifact.attributes["password"], "synthetic-login-password");
        assert_eq!(artifact.attributes["secret_fields"], json!(["password"]));
        assert!(
            !artifact
                .provenance
                .to_string()
                .contains("synthetic-login-password")
        );
    }

    #[test]
    fn modern_cookie_requires_and_strips_host_binding() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("Cookies");
        let host = ".example.test";
        let connection = Connection::open(&db).unwrap();
        connection.execute_batch("CREATE TABLE meta(key TEXT,value INTEGER); INSERT INTO meta VALUES('version',24); CREATE TABLE cookies(host_key TEXT,name TEXT,path TEXT,creation_utc INTEGER,expires_utc INTEGER,value TEXT,encrypted_value BLOB,is_secure INTEGER);").unwrap();
        let mut plaintext = Sha256::digest(host.as_bytes()).to_vec();
        plaintext.extend(b"bound-cookie");
        let encrypted = linux_v11(&plaintext);
        connection
            .execute(
                "INSERT INTO cookies VALUES(?1,'sid','/',1,2,'',?2,1)",
                rusqlite::params![host, encrypted],
            )
            .unwrap();
        drop(connection);
        let local = dir.path().join("Local State");
        fs::write(&local, b"{}").unwrap();
        let input = InputMessage {
            input_id: "cookie".into(),
            object_id: None,
            staged_path: db,
            companions: vec![local.clone()],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("/home/a/.config/discord/Cookies"),
            )]),
        };
        let validated = ValidatedInput {
            classification: crate::input::Classification {
                app: App::Discord,
                kind: crate::input::Kind::Cookies,
            },
            local_state: local,
            sqlite_wal: None,
            sqlite_shm: None,
            leveldb_members: vec![],
            signal_db: None,
            signal_db_wal: None,
            signal_db_shm: None,
            total_bytes: 0,
        };
        let mut sink = CollectingSink::default();
        parse_sqlite_store(
            &input,
            &validated,
            ParseConfig::default(),
            &linux_secrets(),
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();
        let artifact = &sink.artifacts[0].1;
        assert_eq!(artifact.attributes["value"], "bound-cookie");
        assert_eq!(artifact.attributes["decryption_authenticated"], true);
    }
}
