use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Take},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OpenFlags, OptionalExtension, types::Value as SqlValue};
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    Artifact, ParseLimits, ParseResult, ParseWarning, Provenance, insert_raw_timestamp,
    nss::{MAX_LOGIN_FIELD_ENCODED_BYTES, NssDecryptor, companion_source_path, find_key_database},
};

const MAX_TEXT_INPUT_BYTES: u64 = 128 * 1024 * 1024;
const MAX_SESSION_OUTPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_ATTRIBUTE_CHARS: usize = 256 * 1024;

pub struct LoginDecryptConfig<'a> {
    pub enabled: bool,
    pub primary_password: &'a str,
    pub companions: &'a [PathBuf],
    pub metadata: Option<&'a Map<String, Value>>,
}

impl LoginDecryptConfig<'static> {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            primary_password: "",
            companions: &[],
            metadata: None,
        }
    }
}

pub fn parse_legacy_downloads(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let (connection, schema_version) =
        open_sqlite(path, limits, 2 * 1024 * 1024 * 1024, "legacy download")?;
    let columns = columns(&connection, "moz_downloads")?;
    let mut result = ParseResult::default();
    if !columns.contains("source") && !columns.contains("target") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_downloads was absent or lacked source/target; Firefox downloads were skipped",
        ));
        return Ok(result);
    }
    let id_expr = if columns.contains("id") {
        "d.id"
    } else {
        "d.rowid"
    };
    let total = table_count(&connection, "moz_downloads")?;
    let sql = format!(
        "SELECT {id_expr}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} \
         FROM moz_downloads d ORDER BY {id_expr}",
        column_expr(&columns, "d", "name"),
        column_expr(&columns, "d", "source"),
        column_expr(&columns, "d", "target"),
        column_expr(&columns, "d", "tempPath"),
        column_expr(&columns, "d", "startTime"),
        column_expr(&columns, "d", "endTime"),
        column_expr(&columns, "d", "state"),
        column_expr(&columns, "d", "referrer"),
        column_expr(&columns, "d", "entityID"),
        column_expr(&columns, "d", "currBytes"),
        column_expr(&columns, "d", "maxBytes"),
        column_expr(&columns, "d", "mimeType"),
        column_expr(&columns, "d", "preferredApplication"),
        column_expr(&columns, "d", "preferredAction"),
        column_expr(&columns, "d", "autoResume"),
        column_expr(&columns, "d", "guid"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let id: i64 = row.get(0)?;
        let name: Option<String> = row.get(1)?;
        let source: Option<String> = row.get(2)?;
        let target: Option<String> = row.get(3)?;
        let temp_path: Option<String> = row.get(4)?;
        let raw_start: Option<i64> = row.get(5)?;
        let raw_end: Option<i64> = row.get(6)?;
        let state: Option<i64> = row.get(7)?;
        let referrer: Option<String> = row.get(8)?;
        let entity_id: Option<String> = row.get(9)?;
        let current_bytes: Option<i64> = row.get(10)?;
        let maximum_bytes: Option<i64> = row.get(11)?;
        let mime_type: Option<String> = row.get(12)?;
        let preferred_application: Option<String> = row.get(13)?;
        let preferred_action: Option<i64> = row.get(14)?;
        let auto_resume: Option<i64> = row.get(15)?;
        let guid: Option<String> = row.get(16)?;
        let started_at = raw_start.and_then(micros_to_utc);
        let ended_at = raw_end.and_then(micros_to_utc);
        let mut attributes = Map::new();
        insert_option(&mut attributes, "name", name.clone());
        insert_option(&mut attributes, "title", name);
        insert_option(&mut attributes, "source_url", source.clone());
        insert_option(&mut attributes, "url", source);
        insert_option(&mut attributes, "target_path", target);
        insert_option(&mut attributes, "temporary_path", temp_path);
        insert_option(&mut attributes, "state", state);
        insert_option(&mut attributes, "referrer", referrer);
        insert_option(&mut attributes, "entity_id", entity_id);
        insert_option(&mut attributes, "current_bytes", current_bytes);
        insert_option(&mut attributes, "maximum_bytes", maximum_bytes);
        insert_option(&mut attributes, "mime_type", mime_type);
        insert_option(
            &mut attributes,
            "preferred_application",
            preferred_application,
        );
        insert_option(&mut attributes, "preferred_action", preferred_action);
        if let Some(value) = auto_resume {
            attributes.insert("auto_resume".into(), Value::Bool(value != 0));
        }
        insert_option(&mut attributes, "guid", guid);
        insert_raw_timestamp(
            &mut attributes,
            "raw_start_time_prtime",
            "start",
            raw_start,
            "moz_downloads.startTime",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            started_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_end_time_prtime",
            "end",
            raw_end,
            "moz_downloads.endTime",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            ended_at.clone(),
        );
        insert_option(&mut attributes, "started_at", started_at.clone());
        insert_option(&mut attributes, "ended_at", ended_at);
        result.artifacts.push(Artifact {
            artifact_type: "web.download".into(),
            category: "data".into(),
            timestamp: started_at,
            attributes,
            provenance: Provenance {
                table: "moz_downloads".into(),
                rowid: json!(id),
                schema_version,
                columns: qualified_columns(
                    &columns,
                    "moz_downloads",
                    &[
                        "id",
                        "name",
                        "source",
                        "target",
                        "tempPath",
                        "startTime",
                        "endTime",
                        "state",
                        "referrer",
                        "entityID",
                        "currBytes",
                        "maxBytes",
                        "mimeType",
                        "preferredApplication",
                        "preferredAction",
                        "autoResume",
                        "guid",
                    ],
                ),
            },
            sensitivity: "private".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing legacy Firefox downloads");
        }
    }
    progress(completed, Some(total), "Parsed legacy Firefox downloads");
    Ok(result)
}

pub fn parse_cookies(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let (connection, schema_version) = open_sqlite(path, limits, 2 * 1024 * 1024 * 1024, "cookie")?;
    let columns = columns(&connection, "moz_cookies")?;
    let mut result = ParseResult::default();
    if !columns.contains("host") || !columns.contains("name") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_cookies was absent or lacked host/name; Firefox cookies were skipped",
        ));
        return Ok(result);
    }

    let id_expr = if columns.contains("id") {
        "c.id"
    } else {
        "c.rowid"
    };
    let total = table_count(&connection, "moz_cookies")?;
    let sql = format!(
        "SELECT {id_expr}, c.host, c.name, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} \
         FROM moz_cookies c ORDER BY {id_expr}",
        column_expr(&columns, "c", "value"),
        column_expr(&columns, "c", "path"),
        column_expr(&columns, "c", "expiry"),
        column_expr(&columns, "c", "lastAccessed"),
        column_expr(&columns, "c", "creationTime"),
        column_expr(&columns, "c", "isSecure"),
        column_expr(&columns, "c", "isHttpOnly"),
        column_expr(&columns, "c", "sameSite"),
        column_expr(&columns, "c", "rawSameSite"),
        column_expr(&columns, "c", "schemeMap"),
        column_expr(&columns, "c", "baseDomain"),
        column_expr(&columns, "c", "originAttributes"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let row_id: i64 = row.get(0)?;
        let host: String = row.get(1)?;
        let name: String = row.get(2)?;
        let value: Option<String> = row.get(3)?;
        let cookie_path: Option<String> = row.get(4)?;
        let raw_expiry: Option<i64> = row.get(5)?;
        let raw_last_accessed: Option<i64> = row.get(6)?;
        let raw_creation: Option<i64> = row.get(7)?;
        let secure: Option<i64> = row.get(8)?;
        let http_only: Option<i64> = row.get(9)?;
        let same_site: Option<i64> = row.get(10)?;
        let raw_same_site: Option<i64> = row.get(11)?;
        let scheme_map: Option<i64> = row.get(12)?;
        let base_domain: Option<String> = row.get(13)?;
        let origin_attributes: Option<String> = row.get(14)?;
        let creation_at = raw_creation.and_then(micros_to_utc);
        let last_accessed_at = raw_last_accessed.and_then(micros_to_utc);
        let expires_at = raw_expiry.and_then(seconds_to_utc);

        let mut attributes = Map::new();
        attributes.insert("name".into(), Value::String(name));
        attributes.insert("host".into(), Value::String(host));
        insert_bounded_string(&mut attributes, "value", value);
        if attributes.contains_key("value") {
            attributes.insert("secret_fields".into(), json!(["value"]));
        }
        insert_bounded_string(&mut attributes, "path", cookie_path);
        insert_option(&mut attributes, "base_domain", base_domain);
        insert_option(&mut attributes, "origin_attributes", origin_attributes);
        insert_raw_timestamp(
            &mut attributes,
            "raw_expiry_seconds",
            "expiry",
            raw_expiry,
            "moz_cookies.expiry",
            "unix",
            "seconds",
            "second",
            "UTC",
            expires_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_last_accessed_prtime",
            "lastAccessed",
            raw_last_accessed,
            "moz_cookies.lastAccessed",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            last_accessed_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_creation_prtime",
            "creation",
            raw_creation,
            "moz_cookies.creationTime",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            creation_at.clone(),
        );
        insert_option(&mut attributes, "expires_at", expires_at);
        insert_option(
            &mut attributes,
            "last_accessed_at",
            last_accessed_at.clone(),
        );
        insert_option(&mut attributes, "creation_at", creation_at.clone());
        if let Some(value) = secure {
            attributes.insert("secure".into(), Value::Bool(value != 0));
        }
        if let Some(value) = http_only {
            attributes.insert("http_only".into(), Value::Bool(value != 0));
        }
        insert_option(&mut attributes, "same_site", same_site);
        if let Some(raw_same_site) = raw_same_site {
            attributes.insert(
                "raw_same_site".into(),
                Value::String(raw_same_site.to_string()),
            );
        }
        insert_option(&mut attributes, "scheme_map", scheme_map);
        attributes.insert(
            "plaintext_value".into(),
            Value::Bool(columns.contains("value")),
        );

        result.artifacts.push(Artifact {
            artifact_type: "web.cookie".into(),
            category: "data".into(),
            timestamp: creation_at.or(last_accessed_at),
            attributes,
            provenance: Provenance {
                table: "moz_cookies".into(),
                rowid: json!(row_id),
                schema_version,
                columns: qualified_columns(
                    &columns,
                    "moz_cookies",
                    &[
                        "id",
                        "host",
                        "name",
                        "value",
                        "path",
                        "expiry",
                        "lastAccessed",
                        "creationTime",
                        "isSecure",
                        "isHttpOnly",
                        "sameSite",
                        "rawSameSite",
                        "schemeMap",
                        "baseDomain",
                        "originAttributes",
                    ],
                ),
            },
            sensitivity: "sensitive".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing Firefox cookies");
        }
    }
    progress(completed, Some(total), "Parsed Firefox cookies");
    Ok(result)
}

pub fn parse_signons(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    decrypt_config: &LoginDecryptConfig<'_>,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let (connection, schema_version) = open_sqlite(path, limits, 1024 * 1024 * 1024, "login")?;
    let columns = columns(&connection, "moz_logins")?;
    let mut result = ParseResult::default();
    if !columns.contains("id") || !columns.contains("hostname") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_logins was absent or lacked id/hostname; Firefox login metadata was skipped",
        ));
        return Ok(result);
    }

    let total = table_count(&connection, "moz_logins")?;
    if total == 0 {
        progress(0, Some(0), "Parsed Firefox login metadata");
        return Ok(result);
    }
    let decryptor = prepare_login_decryptor(path, decrypt_config, &mut result);
    let sql = format!(
        "SELECT l.id, l.hostname, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {} \
         FROM moz_logins l ORDER BY l.id",
        column_expr(&columns, "l", "httpRealm"),
        column_expr(&columns, "l", "formSubmitURL"),
        column_expr(&columns, "l", "usernameField"),
        column_expr(&columns, "l", "passwordField"),
        column_expr(&columns, "l", "guid"),
        column_expr(&columns, "l", "encType"),
        column_expr(&columns, "l", "timeCreated"),
        column_expr(&columns, "l", "timeLastUsed"),
        column_expr(&columns, "l", "timePasswordChanged"),
        column_expr(&columns, "l", "timesUsed"),
        bounded_login_field_expr(&columns, "l", "encryptedUsername"),
        login_field_length_expr(&columns, "l", "encryptedUsername"),
        bounded_login_field_expr(&columns, "l", "encryptedPassword"),
        login_field_length_expr(&columns, "l", "encryptedPassword"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let id: i64 = row.get(0)?;
        let hostname: String = row.get(1)?;
        let http_realm: Option<String> = row.get(2)?;
        let form_submit_url: Option<String> = row.get(3)?;
        let username_field: Option<String> = row.get(4)?;
        let password_field: Option<String> = row.get(5)?;
        let guid: Option<String> = row.get(6)?;
        let enc_type: Option<i64> = row.get(7)?;
        let raw_created: Option<i64> = row.get(8)?;
        let raw_last_used: Option<i64> = row.get(9)?;
        let raw_password_changed: Option<i64> = row.get(10)?;
        let times_used: Option<i64> = row.get(11)?;
        let encrypted_username_bytes: Option<Vec<u8>> = row.get(12)?;
        let encrypted_username_length = sqlite_length(row.get::<_, Option<i64>>(13)?);
        let encrypted_password_bytes: Option<Vec<u8>> = row.get(14)?;
        let encrypted_password_length = sqlite_length(row.get::<_, Option<i64>>(15)?);
        let encrypted_username = encrypted_username_bytes
            .as_deref()
            .and_then(|value| std::str::from_utf8(value).ok());
        let encrypted_password = encrypted_password_bytes
            .as_deref()
            .and_then(|value| std::str::from_utf8(value).ok());
        let created_at = raw_created.and_then(milliseconds_to_utc);
        let last_used_at = raw_last_used.and_then(milliseconds_to_utc);
        let password_changed_at = raw_password_changed.and_then(milliseconds_to_utc);

        let mut attributes = Map::new();
        attributes.insert("title".into(), Value::String(hostname.clone()));
        attributes.insert("hostname".into(), Value::String(hostname));
        insert_option(&mut attributes, "http_realm", http_realm);
        insert_option(&mut attributes, "form_submit_url", form_submit_url);
        insert_option(&mut attributes, "username_field", username_field);
        insert_option(&mut attributes, "password_field", password_field);
        insert_option(&mut attributes, "guid", guid);
        insert_option(&mut attributes, "encryption_type", enc_type);
        insert_option(&mut attributes, "times_used", times_used);
        insert_raw_timestamp(
            &mut attributes,
            "raw_time_created_ms",
            "created",
            raw_created,
            "moz_logins.timeCreated",
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            created_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_time_last_used_ms",
            "lastUsed",
            raw_last_used,
            "moz_logins.timeLastUsed",
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            last_used_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_time_password_changed_ms",
            "passwordChanged",
            raw_password_changed,
            "moz_logins.timePasswordChanged",
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            password_changed_at.clone(),
        );
        insert_option(&mut attributes, "created_at", created_at.clone());
        insert_option(&mut attributes, "last_used_at", last_used_at);
        insert_option(&mut attributes, "password_changed_at", password_changed_at);
        let decrypted = apply_login_decryption(
            &mut attributes,
            EncryptedLoginField::from_sqlite(
                encrypted_username,
                encrypted_username_length,
                encrypted_username_bytes.is_some() && encrypted_username.is_none(),
            ),
            EncryptedLoginField::from_sqlite(
                encrypted_password,
                encrypted_password_length,
                encrypted_password_bytes.is_some() && encrypted_password.is_none(),
            ),
            &decryptor,
            decrypt_config,
            &mut result.warnings,
        );

        result.artifacts.push(Artifact {
            artifact_type: "web.login".into(),
            category: "data".into(),
            timestamp: created_at,
            attributes,
            provenance: Provenance {
                table: "moz_logins".into(),
                rowid: json!(id),
                schema_version,
                columns: qualified_columns(
                    &columns,
                    "moz_logins",
                    &[
                        "id",
                        "hostname",
                        "httpRealm",
                        "formSubmitURL",
                        "usernameField",
                        "passwordField",
                        "guid",
                        "encType",
                        "timeCreated",
                        "timeLastUsed",
                        "timePasswordChanged",
                        "timesUsed",
                        "encryptedUsername",
                        "encryptedPassword",
                    ],
                ),
            },
            sensitivity: if decrypted {
                "highly_sensitive"
            } else {
                "sensitive"
            }
            .into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing Firefox login metadata");
        }
    }
    progress(completed, Some(total), "Parsed Firefox login metadata");
    Ok(result)
}

#[derive(Debug, Default)]
struct LoginFile {
    version: Option<i64>,
    logins: Vec<LoginEntry>,
    potentially_vulnerable_passwords: Vec<VulnerablePasswordEntry>,
    skipped_login_entries: usize,
    skipped_vulnerable_password_entries: usize,
}

impl LoginFile {
    fn from_value(value: Value) -> Result<Self> {
        let object = value
            .as_object()
            .context("Firefox login JSON root is not an object")?;
        let version = object.get("version").and_then(Value::as_i64);
        let (logins, skipped_login_entries) = tolerant_entries(object.get("logins"));
        let (potentially_vulnerable_passwords, skipped_vulnerable_password_entries) =
            tolerant_entries(object.get("potentiallyVulnerablePasswords"));
        Ok(Self {
            version,
            logins,
            potentially_vulnerable_passwords,
            skipped_login_entries,
            skipped_vulnerable_password_entries,
        })
    }
}

fn tolerant_entries<T: for<'de> Deserialize<'de>>(value: Option<&Value>) -> (Vec<T>, usize) {
    let Some(entries) = value.and_then(Value::as_array) else {
        return (
            Vec::new(),
            usize::from(value.is_some_and(|value| !value.is_null())),
        );
    };
    let mut parsed = Vec::with_capacity(entries.len());
    let mut skipped = 0;
    for entry in entries {
        if !entry.is_object() {
            skipped += 1;
            continue;
        }
        match serde_json::from_value(entry.clone()) {
            Ok(entry) => parsed.push(entry),
            Err(_) => skipped += 1,
        }
    }
    (parsed, skipped)
}

#[derive(Debug, Default, Deserialize)]
struct VulnerablePasswordEntry {
    #[serde(rename = "encryptedPassword", default)]
    encrypted_password: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct LoginEntry {
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(rename = "httpRealm", default)]
    http_realm: Option<String>,
    #[serde(rename = "formSubmitURL", default)]
    form_submit_url: Option<String>,
    #[serde(rename = "usernameField", default)]
    username_field: Option<String>,
    #[serde(rename = "passwordField", default)]
    password_field: Option<String>,
    #[serde(default)]
    guid: Option<String>,
    #[serde(rename = "encType", default)]
    enc_type: Option<i64>,
    #[serde(rename = "timeCreated", default)]
    time_created: Option<i64>,
    #[serde(rename = "timeLastUsed", default)]
    time_last_used: Option<i64>,
    #[serde(rename = "timePasswordChanged", default)]
    time_password_changed: Option<i64>,
    #[serde(rename = "timesUsed", default)]
    times_used: Option<i64>,
    #[serde(rename = "encryptedUsername", default)]
    encrypted_username: Option<String>,
    #[serde(rename = "encryptedPassword", default)]
    encrypted_password: Option<String>,
    #[serde(rename = "encryptedUnknownFields", default)]
    encrypted_unknown_fields: Option<String>,
}

pub fn parse_logins_json(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    decrypt_config: &LoginDecryptConfig<'_>,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let bytes = read_bounded(path, limits, MAX_TEXT_INPUT_BYTES, "Firefox logins JSON")?;
    check_cancel(cancelled)?;
    let source_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("login JSON");
    let parsed = LoginFile::from_value(
        serde_json::from_slice(&bytes).with_context(|| format!("parse Firefox {source_name}"))?,
    )?;
    let LoginFile {
        version,
        logins,
        potentially_vulnerable_passwords,
        skipped_login_entries,
        skipped_vulnerable_password_entries,
    } = parsed;
    let total = (logins.len() + potentially_vulnerable_passwords.len()) as u64;
    let schema_version = version.unwrap_or_default();
    let mut result = ParseResult::default();
    if skipped_login_entries > 0 || skipped_vulnerable_password_entries > 0 {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            &format!(
                "skipped {skipped_login_entries} malformed login entries and {skipped_vulnerable_password_entries} malformed vulnerable-password entries"
            ),
        ));
    }
    if total == 0 {
        progress(0, Some(0), "Parsed Firefox login JSON metadata");
        return Ok(result);
    }
    let decryptor = prepare_login_decryptor(path, decrypt_config, &mut result);
    let login_count = logins.len();
    for (index, login) in logins.into_iter().enumerate() {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let Some(hostname) = login.hostname else {
            result.warnings.push(warning(
                "PARTIAL_SCHEMA",
                "a logins.json entry lacked hostname and was skipped",
            ));
            continue;
        };
        let created_at = login.time_created.and_then(milliseconds_to_utc);
        let last_used_at = login.time_last_used.and_then(milliseconds_to_utc);
        let password_changed_at = login.time_password_changed.and_then(milliseconds_to_utc);
        let mut attributes = Map::new();
        attributes.insert("title".into(), Value::String(hostname.clone()));
        attributes.insert("hostname".into(), Value::String(hostname));
        insert_option(&mut attributes, "http_realm", login.http_realm);
        insert_option(&mut attributes, "form_submit_url", login.form_submit_url);
        insert_option(&mut attributes, "username_field", login.username_field);
        insert_option(&mut attributes, "password_field", login.password_field);
        insert_option(&mut attributes, "guid", login.guid);
        insert_option(&mut attributes, "encryption_type", login.enc_type);
        insert_option(&mut attributes, "times_used", login.times_used);
        insert_raw_timestamp(
            &mut attributes,
            "raw_time_created_ms",
            "created",
            login.time_created,
            &format!("/logins/{index}/timeCreated"),
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            created_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_time_last_used_ms",
            "lastUsed",
            login.time_last_used,
            &format!("/logins/{index}/timeLastUsed"),
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            last_used_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_time_password_changed_ms",
            "passwordChanged",
            login.time_password_changed,
            &format!("/logins/{index}/timePasswordChanged"),
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            password_changed_at.clone(),
        );
        insert_option(&mut attributes, "created_at", created_at.clone());
        insert_option(&mut attributes, "last_used_at", last_used_at);
        insert_option(&mut attributes, "password_changed_at", password_changed_at);
        let decrypted = apply_login_decryption(
            &mut attributes,
            EncryptedLoginField::from_json(login.encrypted_username.as_deref()),
            EncryptedLoginField::from_json(login.encrypted_password.as_deref()),
            &decryptor,
            decrypt_config,
            &mut result.warnings,
        );
        let unknown_fields_decrypted = decrypt_additional_login_field(
            &mut attributes,
            "unknown_fields",
            EncryptedLoginField::from_json(login.encrypted_unknown_fields.as_deref()),
            &decryptor,
            decrypt_config,
            &mut result.warnings,
        );

        let mut selected = vec!["hostname".to_owned()];
        for (present, name) in [
            (login.id.is_some(), "id"),
            (attributes.contains_key("http_realm"), "httpRealm"),
            (attributes.contains_key("form_submit_url"), "formSubmitURL"),
            (attributes.contains_key("username_field"), "usernameField"),
            (attributes.contains_key("password_field"), "passwordField"),
            (attributes.contains_key("guid"), "guid"),
            (attributes.contains_key("encryption_type"), "encType"),
            (login.time_created.is_some(), "timeCreated"),
            (login.time_last_used.is_some(), "timeLastUsed"),
            (login.time_password_changed.is_some(), "timePasswordChanged"),
            (login.times_used.is_some(), "timesUsed"),
            (login.encrypted_username.is_some(), "encryptedUsername"),
            (login.encrypted_password.is_some(), "encryptedPassword"),
            (
                login.encrypted_unknown_fields.is_some(),
                "encryptedUnknownFields",
            ),
        ] {
            if present {
                selected.push(name.to_owned());
            }
        }
        result.artifacts.push(Artifact {
            artifact_type: "web.login".into(),
            category: "data".into(),
            timestamp: created_at,
            attributes,
            provenance: Provenance {
                table: "logins".into(),
                rowid: login.id.map(Value::from).unwrap_or_else(|| json!(index)),
                schema_version,
                columns: selected,
            },
            sensitivity: if decrypted || unknown_fields_decrypted {
                "highly_sensitive"
            } else {
                "sensitive"
            }
            .into(),
        });
        let completed = (index + 1) as u64;
        if completed % 500 == 0 {
            progress(
                completed,
                Some(total),
                "Parsing Firefox login JSON metadata",
            );
        }
    }
    for (index, entry) in potentially_vulnerable_passwords.into_iter().enumerate() {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let mut attributes = Map::new();
        attributes.insert(
            "record_kind".into(),
            Value::String("potentially_vulnerable_password".into()),
        );
        attributes.insert(
            "title".into(),
            Value::String("Potentially vulnerable saved password".into()),
        );
        let password_decrypted = decrypt_additional_login_field(
            &mut attributes,
            "password",
            EncryptedLoginField::from_json(entry.encrypted_password.as_deref()),
            &decryptor,
            decrypt_config,
            &mut result.warnings,
        );
        result.artifacts.push(Artifact {
            artifact_type: "web.login".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                table: "potentiallyVulnerablePasswords".into(),
                rowid: json!(index),
                schema_version,
                columns: entry
                    .encrypted_password
                    .is_some()
                    .then(|| vec!["encryptedPassword".into()])
                    .unwrap_or_default(),
            },
            sensitivity: if password_decrypted {
                "highly_sensitive"
            } else {
                "sensitive"
            }
            .into(),
        });
        progress(
            (login_count + index + 1) as u64,
            Some(total),
            "Parsing Firefox vulnerable password metadata",
        );
    }
    progress(
        result.artifacts.len() as u64,
        Some(total),
        "Parsed Firefox login JSON metadata",
    );
    Ok(result)
}

#[derive(Clone, Copy)]
struct EncryptedLoginField<'a> {
    value: Option<&'a str>,
    present: bool,
    encoded_length: Option<usize>,
    oversized: bool,
    invalid_encoding: bool,
}

impl<'a> EncryptedLoginField<'a> {
    fn from_json(value: Option<&'a str>) -> Self {
        let encoded_length = value.map(str::len);
        Self {
            value: value.filter(|value| value.len() <= MAX_LOGIN_FIELD_ENCODED_BYTES),
            present: value.is_some(),
            encoded_length,
            oversized: encoded_length.is_some_and(|length| length > MAX_LOGIN_FIELD_ENCODED_BYTES),
            invalid_encoding: false,
        }
    }

    fn from_sqlite(
        value: Option<&'a str>,
        encoded_length: Option<usize>,
        invalid_encoding: bool,
    ) -> Self {
        Self {
            value,
            present: encoded_length.is_some(),
            encoded_length,
            oversized: encoded_length.is_some_and(|length| length > MAX_LOGIN_FIELD_ENCODED_BYTES),
            invalid_encoding,
        }
    }
}

struct PreparedLoginDecryptor {
    decryptor: Option<NssDecryptor>,
    state: &'static str,
    key_database: Option<PathBuf>,
    key_source_path: Option<String>,
}

fn prepare_login_decryptor(
    primary: &Path,
    config: &LoginDecryptConfig<'_>,
    result: &mut ParseResult,
) -> PreparedLoginDecryptor {
    if !config.enabled {
        return PreparedLoginDecryptor {
            decryptor: None,
            state: "disabled",
            key_database: None,
            key_source_path: None,
        };
    }
    let key_database = match find_key_database(primary, config.companions) {
        Ok(Some(key_database)) => key_database,
        Ok(None) => {
            result.warnings.push(warning(
                "LOGIN_DECRYPTION_UNAVAILABLE",
                "Firefox login metadata was parsed, but no same-profile key4.db or key3.db companion was staged",
            ));
            return PreparedLoginDecryptor {
                decryptor: None,
                state: "key_database_missing",
                key_database: None,
                key_source_path: None,
            };
        }
        Err(error) => {
            result.warnings.push(warning(
                "LOGIN_KEY_DATABASE_REJECTED",
                &format!(
                    "Firefox login metadata was parsed, but staged key database companions were rejected: {error}"
                ),
            ));
            return PreparedLoginDecryptor {
                decryptor: None,
                state: "key_database_rejected",
                key_database: None,
                key_source_path: None,
            };
        }
    };
    let key_source_path = config
        .metadata
        .and_then(|metadata| companion_source_path(metadata, &key_database))
        .map(str::to_owned);
    match NssDecryptor::open(&key_database, config.primary_password) {
        Ok(decryptor) => PreparedLoginDecryptor {
            decryptor: Some(decryptor),
            state: "ready",
            key_database: Some(key_database),
            key_source_path,
        },
        Err(error) => {
            let requires_secret = error
                .to_string()
                .contains("primary password is required or incorrect");
            let message = if requires_secret {
                "Firefox login metadata was parsed, but the staged key database requires a different Primary Password".to_owned()
            } else {
                format!(
                    "Firefox login metadata was parsed, but the staged key database could not be opened: {error}"
                )
            };
            result.warnings.push(warning(
                if requires_secret {
                    "LOGIN_PRIMARY_PASSWORD_REQUIRED"
                } else {
                    "LOGIN_DECRYPTION_UNAVAILABLE"
                },
                &message,
            ));
            PreparedLoginDecryptor {
                decryptor: None,
                state: if requires_secret {
                    "requires_secret"
                } else {
                    "key_database_unavailable"
                },
                key_database: Some(key_database),
                key_source_path,
            }
        }
    }
}

fn apply_login_decryption(
    attributes: &mut Map<String, Value>,
    encrypted_username: EncryptedLoginField<'_>,
    encrypted_password: EncryptedLoginField<'_>,
    prepared: &PreparedLoginDecryptor,
    config: &LoginDecryptConfig<'_>,
    warnings: &mut Vec<ParseWarning>,
) -> bool {
    record_encrypted_field_metadata(attributes, "username", encrypted_username);
    record_encrypted_field_metadata(attributes, "password", encrypted_password);
    if let Some(path) = prepared.key_database.as_deref() {
        if let Some(name) = path.file_name().and_then(|value| value.to_str()) {
            attributes.insert("key_database".into(), Value::String(name.to_owned()));
        }
    }
    if let Some(path) = prepared.key_source_path.as_deref() {
        attributes.insert(
            "key_database_source_path".into(),
            Value::String(path.to_owned()),
        );
    }

    let username_decrypted = decrypt_login_field(
        attributes,
        "username",
        encrypted_username,
        prepared,
        config,
        warnings,
    );
    let password_decrypted = decrypt_login_field(
        attributes,
        "password",
        encrypted_password,
        prepared,
        config,
        warnings,
    );
    if username_decrypted {
        attributes.insert("username_decrypted".into(), Value::Bool(true));
    }
    if password_decrypted {
        attributes.insert("password_decrypted".into(), Value::Bool(true));
    }
    if username_decrypted && password_decrypted {
        attributes.insert("credentials_decrypted".into(), Value::Bool(true));
    }

    let decryption_state = if username_decrypted && password_decrypted {
        "decrypted"
    } else if username_decrypted || password_decrypted {
        "partially_decrypted"
    } else if !encrypted_username.present && !encrypted_password.present {
        "encrypted_fields_missing"
    } else if !config.enabled || prepared.decryptor.is_none() {
        prepared.state
    } else {
        "decryption_failed"
    };
    attributes.insert(
        "decryption_state".into(),
        Value::String(decryption_state.into()),
    );
    username_decrypted || password_decrypted
}

fn record_encrypted_field_metadata(
    attributes: &mut Map<String, Value>,
    field: &str,
    encrypted: EncryptedLoginField<'_>,
) {
    attributes.insert(
        format!("encrypted_{field}_present"),
        Value::Bool(encrypted.present),
    );
    if let Some(length) = encrypted.encoded_length {
        attributes.insert(format!("encrypted_{field}_length"), json!(length));
    }
}

fn decrypt_login_field(
    attributes: &mut Map<String, Value>,
    field: &str,
    encrypted: EncryptedLoginField<'_>,
    prepared: &PreparedLoginDecryptor,
    config: &LoginDecryptConfig<'_>,
    warnings: &mut Vec<ParseWarning>,
) -> bool {
    let state_key = format!("{field}_decryption_state");
    if !encrypted.present {
        attributes.insert(state_key, Value::String("missing".into()));
        return false;
    }
    if encrypted.oversized {
        attributes.insert(state_key, Value::String("encoded_too_large".into()));
        push_warning_once(
            warnings,
            &format!("LOGIN_{}_FIELD_TOO_LARGE", field.to_ascii_uppercase()),
            &format!(
                "one or more Firefox encrypted {field} fields exceeded the {} byte encoded limit",
                MAX_LOGIN_FIELD_ENCODED_BYTES
            ),
        );
        return false;
    }
    if encrypted.invalid_encoding {
        attributes.insert(state_key, Value::String("invalid_encoding".into()));
        push_warning_once(
            warnings,
            &format!("LOGIN_{}_DECRYPTION_FAILED", field.to_ascii_uppercase()),
            &format!("one or more Firefox encrypted {field} fields could not be decrypted"),
        );
        return false;
    }
    if !config.enabled || prepared.decryptor.is_none() {
        attributes.insert(state_key, Value::String(prepared.state.into()));
        return false;
    }
    let Some(encrypted) = encrypted.value else {
        attributes.insert(state_key, Value::String("decryption_failed".into()));
        return false;
    };
    let Some(decryptor) = prepared.decryptor.as_ref() else {
        attributes.insert(state_key, Value::String("key_database_unavailable".into()));
        return false;
    };
    match decryptor.decrypt_field(encrypted) {
        Ok(plaintext) => {
            attributes.insert(field.into(), Value::String(plaintext.to_string()));
            attributes.insert(state_key, Value::String("decrypted".into()));
            let mut secret_fields = attributes
                .get("secret_fields")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if !secret_fields
                .iter()
                .any(|value| value.as_str() == Some(field))
            {
                secret_fields.push(Value::String(field.to_owned()));
            }
            attributes.insert("secret_fields".into(), Value::Array(secret_fields));
            true
        }
        Err(_) => {
            attributes.insert(state_key, Value::String("decryption_failed".into()));
            push_warning_once(
                warnings,
                &format!("LOGIN_{}_DECRYPTION_FAILED", field.to_ascii_uppercase()),
                &format!("one or more Firefox encrypted {field} fields could not be decrypted"),
            );
            false
        }
    }
}

fn decrypt_additional_login_field(
    attributes: &mut Map<String, Value>,
    field: &str,
    encrypted: EncryptedLoginField<'_>,
    prepared: &PreparedLoginDecryptor,
    config: &LoginDecryptConfig<'_>,
    warnings: &mut Vec<ParseWarning>,
) -> bool {
    record_encrypted_field_metadata(attributes, field, encrypted);
    let decrypted = decrypt_login_field(attributes, field, encrypted, prepared, config, warnings);
    if decrypted {
        attributes.insert(format!("{field}_decrypted"), Value::Bool(true));
    }
    decrypted
}

fn push_warning_once(warnings: &mut Vec<ParseWarning>, code: &str, message: &str) {
    if warnings.iter().any(|warning| warning.code == code) {
        return;
    }
    warnings.push(warning(code, message));
}

pub fn parse_formhistory(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let (connection, schema_version) =
        open_sqlite(path, limits, 1024 * 1024 * 1024, "form history")?;
    let columns = columns(&connection, "moz_formhistory")?;
    let mut result = ParseResult::default();
    if !columns.contains("fieldname") || !columns.contains("value") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "moz_formhistory was absent or lacked fieldname/value; Firefox autofill was skipped",
        ));
        return Ok(result);
    }
    let id_expr = if columns.contains("id") {
        "f.id"
    } else {
        "f.rowid"
    };
    let total = table_count(&connection, "moz_formhistory")?;
    let sql = format!(
        "SELECT {id_expr}, f.fieldname, f.value, {}, {}, {}, {} \
         FROM moz_formhistory f ORDER BY {id_expr}",
        column_expr(&columns, "f", "timesUsed"),
        column_expr(&columns, "f", "firstUsed"),
        column_expr(&columns, "f", "lastUsed"),
        column_expr(&columns, "f", "guid"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let id: i64 = row.get(0)?;
        let field_name: String = row.get(1)?;
        let value: String = row.get(2)?;
        let times_used: Option<i64> = row.get(3)?;
        let raw_first_used: Option<i64> = row.get(4)?;
        let raw_last_used: Option<i64> = row.get(5)?;
        let guid: Option<String> = row.get(6)?;
        let first_used_at = raw_first_used.and_then(micros_to_utc);
        let last_used_at = raw_last_used.and_then(micros_to_utc);

        let mut attributes = Map::new();
        attributes.insert("name".into(), Value::String(field_name.clone()));
        attributes.insert("field_name".into(), Value::String(field_name));
        insert_bounded_string(&mut attributes, "value", Some(value));
        insert_option(&mut attributes, "times_used", times_used);
        insert_option(&mut attributes, "guid", guid);
        insert_raw_timestamp(
            &mut attributes,
            "raw_first_used_prtime",
            "firstUsed",
            raw_first_used,
            "moz_formhistory.firstUsed",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            first_used_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_last_used_prtime",
            "lastUsed",
            raw_last_used,
            "moz_formhistory.lastUsed",
            "prtime",
            "microseconds",
            "microsecond",
            "UTC",
            last_used_at.clone(),
        );
        insert_option(&mut attributes, "first_used_at", first_used_at.clone());
        insert_option(&mut attributes, "last_used_at", last_used_at);

        result.artifacts.push(Artifact {
            artifact_type: "web.autofill".into(),
            category: "data".into(),
            timestamp: first_used_at,
            attributes,
            provenance: Provenance {
                table: "moz_formhistory".into(),
                rowid: json!(id),
                schema_version,
                columns: qualified_columns(
                    &columns,
                    "moz_formhistory",
                    &[
                        "id",
                        "fieldname",
                        "value",
                        "timesUsed",
                        "firstUsed",
                        "lastUsed",
                        "guid",
                    ],
                ),
            },
            sensitivity: "sensitive".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing Firefox autofill");
        }
    }
    progress(completed, Some(total), "Parsed Firefox autofill");
    Ok(result)
}

pub fn parse_session(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let bytes = read_bounded(path, limits, 256 * 1024 * 1024, "Firefox session store")?;
    check_cancel(cancelled)?;
    let basename = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default()
        .to_owned();
    let normalized_basename = basename.to_ascii_lowercase();
    let compressed = bytes.starts_with(b"mozLz40\0")
        || normalized_basename.ends_with(".jsonlz4")
        || normalized_basename.ends_with(".baklz4")
        || normalized_basename.starts_with("upgrade.jsonlz4-");
    let session_store_encoding = if compressed { "mozilla_mozlz4" } else { "json" };
    let json_bytes = if compressed {
        decompress_mozlz4(&bytes, MAX_SESSION_OUTPUT_BYTES)?
    } else {
        normalize_legacy_session_json(&bytes)?
    };
    let session: Value =
        serde_json::from_slice(&json_bytes).context("parse Firefox session JSON")?;
    drop(json_bytes);
    drop(bytes);
    let windows = session
        .get("windows")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let tab_total = windows
        .iter()
        .filter_map(|window| window.get("tabs").and_then(Value::as_array))
        .map(Vec::len)
        .sum::<usize>();
    let top_level_cookie_total = session
        .get("cookies")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or_default();
    let legacy_window_cookie_total = windows
        .iter()
        .filter_map(|window| window.get("cookies").and_then(Value::as_array))
        .map(Vec::len)
        .sum::<usize>();
    let session_schema_version = session
        .get("version")
        .and_then(|value| {
            value
                .get("sessionrestore")
                .or_else(|| value.get(1))
                .or_else(|| value.get(0))
        })
        .and_then(Value::as_i64)
        .unwrap_or_default();
    let mut result = ParseResult::default();

    if !output_full(&mut result, limits) {
        let (raw_start, start_pointer) = session
            .get("session")
            .and_then(|value| value.get("startTime"))
            .and_then(Value::as_i64)
            .map(|value| (Some(value), "/session/startTime"))
            .unwrap_or_else(|| {
                (
                    session.get("startTime").and_then(Value::as_i64),
                    "/startTime",
                )
            });
        let (raw_last_update, last_update_pointer) = session
            .get("session")
            .and_then(|value| value.get("lastUpdate"))
            .and_then(Value::as_i64)
            .map(|value| (Some(value), "/session/lastUpdate"))
            .unwrap_or_else(|| {
                (
                    session.get("lastUpdate").and_then(Value::as_i64),
                    "/lastUpdate",
                )
            });
        let started_at = raw_start.and_then(milliseconds_to_utc);
        let updated_at = raw_last_update.and_then(milliseconds_to_utc);
        let mut attributes = Map::new();
        attributes.insert("title".into(), Value::String(basename.clone()));
        attributes.insert("session_file".into(), Value::String(basename));
        attributes.insert("compressed_mozlz4".into(), Value::Bool(compressed));
        attributes.insert(
            "session_store_encoding".into(),
            Value::String(session_store_encoding.into()),
        );
        attributes.insert(
            "session_store_protection".into(),
            Value::String("not_encrypted".into()),
        );
        attributes.insert("session_decryption_required".into(), Value::Bool(false));
        attributes.insert(
            "session_store_decode_state".into(),
            Value::String("decoded".into()),
        );
        attributes.insert("window_count".into(), json!(windows.len()));
        attributes.insert("tab_count".into(), json!(tab_total));
        insert_json_i64(
            &mut attributes,
            "selected_window",
            session.get("selectedWindow"),
        );
        insert_json_i64(
            &mut attributes,
            "recent_crashes",
            session
                .get("session")
                .and_then(|value| value.get("recentCrashes")),
        );
        insert_json_string(
            &mut attributes,
            "session_state",
            session.get("session").and_then(|value| value.get("state")),
        );
        if let Some(closed) = session.get("_closedWindows").and_then(Value::as_array) {
            attributes.insert("closed_window_count".into(), json!(closed.len()));
        }
        insert_raw_timestamp(
            &mut attributes,
            "raw_start_time_ms",
            "start",
            raw_start,
            start_pointer,
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            started_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_last_update_ms",
            "lastUpdate",
            raw_last_update,
            last_update_pointer,
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            updated_at.clone(),
        );
        insert_option(&mut attributes, "started_at", started_at.clone());
        insert_option(&mut attributes, "updated_at", updated_at.clone());
        result.artifacts.push(Artifact {
            artifact_type: "web.session".into(),
            category: "data".into(),
            timestamp: updated_at.or(started_at),
            attributes,
            provenance: Provenance {
                table: "sessionstore".into(),
                rowid: json!("/"),
                schema_version: session_schema_version,
                columns: [
                    "/windows",
                    "/selectedWindow",
                    "/_closedWindows",
                    start_pointer,
                    last_update_pointer,
                    "/session/recentCrashes",
                    "/session/state",
                ]
                .iter()
                .filter(|pointer| session.pointer(pointer).is_some())
                .map(|value| (*value).to_owned())
                .collect(),
            },
            sensitivity: "private".into(),
        });
    }

    let total = (tab_total + top_level_cookie_total + legacy_window_cookie_total) as u64;
    let mut completed = 0_u64;
    if let Some(cookies) = session.get("cookies").and_then(Value::as_array) {
        for (cookie_index, cookie) in cookies.iter().enumerate() {
            check_cancel(cancelled)?;
            if output_full(&mut result, limits) {
                return Ok(result);
            }
            append_session_cookie(
                &mut result,
                cookie,
                format!("/cookies/{cookie_index}"),
                None,
                session_store_encoding,
                session_schema_version,
            );
            completed += 1;
        }
    }
    for (window_index, window) in windows.iter().enumerate() {
        if let Some(cookies) = window.get("cookies").and_then(Value::as_array) {
            for (cookie_index, cookie) in cookies.iter().enumerate() {
                check_cancel(cancelled)?;
                if output_full(&mut result, limits) {
                    return Ok(result);
                }
                append_session_cookie(
                    &mut result,
                    cookie,
                    format!("/windows/{window_index}/cookies/{cookie_index}"),
                    Some(window_index + 1),
                    session_store_encoding,
                    session_schema_version,
                );
                completed += 1;
            }
        }
    }
    for (window_index, window) in windows.iter().enumerate() {
        let Some(tabs) = window.get("tabs").and_then(Value::as_array) else {
            continue;
        };
        let window_selected = window.get("selected").and_then(Value::as_i64);
        for (tab_index, tab) in tabs.iter().enumerate() {
            check_cancel(cancelled)?;
            if output_full(&mut result, limits) {
                return Ok(result);
            }
            completed += 1;
            let Some(entries) = tab.get("entries").and_then(Value::as_array) else {
                continue;
            };
            if entries.is_empty() {
                continue;
            }
            let requested_index = tab
                .get("index")
                .and_then(Value::as_u64)
                .and_then(|value| usize::try_from(value).ok())
                .unwrap_or(entries.len());
            let entry_index = requested_index.clamp(1, entries.len());
            let entry = &entries[entry_index - 1];
            let url = entry.get("url").and_then(Value::as_str).unwrap_or_default();
            let title = entry
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if url.is_empty() && title.is_empty() {
                continue;
            }
            let raw_last_accessed = tab.get("lastAccessed").and_then(Value::as_i64);
            let last_accessed_at = raw_last_accessed.and_then(milliseconds_to_utc);
            let tab_pointer = format!("/windows/{window_index}/tabs/{tab_index}");
            let entry_pointer = format!("{tab_pointer}/entries/{}", entry_index - 1);
            let mut attributes = Map::new();
            attributes.insert(
                "url".into(),
                Value::String(truncate(url, MAX_ATTRIBUTE_CHARS)),
            );
            attributes.insert(
                "title".into(),
                Value::String(truncate(title, MAX_ATTRIBUTE_CHARS)),
            );
            attributes.insert("window_index".into(), json!(window_index + 1));
            attributes.insert("tab_index".into(), json!(tab_index + 1));
            attributes.insert("entry_index".into(), json!(entry_index));
            attributes.insert("entry_count".into(), json!(entries.len()));
            attributes.insert(
                "session_store_encoding".into(),
                Value::String(session_store_encoding.into()),
            );
            attributes.insert(
                "session_store_protection".into(),
                Value::String("not_encrypted".into()),
            );
            attributes.insert("session_decryption_required".into(), Value::Bool(false));
            attributes.insert(
                "session_store_decode_state".into(),
                Value::String("decoded".into()),
            );
            insert_option(&mut attributes, "window_selected_tab", window_selected);
            attributes.insert(
                "selected".into(),
                Value::Bool(window_selected == Some((tab_index + 1) as i64)),
            );
            for (source, target) in [
                ("referrer", "referrer"),
                ("originalURI", "original_uri"),
                ("image", "image_url"),
            ] {
                insert_json_string(&mut attributes, target, entry.get(source));
            }
            insert_json_i64(
                &mut attributes,
                "referrer_policy",
                entry.get("referrerPolicy"),
            );
            for (source, target) in [
                ("contentType", "content_type"),
                ("cacheKey", "cache_key"),
                ("docshellUUID", "docshell_uuid"),
                ("docIdentifier", "document_identifier"),
                ("resultPrincipalURI", "result_principal_uri"),
            ] {
                insert_json_scalar(&mut attributes, target, entry.get(source));
            }
            insert_json_i64(
                &mut attributes,
                "scroll_x",
                entry.get("scroll").and_then(|v| v.get("x")),
            );
            insert_json_i64(
                &mut attributes,
                "scroll_y",
                entry.get("scroll").and_then(|v| v.get("y")),
            );
            for (source, target) in [
                ("userContextId", "user_context_id"),
                ("lastAccessed", "last_accessed"),
            ] {
                if source != "lastAccessed" {
                    insert_json_i64(&mut attributes, target, tab.get(source));
                }
            }
            insert_json_string(
                &mut attributes,
                "origin_attributes",
                tab.get("originAttributes"),
            );
            insert_json_scalar(
                &mut attributes,
                "user_typed_value",
                tab.get("userTypedValue"),
            );
            insert_json_scalar(
                &mut attributes,
                "user_typed_clear",
                tab.get("userTypedClear"),
            );
            insert_json_scalar(
                &mut attributes,
                "last_known_frame_loader_id",
                tab.get("lastKnownFrameLoaderId"),
            );
            for key in ["pinned", "hidden", "muted", "soundPlaying", "attention"] {
                if let Some(value) = tab.get(key).and_then(Value::as_bool) {
                    attributes.insert(snake_case(key).into(), Value::Bool(value));
                }
            }
            insert_json_scalar(&mut attributes, "tab_id", tab.get("tabId"));
            insert_json_scalar(&mut attributes, "window_id", window.get("windowId"));
            insert_json_scalar(&mut attributes, "scroll", entry.get("scroll"));
            insert_json_string(&mut attributes, "window_size_mode", window.get("sizemode"));
            insert_json_string(&mut attributes, "window_sidebar", window.get("sidebar"));
            if let Some(value) = window.get("isPopup").and_then(Value::as_bool) {
                attributes.insert("window_is_popup".into(), Value::Bool(value));
            }
            if let Some(value) = window.get("busy").and_then(Value::as_bool) {
                attributes.insert("window_busy".into(), Value::Bool(value));
            }
            for key in ["width", "height", "screenX", "screenY"] {
                insert_json_i64(&mut attributes, &snake_case(key), window.get(key));
            }
            if let Some(closed) = window.get("_closedTabs").and_then(Value::as_array) {
                attributes.insert("window_closed_tab_count".into(), json!(closed.len()));
            }
            insert_raw_timestamp(
                &mut attributes,
                "raw_last_accessed_ms",
                "lastAccessed",
                raw_last_accessed,
                &format!("{tab_pointer}/lastAccessed"),
                "unix",
                "milliseconds",
                "millisecond",
                "UTC",
                last_accessed_at.clone(),
            );
            insert_option(
                &mut attributes,
                "last_accessed_at",
                last_accessed_at.clone(),
            );
            result.artifacts.push(Artifact {
                artifact_type: "web.tab".into(),
                category: "data".into(),
                timestamp: last_accessed_at,
                attributes,
                provenance: Provenance {
                    table: "windows.tabs.entries".into(),
                    rowid: json!({
                        "window_index":window_index + 1,
                        "tab_index":tab_index + 1,
                        "entry_index":entry_index,
                        "json_pointer":entry_pointer,
                    }),
                    schema_version: 0,
                    columns: vec![
                        format!("{entry_pointer}/url"),
                        format!("{entry_pointer}/title"),
                        format!("{entry_pointer}/referrer"),
                        format!("{entry_pointer}/referrerPolicy"),
                        format!("{entry_pointer}/originalURI"),
                        format!("{entry_pointer}/contentType"),
                        format!("{entry_pointer}/cacheKey"),
                        format!("{entry_pointer}/docshellUUID"),
                        format!("{entry_pointer}/docIdentifier"),
                        format!("{tab_pointer}/index"),
                        format!("{tab_pointer}/lastAccessed"),
                        format!("{tab_pointer}/pinned"),
                        format!("{tab_pointer}/hidden"),
                        format!("{tab_pointer}/userContextId"),
                        format!("{tab_pointer}/originAttributes"),
                        format!("{tab_pointer}/userTypedValue"),
                        format!("{tab_pointer}/userTypedClear"),
                        format!("/windows/{window_index}/selected"),
                        format!("/windows/{window_index}/windowId"),
                        format!("/windows/{window_index}/sizemode"),
                    ]
                    .into_iter()
                    .filter(|pointer| session.pointer(pointer).is_some())
                    .collect(),
                },
                sensitivity: "private".into(),
            });
            if completed % 250 == 0 {
                progress(completed, Some(total), "Parsing Firefox session tabs");
            }
        }
    }
    progress(
        completed,
        Some(total),
        "Parsed Firefox session recovery, cookies, and tabs",
    );
    Ok(result)
}

fn append_session_cookie(
    result: &mut ParseResult,
    cookie: &Value,
    pointer: String,
    window_index: Option<usize>,
    session_store_encoding: &str,
    schema_version: i64,
) {
    let Some(cookie) = cookie.as_object() else {
        return;
    };
    let host = cookie
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let name = cookie
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if host.is_empty() && name.is_empty() {
        return;
    }

    let mut attributes = Map::new();
    insert_nonempty(&mut attributes, "host", host);
    insert_nonempty(&mut attributes, "name", name);
    if let Some(value) = cookie.get("value").and_then(Value::as_str) {
        insert_bounded_string(&mut attributes, "value", Some(value.to_owned()));
        attributes.insert("secret_fields".into(), json!(["value"]));
    }
    insert_json_string(&mut attributes, "path", cookie.get("path"));
    insert_json_string(&mut attributes, "domain", cookie.get("domain"));
    if let Some(value) = cookie.get("secure").and_then(Value::as_bool) {
        attributes.insert("secure".into(), Value::Bool(value));
    }
    if let Some(value) = cookie
        .get("httponly")
        .or_else(|| cookie.get("httpOnly"))
        .and_then(Value::as_bool)
    {
        attributes.insert("http_only".into(), Value::Bool(value));
    }
    insert_json_i64(&mut attributes, "same_site", cookie.get("sameSite"));
    insert_json_i64(&mut attributes, "scheme_map", cookie.get("schemeMap"));
    if let Some(value) = cookie.get("originAttributes") {
        let serialized = serde_json::to_string(value).unwrap_or_default();
        attributes.insert("origin_attributes_length".into(), json!(serialized.len()));
        if serialized.len() <= MAX_ATTRIBUTE_CHARS {
            attributes.insert("origin_attributes".into(), value.clone());
        } else {
            attributes.insert("origin_attributes_truncated".into(), Value::Bool(true));
        }
    }
    let raw_expiry = cookie.get("expiry").and_then(Value::as_i64);
    let expires_at = raw_expiry.and_then(seconds_to_utc);
    insert_raw_timestamp(
        &mut attributes,
        "raw_expiry_seconds",
        "expiry",
        raw_expiry,
        &format!("{pointer}/expiry"),
        "unix",
        "seconds",
        "second",
        "UTC",
        expires_at.clone(),
    );
    insert_option(&mut attributes, "expires_at", expires_at);
    insert_option(&mut attributes, "window_index", window_index);
    attributes.insert("source_store".into(), Value::String("sessionstore".into()));
    attributes.insert("session_restore_cookie".into(), Value::Bool(true));
    attributes.insert(
        "plaintext_value".into(),
        Value::Bool(cookie.contains_key("value")),
    );
    attributes.insert(
        "session_store_encoding".into(),
        Value::String(session_store_encoding.into()),
    );
    attributes.insert(
        "session_store_protection".into(),
        Value::String("not_encrypted".into()),
    );
    attributes.insert("session_decryption_required".into(), Value::Bool(false));
    attributes.insert(
        "session_store_decode_state".into(),
        Value::String("decoded".into()),
    );

    let columns = [
        "host",
        "domain",
        "name",
        "value",
        "path",
        "secure",
        "httponly",
        "httpOnly",
        "expiry",
        "originAttributes",
        "sameSite",
        "schemeMap",
    ]
    .iter()
    .map(|field| format!("{pointer}/{field}"))
    .filter(|field_pointer| {
        field_pointer
            .rsplit_once('/')
            .is_some_and(|(_, field)| cookie.contains_key(field))
    })
    .collect();
    result.artifacts.push(Artifact {
        artifact_type: "web.cookie".into(),
        category: "data".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            table: "sessionstore.cookies".into(),
            rowid: json!({"json_pointer": pointer}),
            schema_version,
            columns,
        },
        sensitivity: "sensitive".into(),
    });
}

pub fn parse_preferences(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let bytes = read_bounded(path, limits, 64 * 1024 * 1024, "Firefox preferences")?;
    let text = std::str::from_utf8(&bytes).context("Firefox prefs.js was not UTF-8")?;
    let total = text.lines().count() as u64;
    let mut result = ParseResult::default();
    let mut completed = 0_u64;
    for (line_index, line) in text.lines().enumerate() {
        check_cancel(cancelled)?;
        completed += 1;
        let Some((key, value)) = parse_user_pref(line) else {
            continue;
        };
        if output_full(&mut result, limits) {
            break;
        }
        let sensitive = sensitive_key(&key);
        let mut attributes = Map::new();
        attributes.insert("name".into(), Value::String(key.clone()));
        attributes.insert("key".into(), Value::String(key));
        attributes.insert("value_type".into(), Value::String(json_type(&value).into()));
        if sensitive {
            attributes.insert("value_redacted".into(), Value::Bool(true));
        } else {
            attributes.insert("value".into(), truncate_json_value(value));
        }
        result.artifacts.push(Artifact {
            artifact_type: "web.preference".into(),
            category: "configuration".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                table: "user_pref".into(),
                rowid: json!(line_index + 1),
                schema_version: 0,
                columns: vec!["key".into(), "value".into()],
            },
            sensitivity: if sensitive { "sensitive" } else { "private" }.into(),
        });
        if completed % 1000 == 0 {
            progress(completed, Some(total), "Parsing Firefox preferences");
        }
    }
    progress(completed, Some(total), "Parsed Firefox preferences");
    Ok(result)
}

pub fn parse_web_storage(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let (connection, schema_version) =
        open_sqlite(path, limits, 2 * 1024 * 1024 * 1024, "web storage")?;
    if table_exists(&connection, "webappsstore2")? {
        parse_legacy_web_storage(&connection, schema_version, limits, cancelled, progress)
    } else if table_exists(&connection, "data")? && table_exists(&connection, "database")? {
        parse_modern_web_storage(&connection, schema_version, limits, cancelled, progress)
    } else {
        Ok(ParseResult {
            artifacts: Vec::new(),
            warnings: vec![warning(
                "PARTIAL_SCHEMA",
                "no supported Firefox local-storage schema was found",
            )],
        })
    }
}

fn parse_legacy_web_storage(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let columns = columns(connection, "webappsstore2")?;
    let mut result = ParseResult::default();
    if !columns.contains("scope") || !columns.contains("key") || !columns.contains("value") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "webappsstore2 lacked scope/key/value; Firefox local storage was skipped",
        ));
        return Ok(result);
    }
    let total = table_count(connection, "webappsstore2")?;
    let sql = format!(
        "SELECT rowid, s.scope, s.key, s.value, {}, {} FROM webappsstore2 s ORDER BY rowid",
        column_expr(&columns, "s", "secure"),
        column_expr(&columns, "s", "owner"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let row_id: i64 = row.get(0)?;
        let scope: String = row.get(1)?;
        let key: String = row.get(2)?;
        let value: String = row.get(3)?;
        let secure: Option<i64> = row.get(4)?;
        let owner: Option<String> = row.get(5)?;
        let host = descope_host(&scope);
        let mut attributes = Map::new();
        attributes.insert("name".into(), Value::String(key.clone()));
        attributes.insert("storage_type".into(), Value::String("local_storage".into()));
        attributes.insert("scope".into(), Value::String(scope));
        attributes.insert("host".into(), Value::String(host));
        attributes.insert("key".into(), Value::String(key.clone()));
        insert_storage_value(&mut attributes, &key, value);
        if let Some(value) = secure {
            attributes.insert("secure".into(), Value::Bool(value != 0));
        }
        insert_option(&mut attributes, "owner", owner);
        result.artifacts.push(Artifact {
            artifact_type: "web.storage".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                table: "webappsstore2".into(),
                rowid: json!(row_id),
                schema_version,
                columns: qualified_columns(
                    &columns,
                    "webappsstore2",
                    &["scope", "key", "value", "secure", "owner"],
                ),
            },
            sensitivity: "sensitive".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing Firefox local storage");
        }
    }
    progress(completed, Some(total), "Parsed Firefox local storage");
    Ok(result)
}

fn parse_modern_web_storage(
    connection: &Connection,
    schema_version: i64,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let data_columns = columns(connection, "data")?;
    let database_columns = columns(connection, "database")?;
    let mut result = ParseResult::default();
    if !data_columns.contains("key") || !data_columns.contains("value") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "modern Firefox local-storage data table lacked key/value",
        ));
        return Ok(result);
    }
    let origin = if database_columns.contains("origin") {
        connection
            .query_row("SELECT origin FROM database LIMIT 1", [], |row| {
                row.get::<_, String>(0)
            })
            .optional()?
    } else {
        None
    };
    let total = table_count(connection, "data")?;
    let compression_expr = column_expr(&data_columns, "d", "compression_type");
    let sql = format!(
        "SELECT rowid, d.key, {}, {}, {}, {}, length(d.value), \
         CASE WHEN COALESCE({compression_expr},0)=0 THEN CAST(d.value AS BLOB) ELSE NULL END \
         FROM data d ORDER BY rowid",
        column_expr(&data_columns, "d", "utf16_length"),
        column_expr(&data_columns, "d", "conversion_type"),
        compression_expr,
        column_expr(&data_columns, "d", "last_access_time"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let row_id: i64 = row.get(0)?;
        let key: String = row.get(1)?;
        let utf16_length: Option<i64> = row.get(2)?;
        let conversion_type: Option<i64> = row.get(3)?;
        let compression_type: Option<i64> = row.get(4)?;
        let raw_last_access_time: Option<i64> = row.get(5)?;
        let value_length: Option<i64> = row.get(6)?;
        let plain_bytes: Option<Vec<u8>> = row.get(7)?;
        let plain_value = plain_bytes.and_then(|value| String::from_utf8(value).ok());
        let opaque = plain_value.is_none();

        let mut attributes = Map::new();
        attributes.insert("name".into(), Value::String(key.clone()));
        attributes.insert("storage_type".into(), Value::String("local_storage".into()));
        insert_option(&mut attributes, "origin", origin.clone());
        attributes.insert("key".into(), Value::String(key.clone()));
        if let Some(value) = plain_value {
            insert_storage_value(&mut attributes, &key, value);
        } else {
            attributes.insert("value_opaque".into(), Value::Bool(true));
        }
        insert_option(&mut attributes, "value_length", value_length);
        insert_option(&mut attributes, "utf16_length", utf16_length);
        insert_option(&mut attributes, "conversion_type", conversion_type);
        insert_option(&mut attributes, "compression_type", compression_type);
        insert_raw_timestamp(
            &mut attributes,
            "raw_last_access_time",
            "lastAccess",
            raw_last_access_time,
            "data.last_access_time",
            "unknown",
            "unknown",
            "unknown",
            "unknown",
            None,
        );
        attributes.insert("value_opaque".into(), Value::Bool(opaque));

        result.artifacts.push(Artifact {
            artifact_type: "web.storage".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                table: "database+data".into(),
                rowid: json!(row_id),
                schema_version,
                columns: qualified_columns(
                    &data_columns,
                    "data",
                    &[
                        "key",
                        "value",
                        "utf16_length",
                        "conversion_type",
                        "compression_type",
                        "last_access_time",
                    ],
                )
                .into_iter()
                .chain(qualified_columns(
                    &database_columns,
                    "database",
                    &["origin"],
                ))
                .collect(),
            },
            sensitivity: "sensitive".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(
                completed,
                Some(total),
                "Parsing modern Firefox local storage",
            );
        }
    }
    progress(
        completed,
        Some(total),
        "Parsed modern Firefox local storage",
    );
    Ok(result)
}

pub fn parse_extensions(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let bytes = read_bounded(
        path,
        limits,
        MAX_TEXT_INPUT_BYTES,
        "Firefox extensions JSON",
    )?;
    check_cancel(cancelled)?;
    let artifact_type = if path
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("addons.json"))
    {
        "web.addon"
    } else {
        "web.extension"
    };
    let root: Value = serde_json::from_slice(&bytes).context("parse Firefox extensions.json")?;
    let schema_version = root
        .get("schemaVersion")
        .or_else(|| root.get("schema"))
        .and_then(Value::as_i64)
        .unwrap_or_default();
    let Some(addons) = root.get("addons").and_then(Value::as_array) else {
        return Ok(ParseResult {
            artifacts: Vec::new(),
            warnings: vec![warning(
                "PARTIAL_SCHEMA",
                "extensions.json lacked an addons array",
            )],
        });
    };
    let total = addons.len() as u64;
    let mut result = ParseResult::default();
    for (index, addon) in addons.iter().enumerate() {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let addon_id = addon.get("id").and_then(Value::as_str).unwrap_or_default();
        let locale = addon.get("defaultLocale").and_then(Value::as_object);
        let name = locale
            .and_then(|value| value.get("name"))
            .and_then(Value::as_str)
            .or_else(|| addon.get("name").and_then(Value::as_str))
            .unwrap_or(addon_id);
        if addon_id.is_empty() && name.is_empty() {
            continue;
        }
        let raw_install_date = addon.get("installDate").and_then(Value::as_i64);
        let raw_update_date = addon.get("updateDate").and_then(Value::as_i64);
        let install_at = raw_install_date.and_then(milliseconds_to_utc);
        let update_at = raw_update_date.and_then(milliseconds_to_utc);
        let mut attributes = Map::new();
        attributes.insert(
            "name".into(),
            Value::String(truncate(name, MAX_ATTRIBUTE_CHARS)),
        );
        insert_nonempty(&mut attributes, "addon_id", addon_id);
        insert_json_string(&mut attributes, "version", addon.get("version"));
        insert_json_string(&mut attributes, "addon_type", addon.get("type"));
        insert_json_string(&mut attributes, "location", addon.get("location"));
        insert_json_string(&mut attributes, "path", addon.get("path"));
        insert_json_string(&mut attributes, "descriptor", addon.get("descriptor"));
        insert_json_string(&mut attributes, "source_uri", addon.get("sourceURI"));
        insert_json_string(&mut attributes, "homepage_url", addon.get("homepageURL"));
        insert_json_string(&mut attributes, "support_url", addon.get("supportURL"));
        if let Some(description) = locale
            .and_then(|value| value.get("description"))
            .and_then(Value::as_str)
        {
            attributes.insert(
                "description".into(),
                Value::String(truncate(description, MAX_ATTRIBUTE_CHARS)),
            );
        }
        for (source, target) in [
            ("active", "active"),
            ("userDisabled", "user_disabled"),
            ("appDisabled", "app_disabled"),
            ("foreignInstall", "foreign_install"),
            ("visible", "visible"),
            ("softDisabled", "soft_disabled"),
        ] {
            if let Some(value) = addon.get(source).and_then(Value::as_bool) {
                attributes.insert(target.into(), Value::Bool(value));
            }
        }
        insert_json_i64(&mut attributes, "signed_state", addon.get("signedState"));
        insert_raw_timestamp(
            &mut attributes,
            "raw_install_date_ms",
            "installed",
            raw_install_date,
            &format!("/addons/{index}/installDate"),
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            install_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_update_date_ms",
            "updated",
            raw_update_date,
            &format!("/addons/{index}/updateDate"),
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            update_at.clone(),
        );
        insert_option(&mut attributes, "installed_at", install_at.clone());
        insert_option(&mut attributes, "updated_at", update_at);
        result.artifacts.push(Artifact {
            artifact_type: artifact_type.into(),
            category: "configuration".into(),
            timestamp: install_at,
            attributes,
            provenance: Provenance {
                table: "addons".into(),
                rowid: if addon_id.is_empty() {
                    json!(index)
                } else {
                    json!(addon_id)
                },
                schema_version,
                columns: [
                    "id",
                    "defaultLocale.name",
                    "defaultLocale.description",
                    "version",
                    "type",
                    "location",
                    "path",
                    "descriptor",
                    "sourceURI",
                    "homepageURL",
                    "supportURL",
                    "active",
                    "userDisabled",
                    "appDisabled",
                    "foreignInstall",
                    "visible",
                    "softDisabled",
                    "signedState",
                    "installDate",
                    "updateDate",
                ]
                .iter()
                .filter(|name| json_path_exists(addon, name))
                .map(|name| (*name).to_owned())
                .collect(),
            },
            sensitivity: "private".into(),
        });
        let completed = (index + 1) as u64;
        if completed % 250 == 0 {
            progress(completed, Some(total), "Parsing Firefox extensions");
        }
    }
    progress(
        result.artifacts.len() as u64,
        Some(total),
        "Parsed Firefox extensions",
    );
    Ok(result)
}

pub fn parse_content_preferences(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let (connection, schema_version) =
        open_sqlite(path, limits, 1024 * 1024 * 1024, "content preference")?;
    let groups = columns(&connection, "groups")?;
    let settings = columns(&connection, "settings")?;
    let prefs = columns(&connection, "prefs")?;
    let mut result = ParseResult::default();
    let supported = groups.contains("id")
        && groups.contains("name")
        && settings.contains("id")
        && settings.contains("name")
        && prefs.contains("id")
        && prefs.contains("groupID")
        && prefs.contains("settingID")
        && prefs.contains("value");
    if !supported {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "content-prefs.sqlite lacked the groups/settings/prefs relationship",
        ));
        return Ok(result);
    }
    let total = table_count(&connection, "prefs")?;
    let sql = format!(
        "SELECT p.id, g.name, s.name, p.value, {}, length(p.value) \
         FROM prefs p \
         LEFT JOIN groups g ON g.id=p.groupID \
         JOIN settings s ON s.id=p.settingID \
         ORDER BY p.id",
        column_expr(&prefs, "p", "timestamp"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let id: i64 = row.get(0)?;
        let group: Option<String> = row.get(1)?;
        let setting: String = row.get(2)?;
        let value: SqlValue = row.get(3)?;
        let raw_timestamp: Option<i64> = row.get(4)?;
        let value_length: Option<i64> = row.get(5)?;
        let modified_at = raw_timestamp.and_then(seconds_to_utc);
        let sensitive = sensitive_key(&setting);
        let mut attributes = Map::new();
        attributes.insert("name".into(), Value::String(setting.clone()));
        attributes.insert("key".into(), Value::String(setting.clone()));
        insert_option(&mut attributes, "group", group);
        if sensitive {
            attributes.insert("value_redacted".into(), Value::Bool(true));
        } else if let Some(value) = sqlite_value_to_json(value) {
            attributes.insert("value".into(), truncate_json_value(value));
        } else {
            attributes.insert("value_opaque".into(), Value::Bool(true));
        }
        insert_option(&mut attributes, "value_length", value_length);
        insert_raw_timestamp(
            &mut attributes,
            "raw_timestamp_seconds",
            "modified",
            raw_timestamp,
            "prefs.timestamp",
            "unix",
            "seconds",
            "second",
            "UTC",
            modified_at.clone(),
        );
        insert_option(&mut attributes, "modified_at", modified_at.clone());
        result.artifacts.push(Artifact {
            artifact_type: "web.site_setting".into(),
            category: "configuration".into(),
            timestamp: modified_at,
            attributes,
            provenance: Provenance {
                table: "prefs+groups+settings".into(),
                rowid: json!(id),
                schema_version,
                columns: qualified_columns(
                    &prefs,
                    "prefs",
                    &["id", "groupID", "settingID", "value", "timestamp"],
                )
                .into_iter()
                .chain(qualified_columns(&groups, "groups", &["id", "name"]))
                .chain(qualified_columns(&settings, "settings", &["id", "name"]))
                .collect(),
            },
            sensitivity: if sensitive { "sensitive" } else { "private" }.into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(
                completed,
                Some(total),
                "Parsing Firefox content preferences",
            );
        }
    }
    progress(completed, Some(total), "Parsed Firefox content preferences");
    Ok(result)
}

pub fn parse_permissions(
    path: &Path,
    limits: &ParseLimits,
    cancelled: &AtomicBool,
    mut progress: impl FnMut(u64, Option<u64>, &str),
) -> Result<ParseResult> {
    let (connection, schema_version) = open_sqlite(path, limits, 1024 * 1024 * 1024, "permission")?;
    let table = if table_exists(&connection, "moz_perms")? {
        "moz_perms"
    } else if table_exists(&connection, "moz_hosts")? {
        "moz_hosts"
    } else {
        "moz_perms"
    };
    let columns = columns(&connection, table)?;
    let mut result = ParseResult::default();
    let location_column = if columns.contains("origin") {
        "origin"
    } else if columns.contains("host") {
        "host"
    } else {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "Firefox permission table was absent or lacked origin/host; permissions were skipped",
        ));
        return Ok(result);
    };
    if !columns.contains("type") || !columns.contains("permission") {
        result.warnings.push(warning(
            "PARTIAL_SCHEMA",
            "Firefox permission table lacked type/permission; permissions were skipped",
        ));
        return Ok(result);
    }
    let id_expr = if columns.contains("id") {
        "p.id"
    } else {
        "p.rowid"
    };
    let total = table_count(&connection, table)?;
    let sql = format!(
        "SELECT {id_expr}, p.\"{location_column}\", p.type, p.permission, {}, {}, {}, {}, {} \
         FROM {table} p ORDER BY {id_expr}",
        column_expr(&columns, "p", "expireType"),
        column_expr(&columns, "p", "expireTime"),
        column_expr(&columns, "p", "modificationTime"),
        column_expr(&columns, "p", "appId"),
        column_expr(&columns, "p", "isInBrowserElement"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    let mut completed = 0_u64;
    while let Some(row) = rows.next()? {
        check_cancel(cancelled)?;
        if output_full(&mut result, limits) {
            break;
        }
        let id: i64 = row.get(0)?;
        let location: String = row.get(1)?;
        let permission_type: String = row.get(2)?;
        let permission: i64 = row.get(3)?;
        let expire_type: Option<i64> = row.get(4)?;
        let raw_expire_time: Option<i64> = row.get(5)?;
        let raw_modification_time: Option<i64> = row.get(6)?;
        let app_id: Option<i64> = row.get(7)?;
        let in_browser_element: Option<i64> = row.get(8)?;
        let expires_at = raw_expire_time.and_then(milliseconds_to_utc);
        let modified_at = raw_modification_time.and_then(milliseconds_to_utc);
        let mut attributes = Map::new();
        attributes.insert("title".into(), Value::String(location.clone()));
        attributes.insert(location_column.into(), Value::String(location));
        attributes.insert("permission_type".into(), Value::String(permission_type));
        attributes.insert("permission".into(), json!(permission));
        insert_option(&mut attributes, "expire_type", expire_type);
        insert_raw_timestamp(
            &mut attributes,
            "raw_expire_time_ms",
            "expiry",
            raw_expire_time,
            &format!("{table}.expireTime"),
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            expires_at.clone(),
        );
        insert_raw_timestamp(
            &mut attributes,
            "raw_modification_time_ms",
            "modified",
            raw_modification_time,
            &format!("{table}.modificationTime"),
            "unix",
            "milliseconds",
            "millisecond",
            "UTC",
            modified_at.clone(),
        );
        insert_option(&mut attributes, "expires_at", expires_at);
        insert_option(&mut attributes, "modified_at", modified_at.clone());
        insert_option(&mut attributes, "app_id", app_id);
        if let Some(value) = in_browser_element {
            attributes.insert("in_browser_element".into(), Value::Bool(value != 0));
        }
        result.artifacts.push(Artifact {
            artifact_type: "web.permission".into(),
            category: "configuration".into(),
            timestamp: modified_at,
            attributes,
            provenance: Provenance {
                table: table.into(),
                rowid: json!(id),
                schema_version,
                columns: qualified_columns(
                    &columns,
                    table,
                    &[
                        "id",
                        location_column,
                        "type",
                        "permission",
                        "expireType",
                        "expireTime",
                        "modificationTime",
                        "appId",
                        "isInBrowserElement",
                    ],
                ),
            },
            sensitivity: "private".into(),
        });
        completed += 1;
        if completed % 500 == 0 {
            progress(completed, Some(total), "Parsing Firefox permissions");
        }
    }
    progress(completed, Some(total), "Parsed Firefox permissions");
    Ok(result)
}

fn open_sqlite(
    path: &Path,
    limits: &ParseLimits,
    hard_limit: u64,
    label: &str,
) -> Result<(Connection, i64)> {
    validate_size(path, limits, hard_limit, label)?;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let connection = Connection::open_with_flags(path, flags).with_context(|| {
        format!(
            "open staged Firefox {label} database {} read-only",
            path.display()
        )
    })?;
    connection.pragma_update(None, "query_only", true)?;
    connection.busy_timeout(std::time::Duration::from_secs(2))?;
    let schema_version = connection
        .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
        .unwrap_or_default();
    Ok((connection, schema_version))
}

fn validate_size(path: &Path, limits: &ParseLimits, hard_limit: u64, label: &str) -> Result<u64> {
    let size = path
        .metadata()
        .with_context(|| format!("stat staged Firefox {label} input {}", path.display()))?
        .len();
    let limit = limits.max_input_bytes.min(hard_limit);
    if size > limit {
        bail!("staged Firefox {label} input is {size} bytes, over the {limit} byte parser limit");
    }
    Ok(size)
}

fn read_bounded(
    path: &Path,
    limits: &ParseLimits,
    hard_limit: u64,
    label: &str,
) -> Result<Vec<u8>> {
    let size = validate_size(path, limits, hard_limit, label)?;
    let limit = limits.max_input_bytes.min(hard_limit);
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or_default());
    let mut reader: Take<File> = File::open(path)?.take(limit.saturating_add(1));
    reader.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        bail!("staged Firefox {label} input grew beyond the {limit} byte parser limit");
    }
    Ok(bytes)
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

fn bounded_login_field_expr(columns: &BTreeSet<String>, alias: &str, name: &str) -> String {
    if columns.contains(name) {
        format!(
            "CASE WHEN length(CAST({alias}.\"{name}\" AS BLOB))<={MAX_LOGIN_FIELD_ENCODED_BYTES} \
             THEN CAST({alias}.\"{name}\" AS BLOB) END"
        )
    } else {
        "NULL".into()
    }
}

fn login_field_length_expr(columns: &BTreeSet<String>, alias: &str, name: &str) -> String {
    if columns.contains(name) {
        format!("length(CAST({alias}.\"{name}\" AS BLOB))")
    } else {
        "NULL".into()
    }
}

fn sqlite_length(value: Option<i64>) -> Option<usize> {
    value.and_then(|value| usize::try_from(value).ok())
}

fn qualified_columns(columns: &BTreeSet<String>, table: &str, names: &[&str]) -> Vec<String> {
    names
        .iter()
        .filter(|name| columns.contains(**name))
        .map(|name| format!("{table}.{name}"))
        .collect()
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
        .any(|item| item.code == "OUTPUT_LIMIT")
    {
        result.warnings.push(warning(
            "OUTPUT_LIMIT",
            "artifact output limit reached; remaining rows were not emitted",
        ));
    }
    true
}

fn warning(code: &str, message: &str) -> ParseWarning {
    ParseWarning {
        code: code.into(),
        message: message.into(),
    }
}

fn insert_option<T: serde::Serialize>(
    attributes: &mut Map<String, Value>,
    key: &str,
    value: Option<T>,
) {
    if let Some(value) = value.and_then(|value| serde_json::to_value(value).ok()) {
        attributes.insert(key.to_owned(), value);
    }
}

fn insert_bounded_string(attributes: &mut Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(value) = value {
        let truncated = value.chars().count() > MAX_ATTRIBUTE_CHARS;
        attributes.insert(
            key.to_owned(),
            Value::String(truncate(&value, MAX_ATTRIBUTE_CHARS)),
        );
        if truncated {
            attributes.insert(format!("{key}_truncated"), Value::Bool(true));
        }
    }
}

fn insert_storage_value(attributes: &mut Map<String, Value>, key: &str, value: String) {
    attributes.insert("value_length".into(), json!(value.chars().count()));
    if sensitive_key(key) {
        attributes.insert("value_redacted".into(), Value::Bool(true));
    } else {
        insert_bounded_string(attributes, "value", Some(value));
    }
}

fn insert_nonempty(attributes: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        attributes.insert(
            key.into(),
            Value::String(truncate(value, MAX_ATTRIBUTE_CHARS)),
        );
    }
}

fn insert_json_string(attributes: &mut Map<String, Value>, key: &str, value: Option<&Value>) {
    if let Some(value) = value.and_then(Value::as_str) {
        insert_nonempty(attributes, key, value);
    }
}

fn insert_json_i64(attributes: &mut Map<String, Value>, key: &str, value: Option<&Value>) {
    if let Some(value) = value.and_then(Value::as_i64) {
        attributes.insert(key.into(), json!(value));
    }
}

fn insert_json_scalar(attributes: &mut Map<String, Value>, key: &str, value: Option<&Value>) {
    if let Some(value @ (Value::String(_) | Value::Number(_) | Value::Bool(_))) = value {
        attributes.insert(key.into(), truncate_json_value(value.clone()));
    }
}

fn truncate(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}

fn truncate_json_value(value: Value) -> Value {
    match value {
        Value::String(value) => Value::String(truncate(&value, MAX_ATTRIBUTE_CHARS)),
        other => other,
    }
}

fn sqlite_value_to_json(value: SqlValue) -> Option<Value> {
    match value {
        SqlValue::Null => Some(Value::Null),
        SqlValue::Integer(value) => Some(json!(value)),
        SqlValue::Real(value) => serde_json::Number::from_f64(value).map(Value::Number),
        SqlValue::Text(value) => Some(Value::String(value)),
        SqlValue::Blob(value) => String::from_utf8(value).ok().map(Value::String),
    }
}

fn micros_to_utc(raw: i64) -> Option<String> {
    if raw <= 0 {
        return None;
    }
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

fn seconds_to_utc(raw: i64) -> Option<String> {
    (raw > 0)
        .then(|| DateTime::<Utc>::from_timestamp(raw, 0))
        .flatten()
        .map(|value| value.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

fn decompress_mozlz4(data: &[u8], cap: usize) -> Result<Vec<u8>> {
    const MAGIC: &[u8; 8] = b"mozLz40\0";
    if data.len() < 12 {
        bail!("mozLz4 session store was shorter than its 12-byte header");
    }
    if &data[..8] != MAGIC {
        bail!("mozLz4 session store had invalid magic");
    }
    let declared = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
    if declared > cap {
        bail!("mozLz4 declared output size {declared} exceeds {cap} byte cap");
    }
    lz4_flex::block::decompress(&data[12..], declared)
        .map_err(|error| anyhow::anyhow!("mozLz4 decompression failed: {error}"))
}

fn normalize_legacy_session_json(data: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(data).context("legacy Firefox sessionstore.js was not UTF-8")?;
    let mut trimmed = text.trim_start_matches('\u{feff}').trim();
    if trimmed.starts_with('(') && trimmed.ends_with(')') {
        trimmed = trimmed[1..trimmed.len() - 1].trim();
    }
    Ok(trimmed.as_bytes().to_vec())
}

fn parse_user_pref(line: &str) -> Option<(String, Value)> {
    let inner = line
        .trim()
        .strip_prefix("user_pref(")?
        .strip_suffix(";")?
        .trim();
    let inner = inner.strip_suffix(')')?.trim();
    let mut escaped = false;
    let mut quoted = false;
    let mut comma = None;
    for (index, character) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match character {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ',' if !quoted => {
                comma = Some(index);
                break;
            }
            _ => {}
        }
    }
    let comma = comma?;
    let key = serde_json::from_str::<String>(inner[..comma].trim()).ok()?;
    let raw_value = inner[comma + 1..].trim();
    let value = serde_json::from_str::<Value>(raw_value)
        .unwrap_or_else(|_| Value::String(truncate(raw_value, MAX_ATTRIBUTE_CHARS)));
    Some((key, value))
}

fn sensitive_key(key: &str) -> bool {
    let normalized = key.to_ascii_lowercase();
    [
        "password",
        "passwd",
        "secret",
        "token",
        "credential",
        "authorization",
        "privatekey",
        "private_key",
        "apikey",
        "api_key",
    ]
    .iter()
    .any(|needle| normalized.contains(needle))
}

fn snake_case(value: &str) -> String {
    let mut output = String::with_capacity(value.len() + 4);
    for (index, character) in value.chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                output.push('_');
            }
            output.push(character.to_ascii_lowercase());
        } else {
            output.push(character);
        }
    }
    output
}

fn json_type(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn descope_host(scope: &str) -> String {
    let reversed = scope.split(':').next().unwrap_or(scope);
    let host: String = reversed.chars().rev().collect();
    host.strip_prefix('.').unwrap_or(&host).to_owned()
}

fn json_path_exists(value: &Value, path: &str) -> bool {
    path.split('.')
        .try_fold(value, |current, part| current.get(part))
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use std::{io::Write, sync::atomic::AtomicBool};
    use tempfile::{NamedTempFile, tempdir};

    fn limits() -> ParseLimits {
        ParseLimits {
            max_artifacts: 100,
            max_input_bytes: 16 * 1024 * 1024,
        }
    }

    #[test]
    fn parses_cookie_plaintext_with_sensitive_label_and_timestamps() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("cookies.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=10;
             CREATE TABLE moz_cookies(
               id INTEGER PRIMARY KEY,baseDomain TEXT,originAttributes TEXT,name TEXT,value TEXT,
               host TEXT,path TEXT,expiry INTEGER,lastAccessed INTEGER,creationTime INTEGER,
               isSecure INTEGER,isHttpOnly INTEGER,sameSite INTEGER
             );
             INSERT INTO moz_cookies VALUES(
               1,'example.test','','sid','plain-cookie-value','.example.test','/',
               1700003600,1700000001000000,1700000000000000,1,1,2
             );",
        )
        .unwrap();
        drop(db);
        let parsed =
            parse_cookies(&path, &limits(), &AtomicBool::new(false), |_, _, _| {}).unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        let artifact = &parsed.artifacts[0];
        assert_eq!(artifact.artifact_type, "web.cookie");
        assert_eq!(artifact.sensitivity, "sensitive");
        assert_eq!(artifact.attributes["value"], "plain-cookie-value");
        assert_eq!(artifact.attributes["secret_fields"], json!(["value"]));
        assert_eq!(
            artifact.timestamp.as_deref(),
            Some("2023-11-14T22:13:20.000000Z")
        );
    }

    #[test]
    fn parses_signons_without_selecting_encrypted_fields() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("signons.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=4;
             CREATE TABLE moz_logins(
               id INTEGER PRIMARY KEY,hostname TEXT,httpRealm TEXT,formSubmitURL TEXT,
               usernameField TEXT,passwordField TEXT,encryptedUsername TEXT,encryptedPassword TEXT,
               guid TEXT,encType INTEGER,timeCreated INTEGER,timeLastUsed INTEGER,
               timePasswordChanged INTEGER,timesUsed INTEGER
             );
             INSERT INTO moz_logins VALUES(
               2,'https://login.test',NULL,'https://login.test/auth','email','password',
               'ENCRYPTED_USERNAME_SENTINEL','ENCRYPTED_PASSWORD_SENTINEL','guid',1,
               1700000000000,1700000001000,1700000002000,4
             );",
        )
        .unwrap();
        drop(db);
        let parsed = parse_signons(
            &path,
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig::disabled(),
            |_, _, _| {},
        )
        .unwrap();
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert_eq!(parsed.artifacts[0].artifact_type, "web.login");
        assert!(!serialized.contains("ENCRYPTED_USERNAME_SENTINEL"));
        assert!(!serialized.contains("ENCRYPTED_PASSWORD_SENTINEL"));
        assert!(
            parsed.artifacts[0]
                .provenance
                .columns
                .iter()
                .any(|column| column.contains("encrypted"))
        );
        assert_eq!(
            parsed.artifacts[0].attributes["decryption_state"],
            "disabled"
        );
    }

    #[test]
    fn parses_logins_json_metadata_without_encrypted_values() {
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(include_bytes!("../tests/fixtures/logins_metadata.json"))
            .unwrap();
        let parsed = parse_logins_json(
            file.path(),
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig::disabled(),
            |_, _, _| {},
        )
        .unwrap();
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert_eq!(parsed.artifacts[0].artifact_type, "web.login");
        assert!(!serialized.contains("JSON_USER_SENTINEL"));
        assert!(!serialized.contains("JSON_PASSWORD_SENTINEL"));
    }

    #[test]
    fn tolerates_malformed_login_collections_and_entries() {
        let input = tempdir().unwrap();
        let path = input.path().join("logins.json");
        std::fs::write(
            &path,
            json!({
                "version": 3,
                "logins": [
                    null,
                    "malformed",
                    {"hostname":"https://valid.test","timeCreated":1700000000000_i64}
                ],
                "potentiallyVulnerablePasswords": {"not":"an array"}
            })
            .to_string(),
        )
        .unwrap();
        let parsed = parse_logins_json(
            &path,
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig::disabled(),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(parsed.artifacts.len(), 1);
        assert_eq!(
            parsed.artifacts[0].attributes["hostname"],
            "https://valid.test"
        );
        assert!(parsed.warnings.iter().any(|warning| {
            warning.code == "PARTIAL_SCHEMA"
                && warning.message.contains("2 malformed login entries")
                && warning
                    .message
                    .contains("1 malformed vulnerable-password entries")
        }));

        std::fs::write(
            &path,
            json!({
                "version": 3,
                "logins": null,
                "potentiallyVulnerablePasswords": null
            })
            .to_string(),
        )
        .unwrap();
        let repaired = parse_logins_json(
            &path,
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig::disabled(),
            |_, _, _| {},
        )
        .unwrap();
        assert!(repaired.artifacts.is_empty());
        assert!(repaired.warnings.is_empty());
    }

    #[test]
    fn decrypts_key4_logins_only_with_staged_companion_and_marks_secrets() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
        let key = directory.join("key4.db");
        let metadata = Map::new();
        let parsed = parse_logins_json(
            &directory.join("logins.json"),
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig {
                enabled: true,
                primary_password: "",
                companions: std::slice::from_ref(&key),
                metadata: Some(&metadata),
            },
            |_, _, _| {},
        )
        .unwrap();
        let login = &parsed.artifacts[0];
        assert_eq!(login.sensitivity, "highly_sensitive");
        assert_eq!(login.attributes["username"], "alice@example.com");
        assert_eq!(login.attributes["password"], "S3cr3t-Passw0rd!");
        assert_eq!(
            login.attributes["secret_fields"],
            json!(["username", "password"])
        );
        assert_eq!(login.attributes["decryption_state"], "decrypted");
        let serialized = serde_json::to_string(login).unwrap();
        assert!(
            !serialized.contains(
                serde_json::from_slice::<Value>(
                    &std::fs::read(directory.join("logins.json")).unwrap()
                )
                .unwrap()["logins"][0]["encryptedUsername"]
                    .as_str()
                    .unwrap()
            )
        );

        let wrong = parse_logins_json(
            &directory.join("logins.json"),
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig {
                enabled: true,
                primary_password: "wrong",
                companions: std::slice::from_ref(&key),
                metadata: Some(&metadata),
            },
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(
            wrong.artifacts[0].attributes["decryption_state"],
            "requires_secret"
        );
        assert!(
            wrong
                .warnings
                .iter()
                .any(|warning| warning.code == "LOGIN_PRIMARY_PASSWORD_REQUIRED")
        );
        assert!(wrong.artifacts[0].attributes.get("username").is_none());
        assert!(wrong.artifacts[0].attributes.get("password").is_none());
    }

    #[test]
    fn key_database_selection_failures_are_explicit_and_fail_closed() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
        let path = directory.join("logins.json");
        let metadata = Map::new();
        let missing = parse_logins_json(
            &path,
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig {
                enabled: true,
                primary_password: "",
                companions: &[],
                metadata: Some(&metadata),
            },
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(
            missing.artifacts[0].attributes["decryption_state"],
            "key_database_missing"
        );
        assert!(missing.warnings.iter().any(|warning| {
            warning.code == "LOGIN_DECRYPTION_UNAVAILABLE"
                && warning
                    .message
                    .contains("no same-profile key4.db or key3.db")
        }));

        let companions = vec![directory.join("key4.db"), directory.join("KEY4.DB")];
        let rejected = parse_logins_json(
            &path,
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig {
                enabled: true,
                primary_password: "",
                companions: &companions,
                metadata: Some(&metadata),
            },
            |_, _, _| {},
        )
        .unwrap();
        let login = &rejected.artifacts[0];
        assert_eq!(
            login.attributes["decryption_state"],
            "key_database_rejected"
        );
        assert_eq!(
            login.attributes["username_decryption_state"],
            "key_database_rejected"
        );
        assert_eq!(
            login.attributes["password_decryption_state"],
            "key_database_rejected"
        );
        assert!(login.attributes.get("username").is_none());
        assert!(login.attributes.get("password").is_none());
        assert!(rejected.warnings.iter().any(|warning| {
            warning.code == "LOGIN_KEY_DATABASE_REJECTED"
                && warning
                    .message
                    .contains("multiple case-insensitive key4.db")
        }));
    }

    #[test]
    fn decrypts_json_unknown_fields_and_vulnerable_passwords_without_inventing_origin() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
        let fixture: Value =
            serde_json::from_slice(&std::fs::read(directory.join("logins.json")).unwrap()).unwrap();
        let mut login = fixture["logins"][0].clone();
        login["encryptedUnknownFields"] = login["encryptedUsername"].clone();
        let vulnerable = json!({"encryptedPassword": login["encryptedPassword"].clone()});
        let input = tempdir().unwrap();
        let path = input.path().join("logins.json");
        std::fs::write(
            &path,
            json!({
                "version": 3,
                "logins": [login],
                "potentiallyVulnerablePasswords": [vulnerable]
            })
            .to_string(),
        )
        .unwrap();
        let key = input.path().join("key4.db");
        std::fs::copy(directory.join("key4.db"), &key).unwrap();
        let metadata = Map::new();
        let parsed = parse_logins_json(
            &path,
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig {
                enabled: true,
                primary_password: "",
                companions: std::slice::from_ref(&key),
                metadata: Some(&metadata),
            },
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(parsed.artifacts.len(), 2);
        let login = &parsed.artifacts[0];
        assert_eq!(login.attributes["unknown_fields"], "alice@example.com");
        assert_eq!(
            login.attributes["unknown_fields_decryption_state"],
            "decrypted"
        );
        assert!(
            login.attributes["secret_fields"]
                .as_array()
                .unwrap()
                .iter()
                .any(|value| value == "unknown_fields")
        );
        let vulnerable = &parsed.artifacts[1];
        assert_eq!(
            vulnerable.attributes["record_kind"],
            "potentially_vulnerable_password"
        );
        assert_eq!(vulnerable.attributes["password"], "S3cr3t-Passw0rd!");
        assert!(vulnerable.attributes.get("hostname").is_none());
        assert!(vulnerable.attributes.get("username").is_none());
        assert_eq!(
            vulnerable.provenance.table,
            "potentiallyVulnerablePasswords"
        );
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains(fixture["logins"][0]["encryptedPassword"].as_str().unwrap()));
    }

    #[test]
    fn decrypts_login_fields_independently() {
        let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
        let fixture: Value =
            serde_json::from_slice(&std::fs::read(directory.join("logins.json")).unwrap()).unwrap();
        let mut corrupt_password = fixture["logins"][0].clone();
        corrupt_password["id"] = json!(10);
        corrupt_password["encryptedPassword"] = Value::String("not-base64".into());
        let mut password_only = fixture["logins"][0].clone();
        password_only["id"] = json!(11);
        password_only
            .as_object_mut()
            .unwrap()
            .remove("encryptedUsername");
        let mut username_only = fixture["logins"][0].clone();
        username_only["id"] = json!(12);
        username_only
            .as_object_mut()
            .unwrap()
            .remove("encryptedPassword");
        let input = tempdir().unwrap();
        let path = input.path().join("logins-backup.json");
        std::fs::write(
            &path,
            json!({"version":3,"logins":[corrupt_password,password_only,username_only]})
                .to_string(),
        )
        .unwrap();
        let key = input.path().join("key4.db");
        std::fs::copy(directory.join("key4.db"), &key).unwrap();
        let metadata = Map::new();
        let parsed = parse_logins_json(
            &path,
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig {
                enabled: true,
                primary_password: "",
                companions: std::slice::from_ref(&key),
                metadata: Some(&metadata),
            },
            |_, _, _| {},
        )
        .unwrap();

        let first = &parsed.artifacts[0];
        assert_eq!(first.attributes["username"], "alice@example.com");
        assert!(first.attributes.get("password").is_none());
        assert_eq!(first.attributes["username_decryption_state"], "decrypted");
        assert_eq!(
            first.attributes["password_decryption_state"],
            "decryption_failed"
        );
        assert_eq!(first.attributes["decryption_state"], "partially_decrypted");
        assert_eq!(first.sensitivity, "highly_sensitive");

        let second = &parsed.artifacts[1];
        assert!(second.attributes.get("username").is_none());
        assert_eq!(second.attributes["password"], "S3cr3t-Passw0rd!");
        assert_eq!(second.attributes["username_decryption_state"], "missing");
        assert_eq!(second.attributes["password_decryption_state"], "decrypted");
        assert_eq!(second.attributes["decryption_state"], "partially_decrypted");
        let third = &parsed.artifacts[2];
        assert_eq!(third.attributes["username"], "alice@example.com");
        assert!(third.attributes.get("password").is_none());
        assert_eq!(third.attributes["username_decryption_state"], "decrypted");
        assert_eq!(third.attributes["password_decryption_state"], "missing");
        assert_eq!(third.attributes["decryption_state"], "partially_decrypted");

        assert_eq!(
            parsed
                .warnings
                .iter()
                .filter(|warning| warning.code == "LOGIN_PASSWORD_DECRYPTION_FAILED")
                .count(),
            1
        );
        let serialized = serde_json::to_string(&parsed).unwrap();
        assert!(!serialized.contains("not-base64"));
    }

    #[test]
    fn signons_bounds_oversized_fields_before_loading_and_deduplicates_warnings() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key4");
        let source: Value =
            serde_json::from_slice(&std::fs::read(fixture.join("logins.json")).unwrap()).unwrap();
        let valid_password = source["logins"][0]["encryptedPassword"].as_str().unwrap();
        let oversized = "A".repeat(MAX_LOGIN_FIELD_ENCODED_BYTES + 1);
        let temp = tempdir().unwrap();
        let signons = temp.path().join("signons.sqlite");
        let db = Connection::open(&signons).unwrap();
        db.execute_batch(
            "CREATE TABLE moz_logins(
               id INTEGER PRIMARY KEY,hostname TEXT,encryptedUsername TEXT,encryptedPassword TEXT
             );",
        )
        .unwrap();
        for id in 1..=2 {
            db.execute(
                "INSERT INTO moz_logins VALUES(?1,'https://bounded.test',?2,?3)",
                rusqlite::params![id, oversized, valid_password],
            )
            .unwrap();
        }
        drop(db);
        let key = temp.path().join("key4.db");
        std::fs::copy(fixture.join("key4.db"), &key).unwrap();
        let metadata = Map::new();
        let parsed = parse_signons(
            &signons,
            &ParseLimits {
                max_artifacts: 10,
                max_input_bytes: 32 * 1024 * 1024,
            },
            &AtomicBool::new(false),
            &LoginDecryptConfig {
                enabled: true,
                primary_password: "",
                companions: std::slice::from_ref(&key),
                metadata: Some(&metadata),
            },
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(parsed.artifacts.len(), 2);
        for artifact in &parsed.artifacts {
            assert_eq!(
                artifact.attributes["encrypted_username_length"],
                MAX_LOGIN_FIELD_ENCODED_BYTES + 1
            );
            assert_eq!(
                artifact.attributes["username_decryption_state"],
                "encoded_too_large"
            );
            assert_eq!(
                artifact.attributes["password_decryption_state"],
                "decrypted"
            );
            assert_eq!(artifact.attributes["password"], "S3cr3t-Passw0rd!");
            assert_eq!(
                artifact.attributes["decryption_state"],
                "partially_decrypted"
            );
        }
        assert_eq!(
            parsed
                .warnings
                .iter()
                .filter(|warning| warning.code == "LOGIN_USERNAME_FIELD_TOO_LARGE")
                .count(),
            1
        );
        assert!(!serde_json::to_string(&parsed).unwrap().contains(&oversized));
    }

    #[test]
    fn decrypts_legacy_signons_with_staged_key3() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nss-key3");
        let source: Value =
            serde_json::from_slice(&std::fs::read(fixture.join("logins.json")).unwrap()).unwrap();
        let login = &source["logins"][0];
        let temp = tempdir().unwrap();
        let signons = temp.path().join("signons.sqlite");
        let db = Connection::open(&signons).unwrap();
        db.execute_batch(
            "CREATE TABLE moz_logins(
               id INTEGER PRIMARY KEY,hostname TEXT,formSubmitURL TEXT,usernameField TEXT,
               passwordField TEXT,encryptedUsername TEXT,encryptedPassword TEXT,timeCreated INTEGER
             );",
        )
        .unwrap();
        db.execute(
            "INSERT INTO moz_logins VALUES(1,?1,?2,'email','password',?3,?4,1500000000000)",
            rusqlite::params![
                login["hostname"].as_str().unwrap(),
                login["formSubmitURL"].as_str().unwrap(),
                login["encryptedUsername"].as_str().unwrap(),
                login["encryptedPassword"].as_str().unwrap(),
            ],
        )
        .unwrap();
        drop(db);
        let key = temp.path().join("key3.db");
        std::fs::copy(fixture.join("key3.db"), &key).unwrap();
        let metadata = Map::new();
        let parsed = parse_signons(
            &signons,
            &limits(),
            &AtomicBool::new(false),
            &LoginDecryptConfig {
                enabled: true,
                primary_password: "",
                companions: std::slice::from_ref(&key),
                metadata: Some(&metadata),
            },
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(
            parsed.artifacts[0].attributes["username"],
            "alice@example.com"
        );
        assert_eq!(
            parsed.artifacts[0].attributes["password"],
            "S3cr3t-Passw0rd!"
        );
        assert_eq!(parsed.artifacts[0].sensitivity, "highly_sensitive");
    }

    #[test]
    fn parses_legacy_downloads_with_rich_metadata_and_timestamps() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("downloads.sqlite");
        let db = Connection::open(&path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=9;
             CREATE TABLE moz_downloads(
               id INTEGER PRIMARY KEY,name TEXT,source TEXT,target TEXT,tempPath TEXT,
               startTime INTEGER,endTime INTEGER,state INTEGER,referrer TEXT,entityID TEXT,
               currBytes INTEGER,maxBytes INTEGER,mimeType TEXT,preferredApplication TEXT,
               preferredAction INTEGER,autoResume INTEGER,guid TEXT
             );
             INSERT INTO moz_downloads VALUES(
               7,'report.pdf','https://download.test/report.pdf','file:///tmp/report.pdf',
               '/tmp/report.part',1700000000000000,1700000001000000,1,
               'https://download.test/','entity',99,99,'application/pdf',NULL,0,0,'guid'
             );",
        )
        .unwrap();
        drop(db);
        let parsed =
            parse_legacy_downloads(&path, &limits(), &AtomicBool::new(false), |_, _, _| {})
                .unwrap();
        let download = &parsed.artifacts[0];
        assert_eq!(download.artifact_type, "web.download");
        assert_eq!(download.attributes["referrer"], "https://download.test/");
        assert_eq!(
            download.attributes["raw_start_time_prtime"],
            "1700000000000000"
        );
        assert_eq!(
            download.attributes["timestamps"]["end"]["sourceField"],
            "moz_downloads.endTime"
        );
    }

    #[test]
    fn parses_formhistory_session_preferences_and_storage() {
        let temp = tempdir().unwrap();
        let form_path = temp.path().join("formhistory.sqlite");
        let db = Connection::open(&form_path).unwrap();
        db.execute_batch(
            "CREATE TABLE moz_formhistory(
               id INTEGER PRIMARY KEY,fieldname TEXT,value TEXT,timesUsed INTEGER,
               firstUsed INTEGER,lastUsed INTEGER,guid TEXT
             );
             INSERT INTO moz_formhistory VALUES(
               1,'email','person@example.test',3,1700000000000000,1700000001000000,'g'
             );",
        )
        .unwrap();
        drop(db);
        let form = parse_formhistory(&form_path, &limits(), &AtomicBool::new(false), |_, _, _| {})
            .unwrap();
        assert_eq!(form.artifacts[0].artifact_type, "web.autofill");

        let session_path = temp.path().join("sessionstore.js");
        std::fs::write(
            &session_path,
            include_bytes!("../tests/fixtures/sessionstore_legacy.js"),
        )
        .unwrap();
        let session = parse_session(
            &session_path,
            &limits(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(session.artifacts[0].artifact_type, "web.session");
        assert_eq!(
            session.artifacts[0].attributes["session_store_encoding"],
            "json"
        );
        assert_eq!(
            session.artifacts[0].attributes["session_store_protection"],
            "not_encrypted"
        );
        assert_eq!(
            session.artifacts[0].attributes["session_decryption_required"],
            false
        );
        assert_eq!(
            session.artifacts[0].attributes["session_store_decode_state"],
            "decoded"
        );
        let tab = session
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_type == "web.tab")
            .unwrap();
        assert_eq!(tab.attributes["referrer"], "https://referrer.test/");
        assert_eq!(tab.attributes["pinned"], true);
        assert_eq!(tab.attributes["user_context_id"], 3);
        assert_eq!(tab.attributes["window_selected_tab"], 1);
        assert_eq!(tab.attributes["entry_index"], 1);
        assert_eq!(
            tab.attributes["timestamps"]["lastAccessed"]["sourceField"],
            "/windows/0/tabs/0/lastAccessed"
        );
        assert!(
            !serde_json::to_string(&session)
                .unwrap()
                .contains("SESSION_SECRET_SENTINEL")
        );

        let prefs_path = temp.path().join("prefs.js");
        std::fs::write(&prefs_path, include_bytes!("../tests/fixtures/prefs.js")).unwrap();
        let prefs = parse_preferences(
            &prefs_path,
            &limits(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(prefs.artifacts.len(), 3);
        let serialized = serde_json::to_string(&prefs).unwrap();
        assert!(!serialized.contains("PREF_SECRET_SENTINEL"));
        assert!(serialized.contains("value_redacted"));

        let storage_path = temp.path().join("webappsstore.sqlite");
        let db = Connection::open(&storage_path).unwrap();
        db.execute_batch(
            "CREATE TABLE webappsstore2(scope TEXT,key TEXT,value TEXT,secure INTEGER,owner TEXT);
             INSERT INTO webappsstore2 VALUES('tset.egarots.:https:443','theme','dark',1,NULL);",
        )
        .unwrap();
        drop(db);
        let storage = parse_web_storage(
            &storage_path,
            &limits(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(storage.artifacts[0].artifact_type, "web.storage");
        assert_eq!(storage.artifacts[0].attributes["host"], "storage.test");
    }

    #[test]
    fn parses_bounded_mozlz4_and_rejects_declared_bomb() {
        let temp = tempdir().unwrap();
        let path = temp.path().join("sessionstore.jsonlz4");
        let payload = br#"{"version":["sessionrestore",1],"cookies":[{"host":"session.test","name":"sid","value":"SESSION_COOKIE_SENTINEL","path":"/","secure":true,"httponly":true,"expiry":1900000000}],"windows":[{"tabs":[{"index":1,"lastAccessed":1700000000000,"entries":[{"url":"https://compressed.test","title":"Compressed"}]}],"cookies":[{"host":"legacy-session.test","name":"legacy","value":"LEGACY_SESSION_COOKIE_SENTINEL","path":"/legacy"}]}]}"#;
        let mut framed = Vec::new();
        framed.extend_from_slice(b"mozLz40\0");
        framed.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        framed.extend_from_slice(&lz4_flex::block::compress(payload));
        std::fs::write(&path, framed).unwrap();
        let parsed =
            parse_session(&path, &limits(), &AtomicBool::new(false), |_, _, _| {}).unwrap();
        let tab = parsed
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_type == "web.tab")
            .unwrap();
        assert_eq!(tab.attributes["url"], "https://compressed.test");
        assert_eq!(tab.attributes["session_store_encoding"], "mozilla_mozlz4");
        assert_eq!(tab.attributes["session_store_protection"], "not_encrypted");
        assert_eq!(tab.attributes["session_decryption_required"], false);
        assert_eq!(tab.attributes["session_store_decode_state"], "decoded");
        let session = parsed
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_type == "web.session")
            .unwrap();
        assert_eq!(
            session.attributes["session_store_encoding"],
            "mozilla_mozlz4"
        );
        assert_eq!(
            session.attributes["session_store_protection"],
            "not_encrypted"
        );
        assert_eq!(session.attributes["session_decryption_required"], false);
        assert_eq!(session.attributes["session_store_decode_state"], "decoded");
        let cookies = parsed
            .artifacts
            .iter()
            .filter(|artifact| artifact.artifact_type == "web.cookie")
            .collect::<Vec<_>>();
        assert_eq!(cookies.len(), 2);
        assert_eq!(cookies[0].attributes["value"], "SESSION_COOKIE_SENTINEL");
        assert_eq!(cookies[0].attributes["secret_fields"], json!(["value"]));
        assert_eq!(cookies[0].attributes["source_store"], "sessionstore");
        assert_eq!(cookies[0].attributes["session_restore_cookie"], true);
        assert_eq!(cookies[0].provenance.table, "sessionstore.cookies");
        assert_eq!(cookies[0].provenance.rowid["json_pointer"], "/cookies/0");
        assert_eq!(cookies[1].attributes["window_index"], 1);
        assert_eq!(
            cookies[1].provenance.rowid["json_pointer"],
            "/windows/0/cookies/0"
        );

        let mut bomb = Vec::new();
        bomb.extend_from_slice(b"mozLz40\0");
        bomb.extend_from_slice(&u32::MAX.to_le_bytes());
        bomb.extend_from_slice(&[0; 8]);
        std::fs::write(&path, bomb).unwrap();
        assert!(parse_session(&path, &limits(), &AtomicBool::new(false), |_, _, _| {}).is_err());
    }

    #[test]
    fn parses_modern_storage_extensions_and_permissions() {
        let temp = tempdir().unwrap();
        let storage_path = temp.path().join("data.sqlite");
        let db = Connection::open(&storage_path).unwrap();
        db.execute_batch(
            "CREATE TABLE database(origin TEXT,usage INTEGER);
             CREATE TABLE data(
               key TEXT PRIMARY KEY,utf16_length INTEGER,conversion_type INTEGER,
               compression_type INTEGER,last_access_time INTEGER,value BLOB
             );
             INSERT INTO database VALUES('https://modern-storage.test',4);
             INSERT INTO data VALUES('theme',4,0,0,0,CAST('dark' AS BLOB));
             INSERT INTO data VALUES('compressed',10,0,1,0,X'010203');",
        )
        .unwrap();
        drop(db);
        let storage = parse_web_storage(
            &storage_path,
            &limits(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(storage.artifacts.len(), 2);
        assert_eq!(storage.artifacts[0].attributes["value"], "dark");
        assert_eq!(storage.artifacts[1].attributes["value_opaque"], true);

        let extensions_path = temp.path().join("extensions.json");
        std::fs::write(
            &extensions_path,
            include_bytes!("../tests/fixtures/extensions.json"),
        )
        .unwrap();
        let extensions = parse_extensions(
            &extensions_path,
            &limits(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(extensions.artifacts[0].artifact_type, "web.extension");
        assert!(
            !serde_json::to_string(&extensions)
                .unwrap()
                .contains("EXTENSION_SECRET_SENTINEL")
        );

        let permissions_path = temp.path().join("permissions.sqlite");
        let db = Connection::open(&permissions_path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=3;
             CREATE TABLE moz_hosts(
               id INTEGER PRIMARY KEY,host TEXT,type TEXT,permission INTEGER,
               expireType INTEGER,expireTime INTEGER,appId INTEGER,isInBrowserElement INTEGER
             );
             INSERT INTO moz_hosts VALUES(
               1,'permission.test','geo',1,0,0,0,0
             );",
        )
        .unwrap();
        drop(db);
        let permissions = parse_permissions(
            &permissions_path,
            &limits(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(permissions.artifacts[0].artifact_type, "web.permission");
        assert_eq!(
            permissions.artifacts[0].attributes["host"],
            "permission.test"
        );
    }

    #[test]
    fn parses_content_preferences_and_legacy_addons_metadata() {
        let temp = tempdir().unwrap();
        let content_path = temp.path().join("content-prefs.sqlite");
        let db = Connection::open(&content_path).unwrap();
        db.execute_batch(
            "PRAGMA user_version=3;
             CREATE TABLE groups(id INTEGER PRIMARY KEY,name TEXT NOT NULL);
             CREATE TABLE settings(id INTEGER PRIMARY KEY,name TEXT NOT NULL);
             CREATE TABLE prefs(
               id INTEGER PRIMARY KEY,groupID INTEGER,settingID INTEGER NOT NULL,value BLOB
             );
             INSERT INTO groups VALUES(1,'example.test');
             INSERT INTO settings VALUES(2,'browser.content.full-zoom');
             INSERT INTO prefs VALUES(3,1,2,1.25);",
        )
        .unwrap();
        drop(db);
        let preferences = parse_content_preferences(
            &content_path,
            &limits(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(preferences.artifacts[0].artifact_type, "web.site_setting");
        assert_eq!(preferences.artifacts[0].attributes["group"], "example.test");
        assert_eq!(preferences.artifacts[0].attributes["value"], 1.25);

        let addons_path = temp.path().join("addons.json");
        std::fs::write(
            &addons_path,
            json!({
                "schema":6,
                "addons":[{
                    "id":"legacy-addon@example.test",
                    "name":"Legacy Add-on",
                    "version":"4.5.6",
                    "type":"extension",
                    "homepageURL":"https://addons.test/legacy",
                    "updateDate":1700000000000_i64
                }]
            })
            .to_string(),
        )
        .unwrap();
        let addons = parse_extensions(
            &addons_path,
            &limits(),
            &AtomicBool::new(false),
            |_, _, _| {},
        )
        .unwrap();
        assert_eq!(addons.artifacts[0].artifact_type, "web.addon");
        assert_eq!(addons.artifacts[0].provenance.schema_version, 6);
        assert_eq!(addons.artifacts[0].attributes["name"], "Legacy Add-on");
    }
}
