use std::{
    collections::HashSet,
    sync::{Arc, atomic::AtomicBool},
};

use rusqlite::Connection;
use serde_json::{Map, Value};

const MAX_PASSWORD_BYTES: usize = 1024 * 1024;
const MAX_ENCRYPTED_PASSWORD_BYTES: usize = MAX_PASSWORD_BYTES + 64;
const MAX_PASSWORD_NOTE_BYTES: usize = 1024 * 1024;
const MAX_ENCRYPTED_PASSWORD_NOTE_BYTES: usize = MAX_PASSWORD_NOTE_BYTES + 64;

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    decrypt::{ChromiumDecryptConfig, DecryptFailure, DecryptedValue, PreparedDecryptor},
    model::{browser_context, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    sqlite::{
        Schema, blob_presence_expr, column, expr, has_columns, insert_bool_i64, insert_i64,
        insert_string, open, warn_missing_companions, warn_missing_optional,
    },
    timestamp::{Encoding, add_i64_timestamp},
};

pub(crate) fn parse_logins(
    input: &InputMessage,
    config: ParseConfig,
    decrypt: ChromiumDecryptConfig<'_>,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (connection, schema, schema_version) = open(input)?;
    let mut stats = ParseStats::default();
    if !has_columns(&schema, "logins", &["origin_url"]) {
        emit_warning(
            "PARTIAL_SCHEMA",
            "Login Data database had no usable logins(origin_url) schema",
            &mut stats,
            sink,
        )?;
        warn_missing_companions(input, &mut stats, sink)?;
        return Ok(stats);
    }

    let context = browser_context(input);
    let decryptor = PreparedDecryptor::new_with_cancel(input, decrypt, cancelled);
    let mut decryption_warnings = HashSet::new();
    parse_login_rows(
        &connection,
        &schema,
        schema_version,
        input,
        &context,
        &decryptor,
        &mut decryption_warnings,
        config,
        cancelled,
        sink,
        &mut stats,
    )?;
    if schema.contains_key("password_notes") {
        parse_password_notes(
            &connection,
            &schema,
            schema_version,
            input,
            &context,
            &decryptor,
            &mut decryption_warnings,
            config,
            cancelled,
            sink,
            &mut stats,
        )?;
    }
    warn_missing_companions(input, &mut stats, sink)?;
    Ok(stats)
}

#[allow(clippy::too_many_arguments)]
fn parse_login_rows(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    decryptor: &PreparedDecryptor,
    decryption_warnings: &mut HashSet<DecryptFailure>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let optional = [
        "action_url",
        "username_value",
        "signon_realm",
        "date_created",
        "date_last_used",
        "date_password_modified",
        "times_used",
        "blacklisted_by_user",
        "scheme",
        "password_type",
        "id",
        "password_value",
    ];
    warn_missing_optional(schema, "logins", &optional, stats, sink)?;
    let row_id = "l.rowid";
    let password_value = bounded_blob_expr(
        schema,
        "logins",
        "password_value",
        "l",
        MAX_ENCRYPTED_PASSWORD_BYTES,
    );
    let (password_present, password_bytes) =
        blob_presence_expr(schema, "logins", "password_value", "l");
    let fields = [
        "origin_url",
        "action_url",
        "username_value",
        "signon_realm",
        "date_created",
        "date_last_used",
        "date_password_modified",
        "times_used",
        "blacklisted_by_user",
        "scheme",
        "password_type",
        "id",
    ];
    let selected = fields
        .iter()
        .map(|field| expr(schema, "logins", field, "l"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT {row_id},{selected},{password_value},{password_present},{password_bytes} FROM logins l ORDER BY {row_id}"
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let origin_url: Option<String> = row.get(1)?;
        let Some(origin_url) = origin_url else {
            emit_warning(
                "MALFORMED_ROW",
                format!("login row {id} had a NULL origin_url and was skipped"),
                stats,
                sink,
            )?;
            continue;
        };
        let raw_created: Option<i64> = row.get(5)?;
        let raw_last_used: Option<i64> = row.get(6)?;
        let raw_modified: Option<i64> = row.get(7)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("login".into()));
        attributes.insert("url".into(), Value::String(origin_url.clone()));
        attributes.insert("origin_url".into(), Value::String(origin_url));
        insert_string(&mut attributes, "action_url", row.get(2)?);
        insert_string(&mut attributes, "username", row.get(3)?);
        insert_string(&mut attributes, "signon_realm", row.get(4)?);
        let normalized_created = add_i64_timestamp(
            &mut attributes,
            "created",
            raw_created,
            "logins.date_created",
            Encoding::WebkitMicroseconds,
            Some("raw_date_created"),
        );
        let normalized_last_used = add_i64_timestamp(
            &mut attributes,
            "last_used",
            raw_last_used,
            "logins.date_last_used",
            Encoding::WebkitMicroseconds,
            Some("raw_date_last_used"),
        );
        let normalized_modified = add_i64_timestamp(
            &mut attributes,
            "password_modified",
            raw_modified,
            "logins.date_password_modified",
            Encoding::WebkitMicroseconds,
            Some("raw_date_password_modified"),
        );
        if let Some(value) = &normalized_created {
            attributes.insert("date_created".into(), Value::String(value.clone()));
        }
        if let Some(value) = &normalized_last_used {
            attributes.insert("date_last_used".into(), Value::String(value.clone()));
        }
        if let Some(value) = normalized_modified {
            attributes.insert("date_password_modified".into(), Value::String(value));
        }
        insert_i64(&mut attributes, "times_used", row.get(8)?);
        insert_bool_i64(&mut attributes, "blacklisted_by_user", row.get(9)?);
        insert_i64(&mut attributes, "scheme", row.get(10)?);
        insert_i64(&mut attributes, "password_type", row.get(11)?);
        insert_i64(&mut attributes, "login_id", row.get(12)?);
        let password_value: Option<Vec<u8>> = row.get(13)?;
        let password_present: Option<i64> = row.get(14)?;
        let password_bytes: Option<i64> = row.get(15)?;
        insert_bool_i64(&mut attributes, "password_value_present", password_present);
        insert_i64(&mut attributes, "password_value_bytes", password_bytes);
        let mut emitted = false;
        if password_present.is_some_and(|value| value != 0) {
            emitted = decrypt_utf8_secret(
                decryptor,
                password_value,
                password_bytes,
                MAX_ENCRYPTED_PASSWORD_BYTES,
                MAX_PASSWORD_BYTES,
                "password",
                "credentials_decrypted",
                "decrypted_password",
                &mut attributes,
                decryption_warnings,
                stats,
                sink,
            )?;
        }

        emit_artifact(
            Artifact {
                artifact_type: "web.login".into(),
                category: "data".into(),
                timestamp: normalized_created.or(normalized_last_used),
                attributes,
                provenance: provenance(
                    input,
                    Some("logins"),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: if emitted {
                    "highly_sensitive"
                } else {
                    "private"
                }
                .into(),
            },
            "logins",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium login metadata", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn parse_password_notes(
    connection: &Connection,
    schema: &Schema,
    schema_version: Option<i64>,
    input: &InputMessage,
    context: &Map<String, Value>,
    decryptor: &PreparedDecryptor,
    decryption_warnings: &mut HashSet<DecryptFailure>,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    if !has_columns(schema, "password_notes", &["parent_id", "value"]) {
        emit_warning(
            "PARTIAL_SCHEMA",
            "password_notes omitted required parent_id or value columns",
            stats,
            sink,
        )?;
        return Ok(());
    }
    warn_missing_optional(
        schema,
        "password_notes",
        &["key", "date_created", "confidential"],
        stats,
        sink,
    )?;
    let value = bounded_blob_expr(
        schema,
        "password_notes",
        "value",
        "n",
        MAX_ENCRYPTED_PASSWORD_NOTE_BYTES,
    );
    let (present, bytes) = blob_presence_expr(schema, "password_notes", "value", "n");
    let (join, origin_url, username) = if column(schema, "logins", "id") {
        (
            "LEFT JOIN logins l ON l.id=n.parent_id",
            expr(schema, "logins", "origin_url", "l"),
            expr(schema, "logins", "username_value", "l"),
        )
    } else {
        ("", "NULL".into(), "NULL".into())
    };
    let sql = format!(
        "SELECT n.rowid,n.parent_id,{},{},{},{value},{present},{bytes},{origin_url},{username} FROM password_notes n {join} ORDER BY n.rowid",
        expr(schema, "password_notes", "key", "n"),
        expr(schema, "password_notes", "date_created", "n"),
        expr(schema, "password_notes", "confidential", "n"),
    );
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let parent_id: Option<i64> = row.get(1)?;
        let raw_created: Option<i64> = row.get(3)?;
        let encrypted_value: Option<Vec<u8>> = row.get(5)?;
        let value_present: Option<i64> = row.get(6)?;
        let value_bytes: Option<i64> = row.get(7)?;
        let origin_url: Option<String> = row.get(8)?;
        let username: Option<String> = row.get(9)?;
        let mut attributes = context.clone();
        attributes.insert("record_kind".into(), Value::String("password_note".into()));
        attributes.insert("name".into(), Value::String("Saved password note".into()));
        insert_i64(&mut attributes, "parent_login_id", parent_id);
        insert_string(&mut attributes, "key", row.get(2)?);
        insert_bool_i64(&mut attributes, "confidential", row.get(4)?);
        attributes.insert(
            "parent_login_found".into(),
            Value::Bool(origin_url.is_some()),
        );
        if let Some(origin_url) = origin_url {
            attributes.insert("url".into(), Value::String(origin_url.clone()));
            attributes.insert("origin_url".into(), Value::String(origin_url));
        }
        insert_string(&mut attributes, "username", username);
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "created",
            raw_created,
            "password_notes.date_created",
            Encoding::WebkitMicroseconds,
            Some("raw_date_created"),
        );
        if let Some(value) = &timestamp {
            attributes.insert("date_created".into(), Value::String(value.clone()));
        }
        insert_bool_i64(
            &mut attributes,
            "password_note_value_present",
            value_present,
        );
        insert_i64(&mut attributes, "password_note_value_bytes", value_bytes);
        let mut emitted = false;
        if value_present.is_some_and(|value| value != 0) {
            emitted = decrypt_utf8_secret(
                decryptor,
                encrypted_value,
                value_bytes,
                MAX_ENCRYPTED_PASSWORD_NOTE_BYTES,
                MAX_PASSWORD_NOTE_BYTES,
                "password_note",
                "password_note_decrypted",
                "decrypted_password_note",
                &mut attributes,
                decryption_warnings,
                stats,
                sink,
            )?;
        }
        emit_artifact(
            Artifact {
                artifact_type: "web.login".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some("password_notes"),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: if emitted {
                    "highly_sensitive"
                } else {
                    "private"
                }
                .into(),
            },
            "password_notes",
            config,
            stats,
            sink,
        )?;
        maybe_progress(stats, config, "Parsing Chromium password notes", sink)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decrypt_utf8_secret(
    decryptor: &PreparedDecryptor,
    encrypted: Option<Vec<u8>>,
    encrypted_bytes: Option<i64>,
    encrypted_limit: usize,
    plaintext_limit: usize,
    output_field: &str,
    emitted_flag: &str,
    omission_prefix: &str,
    attributes: &mut Map<String, Value>,
    warned: &mut HashSet<DecryptFailure>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<bool, PluginError> {
    let Some(encrypted) = encrypted else {
        if encrypted_bytes.is_some_and(|bytes| bytes > encrypted_limit as i64) {
            attributes.insert(
                "decryption_state".into(),
                Value::String("encrypted_value_exceeds_safe_limit".into()),
            );
            attributes.insert(
                "decryption_limit_bytes".into(),
                Value::from(encrypted_limit as u64),
            );
        }
        return Ok(false);
    };
    match decryptor.decrypt(&encrypted) {
        Ok(value) => Ok(insert_decrypted_utf8(
            attributes,
            value,
            plaintext_limit,
            output_field,
            emitted_flag,
            omission_prefix,
        )),
        Err(failure) => {
            record_decryption_failure(failure, attributes, warned, stats, sink)?;
            Ok(false)
        }
    }
}

fn insert_decrypted_utf8(
    attributes: &mut Map<String, Value>,
    decrypted: DecryptedValue,
    plaintext_limit: usize,
    output_field: &str,
    emitted_flag: &str,
    omission_prefix: &str,
) -> bool {
    attributes.insert(
        "decryption_method".into(),
        Value::String(decrypted.method.into()),
    );
    attributes.insert(
        "decryption_authenticated".into(),
        Value::Bool(decrypted.authenticated),
    );
    if decrypted.plaintext.len() > plaintext_limit {
        attributes.insert(
            "decryption_state".into(),
            Value::String("decrypted_value_omitted".into()),
        );
        attributes.insert(format!("{omission_prefix}_omitted"), Value::Bool(true));
        attributes.insert(
            format!("{omission_prefix}_omission_reason"),
            Value::String("exceeds_safe_limit".into()),
        );
        return false;
    }
    match std::str::from_utf8(&decrypted.plaintext) {
        Ok(value) => {
            attributes.insert("decryption_state".into(), Value::String("decrypted".into()));
            attributes.insert(emitted_flag.into(), Value::Bool(true));
            attributes.insert(output_field.into(), Value::String(value.to_owned()));
            attributes.insert("secret_fields".into(), serde_json::json!([output_field]));
            true
        }
        Err(_) => {
            attributes.insert(
                "decryption_state".into(),
                Value::String("decrypted_value_omitted".into()),
            );
            attributes.insert(format!("{omission_prefix}_omitted"), Value::Bool(true));
            attributes.insert(
                format!("{omission_prefix}_omission_reason"),
                Value::String("invalid_utf8".into()),
            );
            false
        }
    }
}

fn record_decryption_failure(
    failure: DecryptFailure,
    attributes: &mut Map<String, Value>,
    warned: &mut HashSet<DecryptFailure>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    attributes.insert(
        "decryption_state".into(),
        Value::String(failure.state().into()),
    );
    if warned.insert(failure)
        && let Some((code, message)) = failure.warning()
    {
        emit_warning(code, message, stats, sink)?;
    }
    Ok(())
}

fn bounded_blob_expr(
    schema: &Schema,
    table: &str,
    column_name: &str,
    alias: &str,
    limit: usize,
) -> String {
    if column(schema, table, column_name) {
        format!(
            "CASE WHEN length({alias}.\"{column_name}\")<={limit} THEN CAST({alias}.\"{column_name}\" AS BLOB) ELSE NULL END"
        )
    } else {
        "NULL".into()
    }
}
