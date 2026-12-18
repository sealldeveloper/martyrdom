use std::{
    collections::HashSet,
    sync::{Arc, atomic::AtomicBool},
};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    Artifact, ArtifactSink, InputMessage, ParseConfig, ParseStats, PluginError,
    decrypt::{ChromiumDecryptConfig, DecryptFailure, DecryptedValue, PreparedDecryptor},
    model::{browser_context, provenance},
    parser::{check_cancelled, emit_artifact, emit_warning, maybe_progress},
    sqlite::{
        blob_presence_expr, column, expr, has_columns, insert_bool_i64, insert_i64, insert_string,
        open, warn_missing_companions, warn_missing_optional,
    },
    timestamp::{Encoding, add_i64_timestamp},
};

const MAX_COOKIE_VALUE_BYTES: usize = 1024 * 1024;
const MAX_ENCRYPTED_VALUE_BYTES: usize = MAX_COOKIE_VALUE_BYTES + 64;

pub(crate) fn parse_cookies(
    input: &InputMessage,
    config: ParseConfig,
    decrypt: ChromiumDecryptConfig<'_>,
    cancelled: &Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let (connection, schema, schema_version) = open(input)?;
    let mut stats = ParseStats::default();
    if !has_columns(&schema, "cookies", &["host_key", "name"]) {
        emit_warning(
            "PARTIAL_SCHEMA",
            "Cookies database had no usable cookies(host_key, name) schema",
            &mut stats,
            sink,
        )?;
        warn_missing_companions(input, &mut stats, sink)?;
        return Ok(stats);
    }

    let optional = [
        "creation_utc",
        "value",
        "path",
        "expires_utc",
        "last_access_utc",
        "is_secure",
        "is_httponly",
        "has_expires",
        "is_persistent",
        "priority",
        "samesite",
        "source_scheme",
        "source_port",
        "top_frame_site_key",
        "encrypted_value",
    ];
    warn_missing_optional(&schema, "cookies", &optional, &mut stats, sink)?;
    let row_id = "c.rowid";
    let (plaintext_value, plaintext_present, plaintext_bytes): (String, String, String) = if column(
        &schema, "cookies", "value",
    ) {
        (
            format!(
                "CASE WHEN length(CAST(c.\"value\" AS BLOB))<={MAX_COOKIE_VALUE_BYTES} THEN CAST(c.\"value\" AS BLOB) ELSE NULL END"
            ),
            "CASE WHEN c.\"value\" IS NOT NULL THEN 1 ELSE 0 END".into(),
            "length(CAST(c.\"value\" AS BLOB))".into(),
        )
    } else {
        ("NULL".into(), "NULL".into(), "NULL".into())
    };
    let encrypted_value = if column(&schema, "cookies", "encrypted_value") {
        format!(
            "CASE WHEN length(c.\"encrypted_value\")<={MAX_ENCRYPTED_VALUE_BYTES} THEN c.\"encrypted_value\" ELSE NULL END"
        )
    } else {
        "NULL".into()
    };
    let (encrypted_present, encrypted_bytes) =
        blob_presence_expr(&schema, "cookies", "encrypted_value", "c");
    let fields = [
        "creation_utc",
        "host_key",
        "name",
        "path",
        "expires_utc",
        "last_access_utc",
        "is_secure",
        "is_httponly",
        "has_expires",
        "is_persistent",
        "priority",
        "samesite",
        "source_scheme",
        "source_port",
        "top_frame_site_key",
    ];
    let selected = fields
        .iter()
        .map(|field| expr(&schema, "cookies", field, "c"))
        .collect::<Vec<_>>()
        .join(",");
    let sql = format!(
        "SELECT {row_id},{selected},{plaintext_value},{plaintext_present},{plaintext_bytes},{encrypted_value},{encrypted_present},{encrypted_bytes} FROM cookies c ORDER BY {row_id}"
    );
    let context = browser_context(input);
    let store = cookie_store(input);
    let decryptor = PreparedDecryptor::new_with_cancel(input, decrypt, cancelled);
    let mut decryption_warnings = HashSet::new();
    let mut statement = connection.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        check_cancelled(cancelled)?;
        let id: i64 = row.get(0)?;
        let raw_created: Option<i64> = row.get(1)?;
        let host: Option<String> = row.get(2)?;
        let name: Option<String> = row.get(3)?;
        let path: Option<String> = row.get(4)?;
        let raw_expires: Option<i64> = row.get(5)?;
        let raw_last_access: Option<i64> = row.get(6)?;
        let plaintext_value: Option<Vec<u8>> = row.get(16)?;
        let plaintext_present: Option<i64> = row.get(17)?;
        let plaintext_bytes: Option<i64> = row.get(18)?;
        let encrypted_value: Option<Vec<u8>> = row.get(19)?;
        let encrypted_present: Option<i64> = row.get(20)?;
        let encrypted_bytes: Option<i64> = row.get(21)?;
        let (Some(host), Some(name)) = (host, name) else {
            emit_warning(
                "MALFORMED_ROW",
                format!("cookie row {id} had a NULL host or name and was skipped"),
                &mut stats,
                sink,
            )?;
            continue;
        };

        let mut attributes = context.clone();
        attributes.insert("host".into(), Value::String(host.clone()));
        attributes.insert("name".into(), Value::String(name));
        insert_string(&mut attributes, "path", path);
        attributes.insert("cookie_store".into(), Value::String(store.into()));
        let timestamp = add_i64_timestamp(
            &mut attributes,
            "creation",
            raw_created,
            "cookies.creation_utc",
            Encoding::WebkitMicroseconds,
            Some("raw_creation_utc"),
        );
        let normalized_expires = add_i64_timestamp(
            &mut attributes,
            "expiry",
            raw_expires,
            "cookies.expires_utc",
            Encoding::WebkitMicroseconds,
            Some("raw_expires_utc"),
        );
        let normalized_access = add_i64_timestamp(
            &mut attributes,
            "last_access",
            raw_last_access,
            "cookies.last_access_utc",
            Encoding::WebkitMicroseconds,
            Some("raw_last_access_utc"),
        );
        if let Some(value) = normalized_expires {
            attributes.insert("expires".into(), Value::String(value));
        }
        if let Some(value) = normalized_access {
            attributes.insert("last_access".into(), Value::String(value));
        }
        insert_bool_i64(&mut attributes, "is_secure", row.get(7)?);
        insert_bool_i64(&mut attributes, "is_httponly", row.get(8)?);
        insert_bool_i64(&mut attributes, "has_expires", row.get(9)?);
        insert_bool_i64(&mut attributes, "is_persistent", row.get(10)?);
        insert_i64(&mut attributes, "priority", row.get(11)?);
        insert_i64(&mut attributes, "samesite", row.get(12)?);
        insert_i64(&mut attributes, "source_scheme", row.get(13)?);
        insert_i64(&mut attributes, "source_port", row.get(14)?);
        insert_string(&mut attributes, "top_frame_site_key", row.get(15)?);
        insert_bool_i64(
            &mut attributes,
            "plaintext_value_present",
            plaintext_present,
        );
        insert_i64(&mut attributes, "plaintext_value_bytes", plaintext_bytes);
        if let Some(value) = plaintext_value {
            match String::from_utf8(value) {
                Ok(value) => {
                    attributes.insert("value".into(), Value::String(value));
                    attributes.insert("secret_fields".into(), serde_json::json!(["value"]));
                }
                Err(_) => {
                    attributes.insert("plaintext_value_omitted".into(), Value::Bool(true));
                    attributes.insert(
                        "plaintext_value_omission_reason".into(),
                        Value::String("invalid_utf8".into()),
                    );
                }
            }
        } else if plaintext_bytes.is_some_and(|bytes| bytes > MAX_COOKIE_VALUE_BYTES as i64) {
            attributes.insert("plaintext_value_omitted".into(), Value::Bool(true));
            attributes.insert(
                "plaintext_value_omission_reason".into(),
                Value::String("exceeds_safe_limit".into()),
            );
            attributes.insert(
                "plaintext_value_limit_bytes".into(),
                Value::from(MAX_COOKIE_VALUE_BYTES as u64),
            );
        }
        insert_bool_i64(
            &mut attributes,
            "encrypted_value_present",
            encrypted_present,
        );
        insert_i64(&mut attributes, "encrypted_value_bytes", encrypted_bytes);
        let needs_decryption =
            encrypted_present.is_some_and(|value| value != 0) && plaintext_bytes.unwrap_or(0) == 0;
        if needs_decryption {
            // Encrypted Chromium rows normally store an empty placeholder in
            // cookies.value. Do not expose that placeholder as a recovered value
            // when the encrypted value cannot produce bounded UTF-8.
            attributes.remove("value");
            if let Some(encrypted_value) = encrypted_value {
                match decryptor.decrypt(&encrypted_value) {
                    Ok(mut decrypted) => {
                        let digest = Sha256::digest(host.as_bytes());
                        let has_host_digest = decrypted.plaintext.len() >= digest.len()
                            && decrypted.plaintext[..digest.len()] == digest[..];
                        match schema_version {
                            Some(version) if version >= 24 => {
                                if !has_host_digest {
                                    record_decryption_failure(
                                        DecryptFailure::AuthenticationFailed,
                                        &mut attributes,
                                        &mut decryption_warnings,
                                        &mut stats,
                                        sink,
                                    )?;
                                } else {
                                    decrypted.plaintext.drain(..digest.len());
                                    insert_decrypted_cookie(&mut attributes, decrypted);
                                }
                            }
                            Some(_) => insert_decrypted_cookie(&mut attributes, decrypted),
                            None if has_host_digest => {
                                decrypted.plaintext.drain(..digest.len());
                                insert_decrypted_cookie(&mut attributes, decrypted);
                            }
                            None => {
                                attributes.insert(
                                    "decryption_state".into(),
                                    Value::String("schema_version_unknown".into()),
                                );
                                if decryption_warnings.insert(DecryptFailure::AuthenticationFailed)
                                {
                                    emit_warning(
                                        "COOKIE_SCHEMA_VERSION_UNKNOWN",
                                        "Encrypted Chromium cookie plaintext was withheld because the schema version was unavailable and no host-binding digest was present",
                                        &mut stats,
                                        sink,
                                    )?;
                                }
                            }
                        }
                    }
                    Err(failure) => record_decryption_failure(
                        failure,
                        &mut attributes,
                        &mut decryption_warnings,
                        &mut stats,
                        sink,
                    )?,
                }
            } else if encrypted_bytes.is_some_and(|bytes| bytes > MAX_ENCRYPTED_VALUE_BYTES as i64)
            {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("encrypted_value_exceeds_safe_limit".into()),
                );
                attributes.insert(
                    "decryption_limit_bytes".into(),
                    Value::from(MAX_ENCRYPTED_VALUE_BYTES as u64),
                );
            }
        }

        let contains_secret = plaintext_present.is_some_and(|value| value != 0)
            || encrypted_present.is_some_and(|value| value != 0);
        emit_artifact(
            Artifact {
                artifact_type: "web.cookie".into(),
                category: "data".into(),
                timestamp,
                attributes,
                provenance: provenance(
                    input,
                    Some("cookies"),
                    Some(id.into()),
                    schema_version,
                    None,
                ),
                sensitivity: if contains_secret { "secret" } else { "private" }.into(),
            },
            "cookies",
            config,
            &mut stats,
            sink,
        )?;
        maybe_progress(&stats, config, "Parsing Chromium cookies", sink)?;
    }
    warn_missing_companions(input, &mut stats, sink)?;
    Ok(stats)
}

fn insert_decrypted_cookie(
    attributes: &mut serde_json::Map<String, Value>,
    decrypted: DecryptedValue,
) {
    attributes.insert(
        "decryption_method".into(),
        Value::String(decrypted.method.into()),
    );
    attributes.insert(
        "decryption_authenticated".into(),
        Value::Bool(decrypted.authenticated),
    );
    if decrypted.plaintext.len() > MAX_COOKIE_VALUE_BYTES {
        attributes.insert(
            "decryption_state".into(),
            Value::String("decrypted_value_omitted".into()),
        );
        attributes.insert("decrypted_value_omitted".into(), Value::Bool(true));
        attributes.insert(
            "decrypted_value_omission_reason".into(),
            Value::String("exceeds_safe_limit".into()),
        );
        return;
    }
    match std::str::from_utf8(&decrypted.plaintext) {
        Ok(value) => {
            attributes.insert("decryption_state".into(), Value::String("decrypted".into()));
            attributes.insert("value_decrypted".into(), Value::Bool(true));
            attributes.insert("value".into(), Value::String(value.to_owned()));
            attributes.insert("secret_fields".into(), serde_json::json!(["value"]));
        }
        Err(_) => {
            attributes.insert(
                "decryption_state".into(),
                Value::String("decrypted_value_omitted".into()),
            );
            attributes.insert("decrypted_value_omitted".into(), Value::Bool(true));
            attributes.insert(
                "decrypted_value_omission_reason".into(),
                Value::String("invalid_utf8".into()),
            );
        }
    }
}

fn record_decryption_failure(
    failure: DecryptFailure,
    attributes: &mut serde_json::Map<String, Value>,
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

fn cookie_store(input: &InputMessage) -> &'static str {
    let source = input
        .metadata
        .get("source_path")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .replace('\\', "/")
        .to_ascii_lowercase();
    if source.ends_with("/extension cookies") || source.contains("/extension cookies/") {
        "extension"
    } else if source.ends_with("/safe browsing cookies")
        || source.contains("/safe browsing cookies/")
    {
        "safe_browsing"
    } else if source.contains("/network/")
        || source.ends_with("/network cookies")
        || source.contains("/network cookies/")
    {
        "network"
    } else {
        "profile"
    }
}
