use std::{
    collections::HashSet,
    sync::atomic::{AtomicBool, Ordering},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    decrypt::{DecryptFailure, PreparedDecryptor},
    input::{App, Kind, ValidatedInput, profile_path, source_path, validate},
    leveldb::{RawEntry, parse_leveldb},
    model::{
        Artifact, ArtifactSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig, ParseStats,
        PluginError, RunSecrets, Warning,
    },
    signal::parse_signal_config,
    sqlite::parse_sqlite_store,
};

const DISCORD_MARKER: &[u8] = b"dQw4w9WgXcQ:";
const MAX_MARKER_BASE64_BYTES: usize = 2 * 1024 * 1024;
const MAX_DISCORD_TOKEN_BYTES: usize = 16 * 1024;

pub fn parse_input(
    input: &InputMessage,
    config: ParseConfig,
    secrets: &RunSecrets,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let validated = validate(input, config)?;
    // The validated Local State companion establishes one atomic Electron
    // profile group even when its encrypted key is not itself persisted.
    let _local_state = &validated.local_state;
    match validated.classification.kind {
        Kind::Cookies | Kind::Logins => {
            parse_sqlite_store(input, &validated, config, secrets, cancelled, sink)
        }
        Kind::LevelDb => parse_leveldb_secrets(input, &validated, config, secrets, cancelled, sink),
        Kind::SignalConfig => {
            parse_signal_config(input, &validated, config, secrets, cancelled, sink)
        }
    }
}

fn parse_leveldb_secrets(
    input: &InputMessage,
    validated: &ValidatedInput,
    config: ParseConfig,
    secrets: &RunSecrets,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let parsed = parse_leveldb(input, &validated.leveldb_members, config, cancelled)?;
    let mut stats = ParseStats {
        bytes_read: validated.total_bytes,
        records_seen: parsed.records_scanned,
        ..Default::default()
    };
    for warning in parsed.warnings {
        emit_warning(input, &warning.code, warning.message, &mut stats, sink)?;
    }
    if validated.classification.app != App::Discord {
        let mut attributes = credential_base(
            input,
            validated.classification.app,
            "leveldb_credentials",
            "leveldb",
        );
        attributes.insert("state".into(), json!("unsupported"));
        attributes.insert(
            "reason".into(),
            json!("app_leveldb_credential_format_not_safely_parsed"),
        );
        attributes.insert(
            "leveldb_records_scanned".into(),
            json!(parsed.records_scanned),
        );
        emit_artifact(
            input,
            credential_artifact(input, attributes, "leveldb_inventory", None),
            config,
            &mut stats,
            sink,
        )?;
        return Ok(stats);
    }
    let decryptor = PreparedDecryptor::new(input, secrets);
    let mut seen_envelopes = HashSet::<[u8; 32]>::new();
    let mut seen_tokens = HashSet::<[u8; 32]>::new();
    let mut warned_failures = HashSet::<DecryptFailure>::new();
    let mut candidates = 0_u64;
    for entry in parsed.entries {
        check_cancelled(cancelled)?;
        if entry.deleted || entry.value_truncated {
            continue;
        }
        for encoded in marker_payloads(&entry.value) {
            candidates += 1;
            let decoded = match STANDARD.decode(encoded) {
                Ok(value) if value.len() <= config.max_secret_bytes.saturating_add(128) => {
                    Zeroizing::new(value)
                }
                _ => {
                    emit_discord_state(
                        input,
                        &entry,
                        "invalid_ciphertext",
                        None,
                        config,
                        &mut stats,
                        sink,
                    )?;
                    continue;
                }
            };
            let envelope_id: [u8; 32] = Sha256::digest(decoded.as_slice()).into();
            if !seen_envelopes.insert(envelope_id) {
                continue;
            }
            match decryptor.decrypt_discord_token(&decoded) {
                Ok(value) => {
                    if value.plaintext.len() > MAX_DISCORD_TOKEN_BYTES
                        || !plausible_token(&value.plaintext)
                    {
                        emit_discord_state(
                            input,
                            &entry,
                            "decrypted_value_rejected",
                            Some((value.method, value.authenticated)),
                            config,
                            &mut stats,
                            sink,
                        )?;
                        continue;
                    }
                    let token_id: [u8; 32] = Sha256::digest(value.plaintext.as_slice()).into();
                    if !seen_tokens.insert(token_id) {
                        continue;
                    }
                    let token = std::str::from_utf8(&value.plaintext).map_err(|_| {
                        PluginError::CorruptLevelDb(
                            "authenticated Discord token was not UTF-8".into(),
                        )
                    })?;
                    let mut attributes =
                        credential_base(input, App::Discord, "auth_token", "leveldb");
                    attributes.insert("state".into(), json!("recovered"));
                    attributes.insert("value".into(), json!(token));
                    attributes.insert("secret_fields".into(), json!(["value"]));
                    attributes.insert("decryption_method".into(), json!(value.method));
                    attributes.insert(
                        "decryption_authenticated".into(),
                        json!(value.authenticated),
                    );
                    attributes.insert("leveldb_container".into(), json!(entry.container.as_str()));
                    attributes.insert("leveldb_value_bytes".into(), json!(entry.value_bytes));
                    emit_artifact(
                        input,
                        credential_artifact(input, attributes, "leveldb_entry", Some(&entry)),
                        config,
                        &mut stats,
                        sink,
                    )?;
                }
                Err(failure) => {
                    emit_discord_state(
                        input,
                        &entry,
                        failure.state(),
                        None,
                        config,
                        &mut stats,
                        sink,
                    )?;
                    if warned_failures.insert(failure)
                        && let Some((code, message)) = failure.warning()
                    {
                        emit_warning(input, code, message, &mut stats, sink)?;
                    }
                }
            }
        }
    }
    if candidates == 0 {
        let mut attributes = credential_base(input, App::Discord, "auth_token", "leveldb");
        attributes.insert("state".into(), json!("no_supported_marker_observed"));
        attributes.insert(
            "leveldb_records_scanned".into(),
            json!(parsed.records_scanned),
        );
        emit_artifact(
            input,
            credential_artifact(input, attributes, "leveldb_inventory", None),
            config,
            &mut stats,
            sink,
        )?;
    }
    Ok(stats)
}

fn marker_payloads(value: &[u8]) -> Vec<&[u8]> {
    let mut output = Vec::new();
    let mut cursor = 0;
    while let Some(relative) = value[cursor..]
        .windows(DISCORD_MARKER.len())
        .position(|window| window == DISCORD_MARKER)
    {
        let start = cursor + relative + DISCORD_MARKER.len();
        let mut end = start;
        while end < value.len() && end - start < MAX_MARKER_BASE64_BYTES && is_base64(value[end]) {
            end += 1;
        }
        if end > start && end - start < MAX_MARKER_BASE64_BYTES {
            output.push(&value[start..end]);
        }
        cursor = end.max(start.saturating_add(1));
        if cursor >= value.len() {
            break;
        }
    }
    output
}

fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')
}

fn plausible_token(value: &[u8]) -> bool {
    (32..=MAX_DISCORD_TOKEN_BYTES).contains(&value.len())
        && value
            .iter()
            .all(|byte| byte.is_ascii_graphic() && !byte.is_ascii_whitespace())
}

fn emit_discord_state(
    input: &InputMessage,
    entry: &RawEntry,
    state: &str,
    method: Option<(&str, bool)>,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    let mut attributes = credential_base(input, App::Discord, "auth_token", "leveldb");
    attributes.insert("state".into(), json!(state));
    attributes.insert("leveldb_container".into(), json!(entry.container.as_str()));
    attributes.insert("leveldb_value_bytes".into(), json!(entry.value_bytes));
    if let Some((method, authenticated)) = method {
        attributes.insert("decryption_method".into(), json!(method));
        attributes.insert("decryption_authenticated".into(), json!(authenticated));
    }
    emit_artifact(
        input,
        credential_artifact(input, attributes, "leveldb_entry", Some(entry)),
        config,
        stats,
        sink,
    )
}

fn credential_base(input: &InputMessage, app: App, kind: &str, store: &str) -> Map<String, Value> {
    Map::from_iter([
        ("app".into(), json!(app.as_str())),
        ("credential_kind".into(), json!(kind)),
        ("source_store".into(), json!(store)),
        ("profile_path".into(), json!(profile_path(input, app))),
    ])
}

fn credential_artifact(
    input: &InputMessage,
    attributes: Map<String, Value>,
    locator: &str,
    entry: Option<&RawEntry>,
) -> Artifact {
    let mut provenance = json!({"source":source_path(input),"parser":PLUGIN_ID,"parserVersion":PLUGIN_VERSION,"locator":locator});
    if let Some(entry) = entry {
        provenance["member"] = json!(entry.source);
        provenance["byteOffset"] = json!(entry.byte_offset);
        provenance["entryIndex"] = json!(entry.entry_index);
        provenance["sequence"] = json!(entry.sequence);
    }
    Artifact {
        artifact_type: "app.credential".into(),
        category: "identity".into(),
        timestamp: None,
        attributes,
        provenance,
        sensitivity: "secret".into(),
    }
}

pub(crate) fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn emit_artifact(
    input: &InputMessage,
    artifact: Artifact,
    config: ParseConfig,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts >= config.max_artifacts {
        return Err(PluginError::ArtifactLimit(config.max_artifacts));
    }
    sink.artifact(&input.input_id, artifact)?;
    stats.artifacts += 1;
    if stats.artifacts.is_multiple_of(config.progress_interval) {
        sink.progress(
            &input.input_id,
            stats.artifacts,
            None,
            "Recovering Electron chat credentials",
        )?;
    }
    Ok(())
}

pub(crate) fn emit_warning(
    input: &InputMessage,
    code: &str,
    message: impl Into<String>,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    sink.warning(
        &input.input_id,
        Warning {
            code: code.into(),
            message: message.into(),
        },
    )?;
    stats.warnings += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes_gcm::{
        Aes256Gcm, Nonce,
        aead::{Aead, KeyInit},
    };
    use zeroize::Zeroizing;

    #[test]
    fn marker_scanner_does_not_accept_unbounded_or_delimited_data() {
        let values = marker_payloads(b"prefix dQw4w9WgXcQ:dmFsdWU=\" suffix");
        assert_eq!(values, vec![b"dmFsdWU=".as_slice()]);
        assert!(marker_payloads(b"dQw4w9WgXcQ:").is_empty());
    }

    #[test]
    fn recovered_discord_token_has_exact_secret_contract() {
        let key = [9_u8; 32];
        let nonce = [2_u8; 12];
        let cipher = Aes256Gcm::new_from_slice(&key).unwrap();
        let token = b"synthetic.discord.token.with.safe.length";
        let mut envelope = b"v10".to_vec();
        envelope.extend(nonce);
        envelope.extend(
            cipher
                .encrypt(Nonce::from_slice(&nonce), token.as_slice())
                .unwrap(),
        );
        let encoded = STANDARD.encode(envelope);
        let entry = RawEntry {
            key: b"token".to_vec(),
            value: [DISCORD_MARKER, encoded.as_bytes()].concat(),
            value_bytes: encoded.len() + DISCORD_MARKER.len(),
            value_truncated: false,
            deleted: false,
            sequence: 1,
            source: "000001.log".into(),
            container: crate::leveldb::LevelDbContainer::Log,
            byte_offset: 0,
            entry_index: 0,
        };
        let input = InputMessage {
            input_id: "x".into(),
            object_id: None,
            staged_path: "CURRENT".into(),
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("/home/a/.config/discord/Local Storage/leveldb/CURRENT"),
            )]),
        };
        let decryptor = PreparedDecryptor::new(
            &input,
            &RunSecrets {
                decrypt: true,
                platform: crate::model::ElectronPlatform::Linux,
                master_key: Zeroizing::new(key.to_vec()),
                ..RunSecrets::default()
            },
        );
        let encoded = marker_payloads(&entry.value)[0];
        let decoded = STANDARD.decode(encoded).unwrap();
        let value = decryptor.decrypt_discord_token(&decoded).unwrap();
        assert_eq!(value.plaintext.as_slice(), token);
        let mut attrs = credential_base(&input, App::Discord, "auth_token", "leveldb");
        attrs.insert("state".into(), json!("recovered"));
        attrs.insert(
            "value".into(),
            json!(std::str::from_utf8(&value.plaintext).unwrap()),
        );
        attrs.insert("secret_fields".into(), json!(["value"]));
        let artifact = credential_artifact(&input, attrs, "leveldb_entry", Some(&entry));
        assert_eq!(artifact.attributes["secret_fields"], json!(["value"]));
        assert_eq!(artifact.sensitivity, "secret");
        assert!(
            !artifact
                .provenance
                .to_string()
                .contains("synthetic.discord")
        );
    }
}
