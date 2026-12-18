use std::{
    collections::HashSet,
    sync::atomic::{AtomicBool, Ordering},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    input,
    leveldb::{self, infer_store_hint},
    model::{
        APP_NAME, Artifact, ArtifactSink, InputMessage, PLUGIN_ID, PLUGIN_VERSION, ParseConfig,
        ParseStats, PluginError,
    },
    teams::{RecordContext, extract_records},
    v8::decode_leveldb_value,
};

pub fn parse_input(
    input_msg: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;

    let validated = input::validate(input_msg, config)?;
    let mut stats = ParseStats {
        bytes_read: validated.total_bytes,
        ..ParseStats::default()
    };

    for warning in validated.warnings {
        check_cancelled(cancelled)?;
        sink.warning(&input_msg.input_id, warning)?;
        stats.warnings += 1;
    }

    let ldb = leveldb::parse_leveldb(input_msg, &validated.members, config, cancelled)?;
    stats.files_scanned = ldb.files_scanned;
    stats.records_seen = ldb.records_scanned;

    for warning in ldb.warnings {
        check_cancelled(cancelled)?;
        sink.warning(&input_msg.input_id, warning)?;
        stats.warnings += 1;
    }

    let total_entries = ldb.entries.len() as u64;
    let mut seen_keys = HashSet::<String>::new();

    for (idx, entry) in ldb.entries.iter().enumerate() {
        check_cancelled(cancelled)?;

        if config.progress_interval > 0
            && idx > 0
            && (idx as u64).is_multiple_of(config.progress_interval)
        {
            sink.progress(
                &input_msg.input_id,
                idx as u64,
                Some(total_entries),
                "scanning Teams v2 LevelDB records",
            )?;
        }

        let Some(decoded) = decode_leveldb_value(&entry.value) else {
            continue;
        };

        let key_sha256 = hex::encode(Sha256::digest(&entry.key));
        let store_hint = infer_store_hint(&entry.key, &ldb.store_names);
        let ctx = RecordContext {
            store_hint: store_hint.as_deref(),
            tombstoned: entry.tombstoned,
            tombstone_sequence: entry.tombstone_sequence,
            key_sha256: &key_sha256,
        };

        for value in &decoded.values {
            check_cancelled(cancelled)?;
            let records = extract_records(value, ctx);
            for record in records {
                check_cancelled(cancelled)?;
                if !seen_keys.insert(record.dedup_key) {
                    continue;
                }
                if stats.artifacts >= config.max_artifacts {
                    return Err(PluginError::ArtifactLimit(config.max_artifacts));
                }

                let mut prov = Map::new();
                prov.insert("parser".into(), json!(PLUGIN_ID));
                prov.insert("parserVersion".into(), json!(PLUGIN_VERSION));
                prov.insert("app".into(), json!(APP_NAME));
                prov.insert("source".into(), json!(validated.source_path));
                prov.insert("memberFile".into(), json!(entry.source));
                prov.insert("container".into(), json!(entry.container.as_str()));
                prov.insert("sequence".into(), json!(entry.sequence));
                prov.insert("byteOffset".into(), json!(entry.byte_offset));
                prov.insert("entryIndex".into(), json!(entry.entry_index));
                prov.insert("keySha256".into(), json!(key_sha256));
                prov.insert("encoding".into(), json!(decoded.encoding.as_str()));
                prov.insert("tombstoned".into(), json!(entry.tombstoned));
                if let Some(seq) = entry.tombstone_sequence {
                    prov.insert("tombstoneSequence".into(), json!(seq));
                }
                if let Some(ref store) = store_hint {
                    prov.insert("store".into(), json!(store));
                }
                if let Some(ref manifest) = validated.manifest_name {
                    prov.insert("manifest".into(), json!(manifest));
                }
                if let Some(ref sub) = record.sub_locator {
                    prov.insert("subLocator".into(), json!(sub));
                }
                if entry.value_truncated {
                    prov.insert("valueTruncated".into(), json!(true));
                }

                let artifact = Artifact {
                    artifact_type: record.artifact_type.to_owned(),
                    category: "communications".into(),
                    timestamp: record.timestamp,
                    sensitivity: "private".into(),
                    attributes: record.attributes,
                    provenance: Value::Object(prov),
                };

                sink.artifact(&input_msg.input_id, artifact)?;
                stats.artifacts += 1;
                match record.artifact_type {
                    "chat.message" => stats.messages += 1,
                    "chat.conversation" => stats.conversations += 1,
                    "chat.contact" => stats.contacts += 1,
                    "chat.call" => stats.calls += 1,
                    "chat.attachment" => stats.attachments += 1,
                    _ => {}
                }
            }
        }
    }

    Ok(stats)
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
