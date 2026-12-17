use std::sync::atomic::AtomicBool;

use serde_json::{Map, Value};

use crate::{
    model::{
        Artifact, InputMessage, ParseConfig, ParseStats, PluginError, provenance, source_name,
    },
    parser::{ArtifactSink, check_cancelled, emit_artifact},
};

pub fn is_credential_metadata_path(lower_path: &str) -> bool {
    let path = lower_path.replace('\\', "/");
    path.contains("/microsoft/protect/")
        || path.contains("/microsoft/credentials/")
        || path.contains("/microsoft/vault/")
}

pub fn parse_credential_metadata_file(
    input: &InputMessage,
    size: u64,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source = source_name(input).replace('\\', "/");
    let lower = source.to_ascii_lowercase();
    let file_name = source.rsplit('/').next().unwrap_or_default();
    let mut stats = ParseStats::default();
    stats.records_seen = 1;

    if file_name.is_empty() || lower.ends_with("-slack") {
        return Ok(stats);
    }

    let (kind, identifier_kind) = if lower.contains("/microsoft/protect/") {
        ("dpapi_master_key_file", "master_key_file_id")
    } else if lower.contains("/microsoft/credentials/") {
        ("credential_manager_file", "credential_file_id")
    } else if lower.contains("/microsoft/vault/") {
        let kind = if lower.ends_with(".vpol") {
            "vault_policy_file"
        } else if lower.ends_with(".vcrd") {
            "vault_record_file"
        } else {
            "vault_metadata_file"
        };
        (kind, "vault_file_id")
    } else {
        return Ok(stats);
    };

    let mut attributes = Map::new();
    attributes.insert("protection_kind".into(), Value::String(kind.into()));
    attributes.insert(
        identifier_kind.into(),
        Value::String(truncate(file_name, config.max_text_bytes)),
    );
    attributes.insert(
        "source_path".into(),
        Value::String(truncate(&source, config.max_text_bytes)),
    );
    attributes.insert("file_size_raw".into(), Value::String(size.to_string()));
    attributes.insert("content_read".into(), Value::Bool(false));
    attributes.insert("secret_material_emitted".into(), Value::Bool(false));
    attributes.insert("interpretation".into(), Value::String("metadata-only presence record; no credential, key, encrypted blob, or vault record content was read".into()));
    if let Some(sid) = sid_from_protect_path(&source) {
        attributes.insert("profile_sid".into(), Value::String(sid));
    }

    emit_artifact(
        Artifact {
            artifact_type: "os.credential_protection".into(),
            category: "data".into(),
            timestamp: None,
            attributes,
            provenance: provenance(
                input,
                "windows-credential-metadata-file",
                format!("file:{source}"),
                "windows-credential-metadata/v1",
                Some(0),
                Some(size),
            ),
            sensitivity: "restricted".into(),
        },
        config,
        &mut stats,
        sink,
    )?;
    Ok(stats)
}

fn sid_from_protect_path(path: &str) -> Option<String> {
    let mut iter = path.split('/');
    while let Some(part) = iter.next() {
        if part.eq_ignore_ascii_case("Protect") {
            let candidate = iter.next()?;
            return (candidate.len() >= 4
                && candidate.is_char_boundary(4)
                && candidate[..4].eq_ignore_ascii_case("S-1-"))
            .then(|| candidate.to_owned());
        }
    }
    None
}

fn truncate(value: &str, max: usize) -> String {
    if value.len() <= max {
        return value.to_owned();
    }
    let mut end = max;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_metadata_paths_and_extracts_sid() {
        let path = "Users/A/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/01234567-89ab-cdef-0123-456789abcdef";
        assert!(is_credential_metadata_path(&path.to_ascii_lowercase()));
        assert_eq!(sid_from_protect_path(path).as_deref(), Some("S-1-5-21-1"));
    }
}
