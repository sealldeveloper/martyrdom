//! Opt-in, bounded offline OneDrive ODL binary telemetry log parser and
//! AES-128-CBC (`general.keystore`) string de-obfuscator.

pub mod keystore;
pub mod odl;

use crate::{
    keystore::{KeystoreError, KeystoreKey, MAX_KEYSTORE_BYTES, parse_keystore_bytes},
    odl::{OdlError, parse_odl_file},
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.cloud.onedrive-odl-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_ODL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_EVENTS: usize = (isize::MAX - 1) as usize;
pub const MAX_EVENTS_CAP: usize = 100_000;

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    #[serde(default)]
    pub object_id: Option<Value>,
    pub staged_path: PathBuf,
    #[serde(default)]
    pub companions: Vec<PathBuf>,
    #[serde(default)]
    pub metadata: Map<String, Value>,
}

#[derive(Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub recovered: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, c: u64, t: Option<u64>, m: &str) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(a);
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub struct RecoveryConfig {
    config_keys: Vec<KeystoreKey>,
    pub max_input_bytes: u64,
    pub max_events: usize,
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "onedriveKeyHex",
            "onedriveKeystoreJson",
            "maxInputBytes",
            "maxEvents",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let mut config_keys = Vec::new();
        if let Some(hex_val) = o.get("onedriveKeyHex") {
            let s = hex_val.as_str().ok_or(PluginError::InvalidConfig)?;
            let key = KeystoreKey::from_hex(s).map_err(|_| PluginError::InvalidConfig)?;
            config_keys.push(key);
        }

        if let Some(ks_val) = o.get("onedriveKeystoreJson") {
            let s = ks_val.as_str().ok_or(PluginError::InvalidConfig)?;
            if s.is_empty() || s.len() > 65_536 || s.contains('\0') {
                return Err(PluginError::InvalidConfig);
            }
            let parsed =
                parse_keystore_bytes(s.as_bytes()).map_err(|_| PluginError::InvalidConfig)?;
            config_keys.extend(parsed);
        }

        let max_input_bytes = o.get("maxInputBytes").map_or(Ok(MAX_ODL_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_ODL_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_events = o.get("maxEvents").map_or(Ok(DEFAULT_MAX_EVENTS), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_EVENTS_CAP as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            config_keys,
            max_input_bytes,
            max_events,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral OneDrive ODL recovery configuration")]
    InvalidConfig,
    #[error("invalid OneDrive ODL source or companion context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("OneDrive ODL telemetry log is malformed or unsupported")]
    Malformed,
    #[error("staged OneDrive general.keystore file is malformed or unsupported")]
    MalformedKeystore,
    #[error("compressed OneDrive ODL payload exceeded bounded decompression limits")]
    ZipBombLimit,
    #[error("OneDrive ODL event count exceeded bounded limit")]
    EventLimitExceeded,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_ODL",
            Self::MalformedKeystore => "MALFORMED_KEYSTORE",
            Self::ZipBombLimit => "DECOMPRESSION_LIMIT",
            Self::EventLimitExceeded => "EVENT_LIMIT",
            Self::Cancelled => "CANCELLED",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(
            self,
            Self::InvalidConfig | Self::OutputLimit(_) | Self::Json(_)
        )
    }
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    if !is_odl_source_path(&source) {
        return Err(PluginError::InvalidContext);
    }

    let companion_keys = load_companion_keystore(input, &source, &cancelled)?;
    let has_companion_keys = !companion_keys.is_empty();
    let has_config_keys = !config.config_keys.is_empty();
    let keystore_source = match (has_companion_keys, has_config_keys) {
        (true, true) => "companion+config",
        (true, false) => "companion",
        (false, true) => "config",
        (false, false) => "none",
    };

    let mut keys = Vec::with_capacity(companion_keys.len() + config.config_keys.len());
    keys.extend(companion_keys);
    keys.extend(config.config_keys.iter().cloned());

    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = format!("{:x}", Sha256::digest(&*bytes));
    check(&cancelled)?;

    let parsed = parse_odl_file(&bytes, &keys, config.max_events, &cancelled)
        .map_err(map_odl_error)?;

    let operation = if keys.is_empty() {
        "offline OneDrive ODL telemetry log parsing (keystore missing)"
    } else {
        "offline OneDrive ODL telemetry log parsing and AES-128-CBC de-obfuscation"
    };

    let mut emitted = 0u64;
    let mut recovered = 0u64;

    for event in parsed.events {
        check(&cancelled)?;
        let deobfuscated = !event.deobfuscated_strings.is_empty();
        let deobfuscation_state = if keys.is_empty() {
            "keystore_missing"
        } else if deobfuscated {
            "deobfuscated"
        } else {
            "unobfuscated"
        };
        if deobfuscated {
            recovered += 1;
        }

        let mut attributes = Map::new();
        attributes.insert("odl_version".into(), json!(parsed.header.odl_version));
        attributes.insert(
            "onedrive_version".into(),
            parsed
                .header
                .onedrive_version
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        attributes.insert(
            "os_version".into(),
            parsed
                .header
                .os_version
                .clone()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        attributes.insert("compressed".into(), json!(parsed.compressed));
        attributes.insert("block_index".into(), json!(event.block_index));
        attributes.insert("timestamp_ms".into(), json!(event.timestamp_ms));
        attributes.insert("flags".into(), json!(event.flags));
        attributes.insert("code_file".into(), json!(event.code_file));
        attributes.insert("code_func".into(), json!(event.code_func));
        attributes.insert("raw_params".into(), json!(event.raw_params));
        attributes.insert("raw_params_encoding".into(), json!(event.raw_params_encoding));
        attributes.insert("strings".into(), json!(event.strings));
        attributes.insert(
            "deobfuscated_strings".into(),
            json!(event.deobfuscated_strings),
        );
        attributes.insert("deobfuscated".into(), json!(deobfuscated));
        attributes.insert("deobfuscation_state".into(), json!(deobfuscation_state));
        attributes.insert("keystore_source".into(), json!(keystore_source));
        attributes.insert("extracted_paths".into(), json!(event.extracted_paths));
        attributes.insert("extracted_urls".into(), json!(event.extracted_urls));

        sink.artifact(Artifact {
            artifact_type: "cloud.onedrive_odl_event".into(),
            category: "cloud-storage".into(),
            timestamp: event.timestamp_rfc3339,
            attributes,
            provenance: Provenance {
                source: source.clone(),
                input_id: input.input_id.clone(),
                operation: operation.into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: sha256.clone(),
            },
            sensitivity: "private".into(),
        })?;
        emitted += 1;
    }

    let progress_msg = if keys.is_empty() {
        "OneDrive ODL telemetry log parsing complete (keystore missing)"
    } else {
        "OneDrive ODL telemetry log parsing and de-obfuscation complete"
    };
    sink.progress(bytes_read, Some(bytes_read), progress_msg)?;

    Ok(ParseStats {
        artifacts: emitted,
        warnings: 0,
        bytes_read,
        recovered,
        cancelled: false,
    })
}

fn load_companion_keystore(
    input: &InputMessage,
    odl_source: &str,
    cancelled: &AtomicBool,
) -> Result<Vec<KeystoreKey>, PluginError> {
    if input.companions.is_empty() {
        return Ok(Vec::new());
    }
    let companion_sources = input
        .metadata
        .get("companion_source_paths")
        .ok_or(PluginError::InvalidContext)?;
    let odl_dir = normalized_parent_dir(odl_source)?;

    let mut matched_keystore: Option<Vec<KeystoreKey>> = None;
    for (index, staged) in input.companions.iter().enumerate() {
        check(cancelled)?;
        let comp_source = companion_source_path(companion_sources, staged, index)
            .ok_or(PluginError::InvalidContext)?;
        validate_path_string(comp_source)?;

        let comp_norm = comp_source.replace('\\', "/");
        let comp_basename = comp_norm.rsplit('/').next().unwrap_or("");
        if !comp_basename.eq_ignore_ascii_case("general.keystore") {
            continue;
        }

        let comp_dir = normalized_parent_dir(comp_source)?;
        if !comp_dir.eq_ignore_ascii_case(&odl_dir) {
            return Err(PluginError::InvalidContext);
        }
        if matched_keystore.is_some() {
            return Err(PluginError::InvalidContext);
        }

        let ks_bytes = read_bounded(staged, MAX_KEYSTORE_BYTES)?;
        let parsed = parse_keystore_bytes(&ks_bytes).map_err(|e| match e {
            KeystoreError::Malformed => PluginError::MalformedKeystore,
            KeystoreError::LimitExceeded => PluginError::InputLimit,
        })?;
        matched_keystore = Some(parsed);
    }

    Ok(matched_keystore.unwrap_or_default())
}

fn check(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let f = File::open(path)?;
    let mut b = Zeroizing::new(Vec::with_capacity(m.len() as usize));
    f.take(limit + 1).read_to_end(&mut b)?;
    if b.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(b)
}

fn source_path(i: &InputMessage) -> Result<String, PluginError> {
    let s = i
        .metadata
        .get("source_path")
        .or_else(|| i.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .ok_or(PluginError::InvalidContext)?;
    validate_path_string(s)?;
    Ok(s.to_owned())
}

fn validate_path_string(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let norm = path.replace('\\', "/");
    if norm.split('/').any(|part| part == "." || part == "..") {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

fn normalized_parent_dir(path: &str) -> Result<String, PluginError> {
    validate_path_string(path)?;
    let norm = path.replace('\\', "/");
    let trimmed = norm.trim_end_matches('/');
    match trimmed.rsplit_once('/') {
        Some((dir, _)) => Ok(dir.to_owned()),
        None => Ok(String::new()),
    }
}

fn is_odl_source_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let basename = lower.rsplit('/').next().unwrap_or("");
    basename.ends_with(".odl")
        || basename.ends_with(".odlgz")
        || basename.ends_with(".aodl")
        || basename.ends_with(".odlsent")
}

fn companion_source_path<'a>(value: &'a Value, staged: &Path, index: usize) -> Option<&'a str> {
    if let Some(paths) = value.as_object() {
        let basename = staged.file_name()?.to_str()?;
        return paths.iter().find_map(|(name, value)| {
            name.eq_ignore_ascii_case(basename)
                .then(|| value.as_str())
                .flatten()
        });
    }
    value.as_array()?.get(index)?.as_str()
}

fn map_odl_error(err: OdlError) -> PluginError {
    match err {
        OdlError::Malformed => PluginError::Malformed,
        OdlError::ZipBombLimit => PluginError::ZipBombLimit,
        OdlError::EventLimitExceeded => PluginError::EventLimitExceeded,
        OdlError::Cancelled => PluginError::Cancelled,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_strict_and_redacted() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({
                "onedriveKeyHex": "00112233445566778899aabbccddeeff",
                "maxInputBytes": 1024,
                "maxEvents": 500
            }))
            .is_ok()
        );

        let secret_bad = "00112233445566778899aabbccddeefz";
        let err = RecoveryConfig::from_json(&json!({"onedriveKeyHex": secret_bad}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains(secret_bad));

        let err = RecoveryConfig::from_json(&json!({"unknownField": "secret-val"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secret-val"));
    }

    #[test]
    fn path_selector_matching() {
        assert!(is_odl_source_path(
            r"C:\Users\alice\AppData\Local\Microsoft\OneDrive\logs\Business1\SyncEngine-2026-05-01.odl"
        ));
        assert!(is_odl_source_path(
            "/Users/alice/Library/Logs/OneDrive/Personal/SyncEngine.ODLGZ"
        ));
        assert!(is_odl_source_path("logs/SyncDiagnostics.aodl"));
        assert!(is_odl_source_path("logs/Telemetry.odlsent"));
        assert!(!is_odl_source_path("logs/general.keystore"));
        assert!(!is_odl_source_path("logs/notes.txt"));
    }
}
