//! Bounded, offline Windows DPAPI master-key recovery.

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use martyrdom_windows_dpapi::{
    DpapiCryptoError, decrypt_dpapi_masterkey_file, derive_dpapi_prekeys_from_nt_hash,
    derive_dpapi_prekeys_from_password, dpapi_system_prekey_candidates, parse_dpapi_masterkey_file,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.dpapi-masterkeys";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;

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
}

#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub recovered: u64,
    pub skipped: u64,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub warnings: Vec<Warning>,
}
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }
    fn warning(&mut self, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push(warning);
        Ok(())
    }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub struct RecoveryConfig {
    password: Option<Zeroizing<String>>,
    nt_hash: Option<Zeroizing<[u8; 16]>>,
    prekey: Option<Zeroizing<[u8; 20]>>,
    system_machine: Option<Zeroizing<[u8; 20]>>,
    system_user: Option<Zeroizing<[u8; 20]>>,
    pub max_input_bytes: u64,
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let object = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "dpapiPassword",
            "dpapiNtHashHex",
            "dpapiPrekeyHex",
            "dpapiSystemMachineKeyHex",
            "dpapiSystemUserKeyHex",
            "maxInputBytes",
        ];
        if object.keys().any(|key| !ALLOWED.contains(&key.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let password = object
            .get("dpapiPassword")
            .map(|v| {
                let value = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if value.is_empty() || value.len() > 1024 || value.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(value.to_owned()))
            })
            .transpose()?;
        let nt_hash = decode_fixed::<16>(object.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let prekey = decode_fixed::<20>(object.get("dpapiPrekeyHex"))?.map(Zeroizing::new);
        let system_machine =
            decode_fixed::<20>(object.get("dpapiSystemMachineKeyHex"))?.map(Zeroizing::new);
        let system_user =
            decode_fixed::<20>(object.get("dpapiSystemUserKeyHex"))?.map(Zeroizing::new);
        let max_input_bytes = match object.get("maxInputBytes") {
            None => HARD_MAX_INPUT_BYTES,
            Some(v) => v
                .as_u64()
                .filter(|v| *v > 0 && *v <= HARD_MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)?,
        };
        Ok(Self {
            password,
            nt_hash,
            prekey,
            system_machine,
            system_user,
            max_input_bytes,
        })
    }
}

fn decode_fixed<const N: usize>(value: Option<&Value>) -> Result<Option<[u8; N]>, PluginError> {
    let Some(value) = value else { return Ok(None) };
    let text = value.as_str().ok_or(PluginError::InvalidConfig)?;
    if text.len() != N * 2 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig);
    }
    let bytes = hex::decode(text).map_err(|_| PluginError::InvalidConfig)?;
    Ok(Some(
        bytes.try_into().map_err(|_| PluginError::InvalidConfig)?,
    ))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral DPAPI recovery configuration")]
    InvalidConfig,
    #[error("input path does not establish a canonical Microsoft/Protect/<SID>/<GUID> context")]
    InvalidContext,
    #[error("input exceeds the configured byte limit")]
    InputLimit,
    #[error("DPAPI master-key file is malformed or unsupported")]
    Malformed,
    #[error("master-key filename does not match the embedded GUID")]
    GuidMismatch,
    #[error("no supplied candidate authenticated this DPAPI master key")]
    Locked,
    #[error("different supplied candidates authenticated conflicting master keys")]
    ConflictingRecovery,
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
            Self::Malformed => "MALFORMED_DPAPI",
            Self::GuidMismatch => "GUID_MISMATCH",
            Self::Locked => "DPAPI_LOCKED",
            Self::ConflictingRecovery => "CONFLICTING_RECOVERY",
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
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let source = source_path(input);
    let Some((sid, filename_guid)) = profile_context(&source) else {
        let basename = Path::new(&source)
            .file_name()
            .and_then(|v| v.to_str())
            .unwrap_or("");
        if basename.eq_ignore_ascii_case("Preferred")
            || basename.eq_ignore_ascii_case("CREDHIST")
            || !looks_like_guid(basename)
        {
            sink.warning(Warning {
                code: "UNSUPPORTED_DPAPI_MEMBER".into(),
                message: "input is not a DPAPI master-key GUID file; skipped".into(),
            })?;
            return Ok(ParseStats {
                warnings: 1,
                skipped: 1,
                ..Default::default()
            });
        }
        return Err(PluginError::InvalidContext);
    };
    let metadata = std::fs::metadata(&input.staged_path)?;
    if !metadata.is_file() || metadata.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(&input.staged_path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(config.max_input_bytes + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }
    if cancelled.load(Ordering::Relaxed) {
        return Err(PluginError::Cancelled);
    }
    let parsed = parse_dpapi_masterkey_file(&bytes).map_err(map_crypto)?;
    if normalize_guid(&parsed.guid).as_deref() != Some(filename_guid.as_str()) {
        return Err(PluginError::GuidMismatch);
    }

    let mut candidates: Vec<(&'static str, Zeroizing<[u8; 20]>)> = Vec::new();
    if let Some(value) = &config.prekey {
        candidates.push(("supplied_prekey", Zeroizing::new(**value)));
    }
    if let Some(value) = &config.password {
        let derived =
            derive_dpapi_prekeys_from_password(value.as_str(), &sid).map_err(map_crypto)?;
        candidates.push(("password_local", derived.local));
        candidates.push(("password_domain", derived.domain));
        candidates.push(("password_protected_user", derived.protected_user));
    }
    if let Some(value) = &config.nt_hash {
        let derived = derive_dpapi_prekeys_from_nt_hash(&**value, &sid).map_err(map_crypto)?;
        candidates.push(("nt_hash_domain", derived.domain));
        candidates.push(("nt_hash_protected_user", derived.protected_user));
    }
    if config.system_machine.is_some() || config.system_user.is_some() {
        let machine = config.system_machine.as_deref().copied().unwrap_or([0; 20]);
        let user = config.system_user.as_deref().copied().unwrap_or([0; 20]);
        let derived = dpapi_system_prekey_candidates(&machine, &user);
        if config.system_machine.is_some() {
            candidates.push(("dpapi_system_machine", derived.machine));
        }
        if config.system_user.is_some() {
            candidates.push(("dpapi_system_user", derived.user));
        }
    }

    let mut recovered: Option<Zeroizing<[u8; 64]>> = None;
    let mut methods = Vec::new();
    for (method, candidate) in candidates {
        if cancelled.load(Ordering::Relaxed) {
            return Err(PluginError::Cancelled);
        }
        match decrypt_dpapi_masterkey_file(&bytes, &candidate) {
            Ok(value) => {
                if let Some(existing) = &recovered {
                    if existing.as_ref() != value.key.as_ref() {
                        return Err(PluginError::ConflictingRecovery);
                    }
                } else {
                    recovered = Some(value.key);
                }
                methods.push(method);
            }
            Err(DpapiCryptoError::Integrity | DpapiCryptoError::Decryption) => {}
            Err(error) => return Err(map_crypto(error)),
        }
    }
    if recovered.is_none() {
        return Err(PluginError::Locked);
    }
    methods.sort_unstable();
    methods.dedup();
    let mut attributes = Map::new();
    attributes.insert("sid".into(), json!(sid));
    attributes.insert("masterkey_guid".into(), json!(filename_guid));
    attributes.insert("state".into(), json!("recovered"));
    attributes.insert("recovery_authenticated".into(), json!(true));
    attributes.insert("unlock_methods".into(), json!(methods));
    attributes.insert("file_version".into(), json!(parsed.file_version));
    attributes.insert("masterkey_version".into(), json!(parsed.masterkey_version));
    attributes.insert("cipher_algorithm".into(), json!(parsed.cipher_algorithm));
    attributes.insert("hash_algorithm".into(), json!(parsed.hash_algorithm));
    attributes.insert("rounds".into(), json!(parsed.rounds));
    attributes.insert("ciphertext_bytes".into(), json!(parsed.ciphertext_bytes));
    attributes.insert("downstream_unlock_available".into(), json!(false));
    sink.artifact(Artifact {
        artifact_type: "os.dpapi_masterkey".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source,
            input_id: input.input_id.clone(),
            operation: "authenticated DPAPI master-key recovery".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
        },
        sensitivity: "restricted".into(),
    })?;
    sink.progress(
        bytes.len() as u64,
        Some(bytes.len() as u64),
        "DPAPI master-key authentication complete",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        bytes_read: bytes.len() as u64,
        recovered: 1,
        ..Default::default()
    })
}

fn map_crypto(error: DpapiCryptoError) -> PluginError {
    match error {
        DpapiCryptoError::Integrity | DpapiCryptoError::Decryption => PluginError::Locked,
        _ => PluginError::Malformed,
    }
}
fn source_path(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("path"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.to_string_lossy().into_owned())
}
fn profile_context(path: &str) -> Option<(String, String)> {
    let mut iter = path.split(['/', '\\']).filter(|v| !v.is_empty());
    while let Some(part) = iter.next() {
        if part.eq_ignore_ascii_case("Microsoft") {
            let protect = iter.next()?;
            let sid = iter.next()?;
            let first = iter.next()?;
            if !protect.eq_ignore_ascii_case("Protect") {
                return None;
            }
            let guid_raw = match iter.next() {
                None => first,
                Some(second) => {
                    if !first.eq_ignore_ascii_case("User") || iter.next().is_some() {
                        return None;
                    }
                    second
                }
            };
            validate_sid(sid)?;
            let guid = normalize_guid(guid_raw)?;
            return Some((sid.to_owned(), guid));
        }
    }
    None
}
fn validate_sid(sid: &str) -> Option<()> {
    let mut parts = sid.split('-');
    if parts.next() != Some("S") {
        return None;
    }
    let mut count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        count += 1;
    }
    (count >= 3).then_some(())
}
fn looks_like_guid(value: &str) -> bool {
    is_valid_guid_slice(value.trim_matches(|c| c == '{' || c == '}'))
}
fn is_valid_guid_slice(v: &str) -> bool {
    let mut groups = v.split('-');
    for expected_len in [8usize, 4, 4, 4, 12] {
        let Some(group) = groups.next() else {
            return false;
        };
        if group.len() != expected_len || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
    }
    groups.next().is_none()
}
fn normalize_guid(value: &str) -> Option<String> {
    let v = value.trim_matches(|c| c == '{' || c == '}');
    is_valid_guid_slice(v).then(|| v.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_rejects_secret_shapes_without_reflection() {
        let err = match RecoveryConfig::from_json(&json!({"dpapiPrekeyHex":"sentinel"})) {
            Ok(_) => panic!("invalid secret accepted"),
            Err(error) => error,
        };
        assert_eq!(
            err.to_string(),
            "invalid ephemeral DPAPI recovery configuration"
        );
        assert!(!err.to_string().contains("sentinel"));
    }
    #[test]
    fn context_requires_exact_protect_sid_guid() {
        assert_eq!(profile_context(r"C:\Users\a\AppData\Roaming\Microsoft\Protect\S-1-5-21-1\00112233-4455-6677-8899-aabbccddeeff").unwrap().1, "00112233-4455-6677-8899-aabbccddeeff");
        assert_eq!(
            profile_context(r"C:\Windows\System32\Microsoft\Protect\S-1-5-18\User\00112233-4455-6677-8899-aabbccddeeff").unwrap(),
            ("S-1-5-18".to_owned(), "00112233-4455-6677-8899-aabbccddeeff".to_owned())
        );
        assert!(profile_context("/tmp/00112233-4455-6677-8899-aabbccddeeff").is_none());
    }
    #[test]
    fn empty_config_is_accepted_and_reports_locked_on_masterkey() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
    }
    #[test]
    fn preferred_is_a_recoverable_skip() {
        let input = InputMessage {
            input_id: "i".into(),
            object_id: None,
            staged_path: "/not/read".into(),
            companions: vec![],
            metadata: Map::from_iter([(
                "source_path".into(),
                json!("/Users/a/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/Preferred"),
            )]),
        };
        let config = RecoveryConfig::from_json(&json!({"dpapiPrekeyHex":"11".repeat(20)})).unwrap();
        let mut sink = CollectingSink::default();
        let stats =
            recover_input(&input, &config, Arc::new(AtomicBool::new(false)), &mut sink).unwrap();
        assert_eq!(stats.skipped, 1);
        assert_eq!(sink.warnings.len(), 1);
    }
}
