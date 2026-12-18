//! Bounded, read-only recovery of local Windows SAM hashes and LSA secrets.
//!
//! Every input is a SAM primary whose unordered companions contain exactly one
//! structurally valid SYSTEM hive, an optional SECURITY hive, and optional
//! same-basename `.LOG1`/`.LOG2` transaction logs. Derived key material and
//! decrypted plaintext are zeroized after artifact construction.

pub mod dpapi;

use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use aes::{
    Aes128, Aes256,
    cipher::{BlockDecrypt, KeyInit as AesKeyInit, generic_array::GenericArray},
};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::NoPadding};
use des::Des;
use md4::Md4;
use md5::{Digest, Md5};
use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::ParserIterator,
    parser_builder::ParserBuilder,
};
use rc4::{Rc4, StreamCipher, consts::U16};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::Sha256;
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.account-secrets";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_VALUE_BYTES: usize = 4 * 1024 * 1024;
pub const HARD_MAX_SECRET_BYTES: usize = 1024 * 1024;
pub const HARD_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
pub const HARD_MAX_QUESTIONS: usize = 32;
const MAX_CLASS_BYTES: usize = 64;
const MAX_HASH_BLOB_BYTES: usize = 4096;
const MAX_LOGS_PER_HIVE: usize = 2;
const REGISTRY_DATA_OFFSET: u64 = 4096;
// NL_RECORD fixed header offsets from the Windows cached-logon record layout.
const NL_USER_LENGTH_OFFSET: usize = 0;
const NL_DOMAIN_LENGTH_OFFSET: usize = 2;
const NL_FLAGS_OFFSET: usize = 48;
const NL_DNS_DOMAIN_LENGTH_OFFSET: usize = 60;
const NL_IV_OFFSET: usize = 64;
const NL_ENCRYPTED_DATA_OFFSET: usize = 96;
const NL_DECRYPTED_NAMES_OFFSET: usize = 72;
const QWERTY: &[u8] = b"!@#$%^&*()qwertyUIOPAzxcvbnmQQQQQQQQQQQQ)(*@&%\0";
const DIGITS: &[u8] = b"0123456789012345678901234567890123456789\0";
const NT_PASSWORD: &[u8] = b"NTPASSWORD\0";
const LM_PASSWORD: &[u8] = b"LMPASSWORD\0";

#[derive(Debug, Clone, Deserialize)]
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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Provenance {
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_object_id: Option<Value>,
    pub parser: String,
    pub parser_version: String,
    pub format: String,
    pub locator: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub byte_length: Option<u64>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Warning {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Copy)]
pub struct ParseConfig {
    pub max_input_bytes: u64,
    pub max_total_bytes: u64,
    pub max_records: u64,
    pub max_artifacts: u64,
    pub max_value_bytes: usize,
    pub max_secret_bytes: usize,
    pub max_text_bytes: usize,
    pub max_questions: usize,
    pub progress_interval: u64,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: (i64::MAX - 1) as u64,
            max_total_bytes: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_artifacts: (i64::MAX - 1) as u64,
            max_value_bytes: 1024 * 1024,
            max_secret_bytes: 256 * 1024,
            max_text_bytes: (isize::MAX - 1) as usize,
            max_questions: 10,
            progress_interval: 100,
        }
    }
}

impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut config = Self::default();
        if let Some(v) = value.get("maxInputBytes") {
            config.max_input_bytes = bounded(v, 1, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = value.get("maxTotalBytes") {
            config.max_total_bytes = bounded(v, 1, HARD_MAX_TOTAL_BYTES, "maxTotalBytes")?;
        }
        if let Some(v) = value.get("maxRecords") {
            config.max_records = bounded(v, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(v) = value.get("maxArtifacts") {
            config.max_artifacts = bounded(v, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(v) = value.get("maxValueBytes") {
            config.max_value_bytes =
                bounded(v, 256, HARD_MAX_VALUE_BYTES as u64, "maxValueBytes")? as usize;
        }
        if let Some(v) = value.get("maxSecretBytes") {
            config.max_secret_bytes =
                bounded(v, 64, HARD_MAX_SECRET_BYTES as u64, "maxSecretBytes")? as usize;
        }
        if let Some(v) = value.get("maxTextBytes") {
            config.max_text_bytes =
                bounded(v, 64, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(v) = value.get("maxQuestions") {
            config.max_questions =
                bounded(v, 1, HARD_MAX_QUESTIONS as u64, "maxQuestions")? as usize;
        }
        if let Some(v) = value.get("progressInterval") {
            config.progress_interval = bounded(v, 1, 100_000, "progressInterval")?;
        }
        Ok(config)
    }
}

fn bounded(value: &Value, min: u64, max: u64, name: &str) -> Result<u64, PluginError> {
    let number = value
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(min..=max).contains(&number) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(number)
}

#[derive(Debug, Default, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub bytes_read: u64,
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
    #[error("ambiguous or incomplete hive set: {0}")]
    Pairing(String),
    #[error("input exceeds configured byte limit ({actual} > {limit})")]
    InputTooLarge { actual: u64, limit: u64 },
    #[error("run exceeds configured byte limit ({actual} > {limit})")]
    RunTooLarge { actual: u64, limit: u64 },
    #[error("record limit reached ({0})")]
    RecordLimit(u64),
    #[error("artifact limit reached ({0})")]
    ArtifactLimit(u64),
    #[error("invalid technique configuration: {0}")]
    InvalidConfig(String),
    #[error("registry parser error: {0}")]
    Registry(String),
    #[error("malformed or unsupported evidence: {0}")]
    Malformed(String),
    #[error("output byte limit reached ({0})")]
    OutputLimit(u64),
    #[error("invalid protocol message: {0}")]
    Protocol(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Cancelled => "CANCELLED",
            Self::UnsupportedInput(_) => "UNSUPPORTED_INPUT",
            Self::Pairing(_) => "HIVE_PAIRING_ERROR",
            Self::InputTooLarge { .. } => "INPUT_TOO_LARGE",
            Self::RunTooLarge { .. } => "RUN_TOO_LARGE",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::Registry(_) => "REGISTRY_ERROR",
            Self::Malformed(_) => "MALFORMED_EVIDENCE",
            Self::OutputLimit(_) => "OUTPUT_LIMIT",
            Self::Protocol(_) => "PROTOCOL_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Json(_) => "JSON_ERROR",
        }
    }

    pub fn recoverable(&self) -> bool {
        !matches!(self, Self::Protocol(_) | Self::InvalidConfig(_))
    }
}

pub trait ArtifactSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError>;
    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        _input_id: &str,
        _completed: u64,
        _total: Option<u64>,
        _message: &str,
    ) -> Result<(), PluginError> {
        Ok(())
    }
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<(String, Artifact)>,
    pub warnings: Vec<(String, Warning)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push((input_id.to_owned(), artifact));
        Ok(())
    }

    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push((input_id.to_owned(), warning));
        Ok(())
    }
}

pub struct SecretRun {
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    pending: Vec<InputMessage>,
    total_bytes: u64,
}

impl SecretRun {
    pub fn new(config: ParseConfig, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            config,
            cancelled,
            pending: Vec::new(),
            total_bytes: 0,
        }
    }

    pub fn ingest(&mut self, input: InputMessage) -> Result<(), PluginError> {
        check_cancelled(&self.cancelled)?;
        let primary_name = input
            .metadata
            .get("basename")
            .and_then(Value::as_str)
            .or_else(|| input.staged_path.file_name().and_then(|v| v.to_str()))
            .unwrap_or_default();
        if !primary_name.eq_ignore_ascii_case("SAM")
            && !primary_name.eq_ignore_ascii_case("sam.bak")
        {
            return Err(PluginError::UnsupportedInput(primary_name.to_owned()));
        }
        let mut input_bytes = regular_file_size(&input.staged_path)?;
        for path in &input.companions {
            input_bytes = input_bytes.checked_add(regular_file_size(path)?).ok_or(
                PluginError::InputTooLarge {
                    actual: u64::MAX,
                    limit: self.config.max_input_bytes,
                },
            )?;
        }
        if input_bytes > self.config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: input_bytes,
                limit: self.config.max_input_bytes,
            });
        }
        self.total_bytes =
            self.total_bytes
                .checked_add(input_bytes)
                .ok_or(PluginError::RunTooLarge {
                    actual: u64::MAX,
                    limit: self.config.max_total_bytes,
                })?;
        if self.total_bytes > self.config.max_total_bytes {
            return Err(PluginError::RunTooLarge {
                actual: self.total_bytes,
                limit: self.config.max_total_bytes,
            });
        }
        self.pending.push(input);
        Ok(())
    }

    pub fn finish(
        &mut self,
        sink: &mut dyn ArtifactSink,
    ) -> Result<BTreeMap<String, ParseStats>, PluginError> {
        let mut all_stats = BTreeMap::new();
        let pending = std::mem::take(&mut self.pending);
        for input in pending {
            check_cancelled(&self.cancelled)?;
            let mut stats = ParseStats::default();
            let result = process_input(&input, self.config, &self.cancelled, sink, &mut stats);
            if let Err(error) = result {
                sink.warning(
                    &input.input_id,
                    Warning {
                        code: error.code().into(),
                        message: error.to_string(),
                    },
                )?;
                stats.warnings += 1;
            }
            all_stats.insert(input.input_id.clone(), stats);
        }
        Ok(all_stats)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HiveRole {
    Sam,
    System,
    Security,
    Unknown,
}

#[derive(Debug, Clone)]
struct HiveFile {
    path: PathBuf,
    logs: Vec<PathBuf>,
    role: HiveRole,
}

#[derive(Debug)]
struct EvidenceSet {
    sam: HiveFile,
    sam_data: Result<SamData, PluginError>,
    system: HiveFile,
    system_data: Result<SystemData, PluginError>,
    security: Option<(HiveFile, Result<SecurityData, PluginError>)>,
}

#[derive(Debug, Clone)]
struct SourceRef {
    source: String,
    source_object_id: Option<Value>,
    hive: &'static str,
    key: String,
    value: Option<String>,
    offset: u64,
    length: Option<u64>,
}

impl SourceRef {
    fn locator(&self) -> String {
        match &self.value {
            Some(value) => format!("registry:{}\\{} value {:?}", self.hive, self.key, value),
            None => format!("registry:{}\\{}", self.hive, self.key),
        }
    }
}

#[derive(Debug, Clone)]
struct BinaryValue {
    bytes: Vec<u8>,
    source: SourceRef,
}

#[derive(Debug, Clone)]
struct SamUserRecord {
    rid: u32,
    username: String,
    password_hint: Option<String>,
    password_hint_source: Option<SourceRef>,
    lm_blob: Option<Vec<u8>>,
    nt_blob: Option<Vec<u8>>,
    source: SourceRef,
}

#[derive(Debug)]
struct SamData {
    domain_f: BinaryValue,
    machine_sid: Option<String>,
    users: Vec<SamUserRecord>,
    records_seen: u64,
}

#[derive(Debug, Default)]
struct SystemData {
    current_control_set: Option<u32>,
    class_fragments: HashMap<(u32, String), Vec<u8>>,
    services: HashMap<String, String>,
    computer_name: Option<String>,
    records_seen: u64,
}

#[derive(Debug, Default)]
struct SecurityData {
    pol_ek_list: Option<BinaryValue>,
    pol_secret_encryption_key: Option<BinaryValue>,
    secrets: Vec<(String, BinaryValue)>,
    cache_iteration_count: Option<u32>,
    cache_records: Vec<(String, BinaryValue)>,
    records_seen: u64,
}

/// Recover only the two LocalSystem DPAPI prekeys from a verified, staged
/// SYSTEM/SECURITY pair. The caller must establish same-installation provenance;
/// no secret is serialized or emitted as an artifact by this API.
pub fn recover_dpapi_system_keys(
    system: &Path,
    security: &Path,
    system_logs: &[PathBuf],
    security_logs: &[PathBuf],
    cancelled: &AtomicBool,
) -> Result<(Zeroizing<[u8; 20]>, Zeroizing<[u8; 20]>), PluginError> {
    let config = ParseConfig::default();
    let mut total = regular_file_size(system)?
        .checked_add(regular_file_size(security)?)
        .ok_or(PluginError::InputTooLarge { actual: u64::MAX, limit: config.max_input_bytes })?;
    for log in system_logs.iter().chain(security_logs) {
        total = total.checked_add(regular_file_size(log)?)
            .ok_or(PluginError::InputTooLarge { actual: u64::MAX, limit: config.max_input_bytes })?;
    }
    if total > config.max_input_bytes {
        return Err(PluginError::InputTooLarge { actual: total, limit: config.max_input_bytes });
    }
    let input = InputMessage {
        input_id: "transient-dpapi-system".into(), object_id: None,
        staged_path: system.to_owned(), companions: vec![security.to_owned()],
        metadata: Map::new(),
    };
    let system_hive = HiveFile { path: system.to_owned(), logs: system_logs.to_vec(), role: HiveRole::System };
    let security_hive = HiveFile { path: security.to_owned(), logs: security_logs.to_vec(), role: HiveRole::Security };
    let system_data = parse_system(&system_hive, &input, config, cancelled)?;
    let boot_key = derive_boot_key(&system_data)?;
    let security_data = parse_security(&security_hive, &input, config, cancelled)?;
    let (lsa_key, style) = derive_lsa_key(&security_data, &boot_key)?;
    let mut matches = security_data.secrets.iter().filter(|(name, _)| name.eq_ignore_ascii_case("DPAPI_SYSTEM"));
    let (_, encrypted) = matches.next().ok_or_else(|| PluginError::Malformed("DPAPI_SYSTEM is absent".into()))?;
    if matches.next().is_some() {
        return Err(PluginError::Malformed("DPAPI_SYSTEM is ambiguous".into()));
    }
    let decrypted = decrypt_lsa_secret(&lsa_key, style, &encrypted.bytes, config.max_secret_bytes)?;
    if decrypted.len() < 44 {
        return Err(PluginError::Malformed("DPAPI_SYSTEM is truncated".into()));
    }
    let mut machine = Zeroizing::new([0u8; 20]);
    let mut user = Zeroizing::new([0u8; 20]);
    machine.copy_from_slice(&decrypted[4..24]);
    user.copy_from_slice(&decrypted[24..44]);
    Ok((machine, user))
}

fn process_input(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let evidence = pair_hives(input, config, cancelled)?;
    stats.bytes_read = evidence_bytes(&evidence)?;
    let sam = evidence.sam_data?;
    let system = evidence.system_data?;
    stats.records_seen = sam.records_seen.saturating_add(system.records_seen);

    let boot_key = derive_boot_key(&system)?;
    let hashed_boot_key = derive_hashed_boot_key(&sam.domain_f.bytes, &boot_key)?;
    let username_index = sam
        .users
        .iter()
        .map(|user| (user.username.to_ascii_lowercase(), user))
        .collect::<HashMap<_, _>>();

    for user in &sam.users {
        check_cancelled(cancelled)?;
        let mut attributes = Map::new();
        attributes.insert("credential_kind".into(), json!("sam_password_hash"));
        attributes.insert("state".into(), json!("recovered"));
        attributes.insert("username".into(), json!(user.username));
        attributes.insert("rid".into(), json!(user.rid.to_string()));
        attributes.insert("password_history_state".into(), json!("not_implemented"));
        if let Some(machine_sid) = &sam.machine_sid {
            let sid = format!("{machine_sid}-{}", user.rid);
            attributes.insert("sid".into(), json!(sid));
            attributes.insert("account_id".into(), json!(format!("windows:sid:{sid}")));
        }
        let nt_hash = match user.nt_blob.as_deref() {
            Some(blob) => decrypt_sam_hash(&hashed_boot_key, user.rid, blob, NT_PASSWORD),
            None => Ok(None),
        };
        let lm_hash = match user.lm_blob.as_deref() {
            Some(blob) => decrypt_sam_hash(&hashed_boot_key, user.rid, blob, LM_PASSWORD),
            None => Ok(None),
        };
        match (nt_hash, lm_hash) {
            (Ok(Some(nt)), Ok(lm)) => {
                attributes.insert("nt_hash".into(), json!(hex::encode(&*nt)));
                attributes.insert("nt_hash_state".into(), json!("recovered"));
                if let Some(lm) = lm {
                    attributes.insert("lm_hash".into(), json!(hex::encode(&*lm)));
                    attributes.insert("lm_hash_state".into(), json!("recovered"));
                } else {
                    attributes.insert("lm_hash_state".into(), json!("not_present"));
                }
                attributes.insert("hash_encoding".into(), json!("hex"));
                if attributes.contains_key("lm_hash") {
                    mark_secret_fields(&mut attributes, &["nt_hash", "lm_hash"]);
                } else {
                    mark_secret_fields(&mut attributes, &["nt_hash"]);
                }
                emit_artifact(
                    input,
                    Artifact {
                        artifact_type: "os.account_credential".into(),
                        category: "identity".into(),
                        timestamp: None,
                        attributes,
                        provenance: provenance(&user.source, "os.account_credential/v1"),
                        sensitivity: "secret".into(),
                    },
                    config,
                    sink,
                    stats,
                )?;
            }
            (Ok(Some(nt)), Err(error)) => {
                attributes.insert("state".into(), json!("recovered_partial"));
                attributes.insert("nt_hash".into(), json!(hex::encode(&*nt)));
                attributes.insert("nt_hash_state".into(), json!("recovered"));
                attributes.insert("lm_hash_state".into(), json!("unsupported_or_malformed"));
                attributes.insert("hash_encoding".into(), json!("hex"));
                mark_secret_fields(&mut attributes, &["nt_hash"]);
                emit_artifact(
                    input,
                    Artifact {
                        artifact_type: "os.account_credential".into(),
                        category: "identity".into(),
                        timestamp: None,
                        attributes,
                        provenance: provenance(&user.source, "os.account_credential/v1"),
                        sensitivity: "secret".into(),
                    },
                    config,
                    sink,
                    stats,
                )?;
                emit_warning(
                    input,
                    sink,
                    stats,
                    "SAM_LM_HASH_DECRYPTION_FAILED",
                    format!("SAM LM hash recovery failed for RID {}: {error}", user.rid),
                )?;
            }
            (Ok(None), _) => {
                attributes.insert("state".into(), json!("not_present"));
                attributes.insert("nt_hash_state".into(), json!("not_present"));
                attributes.insert("lm_hash_state".into(), json!("not_assessed"));
                emit_artifact(
                    input,
                    Artifact {
                        artifact_type: "os.account_credential".into(),
                        category: "identity".into(),
                        timestamp: None,
                        attributes,
                        provenance: provenance(&user.source, "os.account_credential/v1"),
                        sensitivity: "secret".into(),
                    },
                    config,
                    sink,
                    stats,
                )?;
            }
            (Err(error), _) => {
                attributes.insert("state".into(), json!("unsupported_or_malformed"));
                attributes.insert("nt_hash_state".into(), json!("unsupported_or_malformed"));
                attributes.insert("secret_value_emitted".into(), json!(false));
                emit_artifact(
                    input,
                    Artifact {
                        artifact_type: "os.account_credential".into(),
                        category: "identity".into(),
                        timestamp: None,
                        attributes,
                        provenance: provenance(&user.source, "os.account_credential/v1"),
                        sensitivity: "secret".into(),
                    },
                    config,
                    sink,
                    stats,
                )?;
                emit_warning(
                    input,
                    sink,
                    stats,
                    "SAM_NT_HASH_DECRYPTION_FAILED",
                    format!("SAM NT hash recovery failed for RID {}: {error}", user.rid),
                )?;
            }
        }
        if let Some(hint) = &user.password_hint {
            let mut hint_attributes = Map::new();
            hint_attributes.insert("credential_kind".into(), json!("password_hint"));
            hint_attributes.insert("state".into(), json!("recovered"));
            hint_attributes.insert("username".into(), json!(user.username));
            hint_attributes.insert("rid".into(), json!(user.rid.to_string()));
            hint_attributes.insert("password_hint".into(), json!(hint));
            mark_secret_fields(&mut hint_attributes, &["password_hint"]);
            if let Some(machine_sid) = &sam.machine_sid {
                let sid = format!("{machine_sid}-{}", user.rid);
                hint_attributes.insert("sid".into(), json!(sid));
                hint_attributes.insert("account_id".into(), json!(format!("windows:sid:{sid}")));
            }
            emit_artifact(
                input,
                Artifact {
                    artifact_type: "os.account_credential".into(),
                    category: "identity".into(),
                    timestamp: None,
                    attributes: hint_attributes,
                    provenance: provenance(
                        user.password_hint_source.as_ref().unwrap_or(&user.source),
                        "os.account_credential/v1",
                    ),
                    sensitivity: "secret".into(),
                },
                config,
                sink,
                stats,
            )?;
        }
    }

    if let Some((_, security_result)) = evidence.security {
        let security = security_result?;
        stats.records_seen = stats.records_seen.saturating_add(security.records_seen);
        match derive_lsa_key(&security, &boot_key) {
            Ok((lsa_key, style)) => {
                for (name, value) in &security.secrets {
                    check_cancelled(cancelled)?;
                    match decrypt_lsa_secret(&lsa_key, style, &value.bytes, config.max_secret_bytes)
                    {
                        Ok(secret) => {
                            if secret.is_empty() || secret.iter().all(|byte| *byte == 0) {
                                continue;
                            }
                            if let Err(error) = emit_lsa_secret(
                                input,
                                name,
                                &secret,
                                &value.source,
                                &sam,
                                &system,
                                &username_index,
                                config,
                                sink,
                                stats,
                            ) {
                                emit_lsa_inventory(
                                    input,
                                    name,
                                    Some(&secret),
                                    "decrypted_unsupported_format",
                                    &value.source,
                                    config,
                                    sink,
                                    stats,
                                )?;
                                emit_warning(
                                    input,
                                    sink,
                                    stats,
                                    "LSA_SECRET_DECODE_FAILED",
                                    format!(
                                        "decrypted LSA secret {name:?} was inventoried but not decoded: {error}"
                                    ),
                                )?;
                            }
                        }
                        Err(error) => {
                            emit_lsa_inventory(
                                input,
                                name,
                                None,
                                "unsupported_or_malformed",
                                &value.source,
                                config,
                                sink,
                                stats,
                            )?;
                            emit_warning(
                                input,
                                sink,
                                stats,
                                "LSA_SECRET_DECRYPTION_FAILED",
                                format!("LSA secret {name:?} could not be decrypted: {error}"),
                            )?;
                        }
                    }
                }
                if !security.cache_records.is_empty() {
                    let nlkm = security
                        .secrets
                        .iter()
                        .find(|(name, _)| name.eq_ignore_ascii_case("NL$KM"));
                    match nlkm
                        .ok_or_else(|| PluginError::Malformed("NL$KM is missing".into()))
                        .and_then(|(_, value)| {
                            derive_nlkm_key(&lsa_key, style, &value.bytes, config.max_secret_bytes)
                        }) {
                        Ok(nlkm_key) => {
                            for (name, value) in &security.cache_records {
                                match emit_cached_domain_credential(
                                    input,
                                    name,
                                    value,
                                    &nlkm_key,
                                    style,
                                    security.cache_iteration_count,
                                    config,
                                    sink,
                                    stats,
                                ) {
                                    Ok(()) => {}
                                    Err(error) => {
                                        emit_cache_inventory(
                                            input,
                                            name,
                                            "unsupported_or_malformed",
                                            &value.source,
                                            config,
                                            sink,
                                            stats,
                                        )?;
                                        emit_warning(
                                            input,
                                            sink,
                                            stats,
                                            "CACHE_RECORD_DECRYPTION_FAILED",
                                            format!(
                                                "cached-domain record {name:?} could not be recovered: {error}"
                                            ),
                                        )?;
                                    }
                                }
                            }
                        }
                        Err(error) => {
                            for (name, value) in &security.cache_records {
                                emit_cache_inventory(
                                    input,
                                    name,
                                    "nlkm_key_unavailable",
                                    &value.source,
                                    config,
                                    sink,
                                    stats,
                                )?;
                            }
                            emit_warning(
                                input,
                                sink,
                                stats,
                                "NLKM_KEY_DERIVATION_FAILED",
                                format!("cached-domain records could not be decrypted: {error}"),
                            )?;
                        }
                    }
                }
            }
            Err(error) => {
                for (name, value) in &security.secrets {
                    emit_lsa_inventory(
                        input,
                        name,
                        None,
                        "lsa_key_unavailable",
                        &value.source,
                        config,
                        sink,
                        stats,
                    )?;
                }
                for (name, value) in &security.cache_records {
                    emit_cache_inventory(
                        input,
                        name,
                        "lsa_key_unavailable",
                        &value.source,
                        config,
                        sink,
                        stats,
                    )?;
                }
                emit_warning(
                    input,
                    sink,
                    stats,
                    "LSA_KEY_DERIVATION_FAILED",
                    format!(
                        "SECURITY hive was paired but its LSA key could not be recovered: {error}"
                    ),
                )?;
            }
        }
    }

    Ok(())
}

fn mark_secret_fields(attributes: &mut Map<String, Value>, fields: &[&str]) {
    attributes.insert(
        "secret_fields".into(),
        Value::Array(
            fields
                .iter()
                .map(|field| Value::String((*field).to_owned()))
                .collect(),
        ),
    );
}

fn emit_artifact(
    input: &InputMessage,
    artifact: Artifact,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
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
            "Recovering bounded Windows account secrets",
        )?;
    }
    Ok(())
}

fn emit_warning(
    input: &InputMessage,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
    code: &str,
    message: String,
) -> Result<(), PluginError> {
    sink.warning(
        &input.input_id,
        Warning {
            code: code.into(),
            message,
        },
    )?;
    stats.warnings += 1;
    Ok(())
}

fn pair_hives(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<EvidenceSet, PluginError> {
    let primary_parent = input
        .staged_path
        .parent()
        .ok_or_else(|| PluginError::Pairing("SAM primary has no parent directory".into()))?;
    let primary_basename = input
        .metadata
        .get("basename")
        .and_then(Value::as_str)
        .or_else(|| {
            input
                .staged_path
                .file_name()
                .and_then(|value| value.to_str())
        })
        .unwrap_or_default();
    let staged_primary_name = input
        .staged_path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| PluginError::Pairing("SAM primary has a non-UTF-8 basename".into()))?;
    if !staged_primary_name.eq_ignore_ascii_case(primary_basename) {
        return Err(PluginError::Pairing(format!(
            "staged SAM basename {staged_primary_name:?} does not match selected primary family \
             {primary_basename:?}"
        )));
    }
    let backup_family = primary_basename.eq_ignore_ascii_case("sam.bak");
    let expected_system = if backup_family {
        "system.bak"
    } else {
        "system"
    };
    let expected_security = if backup_family {
        "security.bak"
    } else {
        "security"
    };

    // Validate the complete companion namespace before opening any hive. This
    // prevents a supplied LOG1/LOG2 from being silently ignored merely because
    // its basename, family, directory, or target hive does not match.
    let mut hive_candidates = Vec::new();
    for candidate in input
        .companions
        .iter()
        .filter(|path| !is_transaction_log(path))
    {
        if candidate.parent() != Some(primary_parent) {
            return Err(PluginError::Pairing(format!(
                "companion {} is outside the SAM staging directory",
                candidate.display()
            )));
        }
        let candidate_name = candidate
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        if !candidate_name.eq_ignore_ascii_case(expected_system)
            && !candidate_name.eq_ignore_ascii_case(expected_security)
        {
            return Err(PluginError::Pairing(format!(
                "companion basename {candidate_name:?} does not match the {} hive family",
                if backup_family {
                    "SAM.bak"
                } else {
                    "active SAM"
                }
            )));
        }
        hive_candidates.push(candidate);
    }
    let mut supplied_hives = vec![(primary_basename.to_owned(), input.staged_path.as_path())];
    for candidate in &hive_candidates {
        let candidate_name = candidate
            .file_name()
            .and_then(|value| value.to_str())
            .ok_or_else(|| {
                PluginError::Pairing(format!(
                    "companion {} has a non-UTF-8 basename",
                    candidate.display()
                ))
            })?;
        supplied_hives.push((candidate_name.to_owned(), candidate.as_path()));
    }
    let mut logs_by_hive =
        pair_transaction_logs(primary_parent, &supplied_hives, &input.companions)?;
    let sam_logs = logs_by_hive
        .remove(&primary_basename.to_ascii_lowercase())
        .unwrap_or_default();
    let (sam_role, sam_data) =
        classify_and_parse_sam(&input.staged_path, &sam_logs, input, config, cancelled)?;
    if sam_role != HiveRole::Sam {
        return Err(PluginError::Pairing(
            "selected primary is not structurally a SAM hive".into(),
        ));
    }
    let sam = HiveFile {
        path: input.staged_path.clone(),
        logs: sam_logs,
        role: HiveRole::Sam,
    };

    let mut system = None;
    let mut security = None;
    for candidate in hive_candidates {
        let candidate_name = candidate
            .file_name()
            .and_then(|value| value.to_str())
            .expect("validated UTF-8 companion basename");
        let logs = logs_by_hive
            .remove(&candidate_name.to_ascii_lowercase())
            .unwrap_or_default();
        let expected_role = if candidate_name.eq_ignore_ascii_case(expected_system) {
            HiveRole::System
        } else {
            HiveRole::Security
        };
        match expected_role {
            HiveRole::System => {
                let (role, system_data) =
                    classify_and_parse_system(candidate, &logs, config, cancelled)?;
                if role != HiveRole::System {
                    return Err(PluginError::Pairing(format!(
                        "companion {candidate_name:?} does not match structural role {role:?}"
                    )));
                }
                let hive = HiveFile {
                    path: candidate.clone(),
                    logs,
                    role,
                };
                if system.replace((hive, system_data)).is_some() {
                    return Err(PluginError::Pairing(
                        "multiple structurally valid SYSTEM hives were supplied".into(),
                    ));
                }
            }
            HiveRole::Security => {
                let (role, security_data) =
                    classify_and_parse_security(candidate, &logs, input, config, cancelled)?;
                if role != HiveRole::Security {
                    return Err(PluginError::Pairing(format!(
                        "companion {candidate_name:?} does not match structural role {role:?}"
                    )));
                }
                let hive = HiveFile {
                    path: candidate.clone(),
                    logs,
                    role,
                };
                if security.replace((hive, security_data)).is_some() {
                    return Err(PluginError::Pairing(
                        "multiple structurally valid SECURITY hives were supplied".into(),
                    ));
                }
            }
            HiveRole::Sam | HiveRole::Unknown => unreachable!(),
        }
    }
    let (system, system_data) = system.ok_or_else(|| {
        PluginError::Pairing("exactly one structurally valid SYSTEM hive is required".into())
    })?;
    Ok(EvidenceSet {
        sam,
        sam_data,
        system,
        system_data,
        security,
    })
}

fn pair_transaction_logs(
    staging_directory: &Path,
    supplied_hives: &[(String, &Path)],
    companions: &[PathBuf],
) -> Result<HashMap<String, Vec<PathBuf>>, PluginError> {
    let mut hive_paths = HashMap::new();
    for (name, path) in supplied_hives {
        let normalized = name.to_ascii_lowercase();
        if let Some(previous) = hive_paths.insert(normalized.clone(), *path) {
            return Err(PluginError::Pairing(format!(
                "multiple case-insensitive {name:?} hives were supplied: {} and {}",
                previous.display(),
                path.display()
            )));
        }
    }

    // BTreeMap preserves LOG1-before-LOG2 ordering for the registry parser,
    // independent of the untrusted companion order in the protocol frame.
    let mut assigned: HashMap<String, BTreeMap<u8, PathBuf>> = HashMap::new();
    for path in companions {
        let Some((hive_name, slot)) = transaction_log_parts(path) else {
            continue;
        };
        if path.parent() != Some(staging_directory) {
            return Err(PluginError::Pairing(format!(
                "transaction log {} is outside the SAM staging directory",
                path.display()
            )));
        }
        let Some(hive_path) = hive_paths.get(&hive_name) else {
            return Err(PluginError::Pairing(format!(
                "transaction log {} does not belong to exactly one supplied hive in the selected \
                 family",
                path.display()
            )));
        };
        if regular_file_size(path)? == 0 {
            return Err(PluginError::Pairing(format!(
                "transaction log {} for {} is empty and cannot be consumed",
                path.display(),
                hive_path.display()
            )));
        }
        let slots = assigned.entry(hive_name.clone()).or_default();
        if let Some(previous) = slots.insert(slot, path.clone()) {
            return Err(PluginError::Pairing(format!(
                "multiple case-insensitive LOG{slot} transaction logs were supplied for {}: {} \
                 and {}",
                hive_path.display(),
                previous.display(),
                path.display()
            )));
        }
        if slots.len() > MAX_LOGS_PER_HIVE {
            return Err(PluginError::Pairing(format!(
                "more than {MAX_LOGS_PER_HIVE} transaction logs were supplied for {}",
                hive_path.display()
            )));
        }
    }

    Ok(assigned
        .into_iter()
        .map(|(hive, slots)| (hive, slots.into_values().collect()))
        .collect())
}

fn transaction_log_parts(path: &Path) -> Option<(String, u8)> {
    let name = path.file_name()?.to_str()?;
    let lower = name.to_ascii_lowercase();
    for (suffix, slot) in [(".log1", 1), (".log2", 2)] {
        if lower.ends_with(suffix) {
            let hive_name = lower.strip_suffix(suffix)?;
            if !hive_name.is_empty() {
                return Some((hive_name.to_owned(), slot));
            }
        }
    }
    None
}

fn is_transaction_log(path: &Path) -> bool {
    transaction_log_parts(path).is_some()
}

#[derive(Default)]
struct RoleMarkers {
    sam_domain: bool,
    sam_users: bool,
    system_select: bool,
    system_lsa: bool,
    security_policy: bool,
    security_secrets: bool,
    security_cache: bool,
}

impl RoleMarkers {
    fn observe(&mut self, lower: &str) {
        self.sam_domain |=
            path_ends(lower, r"sam\domains\account") || path_ends(lower, r"domains\account");
        self.sam_users |= lower.contains(r"\domains\account\users")
            || lower.starts_with(r"domains\account\users");
        self.system_select |= path_ends(lower, "select");
        self.system_lsa |= lower.contains("controlset")
            && (lower.contains(r"\control\lsa") || lower.ends_with(r"control\lsa"));
        self.security_policy |= path_ends(lower, "policy");
        self.security_secrets |=
            lower.contains(r"policy\secrets") || lower.starts_with(r"policy\secrets");
        self.security_cache |= path_ends(lower, "cache");
    }

    fn role(&self) -> HiveRole {
        // Real SYSTEM hives can contain ordinary keys named `Policy` or `Cache`,
        // so single boolean markers make valid hives ambiguous. Score several
        // role-specific structural markers and require one clear winner instead.
        let sam_score = usize::from(self.sam_domain) * 40
            + usize::from(self.sam_users) * 20
            + usize::from(self.sam_domain && self.sam_users) * 100;
        let system_score = usize::from(self.system_select) * 20
            + usize::from(self.system_lsa) * 30
            + usize::from(self.system_select && self.system_lsa) * 100;
        let security_score = usize::from(self.security_policy) * 35
            + usize::from(self.security_secrets) * 30
            + usize::from(self.security_cache) * 15
            + usize::from(self.security_policy && self.security_secrets) * 100;
        let mut scores = [
            (sam_score, HiveRole::Sam),
            (system_score, HiveRole::System),
            (security_score, HiveRole::Security),
        ];
        scores.sort_by(|left, right| right.0.cmp(&left.0));
        if scores[0].0 < 20 || scores[0].0 == scores[1].0 {
            HiveRole::Unknown
        } else {
            scores[0].1
        }
    }
}

fn classify_and_parse_sam(
    path: &Path,
    logs: &[PathBuf],
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(HiveRole, Result<SamData, PluginError>), PluginError> {
    let parser = registry_parser(path, logs)?;
    let mut markers = RoleMarkers::default();
    let mut domain_f = None;
    let mut machine_sid = None;
    let mut users = Vec::new();
    let mut records_seen = 0_u64;
    let mut parse_error: Option<PluginError> = None;
    for key in ParserIterator::new(&parser) {
        check_cancelled(cancelled)?;
        records_seen += 1;
        if records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let raw_path = key.get_pretty_path();
        let trimmed = raw_path.trim_start_matches('\\');
        let lower = trimmed.to_ascii_lowercase();
        markers.observe(&lower);
        if parse_error.is_some() {
            continue;
        }
        if path_ends(&lower, r"sam\domains\account") || path_ends(&lower, r"domains\account") {
            match binary_value(&key, "F", "SAM", input, path, config.max_value_bytes) {
                Ok(Some(value)) => domain_f = Some(value),
                Ok(None) => {}
                Err(error) => {
                    parse_error = Some(error);
                    continue;
                }
            }
            match binary_value(&key, "V", "SAM", input, path, config.max_value_bytes) {
                Ok(Some(value)) => {
                    if value.bytes.len() >= 12 {
                        let tail = &value.bytes[value.bytes.len() - 12..];
                        let a = le_u32(tail, 0)?;
                        let b = le_u32(tail, 4)?;
                        let c = le_u32(tail, 8)?;
                        if a != 0 || b != 0 || c != 0 {
                            machine_sid = Some(format!("S-1-5-21-{a}-{b}-{c}"));
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    parse_error = Some(error);
                    continue;
                }
            }
        } else if let Some(rid) = sam_user_rid(&lower) {
            match binary_value(&key, "V", "SAM", input, path, config.max_value_bytes) {
                Ok(Some(value)) => match parse_sam_user(rid, value, config) {
                    Ok(Some(mut user)) => {
                        if let Some((hint, source)) = text_value(
                            &key,
                            "UserPasswordHint",
                            "SAM",
                            input,
                            path,
                            config.max_text_bytes,
                        ) {
                            user.password_hint = Some(hint);
                            user.password_hint_source = Some(source);
                        }
                        users.push(user);
                    }
                    Ok(None) => {}
                    Err(error) => parse_error = Some(error),
                },
                Ok(None) => {}
                Err(error) => parse_error = Some(error),
            }
        }
    }
    let role = markers.role();
    let data = if let Some(error) = parse_error {
        Err(error)
    } else {
        match domain_f {
            Some(domain_f) => Ok(SamData {
                domain_f,
                machine_sid,
                users,
                records_seen,
            }),
            None => Err(PluginError::Malformed(
                "SAM\\Domains\\Account\\F is missing".into(),
            )),
        }
    };
    Ok((role, data))
}

fn parse_sam_user(
    rid: u32,
    value: BinaryValue,
    config: ParseConfig,
) -> Result<Option<SamUserRecord>, PluginError> {
    let bytes = &value.bytes;
    if bytes.len() < 0xcc {
        return Ok(None);
    }
    let data = &bytes[0xcc..];
    let username = variable_utf16(
        data,
        le_u32(bytes, 0x0c)? as usize,
        le_u32(bytes, 0x10)? as usize,
        config.max_text_bytes,
    )
    .ok_or_else(|| PluginError::Malformed(format!("RID {rid} has an invalid SAM username")))?;
    if username.is_empty() {
        return Ok(None);
    }
    let lm_blob = bounded_slice_owned(
        data,
        le_u32(bytes, 0x9c)? as usize,
        le_u32(bytes, 0xa0)? as usize,
        MAX_HASH_BLOB_BYTES,
    );
    let nt_blob = bounded_slice_owned(
        data,
        le_u32(bytes, 0xa8)? as usize,
        le_u32(bytes, 0xac)? as usize,
        MAX_HASH_BLOB_BYTES,
    );
    Ok(Some(SamUserRecord {
        rid,
        username,
        password_hint: None,
        password_hint_source: None,
        lm_blob,
        nt_blob,
        source: value.source,
    }))
}

fn parse_system(
    hive: &HiveFile,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<SystemData, PluginError> {
    debug_assert_eq!(hive.role, HiveRole::System);
    let _ = input;
    let (_, data) = classify_and_parse_system(&hive.path, &hive.logs, config, cancelled)?;
    data
}

fn classify_and_parse_system(
    path: &Path,
    logs: &[PathBuf],
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(HiveRole, Result<SystemData, PluginError>), PluginError> {
    let parser = registry_parser(path, logs)?;
    let mut markers = RoleMarkers::default();
    let mut output = SystemData::default();
    let mut pending_classes: Vec<(u32, &'static str, i32, usize)> = Vec::new();
    for key in ParserIterator::new(&parser) {
        check_cancelled(cancelled)?;
        output.records_seen += 1;
        if output.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let raw_path = key.get_pretty_path();
        let trimmed = raw_path.trim_start_matches('\\');
        let lower = trimmed.to_ascii_lowercase();
        markers.observe(&lower);
        if path_ends(&lower, "select") {
            output.current_control_set = numeric_value(&key, "Current");
        }
        if let Some((control_set, fragment)) = lsa_fragment(&lower) {
            pending_classes.push((
                control_set,
                fragment,
                key.detail.class_name_offset_relative(),
                key.detail.class_name_size() as usize,
            ));
        }
        if let Some((control_set, service)) = service_key(trimmed, &lower) {
            if output.current_control_set.is_none()
                || output.current_control_set == Some(control_set)
            {
                if let Some(object_name) = string_value(&key, "ObjectName", config.max_text_bytes) {
                    output
                        .services
                        .insert(service.to_ascii_lowercase(), object_name);
                }
            }
        }
        if lower.ends_with(r"\control\computername\computername")
            || lower.ends_with(r"\control\computername\activecomputername")
        {
            if let Some(name) = string_value(&key, "ComputerName", config.max_text_bytes) {
                output.computer_name = Some(name);
            }
        }
    }
    let role = markers.role();
    if role != HiveRole::System {
        return Ok((role, Ok(output)));
    }
    let class_result = (|| -> Result<(), PluginError> {
        if !pending_classes.is_empty() {
            let mut file = File::open(path)?;
            let file_length = file.metadata()?.len();
            for (control_set, fragment, relative, length) in pending_classes {
                if relative < 0 || length == 0 {
                    continue;
                }
                if length > MAX_CLASS_BYTES {
                    return Err(PluginError::Malformed(
                        "SYSTEM key class exceeds the boot-key class limit".into(),
                    ));
                }
                let class = read_registry_cell_payload_with_len(
                    &mut file,
                    file_length,
                    relative as u64,
                    length,
                )?;
                output
                    .class_fragments
                    .insert((control_set, fragment.to_owned()), class);
            }
        }
        Ok(())
    })();
    match class_result {
        Ok(()) => Ok((role, Ok(output))),
        Err(error) => Ok((role, Err(error))),
    }
}

fn parse_security(
    hive: &HiveFile,
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<SecurityData, PluginError> {
    debug_assert_eq!(hive.role, HiveRole::Security);
    let (_, data) = classify_and_parse_security(&hive.path, &hive.logs, input, config, cancelled)?;
    data
}

fn classify_and_parse_security(
    path: &Path,
    logs: &[PathBuf],
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
) -> Result<(HiveRole, Result<SecurityData, PluginError>), PluginError> {
    let parser = registry_parser(path, logs)?;
    let mut markers = RoleMarkers::default();
    let mut output = SecurityData::default();
    let mut parse_error: Option<PluginError> = None;
    for key in ParserIterator::new(&parser) {
        check_cancelled(cancelled)?;
        output.records_seen += 1;
        if output.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let raw_path = key.get_pretty_path();
        let trimmed = raw_path.trim_start_matches('\\');
        let lower = trimmed.to_ascii_lowercase();
        markers.observe(&lower);
        if parse_error.is_some() {
            continue;
        }
        if path_ends(&lower, "cache") {
            for value in key.value_iter() {
                let name = value.detail.value_name();
                if name.eq_ignore_ascii_case("NL$IterationCount") {
                    if output.cache_iteration_count.is_none() {
                        output.cache_iteration_count = match value.get_content().0 {
                            CellValue::U32(number) => Some(number),
                            CellValue::I32(number) if number >= 0 => Some(number as u32),
                            CellValue::Binary(bytes) if bytes.len() == 4 => {
                                bytes.try_into().ok().map(u32::from_le_bytes)
                            }
                            _ => None,
                        };
                    }
                    continue;
                }
                if name.len() >= 3
                    && name.is_char_boundary(3)
                    && name[..3].eq_ignore_ascii_case("NL$")
                    && !name.eq_ignore_ascii_case("NL$Control")
                {
                    match extract_binary_cell(
                        &key,
                        trimmed,
                        value,
                        "SECURITY",
                        input,
                        path,
                        config.max_value_bytes,
                    ) {
                        Ok(Some(bin)) => output.cache_records.push((name, bin)),
                        Ok(None) => {}
                        Err(error) => {
                            parse_error = Some(error);
                            break;
                        }
                    }
                }
            }
        } else if path_ends(&lower, r"policy\poleklist") {
            match binary_default_value(&key, "SECURITY", input, path, config.max_value_bytes) {
                Ok(val) => output.pol_ek_list = val,
                Err(error) => parse_error = Some(error),
            }
        } else if path_ends(&lower, r"policy\polsecretencryptionkey") {
            match binary_default_value(&key, "SECURITY", input, path, config.max_value_bytes) {
                Ok(val) => output.pol_secret_encryption_key = val,
                Err(error) => parse_error = Some(error),
            }
        } else if let Some(name) = lsa_secret_name(trimmed, &lower) {
            match binary_default_value(&key, "SECURITY", input, path, config.max_value_bytes) {
                Ok(Some(value)) => output.secrets.push((name, value)),
                Ok(None) => {}
                Err(error) => parse_error = Some(error),
            }
        }
    }
    let role = markers.role();
    let data = match parse_error {
        Some(error) => Err(error),
        None => Ok(output),
    };
    Ok((role, data))
}

#[derive(Debug, Clone, Copy)]
enum LsaStyle {
    Modern,
    Legacy,
}

fn derive_lsa_key(
    security: &SecurityData,
    boot_key: &[u8; 16],
) -> Result<(Zeroizing<Vec<u8>>, LsaStyle), PluginError> {
    if let Some(value) = &security.pol_ek_list {
        let decrypted = decrypt_lsa_record_raw(boot_key, &value.bytes, HARD_MAX_SECRET_BYTES)?;
        let secret = parse_lsa_secret_blob(&decrypted, HARD_MAX_SECRET_BYTES)?;
        if secret.len() < 84 {
            return Err(PluginError::Malformed(
                "decrypted PolEKList is shorter than the LSA key layout".into(),
            ));
        }
        return Ok((Zeroizing::new(secret[52..84].to_vec()), LsaStyle::Modern));
    }
    let value = security.pol_secret_encryption_key.as_ref().ok_or_else(|| {
        PluginError::Malformed("neither PolEKList nor PolSecretEncryptionKey exists".into())
    })?;
    if value.bytes.len() < 76 {
        return Err(PluginError::Malformed(
            "PolSecretEncryptionKey is truncated".into(),
        ));
    }
    let mut md5 = Md5::new();
    md5.update(boot_key);
    for _ in 0..1000 {
        md5.update(&value.bytes[60..76]);
    }
    let key = Zeroizing::new(<[u8; 16]>::from(md5.finalize()));
    let mut encrypted = Zeroizing::new(value.bytes[12..60].to_vec());
    rc4_crypt(&key, &mut encrypted)?;
    if encrypted.len() < 32 {
        return Err(PluginError::Malformed(
            "legacy decrypted LSA key record is truncated".into(),
        ));
    }
    Ok((Zeroizing::new(encrypted[16..32].to_vec()), LsaStyle::Legacy))
}

fn decrypt_lsa_secret(
    lsa_key: &[u8],
    style: LsaStyle,
    value: &[u8],
    max_secret_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    match style {
        LsaStyle::Modern => {
            let plaintext = decrypt_lsa_record_raw(lsa_key, value, max_secret_bytes)?;
            let secret = parse_lsa_secret_blob(&plaintext, max_secret_bytes)?;
            Ok(Zeroizing::new(secret.to_vec()))
        }
        LsaStyle::Legacy => decrypt_legacy_lsa_secret(lsa_key, value, max_secret_bytes),
    }
}

fn decrypt_lsa_record_raw(
    key: &[u8],
    value: &[u8],
    max_secret_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    if value.len() < 60 {
        return Err(PluginError::Malformed(
            "LSA secret wrapper is truncated".into(),
        ));
    }
    let version = le_u32(value, 0)?;
    if version != 1 && version != 0x0100_0000 {
        return Err(PluginError::Malformed(format!(
            "unsupported LSA secret wrapper version {version}"
        )));
    }
    let encrypted = &value[28..];
    if encrypted.len() < 48 || !(encrypted.len() - 32).is_multiple_of(16) {
        return Err(PluginError::Malformed(
            "LSA AES ciphertext has an invalid length".into(),
        ));
    }
    if encrypted.len() - 32 > max_secret_bytes.saturating_add(64) {
        return Err(PluginError::Malformed(
            "LSA AES ciphertext exceeds the configured secret limit".into(),
        ));
    }
    let seed = &encrypted[..32];
    let mut sha = Sha256::new();
    sha.update(key);
    for _ in 0..1000 {
        sha.update(seed);
    }
    let aes_key = Zeroizing::new(<[u8; 32]>::from(sha.finalize()));
    let mut plaintext = Zeroizing::new(encrypted[32..].to_vec());
    aes256_ecb_decrypt(&aes_key, &mut plaintext)?;
    Ok(plaintext)
}

fn parse_lsa_secret_blob<'a>(
    plaintext: &'a [u8],
    max_secret_bytes: usize,
) -> Result<&'a [u8], PluginError> {
    if plaintext.len() < 16 {
        return Err(PluginError::Malformed(
            "decrypted LSA secret blob is truncated".into(),
        ));
    }
    let length = le_u32(plaintext, 0)? as usize;
    if length > max_secret_bytes {
        return Err(PluginError::Malformed(
            "decrypted LSA secret exceeds the configured limit".into(),
        ));
    }
    plaintext
        .get(16..16 + length)
        .ok_or_else(|| PluginError::Malformed("decrypted LSA secret length is invalid".into()))
}

fn decrypt_legacy_lsa_secret(
    key: &[u8],
    value: &[u8],
    max_secret_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    if value.len() < 4 || key.len() < 7 {
        return Err(PluginError::Malformed(
            "legacy LSA secret is truncated".into(),
        ));
    }
    let encrypted_size = le_u32(value, 0)? as usize;
    if encrypted_size == 0
        || encrypted_size > max_secret_bytes.saturating_add(16)
        || encrypted_size > value.len()
        || !encrypted_size.is_multiple_of(8)
    {
        return Err(PluginError::Malformed(
            "legacy LSA secret has an invalid encrypted length".into(),
        ));
    }
    let encrypted = &value[value.len() - encrypted_size..];
    let mut plaintext = Zeroizing::new(Vec::with_capacity(encrypted.len()));
    let mut position = 0_usize;
    for block in encrypted.chunks_exact(8) {
        if key.len() - position < 7 {
            position = key.len() - position;
        }
        let slice = key
            .get(position..position + 7)
            .ok_or_else(|| PluginError::Malformed("legacy LSA DES key schedule failed".into()))?;
        let des_key = transform_des_key(slice)?;
        plaintext.extend_from_slice(&des_decrypt_block(&des_key, block)?);
        position += 7;
    }
    if plaintext.len() < 8 {
        return Err(PluginError::Malformed(
            "legacy LSA plaintext is truncated".into(),
        ));
    }
    let length = le_u32(&plaintext, 0)? as usize;
    if length > max_secret_bytes {
        return Err(PluginError::Malformed(
            "legacy LSA plaintext exceeds the configured secret limit".into(),
        ));
    }
    let secret = plaintext
        .get(8..8 + length)
        .ok_or_else(|| PluginError::Malformed("legacy LSA plaintext length is invalid".into()))?;
    Ok(Zeroizing::new(secret.to_vec()))
}

#[allow(clippy::too_many_arguments)]
fn derive_nlkm_key(
    lsa_key: &[u8],
    style: LsaStyle,
    wrapper: &[u8],
    max_secret_bytes: usize,
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    match style {
        LsaStyle::Modern => decrypt_lsa_record_raw(lsa_key, wrapper, max_secret_bytes),
        LsaStyle::Legacy => decrypt_lsa_secret(lsa_key, style, wrapper, max_secret_bytes),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_cached_domain_credential(
    input: &InputMessage,
    name: &str,
    value: &BinaryValue,
    nlkm_key: &[u8],
    style: LsaStyle,
    iteration_setting: Option<u32>,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let record = &value.bytes;
    if record.len() < NL_ENCRYPTED_DATA_OFFSET {
        return Err(PluginError::Malformed(
            "NL$ cache record is truncated".into(),
        ));
    }
    let user_length = le_u16(record, NL_USER_LENGTH_OFFSET)? as usize;
    let domain_length = le_u16(record, NL_DOMAIN_LENGTH_OFFSET)? as usize;
    let dns_domain_length = le_u16(record, NL_DNS_DOMAIN_LENGTH_OFFSET)? as usize;
    let flags = le_u32(record, NL_FLAGS_OFFSET)?;
    let iv: [u8; 16] = record[NL_IV_OFFSET..NL_IV_OFFSET + 16]
        .try_into()
        .map_err(|_| PluginError::Malformed("NL$ cache IV is truncated".into()))?;
    if iv.iter().all(|byte| *byte == 0) {
        return emit_cache_inventory(
            input,
            name,
            "not_populated",
            &value.source,
            config,
            sink,
            stats,
        );
    }
    if flags & 1 == 0 {
        return Err(PluginError::Malformed(
            "plaintext NL$ cache records are intentionally unsupported".into(),
        ));
    }
    let encrypted = &record[NL_ENCRYPTED_DATA_OFFSET..];
    if encrypted.is_empty() || encrypted.len() > config.max_secret_bytes {
        return Err(PluginError::Malformed(
            "NL$ cache ciphertext has an invalid length".into(),
        ));
    }
    let plaintext = match style {
        LsaStyle::Modern => {
            let key = Zeroizing::new(
                nlkm_key
                    .get(16..32)
                    .ok_or_else(|| PluginError::Malformed("modern NL$KM key is truncated".into()))?
                    .try_into()
                    .map_err(|_| PluginError::Malformed("modern NL$KM key is invalid".into()))?,
            );
            aes128_cbc_decrypt(&key, &iv, encrypted)?
        }
        LsaStyle::Legacy => {
            let rc4_key = Zeroizing::new(hmac_md5(nlkm_key, &iv));
            let mut output = Zeroizing::new(encrypted.to_vec());
            rc4_crypt(&rc4_key, &mut output)?;
            output
        }
    };
    if plaintext.len() < NL_DECRYPTED_NAMES_OFFSET + user_length {
        return Err(PluginError::Malformed(
            "decrypted NL$ cache record is truncated".into(),
        ));
    }
    let credential: [u8; 16] = plaintext[..16]
        .try_into()
        .map_err(|_| PluginError::Malformed("cached credential is truncated".into()))?;
    let mut cursor = NL_DECRYPTED_NAMES_OFFSET;
    let username = decode_utf16(
        plaintext
            .get(cursor..cursor + user_length)
            .ok_or_else(|| PluginError::Malformed("cached username is truncated".into()))?,
        config.max_text_bytes,
    )
    .ok_or_else(|| PluginError::Malformed("cached username is invalid UTF-16LE".into()))?;
    cursor = cursor
        .checked_add(align_four(user_length))
        .and_then(|value| value.checked_add(align_four(domain_length)))
        .ok_or_else(|| PluginError::Malformed("cached-domain offsets overflowed".into()))?;
    let domain = decode_utf16(
        plaintext
            .get(cursor..cursor + dns_domain_length)
            .ok_or_else(|| PluginError::Malformed("cached DNS domain is truncated".into()))?,
        config.max_text_bytes,
    )
    .ok_or_else(|| PluginError::Malformed("cached DNS domain is invalid UTF-16LE".into()))?;
    let iteration_count = match iteration_setting {
        Some(value) if value > 10_240 => value & 0xffff_fc00,
        Some(value) => value.saturating_mul(1024),
        None => 10_240,
    };
    let mut attributes = Map::new();
    attributes.insert("credential_kind".into(), json!("cached_domain_credential"));
    attributes.insert("state".into(), json!("recovered"));
    attributes.insert("cache_record_name".into(), json!(name));
    attributes.insert("username".into(), json!(username));
    if !domain.is_empty() {
        attributes.insert("domain".into(), json!(domain));
    }
    attributes.insert("cached_credential".into(), json!(hex::encode(credential)));
    mark_secret_fields(&mut attributes, &["cached_credential"]);
    attributes.insert("credential_encoding".into(), json!("hex"));
    attributes.insert("recovery_authenticated".into(), json!(false));
    match style {
        LsaStyle::Modern => {
            attributes.insert("cached_credential_format".into(), json!("dcc2"));
            attributes.insert("iteration_count".into(), json!(iteration_count.to_string()));
        }
        LsaStyle::Legacy => {
            attributes.insert("cached_credential_format".into(), json!("dcc1"));
        }
    }
    emit_artifact(
        input,
        Artifact {
            artifact_type: "os.account_credential".into(),
            category: "identity".into(),
            timestamp: None,
            attributes,
            provenance: provenance(&value.source, "os.account_credential/v1"),
            sensitivity: "secret".into(),
        },
        config,
        sink,
        stats,
    )
}

fn emit_cache_inventory(
    input: &InputMessage,
    name: &str,
    state: &str,
    source: &SourceRef,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    attributes.insert("secret_name".into(), json!(name));
    attributes.insert(
        "credential_kind".into(),
        json!("cached_domain_credential_inventory"),
    );
    attributes.insert("state".into(), json!(state));
    attributes.insert("secret_value_emitted".into(), json!(false));
    emit_artifact(
        input,
        Artifact {
            artifact_type: "os.system_secret".into(),
            category: "system".into(),
            timestamp: None,
            attributes,
            provenance: provenance(source, "os.system_secret/v1"),
            sensitivity: "secret".into(),
        },
        config,
        sink,
        stats,
    )
}

fn emit_lsa_inventory(
    input: &InputMessage,
    name: &str,
    decrypted: Option<&[u8]>,
    state: &str,
    source: &SourceRef,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    attributes.insert("secret_name".into(), json!(name));
    attributes.insert("credential_kind".into(), json!("lsa_secret_inventory"));
    attributes.insert("state".into(), json!(state));
    attributes.insert("secret_value_emitted".into(), json!(false));
    if let Some(secret) = decrypted {
        attributes.insert("recovery_authenticated".into(), json!(false));
        attributes.insert("secret_bytes".into(), json!(secret.len().to_string()));
        attributes.insert(
            "secret_sha256".into(),
            json!(hex::encode(Sha256::digest(secret))),
        );
        mark_secret_fields(&mut attributes, &["secret_sha256"]);
    }
    emit_artifact(
        input,
        Artifact {
            artifact_type: "os.system_secret".into(),
            category: "system".into(),
            timestamp: None,
            attributes,
            provenance: provenance(source, "os.system_secret/v1"),
            sensitivity: "secret".into(),
        },
        config,
        sink,
        stats,
    )
}

fn emit_lsa_secret(
    input: &InputMessage,
    name: &str,
    secret: &[u8],
    source: &SourceRef,
    sam: &SamData,
    system: &SystemData,
    username_index: &HashMap<String, &SamUserRecord>,
    config: ParseConfig,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let upper = name.to_ascii_uppercase();
    if let Some(sid) = sqsa_sid(name) {
        let questions = parse_security_questions(secret, config)?;
        let rid = sid
            .rsplit('-')
            .next()
            .and_then(|value| value.parse::<u32>().ok());
        let expected_sid = match (sam.machine_sid.as_deref(), rid) {
            (Some(machine_sid), Some(rid)) => Some(format!("{machine_sid}-{rid}")),
            _ => None,
        };
        let sid_matches_sam = expected_sid.as_deref() == Some(sid.as_str());
        let user = sid_matches_sam
            .then(|| rid.and_then(|rid| sam.users.iter().find(|user| user.rid == rid)))
            .flatten();
        if !sid_matches_sam {
            return emit_lsa_inventory(
                input,
                name,
                Some(secret),
                "sid_not_in_local_sam_domain",
                source,
                config,
                sink,
                stats,
            );
        }
        let mut attributes = Map::new();
        attributes.insert("credential_kind".into(), json!("security_questions"));
        attributes.insert("state".into(), json!("recovered"));
        attributes.insert("sid".into(), json!(sid));
        attributes.insert("account_id".into(), json!(format!("windows:sid:{sid}")));
        if let Some(rid) = rid {
            attributes.insert("rid".into(), json!(rid.to_string()));
        }
        if let Some(user) = user {
            attributes.insert("username".into(), json!(user.username));
        }
        attributes.insert("security_question_version".into(), json!(questions.version));
        attributes.insert("credential_material_type".into(), json!("plaintext_answer"));
        attributes.insert("recovery_authenticated".into(), json!(false));
        attributes.insert(
            "security_questions".into(),
            Value::Array(
                questions
                    .questions
                    .iter()
                    .map(|entry| Value::String(entry.question.clone()))
                    .collect(),
            ),
        );
        attributes.insert(
            "security_answers".into(),
            Value::Array(
                questions
                    .questions
                    .iter()
                    .map(|entry| Value::String(entry.answer.clone()))
                    .collect(),
            ),
        );
        mark_secret_fields(&mut attributes, &["security_answers"]);
        attributes.insert(
            "answer_count".into(),
            json!(questions.questions.len().to_string()),
        );
        return emit_artifact(
            input,
            Artifact {
                artifact_type: "os.account_credential".into(),
                category: "identity".into(),
                timestamp: None,
                attributes,
                provenance: provenance(source, "os.account_credential/v1"),
                sensitivity: "secret".into(),
            },
            config,
            sink,
            stats,
        );
    }

    if upper.starts_with("_SC_") {
        let service_name = &name[4..];
        let password = decode_utf16(secret, config.max_text_bytes).ok_or_else(|| {
            PluginError::Malformed("service secret is not bounded UTF-16LE".into())
        })?;
        let account_name = system
            .services
            .get(&service_name.to_ascii_lowercase())
            .cloned();
        let matched = account_name.as_deref().and_then(|account| {
            local_account_name(account, system.computer_name.as_deref())
                .and_then(|name| username_index.get(&name.to_ascii_lowercase()).copied())
        });
        let mut attributes = Map::new();
        attributes.insert("credential_kind".into(), json!("service_account_password"));
        attributes.insert("state".into(), json!("recovered"));
        attributes.insert("secret_name".into(), json!(name));
        attributes.insert("service_name".into(), json!(service_name));
        attributes.insert("service_password".into(), json!(password));
        mark_secret_fields(&mut attributes, &["service_password"]);
        attributes.insert("recovery_authenticated".into(), json!(false));
        if let Some(account) = account_name {
            attributes.insert("account_name".into(), json!(account));
        }
        if let Some(user) = matched {
            attributes.insert("username".into(), json!(user.username));
            attributes.insert("rid".into(), json!(user.rid.to_string()));
            if let Some(machine_sid) = &sam.machine_sid {
                let sid = format!("{machine_sid}-{}", user.rid);
                attributes.insert("sid".into(), json!(sid));
                attributes.insert("account_id".into(), json!(format!("windows:sid:{sid}")));
            }
        }
        return emit_artifact(
            input,
            Artifact {
                artifact_type: "os.account_credential".into(),
                category: "identity".into(),
                timestamp: None,
                attributes,
                provenance: provenance(source, "os.account_credential/v1"),
                sensitivity: "secret".into(),
            },
            config,
            sink,
            stats,
        );
    }

    let mut attributes = Map::new();
    attributes.insert("secret_name".into(), json!(name));
    attributes.insert("state".into(), json!("recovered"));
    attributes.insert("recovery_authenticated".into(), json!(false));
    if upper == "DPAPI_SYSTEM" {
        if secret.len() < 44 {
            return Err(PluginError::Malformed(
                "DPAPI_SYSTEM secret is truncated".into(),
            ));
        }
        attributes.insert("credential_kind".into(), json!("dpapi_system"));
        attributes.insert("downstream_unlock_performed".into(), json!(false));
        attributes.insert(
            "dpapi_machine_key".into(),
            json!(hex::encode(&secret[4..24])),
        );
        attributes.insert("dpapi_user_key".into(), json!(hex::encode(&secret[24..44])));
        mark_secret_fields(&mut attributes, &["dpapi_machine_key", "dpapi_user_key"]);
        attributes.insert("key_encoding".into(), json!("hex"));
    } else if upper == "$MACHINE.ACC" {
        attributes.insert("credential_kind".into(), json!("machine_account_password"));
        attributes.insert(
            "machine_account_password_hex".into(),
            json!(hex::encode(secret)),
        );
        let nt_hash = Md4::digest(secret);
        attributes.insert("nt_hash".into(), json!(hex::encode(nt_hash)));
        mark_secret_fields(
            &mut attributes,
            &["machine_account_password_hex", "nt_hash"],
        );
        attributes.insert("secret_encoding".into(), json!("hex-utf16le"));
    } else if upper == "NL$KM" {
        attributes.insert("credential_kind".into(), json!("cached_logon_key"));
        attributes.insert("nlkm_key".into(), json!(hex::encode(secret)));
        mark_secret_fields(&mut attributes, &["nlkm_key"]);
        attributes.insert("key_encoding".into(), json!("hex"));
    } else if upper == "DEFAULTPASSWORD" || upper == "ASPNET_WP_PASSWORD" {
        let password = decode_utf16(secret, config.max_text_bytes).ok_or_else(|| {
            PluginError::Malformed("password secret is not bounded UTF-16LE".into())
        })?;
        attributes.insert("credential_kind".into(), json!("stored_password"));
        attributes.insert("password".into(), json!(password));
        mark_secret_fields(&mut attributes, &["password"]);
    } else {
        attributes.insert("credential_kind".into(), json!("lsa_secret_inventory"));
        attributes.insert("state".into(), json!("decrypted_unrecognized"));
        attributes.insert("secret_bytes".into(), json!(secret.len().to_string()));
        attributes.insert(
            "secret_sha256".into(),
            json!(hex::encode(Sha256::digest(secret))),
        );
        mark_secret_fields(&mut attributes, &["secret_sha256"]);
        attributes.insert("secret_value_emitted".into(), json!(false));
    }
    emit_artifact(
        input,
        Artifact {
            artifact_type: "os.system_secret".into(),
            category: "system".into(),
            timestamp: None,
            attributes,
            provenance: provenance(source, "os.system_secret/v1"),
            sensitivity: "secret".into(),
        },
        config,
        sink,
        stats,
    )
}

#[derive(Debug, Deserialize)]
struct SecurityQuestionSet {
    version: u32,
    questions: Vec<SecurityQuestion>,
}

#[derive(Debug, Deserialize, Serialize)]
struct SecurityQuestion {
    question: String,
    answer: String,
}

fn parse_security_questions(
    bytes: &[u8],
    config: ParseConfig,
) -> Result<SecurityQuestionSet, PluginError> {
    let text = decode_utf16(bytes, config.max_text_bytes).ok_or_else(|| {
        PluginError::Malformed("security-question secret is not bounded UTF-16LE".into())
    })?;
    let parsed: SecurityQuestionSet = serde_json::from_str(text.trim_end_matches('\0'))?;
    if parsed.version != 1 {
        return Err(PluginError::Malformed(format!(
            "unsupported security-question JSON version {}",
            parsed.version
        )));
    }
    if parsed.questions.len() > config.max_questions {
        return Err(PluginError::Malformed(
            "security-question count exceeds the configured limit".into(),
        ));
    }
    if parsed.questions.iter().any(|entry| {
        entry.question.len() > config.max_text_bytes || entry.answer.len() > config.max_text_bytes
    }) {
        return Err(PluginError::Malformed(
            "security-question text exceeds the configured limit".into(),
        ));
    }
    Ok(parsed)
}

fn derive_boot_key(system: &SystemData) -> Result<Zeroizing<[u8; 16]>, PluginError> {
    let current = system
        .current_control_set
        .ok_or_else(|| PluginError::Malformed("SYSTEM Select\\Current is missing".into()))?;
    let mut hex_text = String::with_capacity(32);
    for name in ["jd", "skew1", "gbg", "data"] {
        let bytes = system
            .class_fragments
            .get(&(current, name.to_owned()))
            .ok_or_else(|| {
                PluginError::Malformed(format!(
                    "SYSTEM ControlSet{current:03}\\Control\\Lsa\\{name} class data is missing"
                ))
            })?;
        let fragment = decode_utf16(bytes, MAX_CLASS_BYTES).ok_or_else(|| {
            PluginError::Malformed("SYSTEM boot-key class is invalid UTF-16LE".into())
        })?;
        let fragment = fragment.trim_matches('\0');
        if fragment.len() < 8 || !fragment[..8].bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(PluginError::Malformed(
                "SYSTEM boot-key class is not eight hexadecimal characters".into(),
            ));
        }
        hex_text.push_str(&fragment[..8]);
    }
    let scrambled = hex::decode(&hex_text)
        .map_err(|_| PluginError::Malformed("SYSTEM boot-key class hex is invalid".into()))?;
    if scrambled.len() != 16 {
        return Err(PluginError::Malformed(
            "SYSTEM boot-key material is not 16 bytes".into(),
        ));
    }
    let permutation = [8, 5, 4, 2, 11, 9, 13, 3, 0, 6, 1, 12, 14, 10, 15, 7];
    let mut output = Zeroizing::new([0_u8; 16]);
    for (index, source) in permutation.into_iter().enumerate() {
        output[index] = scrambled[source];
    }
    Ok(output)
}

fn derive_hashed_boot_key(
    domain_f: &[u8],
    boot_key: &[u8; 16],
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let key_data = domain_f
        .get(0x68..)
        .ok_or_else(|| PluginError::Malformed("SAM domain F record is truncated".into()))?;
    let revision = le_u32(key_data, 0)?;
    match revision {
        1 => {
            if key_data.len() < 56 {
                return Err(PluginError::Malformed(
                    "SAM revision-1 key record is truncated".into(),
                ));
            }
            let salt = &key_data[8..24];
            let encrypted = &key_data[24..56];
            let mut md5 = Md5::new();
            md5.update(salt);
            md5.update(QWERTY);
            md5.update(boot_key);
            md5.update(DIGITS);
            let rc4_key = Zeroizing::new(<[u8; 16]>::from(md5.finalize()));
            let mut output = Zeroizing::new(encrypted.to_vec());
            rc4_crypt(&rc4_key, &mut output)?;
            let mut checksum_md5 = Md5::new();
            checksum_md5.update(&output[..16]);
            checksum_md5.update(DIGITS);
            checksum_md5.update(&output[..16]);
            checksum_md5.update(QWERTY);
            let checksum: [u8; 16] = checksum_md5.finalize().into();
            if checksum.as_slice() != &output[16..32] {
                return Err(PluginError::Malformed(
                    "SAM revision-1 hashed boot-key checksum failed".into(),
                ));
            }
            Ok(output)
        }
        2 => {
            if key_data.len() < 32 {
                return Err(PluginError::Malformed(
                    "SAM revision-2 key record is truncated".into(),
                ));
            }
            let checksum_len = le_u32(key_data, 8)? as usize;
            let data_len = le_u32(key_data, 12)? as usize;
            if checksum_len > 64 || data_len < 16 || data_len > 64 || !data_len.is_multiple_of(16) {
                return Err(PluginError::Malformed(
                    "SAM revision-2 key lengths are invalid".into(),
                ));
            }
            let salt: [u8; 16] = key_data[16..32]
                .try_into()
                .map_err(|_| PluginError::Malformed("SAM revision-2 salt is truncated".into()))?;
            let encrypted = key_data.get(32..32 + data_len).ok_or_else(|| {
                PluginError::Malformed("SAM revision-2 encrypted key is truncated".into())
            })?;
            let output = aes128_cbc_decrypt(boot_key, &salt, encrypted)?;
            if output.len() < 16 {
                return Err(PluginError::Malformed(
                    "SAM revision-2 decrypted key is truncated".into(),
                ));
            }
            Ok(output)
        }
        other => Err(PluginError::Malformed(format!(
            "unsupported SAM domain-key revision {other}"
        ))),
    }
}

fn decrypt_sam_hash(
    hashed_boot_key: &[u8],
    rid: u32,
    blob: &[u8],
    constant: &[u8],
) -> Result<Option<Zeroizing<[u8; 16]>>, PluginError> {
    if blob.is_empty() {
        return Ok(None);
    }
    if hashed_boot_key.len() < 16 || blob.len() < 4 {
        return Err(PluginError::Malformed(
            "SAM hash record is truncated".into(),
        ));
    }
    let revision = le_u16(blob, 2)?;
    let protected = match revision {
        1 if blob.len() == 4 => return Ok(None),
        1 => {
            if blob.len() != 20 {
                return Err(PluginError::Malformed(
                    "SAM revision-1 hash record has an invalid length".into(),
                ));
            }
            let mut md5 = Md5::new();
            md5.update(&hashed_boot_key[..16]);
            md5.update(rid.to_le_bytes());
            md5.update(constant);
            let rc4_key = Zeroizing::new(<[u8; 16]>::from(md5.finalize()));
            let mut protected = Zeroizing::new(blob[4..20].to_vec());
            rc4_crypt(&rc4_key, &mut protected)?;
            protected
        }
        2 if blob.len() == 24 && le_u32(blob, 4)? == 0 => return Ok(None),
        2 => {
            if blob.len() < 40 || !(blob.len() - 24).is_multiple_of(16) {
                return Err(PluginError::Malformed(
                    "SAM revision-2 hash record has an invalid length".into(),
                ));
            }
            let salt: [u8; 16] = blob[8..24]
                .try_into()
                .map_err(|_| PluginError::Malformed("SAM hash salt is truncated".into()))?;
            aes128_cbc_decrypt(
                hashed_boot_key[..16]
                    .try_into()
                    .map_err(|_| PluginError::Malformed("SAM boot key is truncated".into()))?,
                &salt,
                &blob[24..],
            )?
        }
        other => {
            return Err(PluginError::Malformed(format!(
                "unsupported SAM hash revision {other}"
            )));
        }
    };
    if protected.len() < 16 {
        return Err(PluginError::Malformed(
            "SAM decrypted hash wrapper is truncated".into(),
        ));
    }
    let (key1, key2) = derive_rid_des_keys(rid)?;
    let first = des_decrypt_block(&key1, &protected[..8])?;
    let second = des_decrypt_block(&key2, &protected[8..16])?;
    let mut output = Zeroizing::new([0_u8; 16]);
    output[..8].copy_from_slice(&first);
    output[8..].copy_from_slice(&second);
    Ok(Some(output))
}

fn derive_rid_des_keys(rid: u32) -> Result<([u8; 8], [u8; 8]), PluginError> {
    let bytes = rid.to_le_bytes();
    let key1 = [
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[0], bytes[1], bytes[2],
    ];
    let key2 = [
        bytes[3], bytes[0], bytes[1], bytes[2], bytes[3], bytes[0], bytes[1],
    ];
    Ok((transform_des_key(&key1)?, transform_des_key(&key2)?))
}

fn transform_des_key(input: &[u8]) -> Result<[u8; 8], PluginError> {
    if input.len() != 7 {
        return Err(PluginError::Malformed(
            "DES key input is not seven bytes".into(),
        ));
    }
    let mut output = [
        input[0] >> 1,
        ((input[0] & 0x01) << 6) | (input[1] >> 2),
        ((input[1] & 0x03) << 5) | (input[2] >> 3),
        ((input[2] & 0x07) << 4) | (input[3] >> 4),
        ((input[3] & 0x0f) << 3) | (input[4] >> 5),
        ((input[4] & 0x1f) << 2) | (input[5] >> 6),
        ((input[5] & 0x3f) << 1) | (input[6] >> 7),
        input[6] & 0x7f,
    ];
    for byte in &mut output {
        *byte = (*byte << 1) & 0xfe;
    }
    Ok(output)
}

fn hmac_md5(key: &[u8], message: &[u8]) -> [u8; 16] {
    const BLOCK_BYTES: usize = 64;
    let mut normalized = [0_u8; BLOCK_BYTES];
    if key.len() > BLOCK_BYTES {
        normalized[..16].copy_from_slice(&Md5::digest(key));
    } else {
        normalized[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36_u8; BLOCK_BYTES];
    let mut outer_pad = [0x5c_u8; BLOCK_BYTES];
    for index in 0..BLOCK_BYTES {
        inner_pad[index] ^= normalized[index];
        outer_pad[index] ^= normalized[index];
    }
    let mut inner = Md5::new();
    inner.update(inner_pad);
    inner.update(message);
    let inner_digest = inner.finalize();
    let mut outer = Md5::new();
    outer.update(outer_pad);
    outer.update(inner_digest);
    outer.finalize().into()
}

fn rc4_crypt(key: &[u8; 16], data: &mut [u8]) -> Result<(), PluginError> {
    let mut cipher = Rc4::<U16>::new_from_slice(key)
        .map_err(|_| PluginError::Malformed("RC4 key has an invalid length".into()))?;
    cipher.apply_keystream(data);
    Ok(())
}

fn aes128_cbc_decrypt(
    key: &[u8; 16],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(PluginError::Malformed(
            "AES-CBC ciphertext is not a non-empty block multiple".into(),
        ));
    }
    let mut output = Zeroizing::new(ciphertext.to_vec());
    cbc::Decryptor::<Aes128>::new(key.into(), iv.into())
        .decrypt_padded_mut::<NoPadding>(&mut output)
        .map_err(|_| PluginError::Malformed("AES-CBC decryption failed".into()))?;
    Ok(output)
}

fn aes256_ecb_decrypt(key: &[u8; 32], data: &mut [u8]) -> Result<(), PluginError> {
    if data.is_empty() || !data.len().is_multiple_of(16) {
        return Err(PluginError::Malformed(
            "AES-ECB ciphertext is not a non-empty block multiple".into(),
        ));
    }
    let cipher = Aes256::new_from_slice(key)
        .map_err(|_| PluginError::Malformed("AES-256 key has an invalid length".into()))?;
    for block in data.chunks_exact_mut(16) {
        cipher.decrypt_block(GenericArray::from_mut_slice(block));
    }
    Ok(())
}

fn des_decrypt_block(key: &[u8; 8], block: &[u8]) -> Result<[u8; 8], PluginError> {
    let block: [u8; 8] = block
        .try_into()
        .map_err(|_| PluginError::Malformed("DES ciphertext block is truncated".into()))?;
    let cipher = Des::new_from_slice(key)
        .map_err(|_| PluginError::Malformed("DES key has an invalid length".into()))?;
    let mut output = GenericArray::clone_from_slice(&block);
    cipher.decrypt_block(&mut output);
    Ok(output.into())
}

fn registry_parser(path: &Path, logs: &[PathBuf]) -> Result<notatin::parser::Parser, PluginError> {
    let mut builder = ParserBuilder::from_path(path.to_path_buf());
    for log in logs {
        builder.with_transaction_log(log.clone());
    }
    builder.recover_deleted(false);
    builder
        .build()
        .map_err(|error| PluginError::Registry(error.to_string()))
}

fn binary_default_value(
    key: &CellKeyNode,
    hive: &'static str,
    input: &InputMessage,
    path: &Path,
    max: usize,
) -> Result<Option<BinaryValue>, PluginError> {
    binary_value(key, "", hive, input, path, max)
        .or_else(|error| {
            if matches!(error, PluginError::Malformed(_)) {
                binary_value(key, "(default)", hive, input, path, max)
            } else {
                Err(error)
            }
        })
        .and_then(|value| {
            if value.is_some() {
                Ok(value)
            } else {
                binary_value(key, "(default)", hive, input, path, max)
            }
        })
}

fn extract_binary_cell(
    _key: &CellKeyNode,
    key_path: &str,
    value: notatin::cell_key_value::CellKeyValue,
    hive: &'static str,
    input: &InputMessage,
    hive_path: &Path,
    max: usize,
) -> Result<Option<BinaryValue>, PluginError> {
    let name = value.detail.value_name();
    let declared = (value.detail.data_size_raw() & 0x7fff_ffff) as usize;
    if declared > max {
        return Err(PluginError::Malformed(format!(
            "registry value {}\\{} exceeds the configured value limit",
            key_path,
            if name.is_empty() { "(default)" } else { &name }
        )));
    }
    let bytes = match value.get_content().0 {
        CellValue::Binary(bytes) => bytes,
        CellValue::String(text) => text
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
        _ => return Ok(None),
    };
    if bytes.len() > max {
        return Err(PluginError::Malformed(
            "decoded registry value exceeds the configured value limit".into(),
        ));
    }
    Ok(Some(BinaryValue {
        source: SourceRef {
            source: hive_path.display().to_string(),
            source_object_id: if hive == "SAM" {
                input.object_id.clone()
            } else {
                None
            },
            hive,
            key: key_path.to_owned(),
            value: Some(if name.is_empty() {
                "(default)".into()
            } else {
                name
            }),
            offset: value.file_offset_absolute as u64,
            length: Some(bytes.len() as u64),
        },
        bytes,
    }))
}

fn binary_value(
    key: &CellKeyNode,
    wanted_name: &str,
    hive: &'static str,
    input: &InputMessage,
    hive_path: &Path,
    max: usize,
) -> Result<Option<BinaryValue>, PluginError> {
    for value in key.value_iter() {
        let name = value.detail.value_name();
        let is_default = wanted_name.is_empty() && name.is_empty();
        if !is_default && !name.eq_ignore_ascii_case(wanted_name) {
            continue;
        }
        let raw_path = key.get_pretty_path();
        let key_path = raw_path.trim_start_matches('\\');
        return extract_binary_cell(key, key_path, value, hive, input, hive_path, max);
    }
    Ok(None)
}

fn numeric_value(key: &CellKeyNode, wanted_name: &str) -> Option<u32> {
    key.value_iter().find_map(|value| {
        value
            .detail
            .value_name()
            .eq_ignore_ascii_case(wanted_name)
            .then(|| match value.get_content().0 {
                CellValue::U32(number) => Some(number),
                CellValue::I32(number) if number >= 0 => Some(number as u32),
                CellValue::Binary(bytes) if bytes.len() == 4 => {
                    Some(u32::from_le_bytes(bytes.try_into().ok()?))
                }
                _ => None,
            })
            .flatten()
    })
}

fn text_value(
    key: &CellKeyNode,
    wanted_name: &str,
    hive: &'static str,
    input: &InputMessage,
    hive_path: &Path,
    max: usize,
) -> Option<(String, SourceRef)> {
    key.value_iter().find_map(|value| {
        let name = value.detail.value_name();
        if !name.eq_ignore_ascii_case(wanted_name) {
            return None;
        }
        let text = match value.get_content().0 {
            CellValue::String(text) if text.len() <= max => text.trim_end_matches('\0').to_owned(),
            CellValue::Binary(bytes) => decode_utf16(&bytes, max)?,
            _ => return None,
        };
        Some((
            text,
            SourceRef {
                source: hive_path.display().to_string(),
                source_object_id: if hive == "SAM" {
                    input.object_id.clone()
                } else {
                    None
                },
                hive,
                key: clean_key_path(key),
                value: Some(name),
                offset: value.file_offset_absolute as u64,
                length: Some((value.detail.data_size_raw() & 0x7fff_ffff) as u64),
            },
        ))
    })
}

fn string_value(key: &CellKeyNode, wanted_name: &str, max: usize) -> Option<String> {
    key.value_iter().find_map(|value| {
        if !value.detail.value_name().eq_ignore_ascii_case(wanted_name) {
            return None;
        }
        match value.get_content().0 {
            CellValue::String(text) if text.len() <= max => {
                Some(text.trim_end_matches('\0').to_owned())
            }
            CellValue::Binary(bytes) => decode_utf16(&bytes, max),
            _ => None,
        }
    })
}

#[cfg(test)]
fn read_registry_cell_payload(
    file: &mut File,
    relative_offset: u64,
    payload_length: usize,
) -> Result<Vec<u8>, PluginError> {
    let file_length = file.metadata()?.len();
    read_registry_cell_payload_with_len(file, file_length, relative_offset, payload_length)
}

fn read_registry_cell_payload_with_len(
    file: &mut File,
    file_length: u64,
    relative_offset: u64,
    payload_length: usize,
) -> Result<Vec<u8>, PluginError> {
    let cell_start = REGISTRY_DATA_OFFSET
        .checked_add(relative_offset)
        .ok_or_else(|| PluginError::Malformed("SYSTEM class cell offset overflowed".into()))?;
    let payload_start = cell_start
        .checked_add(4)
        .ok_or_else(|| PluginError::Malformed("SYSTEM class payload offset overflowed".into()))?;
    let payload_end = payload_start
        .checked_add(payload_length as u64)
        .ok_or_else(|| PluginError::Malformed("SYSTEM class payload length overflowed".into()))?;
    if payload_end > file_length {
        return Err(PluginError::Malformed(
            "SYSTEM class cell lies outside the hive file".into(),
        ));
    }

    file.seek(SeekFrom::Start(cell_start))?;
    let mut header = [0_u8; 4];
    file.read_exact(&mut header)?;
    let signed_cell_size = i32::from_le_bytes(header);
    if signed_cell_size == 0 || signed_cell_size == i32::MIN {
        return Err(PluginError::Malformed(
            "SYSTEM class cell has an invalid registry cell size".into(),
        ));
    }
    let cell_size = signed_cell_size.unsigned_abs() as u64;
    let required_size = 4_u64
        .checked_add(payload_length as u64)
        .ok_or_else(|| PluginError::Malformed("SYSTEM class cell size overflowed".into()))?;
    if cell_size < required_size || cell_start.saturating_add(cell_size) > file_length {
        return Err(PluginError::Malformed(
            "SYSTEM class cell size does not contain the declared class payload".into(),
        ));
    }

    let mut bytes = vec![0_u8; payload_length];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn provenance(source: &SourceRef, schema: &str) -> Provenance {
    Provenance {
        source: source.source.clone(),
        source_object_id: source.source_object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: "windows-registry-hive".into(),
        locator: source.locator(),
        schema_version: Some(schema.into()),
        byte_offset: Some(source.offset),
        byte_length: source.length,
    }
}

fn evidence_bytes(evidence: &EvidenceSet) -> Result<u64, PluginError> {
    let mut total = hive_bytes(&evidence.sam)?.saturating_add(hive_bytes(&evidence.system)?);
    if let Some((security, _)) = &evidence.security {
        total = total.saturating_add(hive_bytes(security)?);
    }
    Ok(total)
}

fn hive_bytes(hive: &HiveFile) -> Result<u64, PluginError> {
    let mut total = regular_file_size(&hive.path)?;
    for log in &hive.logs {
        total = total.saturating_add(regular_file_size(log)?);
    }
    Ok(total)
}

fn regular_file_size(path: &Path) -> Result<u64, PluginError> {
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(metadata.len())
}

fn clean_key_path(key: &CellKeyNode) -> String {
    key.get_pretty_path().trim_start_matches('\\').to_owned()
}

fn path_ends(path: &str, suffix: &str) -> bool {
    path == suffix
        || (path.len() > suffix.len()
            && path.as_bytes()[path.len() - suffix.len() - 1] == b'\\'
            && path.ends_with(suffix))
}

fn sam_user_rid(lower: &str) -> Option<u32> {
    let marker = r"\domains\account\users\";
    let position = lower.find(marker)?;
    let tail = &lower[position + marker.len()..];
    if tail.contains('\\') || tail.eq_ignore_ascii_case("names") || tail.len() != 8 {
        return None;
    }
    u32::from_str_radix(tail, 16).ok()
}

fn lsa_fragment(lower: &str) -> Option<(u32, &'static str)> {
    const FRAGMENTS: &[(&str, &str)] = &[
        ("jd", r"\control\lsa\jd"),
        ("skew1", r"\control\lsa\skew1"),
        ("gbg", r"\control\lsa\gbg"),
        ("data", r"\control\lsa\data"),
    ];
    for &(fragment, suffix) in FRAGMENTS {
        if lower.ends_with(suffix) {
            let control_position = lower.rfind("controlset")? + "controlset".len();
            let digits = lower.get(control_position..control_position + 3)?;
            return Some((digits.parse().ok()?, fragment));
        }
    }
    None
}

fn service_key(path: &str, lower: &str) -> Option<(u32, String)> {
    let marker = r"\services\";
    let position = lower.find(marker)?;
    let prefix = &lower[..position];
    let control_position = prefix.rfind("controlset")? + "controlset".len();
    let control_set = prefix
        .get(control_position..control_position + 3)?
        .parse()
        .ok()?;
    let tail = &path[position + marker.len()..];
    if tail.is_empty() || tail.contains('\\') {
        return None;
    }
    Some((control_set, tail.to_owned()))
}

fn lsa_secret_name(path: &str, lower: &str) -> Option<String> {
    let marker = r"policy\secrets\";
    let position = lower.find(marker)?;
    let tail_lower = &lower[position + marker.len()..];
    let mut components = tail_lower.split('\\');
    let _name_lower = components.next()?;
    if components.next()? != "currval" || components.next().is_some() {
        return None;
    }
    let tail = &path[position + marker.len()..];
    Some(tail.split('\\').next()?.to_owned())
}

fn sqsa_sid(name: &str) -> Option<String> {
    let prefix = "L$_SQSA_";
    if name.len() <= prefix.len()
        || !name.is_char_boundary(prefix.len())
        || !name[..prefix.len()].eq_ignore_ascii_case(prefix)
    {
        return None;
    }
    let sid = &name[prefix.len()..];
    let mut parts = sid.split('-');
    if !parts.next()?.eq_ignore_ascii_case("S") {
        return None;
    }
    let mut count = 0usize;
    for part in parts {
        if part.parse::<u64>().is_err() {
            return None;
        }
        count += 1;
    }
    if count < 3 {
        return None;
    }
    Some(format!("S-{}", &sid[2..]))
}

fn local_account_name<'a>(object_name: &'a str, computer_name: Option<&str>) -> Option<&'a str> {
    let trimmed = object_name.trim();
    if trimmed.starts_with(".\\") {
        return trimmed.get(2..);
    }
    let (prefix, account) = trimmed.split_once('\\')?;
    if computer_name.is_some_and(|name| prefix.eq_ignore_ascii_case(name)) {
        return Some(account);
    }
    None
}

fn variable_utf16(data: &[u8], offset: usize, length: usize, max: usize) -> Option<String> {
    if length == 0 || length > max {
        return None;
    }
    let end = offset.checked_add(length)?;
    decode_utf16(data.get(offset..end)?, max)
}

fn decode_utf16(data: &[u8], max: usize) -> Option<String> {
    if data.len() > max || !data.len().is_multiple_of(2) {
        return None;
    }
    let mut out = String::with_capacity(data.len() / 2);
    let iter = data
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .take_while(|word| *word != 0);
    for decoded in char::decode_utf16(iter) {
        out.push(decoded.ok()?);
    }
    Some(out)
}

fn align_four(length: usize) -> usize {
    length.saturating_add(3) & !3
}

fn bounded_slice_owned(data: &[u8], offset: usize, length: usize, max: usize) -> Option<Vec<u8>> {
    if length == 0 || length > max {
        return None;
    }
    let end = offset.checked_add(length)?;
    Some(data.get(offset..end)?.to_vec())
}

fn le_u16(bytes: &[u8], offset: usize) -> Result<u16, PluginError> {
    bytes
        .get(offset..offset + 2)
        .map(|value| u16::from_le_bytes([value[0], value[1]]))
        .ok_or_else(|| PluginError::Malformed("little-endian u16 is truncated".into()))
}

fn le_u32(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    bytes
        .get(offset..offset + 4)
        .map(|value| u32::from_le_bytes(value.try_into().expect("four-byte slice")))
        .ok_or_else(|| PluginError::Malformed("little-endian u32 is truncated".into()))
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;
    use std::io::Write as _;

    fn write_test_file(path: &Path, bytes: &[u8]) {
        std::fs::write(path, bytes).unwrap();
    }

    #[test]
    fn transaction_logs_are_assigned_once_in_slot_order() {
        let directory = tempfile::tempdir().unwrap();
        let sam = directory.path().join("SAM");
        let system = directory.path().join("SYSTEM");
        let security = directory.path().join("SECURITY");
        for hive in [&sam, &system, &security] {
            write_test_file(hive, b"hive");
        }
        let sam_log1 = directory.path().join("sam.LOG1");
        let sam_log2 = directory.path().join("SAM.log2");
        let system_log1 = directory.path().join("SYSTEM.LOG1");
        let security_log2 = directory.path().join("security.log2");
        for log in [&sam_log1, &sam_log2, &system_log1, &security_log2] {
            write_test_file(log, b"log");
        }
        let hives = vec![
            ("SAM".to_owned(), sam.as_path()),
            ("SYSTEM".to_owned(), system.as_path()),
            ("SECURITY".to_owned(), security.as_path()),
        ];
        let paired = pair_transaction_logs(
            directory.path(),
            &hives,
            &[
                sam_log2.clone(),
                security_log2.clone(),
                system_log1.clone(),
                sam_log1.clone(),
            ],
        )
        .unwrap();
        assert_eq!(paired["sam"], vec![sam_log1, sam_log2]);
        assert_eq!(paired["system"], vec![system_log1]);
        assert_eq!(paired["security"], vec![security_log2]);
    }

    #[test]
    fn transaction_logs_reject_orphans_wrong_families_and_wrong_directories() {
        let directory = tempfile::tempdir().unwrap();
        let other_directory = tempfile::tempdir().unwrap();
        let sam = directory.path().join("SAM");
        let system = directory.path().join("SYSTEM");
        write_test_file(&sam, b"hive");
        write_test_file(&system, b"hive");
        let hives = vec![
            ("SAM".to_owned(), sam.as_path()),
            ("SYSTEM".to_owned(), system.as_path()),
        ];

        let orphan = directory.path().join("SECURITY.LOG1");
        write_test_file(&orphan, b"log");
        let error = pair_transaction_logs(directory.path(), &hives, &[orphan]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("does not belong to exactly one supplied hive")
        );

        let wrong_family = directory.path().join("SYSTEM.bak.LOG1");
        write_test_file(&wrong_family, b"log");
        let error = pair_transaction_logs(directory.path(), &hives, &[wrong_family]).unwrap_err();
        assert!(error.to_string().contains("selected family"));

        let outside = other_directory.path().join("SAM.LOG1");
        write_test_file(&outside, b"log");
        let error = pair_transaction_logs(directory.path(), &hives, &[outside]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("outside the SAM staging directory")
        );
    }

    #[test]
    fn transaction_logs_reject_duplicates_empty_files_and_hive_case_collisions() {
        let directory = tempfile::tempdir().unwrap();
        let sam = directory.path().join("SAM");
        let system = directory.path().join("SYSTEM");
        write_test_file(&sam, b"hive");
        write_test_file(&system, b"hive");
        let hives = vec![
            ("SAM".to_owned(), sam.as_path()),
            ("SYSTEM".to_owned(), system.as_path()),
        ];

        let upper = directory.path().join("SAM.LOG1");
        let lower = directory.path().join("sam.log1");
        write_test_file(&upper, b"log-a");
        write_test_file(&lower, b"log-b");
        let error = pair_transaction_logs(directory.path(), &hives, &[upper, lower]).unwrap_err();
        assert!(error.to_string().contains("multiple case-insensitive LOG1"));

        let empty = directory.path().join("SYSTEM.LOG2");
        write_test_file(&empty, b"");
        let error = pair_transaction_logs(directory.path(), &hives, &[empty]).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("is empty and cannot be consumed")
        );

        let duplicate_hives = vec![
            ("SAM".to_owned(), sam.as_path()),
            ("SYSTEM".to_owned(), system.as_path()),
            ("system".to_owned(), system.as_path()),
        ];
        let error = pair_transaction_logs(directory.path(), &duplicate_hives, &[]).unwrap_err();
        assert!(error.to_string().contains("multiple case-insensitive"));
    }

    #[test]
    fn reads_registry_class_cell_after_validating_cell_bounds() {
        let mut hive = tempfile::NamedTempFile::new().unwrap();
        hive.as_file_mut()
            .set_len(REGISTRY_DATA_OFFSET + 128)
            .unwrap();
        let relative = 32_u64;
        hive.as_file_mut()
            .seek(SeekFrom::Start(REGISTRY_DATA_OFFSET + relative))
            .unwrap();
        hive.as_file_mut()
            .write_all(&(-20_i32).to_le_bytes())
            .unwrap();
        let class = "00112233"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        hive.as_file_mut().write_all(&class).unwrap();
        let recovered =
            read_registry_cell_payload(hive.as_file_mut(), relative, class.len()).unwrap();
        assert_eq!(recovered, class);

        hive.as_file_mut()
            .seek(SeekFrom::Start(REGISTRY_DATA_OFFSET + relative))
            .unwrap();
        hive.as_file_mut()
            .write_all(&(-8_i32).to_le_bytes())
            .unwrap();
        assert!(read_registry_cell_payload(hive.as_file_mut(), relative, class.len()).is_err());
    }

    #[test]
    fn rid_des_key_known_answer() {
        let (first, second) = derive_rid_des_keys(500).unwrap();
        assert_eq!(hex::encode(first), "f40040000ea00400");
        assert_eq!(hex::encode(second), "007a00200006d002");
    }

    #[test]
    fn decrypts_synthetic_revision_two_sam_hash() {
        let hashed_boot = [0x31_u8; 16];
        let rid = 1001_u32;
        let wanted = [0x55_u8; 16];
        let (key1, key2) = derive_rid_des_keys(rid).unwrap();
        let first_cipher = Des::new_from_slice(&key1).unwrap();
        let second_cipher = Des::new_from_slice(&key2).unwrap();
        let mut first = GenericArray::clone_from_slice(&wanted[..8]);
        let mut second = GenericArray::clone_from_slice(&wanted[8..]);
        first_cipher.encrypt_block(&mut first);
        second_cipher.encrypt_block(&mut second);
        let mut wrapper = Vec::from(first.as_slice());
        wrapper.extend_from_slice(&second);
        let salt = [0x77_u8; 16];
        let mut encrypted = wrapper.clone();
        use cbc::cipher::BlockEncryptMut;
        cbc::Encryptor::<Aes128>::new((&hashed_boot).into(), (&salt).into())
            .encrypt_padded_mut::<NoPadding>(&mut encrypted, 16)
            .unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(&0_u16.to_le_bytes());
        blob.extend_from_slice(&2_u16.to_le_bytes());
        blob.extend_from_slice(&24_u32.to_le_bytes());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&encrypted);
        let recovered = decrypt_sam_hash(&hashed_boot, rid, &blob, NT_PASSWORD)
            .unwrap()
            .unwrap();
        assert_eq!(*recovered, wanted);
    }

    #[test]
    fn rejects_unknown_sam_hash_revision_and_oversized_questions() {
        let error = decrypt_sam_hash(&[0_u8; 16], 500, &[0, 0, 9, 0], NT_PASSWORD).unwrap_err();
        assert!(error.to_string().contains("revision 9"));
        let text = r#"{"version":1,"questions":[{"question":"q","answer":"a"},{"question":"q2","answer":"a2"}]}"#;
        let bytes = text
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let config = ParseConfig {
            max_questions: 1,
            ..ParseConfig::default()
        };
        assert!(parse_security_questions(&bytes, config).is_err());
    }

    #[test]
    fn parses_sqsa_sid_strictly() {
        assert_eq!(
            sqsa_sid("L$_SQSA_S-1-5-21-1-2-3-1001").as_deref(),
            Some("S-1-5-21-1-2-3-1001")
        );
        assert!(sqsa_sid("L$_SQSA_not-a-sid").is_none());
    }

    #[test]
    fn decrypts_modern_lsa_secret_known_answer() {
        let key = [0x21_u8; 32];
        let seed = [0x37_u8; 32];
        let secret = b"fixture-secret";
        let mut plaintext = vec![0_u8; 32];
        plaintext[0..4].copy_from_slice(&(secret.len() as u32).to_le_bytes());
        plaintext[16..16 + secret.len()].copy_from_slice(secret);
        let mut sha = Sha256::new();
        sha.update(key);
        for _ in 0..1000 {
            sha.update(seed);
        }
        let aes_key: [u8; 32] = sha.finalize().into();
        let cipher = Aes256::new_from_slice(&aes_key).unwrap();
        for block in plaintext.chunks_exact_mut(16) {
            cipher.encrypt_block(GenericArray::from_mut_slice(block));
        }
        let mut wrapper = vec![0_u8; 28];
        wrapper[0..4].copy_from_slice(&1_u32.to_le_bytes());
        wrapper.extend_from_slice(&seed);
        wrapper.extend_from_slice(&plaintext);
        let decrypted = decrypt_lsa_record_raw(&key, &wrapper, 1024).unwrap();
        assert_eq!(parse_lsa_secret_blob(&decrypted, 1024).unwrap(), secret);
        wrapper[0..4].copy_from_slice(&9_u32.to_le_bytes());
        assert!(decrypt_lsa_record_raw(&key, &wrapper, 1024).is_err());
    }

    #[test]
    fn recovers_synthetic_dcc2_record_without_local_account_claim() {
        use cbc::cipher::BlockEncryptMut;
        let input = InputMessage {
            input_id: "fixture".into(),
            object_id: None,
            staged_path: PathBuf::from("SAM"),
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let source = SourceRef {
            source: "SECURITY".into(),
            source_object_id: None,
            hive: "SECURITY",
            key: "Cache".into(),
            value: Some("NL$1".into()),
            offset: 1,
            length: None,
        };
        let username = "alice"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let domain = "example.test"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let mut plaintext = vec![0_u8; 112];
        plaintext[..16].fill(0x42);
        plaintext[72..72 + username.len()].copy_from_slice(&username);
        let domain_offset = 72 + align_four(username.len());
        plaintext[domain_offset..domain_offset + domain.len()].copy_from_slice(&domain);
        let nlkm = [0x55_u8; 32];
        let iv = [0x66_u8; 16];
        let mut encrypted = plaintext;
        cbc::Encryptor::<Aes128>::new(GenericArray::from_slice(&nlkm[16..32]), (&iv).into())
            .encrypt_padded_mut::<NoPadding>(&mut encrypted, 112)
            .unwrap();
        let mut record = vec![0_u8; 96];
        record[0..2].copy_from_slice(&(username.len() as u16).to_le_bytes());
        record[48..52].copy_from_slice(&1_u32.to_le_bytes());
        record[60..62].copy_from_slice(&(domain.len() as u16).to_le_bytes());
        record[64..80].copy_from_slice(&iv);
        record.extend_from_slice(&encrypted);
        let value = BinaryValue {
            bytes: record,
            source,
        };
        let mut sink = CollectingSink::default();
        let mut stats = ParseStats::default();
        emit_cached_domain_credential(
            &input,
            "NL$1",
            &value,
            &nlkm,
            LsaStyle::Modern,
            Some(10),
            ParseConfig::default(),
            &mut sink,
            &mut stats,
        )
        .unwrap();
        let attributes = &sink.artifacts[0].1.attributes;
        assert_eq!(attributes["username"], "alice");
        assert_eq!(attributes["domain"], "example.test");
        assert_eq!(attributes["cached_credential_format"], "dcc2");
        assert_eq!(attributes["recovery_authenticated"], false);
        assert_eq!(attributes["secret_fields"], json!(["cached_credential"]));
        assert!(attributes.get("account_id").is_none());
    }

    #[test]
    fn emits_sqsa_questions_and_answers_separately() {
        let input = InputMessage {
            input_id: "fixture".into(),
            object_id: None,
            staged_path: PathBuf::from("SAM"),
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let source = SourceRef {
            source: "SECURITY".into(),
            source_object_id: None,
            hive: "SECURITY",
            key: "Policy\\Secrets\\L$_SQSA_S-1-5-21-1-2-3-1001\\CurrVal".into(),
            value: Some("(default)".into()),
            offset: 1,
            length: None,
        };
        let secret = r#"{"version":1,"questions":[{"question":"fixture question","answer":"fixture answer"}]}"#
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let sam = SamData {
            domain_f: BinaryValue {
                bytes: Vec::new(),
                source: source.clone(),
            },
            machine_sid: Some("S-1-5-21-1-2-3".into()),
            users: Vec::new(),
            records_seen: 0,
        };
        let mut sink = CollectingSink::default();
        let mut stats = ParseStats::default();
        emit_lsa_secret(
            &input,
            "L$_SQSA_S-1-5-21-1-2-3-1001",
            &secret,
            &source,
            &sam,
            &SystemData::default(),
            &HashMap::new(),
            ParseConfig::default(),
            &mut sink,
            &mut stats,
        )
        .unwrap();
        let attributes = &sink.artifacts[0].1.attributes;
        assert_eq!(attributes["account_id"], "windows:sid:S-1-5-21-1-2-3-1001");
        assert_eq!(
            attributes["security_questions"],
            json!(["fixture question"])
        );
        assert_eq!(attributes["security_answers"], json!(["fixture answer"]));
        assert_eq!(attributes["secret_fields"], json!(["security_answers"]));
    }

    #[test]
    fn foreign_sqsa_sid_is_inventory_only() {
        let input = InputMessage {
            input_id: "fixture".into(),
            object_id: None,
            staged_path: PathBuf::from("SAM"),
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let source = SourceRef {
            source: "SECURITY".into(),
            source_object_id: None,
            hive: "SECURITY",
            key: "Policy\\Secrets\\L$_SQSA_S-1-5-21-9-9-9-1001\\CurrVal".into(),
            value: Some("(default)".into()),
            offset: 1,
            length: None,
        };
        let secret = r#"{"version":1,"questions":[{"question":"q","answer":"a"}]}"#
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>();
        let sam = SamData {
            domain_f: BinaryValue {
                bytes: Vec::new(),
                source: source.clone(),
            },
            machine_sid: Some("S-1-5-21-1-2-3".into()),
            users: Vec::new(),
            records_seen: 0,
        };
        let mut sink = CollectingSink::default();
        let mut stats = ParseStats::default();
        emit_lsa_secret(
            &input,
            "L$_SQSA_S-1-5-21-9-9-9-1001",
            &secret,
            &source,
            &sam,
            &SystemData::default(),
            &HashMap::new(),
            ParseConfig::default(),
            &mut sink,
            &mut stats,
        )
        .unwrap();
        let artifact = &sink.artifacts[0].1;
        assert_eq!(artifact.artifact_type, "os.system_secret");
        assert_eq!(artifact.attributes["state"], "sid_not_in_local_sam_domain");
        assert!(artifact.attributes.get("security_answers").is_none());
        assert!(artifact.attributes.get("account_id").is_none());
    }

    #[test]
    fn malformed_cache_bounds_emit_no_plaintext_artifact() {
        let input = InputMessage {
            input_id: "fixture".into(),
            object_id: None,
            staged_path: PathBuf::from("SAM"),
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let source = SourceRef {
            source: "SECURITY".into(),
            source_object_id: None,
            hive: "SECURITY",
            key: "Cache".into(),
            value: Some("NL$2".into()),
            offset: 1,
            length: None,
        };
        let mut record = vec![0_u8; NL_ENCRYPTED_DATA_OFFSET + 1];
        record[NL_FLAGS_OFFSET..NL_FLAGS_OFFSET + 4].copy_from_slice(&1_u32.to_le_bytes());
        record[NL_IV_OFFSET..NL_IV_OFFSET + 16].fill(0x44);
        let value = BinaryValue {
            bytes: record,
            source,
        };
        let mut sink = CollectingSink::default();
        let mut stats = ParseStats::default();
        let result = emit_cached_domain_credential(
            &input,
            "NL$2",
            &value,
            &[0x55_u8; 32],
            LsaStyle::Modern,
            Some(10),
            ParseConfig::default(),
            &mut sink,
            &mut stats,
        );
        assert!(result.is_err());
        assert!(sink.artifacts.is_empty());
    }

    #[test]
    fn unknown_lsa_secret_is_inventory_only() {
        let input = InputMessage {
            input_id: "fixture".into(),
            object_id: None,
            staged_path: PathBuf::from("SAM"),
            companions: Vec::new(),
            metadata: Map::new(),
        };
        let source = SourceRef {
            source: "SECURITY".into(),
            source_object_id: None,
            hive: "SECURITY",
            key: "Policy\\Secrets\\CUSTOM\\CurrVal".into(),
            value: Some("(default)".into()),
            offset: 1,
            length: Some(16),
        };
        let sam = SamData {
            domain_f: BinaryValue {
                bytes: Vec::new(),
                source: source.clone(),
            },
            machine_sid: None,
            users: Vec::new(),
            records_seen: 0,
        };
        let mut sink = CollectingSink::default();
        let mut stats = ParseStats::default();
        emit_lsa_secret(
            &input,
            "CUSTOM",
            b"do-not-emit-raw",
            &source,
            &sam,
            &SystemData::default(),
            &HashMap::new(),
            ParseConfig::default(),
            &mut sink,
            &mut stats,
        )
        .unwrap();
        let attributes = &sink.artifacts[0].1.attributes;
        assert_eq!(attributes["secret_value_emitted"], false);
        assert_eq!(attributes["recovery_authenticated"], false);
        assert_eq!(attributes["secret_fields"], json!(["secret_sha256"]));
        assert!(attributes.get("secret_value_hex").is_none());
        assert!(attributes.get("password").is_none());
        assert!(attributes.get("secret_sha256").is_some());
    }
}
