//! Bounded, read-only characterization of offline Windows registry hives.
//!
//! This technique intentionally reports only the *availability* of boot-key and
//! password-hash material. It never derives, emits, hashes, or logs those secret
//! values.

use std::{
    collections::{BTreeMap, HashMap},
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{Datelike, SecondsFormat, TimeZone, Utc};
use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser::ParserIterator,
    parser_builder::ParserBuilder,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.registry-backups";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TEXT_BYTES: usize = (isize::MAX - 1) as usize;
const FILETIME_UNIX_EPOCH: i128 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: i128 = 10_000_000;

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
    pub schema_version: String,
    pub byte_offset: u64,
    pub byte_length: u64,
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
    pub max_text_bytes: usize,
    pub progress_interval: u64,
}
impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: (i64::MAX - 1) as u64,
            max_total_bytes: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_artifacts: (i64::MAX - 1) as u64,
            max_text_bytes: (isize::MAX - 1) as usize,
            progress_interval: 500,
        }
    }
}
impl ParseConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let mut c = Self::default();
        if let Some(v) = value.get("maxInputBytes") {
            c.max_input_bytes = bounded(v, 4096, HARD_MAX_INPUT_BYTES, "maxInputBytes")?;
        }
        if let Some(v) = value.get("maxTotalBytes") {
            c.max_total_bytes = bounded(v, 4096, HARD_MAX_TOTAL_BYTES, "maxTotalBytes")?;
        }
        if let Some(v) = value.get("maxRecords") {
            c.max_records = bounded(v, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(v) = value.get("maxArtifacts") {
            c.max_artifacts = bounded(v, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(v) = value.get("maxTextBytes") {
            c.max_text_bytes =
                bounded(v, 256, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(v) = value.get("progressInterval") {
            c.progress_interval = bounded(v, 1, 100_000, "progressInterval")?;
        }
        for forbidden in [
            "deriveHashes",
            "emitHashes",
            "bootKey",
            "dictionary",
            "password",
        ] {
            if value.get(forbidden).is_some() {
                return Err(PluginError::InvalidConfig(format!(
                    "{forbidden} is unsupported; this worker never derives or emits credential secrets"
                )));
            }
        }
        Ok(c)
    }
}
fn bounded(v: &Value, min: u64, max: u64, name: &str) -> Result<u64, PluginError> {
    let n = v
        .as_u64()
        .ok_or_else(|| PluginError::InvalidConfig(format!("{name} must be an integer")))?;
    if !(min..=max).contains(&n) {
        return Err(PluginError::InvalidConfig(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(n)
}

#[derive(Debug, Default, Clone, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub records_seen: u64,
    pub bytes_read: u64,
    pub artifact_types: BTreeMap<String, u64>,
}
impl ParseStats {
    fn record(&mut self, kind: &str) {
        self.artifacts += 1;
        *self.artifact_types.entry(kind.to_owned()).or_default() += 1;
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("input was cancelled")]
    Cancelled,
    #[error("unsupported staged input: {0}")]
    UnsupportedInput(String),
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
    #[error("malformed evidence: {0}")]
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
    fn artifact(&mut self, id: &str, a: Artifact) -> Result<(), PluginError> {
        self.artifacts.push((id.into(), a));
        Ok(())
    }
    fn warning(&mut self, id: &str, w: Warning) -> Result<(), PluginError> {
        self.warnings.push((id.into(), w));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HiveRole {
    Sam,
    System,
    Security,
    Software,
    NtUser,
    Unknown,
}
impl HiveRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sam => "SAM",
            Self::System => "SYSTEM",
            Self::Security => "SECURITY",
            Self::Software => "SOFTWARE",
            Self::NtUser => "NTUSER",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone)]
struct HiveHeader {
    seq_primary: u32,
    seq_secondary: u32,
    last_written_raw: u64,
    major: u32,
    minor: u32,
    file_type: u32,
    file_format: u32,
    root_cell_offset: u32,
    hbin_data_size: u32,
    clustering_factor: u32,
    stored_checksum: u32,
    computed_checksum: u32,
}
impl HiveHeader {
    fn dirty(&self) -> bool {
        self.seq_primary != self.seq_secondary
    }
}

#[derive(Debug, Clone)]
struct AccountRecord {
    rid: u32,
    username: String,
    full_name: Option<String>,
    disabled: Option<bool>,
    nt_hash_length: u32,
    lm_hash_length: u32,
    nt_history_length: u32,
    lm_history_length: u32,
    value_offset: u64,
}
#[derive(Debug, Clone, Default)]
struct BootKeyState {
    current_control_set: Option<u32>,
    fragment_class_sizes: BTreeMap<String, u16>,
}
impl BootKeyState {
    fn complete(&self) -> bool {
        ["JD", "Skew1", "GBG", "Data"]
            .iter()
            .all(|n| self.fragment_class_sizes.get(*n).copied().unwrap_or(0) > 0)
    }
}
#[derive(Debug, Clone, Default)]
struct RoleEvidence {
    sam: usize,
    system: usize,
    security: usize,
    software: usize,
    ntuser: usize,
    markers: Vec<String>,
}
impl RoleEvidence {
    fn mark(&mut self, role: HiveRole, marker: &str, weight: usize) {
        match role {
            HiveRole::Sam => self.sam += weight,
            HiveRole::System => self.system += weight,
            HiveRole::Security => self.security += weight,
            HiveRole::Software => self.software += weight,
            HiveRole::NtUser => self.ntuser += weight,
            HiveRole::Unknown => {}
        };
        if self.markers.len() < 32 && !self.markers.iter().any(|m| m == marker) {
            self.markers.push(marker.into());
        }
    }
    fn role(&self) -> HiveRole {
        let mut v = [
            (self.sam, HiveRole::Sam),
            (self.system, HiveRole::System),
            (self.security, HiveRole::Security),
            (self.software, HiveRole::Software),
            (self.ntuser, HiveRole::NtUser),
        ];
        v.sort_by(|a, b| b.0.cmp(&a.0));
        if v[0].0 < 5 || v[0].0 == v[1].0 {
            HiveRole::Unknown
        } else {
            v[0].1
        }
    }
    fn score(&self, role: HiveRole) -> usize {
        match role {
            HiveRole::Sam => self.sam,
            HiveRole::System => self.system,
            HiveRole::Security => self.security,
            HiveRole::Software => self.software,
            HiveRole::NtUser => self.ntuser,
            HiveRole::Unknown => 0,
        }
    }
}
#[derive(Debug, Clone)]
struct HiveAnalysis {
    input: InputMessage,
    source: String,
    context: String,
    size: u64,
    header: HiveHeader,
    role: HiveRole,
    role_score: usize,
    markers: Vec<String>,
    accounts: Vec<AccountRecord>,
    boot: BootKeyState,
    records_seen: u64,
}

pub struct RegistryBackupRun {
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    total_bytes: u64,
    stats: BTreeMap<String, ParseStats>,
    warnings: Vec<(String, Warning)>,
    hives: Vec<HiveAnalysis>,
}
impl RegistryBackupRun {
    pub fn new(config: ParseConfig, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            config,
            cancelled,
            total_bytes: 0,
            stats: BTreeMap::new(),
            warnings: Vec::new(),
            hives: Vec::new(),
        }
    }
    pub fn ingest(&mut self, input: InputMessage) -> Result<(), PluginError> {
        check_cancelled(&self.cancelled)?;
        let size = reject_symlink_or_non_file(&input.staged_path)?;
        if !input.companions.is_empty() {
            return Err(PluginError::UnsupportedInput(
                "registry backup inventory does not accept independently supplied companion files"
                    .into(),
            ));
        }
        if size > self.config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: size,
                limit: self.config.max_input_bytes,
            });
        }
        self.total_bytes = self
            .total_bytes
            .checked_add(size)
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
        let header = read_header(&input.staged_path, size)?;
        let source = source_name(&input);
        let context = pair_context(&input);
        let mut parser = ParserBuilder::from_path(input.staged_path.clone());
        parser.recover_deleted(false);
        let parser = parser
            .build()
            .map_err(|e| PluginError::Registry(e.to_string()))?;
        let mut role = RoleEvidence::default();
        let mut accounts = Vec::new();
        let mut boot = BootKeyState::default();
        let mut seen = 0u64;
        for key in ParserIterator::new(&parser) {
            check_cancelled(&self.cancelled)?;
            seen += 1;
            if seen > self.config.max_records {
                return Err(PluginError::RecordLimit(self.config.max_records));
            }
            let raw_path = key.get_pretty_path();
            let path = raw_path.trim_start_matches('\\');
            let lower = path.to_ascii_lowercase();
            characterize_path(&lower, &mut role);
            if path_ends(&lower, "select") {
                boot.current_control_set =
                    key_value_u64(&key, "Current").and_then(|v| u32::try_from(v).ok());
            }
            if let Some(fragment) = lsa_fragment(path, &lower, boot.current_control_set) {
                boot.fragment_class_sizes
                    .entry(fragment)
                    .or_insert(key.detail.class_name_size());
            }
            if let Some(rid) = sam_user_rid(&lower) {
                let values = key_values(&key);
                if let Some(record) = parse_account(&values, rid, self.config.max_text_bytes) {
                    accounts.push(record);
                }
            }
        }
        let detected = role.role();
        if detected == HiveRole::Unknown {
            self.warnings.push((input.input_id.clone(),Warning{code:"HIVE_ROLE_UNKNOWN".into(),message:"registry magic and structure parsed, but the hive role was not uniquely characterized".into()}));
        }
        let mut ps = ParseStats {
            bytes_read: size,
            records_seen: seen,
            ..Default::default()
        };
        if detected == HiveRole::Unknown {
            ps.warnings = 1;
        }
        self.stats.insert(input.input_id.clone(), ps);
        self.hives.push(HiveAnalysis {
            input,
            source,
            context,
            size,
            header,
            role: detected,
            role_score: role.score(detected),
            markers: role.markers,
            accounts,
            boot,
            records_seen: seen,
        });
        Ok(())
    }
    pub fn finish(
        &mut self,
        sink: &mut dyn ArtifactSink,
    ) -> Result<BTreeMap<String, ParseStats>, PluginError> {
        check_cancelled(&self.cancelled)?;
        for (id, w) in std::mem::take(&mut self.warnings) {
            sink.warning(&id, w)?;
        }
        let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (i, h) in self.hives.iter().enumerate() {
            groups.entry(h.context.clone()).or_default().push(i);
        }
        let mut pairings: HashMap<usize, usize> = HashMap::new();
        for indexes in groups.values() {
            let sams = indexes
                .iter()
                .copied()
                .filter(|i| self.hives[*i].role == HiveRole::Sam)
                .collect::<Vec<_>>();
            let systems = indexes
                .iter()
                .copied()
                .filter(|i| self.hives[*i].role == HiveRole::System)
                .collect::<Vec<_>>();
            if sams.len() == 1 && systems.len() == 1 {
                pairings.insert(sams[0], systems[0]);
                pairings.insert(systems[0], sams[0]);
            } else if !sams.is_empty() && !systems.is_empty() {
                for i in indexes {
                    let id = self.hives[*i].input.input_id.clone();
                    let w=Warning{code:"AMBIGUOUS_HIVE_PAIRING".into(),message:"multiple SAM or SYSTEM hives share one path context; secret-material correlation was refused".into()};
                    sink.warning(&id, w)?;
                    self.stats.entry(id).or_default().warnings += 1;
                }
            }
        }
        for i in 0..self.hives.len() {
            self.emit_hive(i, pairings.get(&i).copied(), sink)?;
        }
        Ok(self.stats.clone())
    }
    fn emit_hive(
        &mut self,
        index: usize,
        paired: Option<usize>,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), PluginError> {
        let h = self.hives[index].clone();
        let paired_hive = paired.map(|i| self.hives[i].clone());
        let mut a = Map::new();
        a.insert("role".into(), json!(h.role.as_str()));
        a.insert(
            "role_confidence".into(),
            json!(if h.role == HiveRole::Unknown {
                "unknown"
            } else {
                "structural"
            }),
        );
        a.insert("role_score".into(), json!(h.role_score.to_string()));
        a.insert("structural_markers".into(), json!(h.markers));
        a.insert("size_bytes".into(), json!(h.size.to_string()));
        a.insert("records_seen".into(), json!(h.records_seen.to_string()));
        a.insert("pair_context".into(), json!(h.context));
        a.insert("header".into(), header_json(&h.header));
        a.insert("secrets_emitted".into(), json!(false));
        self.emit(
            &h.input.input_id,
            Artifact {
                artifact_type: "os.registry_hive_backup".into(),
                category: "data".into(),
                timestamp: filetime_to_rfc3339(h.header.last_written_raw),
                attributes: a,
                provenance: provenance(
                    &h,
                    "registry header and structural key inventory",
                    "os.registry_hive_backup/v1",
                    0,
                    4096.min(h.size),
                ),
                sensitivity: "internal".into(),
            },
            sink,
        )?;
        if h.role == HiveRole::Sam {
            for account in &h.accounts {
                let mut attrs = Map::new();
                attrs.insert("rid".into(), json!(account.rid.to_string()));
                attrs.insert("username".into(), json!(account.username));
                if let Some(v) = &account.full_name {
                    attrs.insert("full_name".into(), json!(v));
                }
                if let Some(v) = account.disabled {
                    attrs.insert("disabled".into(), json!(v));
                }
                attrs.insert(
                    "encrypted_nt_hash_record_present".into(),
                    json!(account.nt_hash_length > 0),
                );
                attrs.insert(
                    "encrypted_lm_hash_record_present".into(),
                    json!(account.lm_hash_length > 0),
                );
                attrs.insert(
                    "encrypted_nt_history_present".into(),
                    json!(account.nt_history_length > 0),
                );
                attrs.insert(
                    "encrypted_lm_history_present".into(),
                    json!(account.lm_history_length > 0),
                );
                attrs.insert("credential_material_emitted".into(), json!(false));
                attrs.insert(
                    "credential_material_derivation_supported".into(),
                    json!(false),
                );
                self.emit(
                    &h.input.input_id,
                    Artifact {
                        artifact_type: "os.offline_account".into(),
                        category: "data".into(),
                        timestamp: None,
                        attributes: attrs,
                        provenance: provenance(
                            &h,
                            &format!(
                                "registry:SAM\\Domains\\Account\\Users\\{:08X} values F,V",
                                account.rid
                            ),
                            "os.offline_account/v1",
                            account.value_offset,
                            0,
                        ),
                        sensitivity: "private".into(),
                    },
                    sink,
                )?;
            }
            let nt = h.accounts.iter().filter(|a| a.nt_hash_length > 0).count();
            let lm = h.accounts.iter().filter(|a| a.lm_hash_length > 0).count();
            let nth = h
                .accounts
                .iter()
                .filter(|a| a.nt_history_length > 0)
                .count();
            let lmh = h
                .accounts
                .iter()
                .filter(|a| a.lm_history_length > 0)
                .count();
            let paired_system = paired_hive.as_ref().filter(|p| p.role == HiveRole::System);
            let mut attrs = Map::new();
            attrs.insert(
                "account_records".into(),
                json!(h.accounts.len().to_string()),
            );
            attrs.insert("encrypted_nt_hash_records".into(), json!(nt.to_string()));
            attrs.insert("encrypted_lm_hash_records".into(), json!(lm.to_string()));
            attrs.insert(
                "encrypted_nt_history_records".into(),
                json!(nth.to_string()),
            );
            attrs.insert(
                "encrypted_lm_history_records".into(),
                json!(lmh.to_string()),
            );
            attrs.insert(
                "sam_domain_key_material_present".into(),
                json!(h.markers.iter().any(|m| m == "SAM domain account key")),
            );
            attrs.insert(
                "same_context_system_hive_present".into(),
                json!(paired_system.is_some()),
            );
            attrs.insert(
                "same_context_boot_key_material_complete".into(),
                json!(paired_system.map(|p| p.boot.complete()).unwrap_or(false)),
            );
            attrs.insert("hash_derivation_performed".into(), json!(false));
            attrs.insert("hashes_emitted".into(), json!(false));
            attrs.insert(
                "derivation_status".into(),
                json!("unsupported_without_explicit_coordinator_secret-export_policy"),
            );
            if let Some(p) = paired_system {
                attrs.insert("paired_system_source".into(), json!(p.source));
            }
            self.emit(
                &h.input.input_id,
                Artifact {
                    artifact_type: "security.password_hash_material".into(),
                    category: "data".into(),
                    timestamp: None,
                    attributes: attrs,
                    provenance: provenance(
                        &h,
                        "registry:SAM\\Domains\\Account inventory only",
                        "security.password_hash_material/v1",
                        0,
                        h.size,
                    ),
                    sensitivity: "secret".into(),
                },
                sink,
            )?;
        }
        if h.role == HiveRole::System {
            let paired_sam = paired_hive.as_ref().filter(|p| p.role == HiveRole::Sam);
            let mut attrs = Map::new();
            attrs.insert(
                "current_control_set".into(),
                h.boot
                    .current_control_set
                    .map(|v| json!(v.to_string()))
                    .unwrap_or(Value::Null),
            );
            attrs.insert(
                "required_fragments".into(),
                json!(["JD", "Skew1", "GBG", "Data"]),
            );
            attrs.insert(
                "fragment_class_metadata_present".into(),
                json!(h.boot.fragment_class_sizes.keys().collect::<Vec<_>>()),
            );
            attrs.insert(
                "fragment_count".into(),
                json!(
                    h.boot
                        .fragment_class_sizes
                        .values()
                        .filter(|v| **v > 0)
                        .count()
                        .to_string()
                ),
            );
            attrs.insert(
                "boot_key_material_complete".into(),
                json!(h.boot.complete()),
            );
            attrs.insert(
                "same_context_sam_hive_present".into(),
                json!(paired_sam.is_some()),
            );
            attrs.insert("boot_key_derived".into(), json!(false));
            attrs.insert("boot_key_emitted".into(), json!(false));
            attrs.insert(
                "derivation_status".into(),
                json!("intentionally_not_implemented"),
            );
            if let Some(p) = paired_sam {
                attrs.insert("paired_sam_source".into(), json!(p.source));
            }
            self.emit(
                &h.input.input_id,
                Artifact {
                    artifact_type: "security.boot_key_material".into(),
                    category: "data".into(),
                    timestamp: None,
                    attributes: attrs,
                    provenance: provenance(
                        &h,
                        "registry:SYSTEM current ControlSet\\Control\\Lsa class metadata",
                        "security.boot_key_material/v1",
                        0,
                        h.size,
                    ),
                    sensitivity: "secret".into(),
                },
                sink,
            )?;
        }
        Ok(())
    }
    fn emit(
        &mut self,
        id: &str,
        a: Artifact,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), PluginError> {
        let total: u64 = self.stats.values().map(|s| s.artifacts).sum();
        if total >= self.config.max_artifacts {
            return Err(PluginError::ArtifactLimit(self.config.max_artifacts));
        }
        let artifact_type = a.artifact_type.clone();
        sink.artifact(id, a)?;
        let s = self.stats.entry(id.into()).or_default();
        s.record(&artifact_type);
        if s.artifacts.is_multiple_of(self.config.progress_interval) {
            sink.progress(id, s.artifacts, None, "Emitting registry-backup inventory")?;
        }
        Ok(())
    }
}

fn reject_symlink_or_non_file(path: &Path) -> Result<u64, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if m.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is a symbolic link",
            path.display()
        )));
    }
    if !m.is_file() {
        return Err(PluginError::UnsupportedInput(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(m.len())
}
fn read_header(path: &Path, size: u64) -> Result<HiveHeader, PluginError> {
    if size < 4096 {
        return Err(PluginError::Malformed(
            "registry hive is shorter than its 4096-byte base block".into(),
        ));
    }
    let mut b = [0u8; 4096];
    File::open(path)?.read_exact(&mut b)?;
    if &b[..4] != b"regf" {
        return Err(PluginError::UnsupportedInput(
            "missing Windows registry regf magic".into(),
        ));
    }
    let computed = (0..0x1fc).step_by(4).fold(0u32, |a, o| a ^ le_u32(&b, o));
    Ok(HiveHeader {
        seq_primary: le_u32(&b, 4),
        seq_secondary: le_u32(&b, 8),
        last_written_raw: le_u64(&b, 0x0c),
        major: le_u32(&b, 0x14),
        minor: le_u32(&b, 0x18),
        file_type: le_u32(&b, 0x1c),
        file_format: le_u32(&b, 0x20),
        root_cell_offset: le_u32(&b, 0x24),
        hbin_data_size: le_u32(&b, 0x28),
        clustering_factor: le_u32(&b, 0x2c),
        stored_checksum: le_u32(&b, 0x1fc),
        computed_checksum: computed,
    })
}
fn header_json(h: &HiveHeader) -> Value {
    json!({"primary_sequence":h.seq_primary.to_string(),"secondary_sequence":h.seq_secondary.to_string(),"dirty":h.dirty(),"last_written_raw_filetime":h.last_written_raw.to_string(),"major_version":h.major.to_string(),"minor_version":h.minor.to_string(),"file_type":h.file_type.to_string(),"file_format":h.file_format.to_string(),"root_cell_offset":h.root_cell_offset.to_string(),"hbin_data_size":h.hbin_data_size.to_string(),"clustering_factor":h.clustering_factor.to_string(),"stored_checksum":h.stored_checksum.to_string(),"computed_checksum":h.computed_checksum.to_string(),"checksum_matches":h.stored_checksum==h.computed_checksum})
}
fn characterize_path(lower: &str, r: &mut RoleEvidence) {
    if path_ends(lower, r"sam\domains\account") {
        r.mark(HiveRole::Sam, "SAM domain account key", 40);
    }
    if lower.contains(r"\domains\account\users") {
        r.mark(HiveRole::Sam, "SAM account users", 20);
    }
    if lower.contains(r"\domains\builtin\aliases") {
        r.mark(HiveRole::Sam, "SAM builtin aliases", 10);
    }
    if path_ends(lower, "select") {
        r.mark(HiveRole::System, "SYSTEM Select", 20);
    }
    if lower.contains(r"controlset") && lower.contains(r"\control\lsa") {
        r.mark(HiveRole::System, "SYSTEM LSA control", 30);
    }
    if path_ends(lower, "mounteddevices") {
        r.mark(HiveRole::System, "SYSTEM mounted devices", 8);
    }
    if path_ends(lower, "policy") {
        r.mark(HiveRole::Security, "SECURITY policy", 35);
    }
    if lower.contains(r"policy\secrets") {
        r.mark(HiveRole::Security, "SECURITY policy secrets", 30);
    }
    if path_ends(lower, "cache") {
        r.mark(HiveRole::Security, "SECURITY cache", 15);
    }
    if lower.contains(r"microsoft\windows nt\currentversion") {
        r.mark(HiveRole::Software, "SOFTWARE Windows current version", 25);
    }
    if lower.contains(r"microsoft\cryptography") {
        r.mark(HiveRole::Software, "SOFTWARE cryptography", 12);
    }
    if lower.contains(r"microsoft\windows\currentversion\uninstall") {
        r.mark(HiveRole::Software, "SOFTWARE uninstall inventory", 10);
    }
    if path_ends(lower, "volatile environment") {
        r.mark(HiveRole::NtUser, "NTUSER volatile environment", 35);
    }
    if lower.contains(r"software\microsoft\windows\currentversion\explorer\user shell folders") {
        r.mark(HiveRole::NtUser, "NTUSER user shell folders", 25);
    }
    if path_ends(lower, "environment") {
        r.mark(HiveRole::NtUser, "NTUSER environment", 10);
    }
}
fn lsa_fragment(path: &str, lower: &str, current: Option<u32>) -> Option<String> {
    let leaf = path.rsplit('\\').next()?;
    if !(leaf.eq_ignore_ascii_case("jd")
        || leaf.eq_ignore_ascii_case("skew1")
        || leaf.eq_ignore_ascii_case("gbg")
        || leaf.eq_ignore_ascii_case("data"))
    {
        return None;
    }
    let matched = if let Some(c) = current {
        let marker = format!(r"controlset{c:03}\control\lsa\");
        lower.contains(&marker)
    } else {
        lower.contains(r"\control\lsa\")
    };
    matched.then(|| leaf.to_owned())
}
fn parse_account(
    values: &HashMap<String, (CellValue, usize)>,
    rid: u32,
    max: usize,
) -> Option<AccountRecord> {
    let (CellValue::Binary(v), v_offset) = get_value(values, "V")? else {
        return None;
    };
    if v.len() < 0xcc {
        return None;
    }
    let username = v_field(v, 0x0c, 0x10, max)?;
    if username.is_empty() {
        return None;
    }
    let full_name = v_field(v, 0x18, 0x1c, max);
    let disabled = get_value(values, "F").and_then(|(f, _)| {
        if let CellValue::Binary(b) = f {
            (b.len() >= 58).then(|| le_u16(b, 56) & 1 != 0)
        } else {
            None
        }
    });
    Some(AccountRecord {
        rid,
        username,
        full_name,
        disabled,
        nt_hash_length: descriptor_len(v, 0xa8, 0xac),
        lm_hash_length: descriptor_len(v, 0x9c, 0xa0),
        nt_history_length: descriptor_len(v, 0xb4, 0xb8),
        lm_history_length: descriptor_len(v, 0xc0, 0xc4),
        value_offset: *v_offset as u64,
    })
}
fn descriptor_len(v: &[u8], offset_pos: usize, len_pos: usize) -> u32 {
    let off = le_u32(v, offset_pos) as usize;
    let len = le_u32(v, len_pos);
    let Some(start) = 0xccusize.checked_add(off) else {
        return 0;
    };
    let Some(end) = start.checked_add(len as usize) else {
        return 0;
    };
    if len <= 1024 * 1024 && end <= v.len() {
        len
    } else {
        0
    }
}
fn v_field(v: &[u8], op: usize, lp: usize, max: usize) -> Option<String> {
    let off = le_u32(v, op) as usize;
    let len = le_u32(v, lp) as usize;
    if len == 0 || len > max || len % 2 != 0 {
        return None;
    }
    let start = 0xccusize.checked_add(off)?;
    let end = start.checked_add(len)?;
    let data = v.get(start..end)?;
    let mut out = String::with_capacity(data.len() / 2);
    let iter = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|v| *v != 0);
    for ch in char::decode_utf16(iter) {
        out.push(ch.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    Some(out)
}
fn key_values(key: &CellKeyNode) -> HashMap<String, (CellValue, usize)> {
    key.value_iter()
        .map(|v| {
            let n = v.detail.value_name();
            let (c, _) = v.get_content();
            (n, (c, v.file_offset_absolute))
        })
        .collect()
}
fn key_value_u64(key: &CellKeyNode, name: &str) -> Option<u64> {
    for v in key.value_iter() {
        if v.detail.value_name().eq_ignore_ascii_case(name) {
            let (content, _) = v.get_content();
            return match content {
                CellValue::U32(n) => Some(n.into()),
                CellValue::U64(n) => Some(n),
                CellValue::I32(n) if n >= 0 => Some(n as u64),
                CellValue::I64(n) if n >= 0 => Some(n as u64),
                _ => None,
            };
        }
    }
    None
}
fn get_value<'a>(
    v: &'a HashMap<String, (CellValue, usize)>,
    name: &str,
) -> Option<&'a (CellValue, usize)> {
    v.iter()
        .find_map(|(n, v)| n.eq_ignore_ascii_case(name).then_some(v))
}
fn path_ends(path: &str, suffix: &str) -> bool {
    path == suffix
        || (path.len() > suffix.len()
            && path.as_bytes()[path.len() - suffix.len() - 1] == b'\\'
            && path.ends_with(suffix))
}
fn sam_user_rid(lower: &str) -> Option<u32> {
    let marker = r"\domains\account\users\";
    let pos = lower.find(marker)?;
    let tail = &lower[pos + marker.len()..];
    if tail.contains('\\') || tail.eq_ignore_ascii_case("names") || tail.len() != 8 {
        return None;
    }
    u32::from_str_radix(tail, 16).ok()
}
fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("sourcePath")
        .or_else(|| input.metadata.get("source_path"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}
fn pair_context(input: &InputMessage) -> String {
    let source = source_name(input).replace('\\', "/");
    let parent = source
        .rsplit_once('/')
        .map(|v| v.0)
        .unwrap_or(".")
        .trim_end_matches('/')
        .to_ascii_lowercase();
    let source_id = input
        .metadata
        .get("sourceId")
        .or_else(|| input.metadata.get("source_id"))
        .and_then(Value::as_str)
        .unwrap_or("run");
    format!("{}:{}", source_id.to_ascii_lowercase(), parent)
}
fn provenance(
    h: &HiveAnalysis,
    locator: &str,
    schema: &str,
    offset: u64,
    length: u64,
) -> Provenance {
    Provenance {
        source: h.source.clone(),
        source_object_id: h.input.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: "windows-registry-hive".into(),
        locator: locator.into(),
        schema_version: schema.into(),
        byte_offset: offset,
        byte_length: length,
    }
}
fn le_u16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2)
        .map(|v| u16::from_le_bytes([v[0], v[1]]))
        .unwrap_or(0)
}
fn le_u32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4)
        .map(|v| u32::from_le_bytes(v.try_into().unwrap()))
        .unwrap_or(0)
}
fn le_u64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8)
        .map(|v| u64::from_le_bytes(v.try_into().unwrap()))
        .unwrap_or(0)
}
fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 || raw == u64::MAX {
        return None;
    }
    let ticks = i128::from(raw) - FILETIME_UNIX_EPOCH;
    if ticks < 0 {
        return None;
    }
    let sec = ticks / FILETIME_TICKS_PER_SECOND;
    let ns = (ticks % FILETIME_TICKS_PER_SECOND) * 100;
    if sec > i128::from(i64::MAX) {
        return None;
    }
    Utc.timestamp_opt(sec as i64, ns as u32)
        .single()
        .filter(|d| d.year() >= 1601 && d.year() <= 9999)
        .map(|d| d.to_rfc3339_opts(SecondsFormat::Nanos, true))
}
fn check_cancelled(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn role_detection_prefers_structure_over_name() {
        let mut r = RoleEvidence::default();
        characterize_path(r"root\sam\domains\account", &mut r);
        characterize_path(r"root\sam\domains\account\users\000001f4", &mut r);
        assert_eq!(r.role(), HiveRole::Sam);
    }
    #[test]
    fn descriptor_must_be_bounded() {
        let mut v = vec![0u8; 0xcc + 20];
        v[0xa8..0xac].copy_from_slice(&0u32.to_le_bytes());
        v[0xac..0xb0].copy_from_slice(&20u32.to_le_bytes());
        assert_eq!(descriptor_len(&v, 0xa8, 0xac), 20);
        v[0xa8..0xac].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(descriptor_len(&v, 0xa8, 0xac), 0);
    }
    #[test]
    fn pairing_context_requires_parent_and_source() {
        let i = InputMessage {
            input_id: "x".into(),
            object_id: None,
            staged_path: "/tmp/x".into(),
            companions: vec![],
            metadata: Map::from_iter([
                ("sourcePath".into(), json!("/set/sam.bak")),
                ("sourceId".into(), json!("source-1")),
            ]),
        };
        assert_eq!(pair_context(&i), "source-1:/set");
    }
    #[test]
    fn secret_export_configuration_is_rejected() {
        assert!(matches!(
            ParseConfig::from_json(&json!({"emitHashes":true})),
            Err(PluginError::InvalidConfig(_))
        ));
    }
    #[test]
    fn different_contexts_are_not_paired() {
        fn input(id: &str, source_id: &str, path: &str) -> InputMessage {
            InputMessage {
                input_id: id.into(),
                object_id: None,
                staged_path: "/unused".into(),
                companions: vec![],
                metadata: Map::from_iter([
                    ("sourcePath".into(), json!(path)),
                    ("sourceId".into(), json!(source_id)),
                ]),
            }
        }
        fn header() -> HiveHeader {
            HiveHeader {
                seq_primary: 1,
                seq_secondary: 1,
                last_written_raw: 0,
                major: 1,
                minor: 5,
                file_type: 0,
                file_format: 1,
                root_cell_offset: 32,
                hbin_data_size: 4096,
                clustering_factor: 1,
                stored_checksum: 0,
                computed_checksum: 0,
            }
        }
        let sam_input = input("sam", "source-a", "/set/sam.bak");
        let system_input = input("system", "source-b", "/set/system.bak");
        let mut boot = BootKeyState::default();
        for n in ["JD", "Skew1", "GBG", "Data"] {
            boot.fragment_class_sizes.insert(n.into(), 16);
        }
        let sam = HiveAnalysis {
            source: source_name(&sam_input),
            context: pair_context(&sam_input),
            input: sam_input,
            size: 4096,
            header: header(),
            role: HiveRole::Sam,
            role_score: 40,
            markers: vec!["SAM domain account key".into()],
            accounts: vec![],
            boot: BootKeyState::default(),
            records_seen: 1,
        };
        let system = HiveAnalysis {
            source: source_name(&system_input),
            context: pair_context(&system_input),
            input: system_input,
            size: 4096,
            header: header(),
            role: HiveRole::System,
            role_score: 40,
            markers: vec!["SYSTEM LSA control".into()],
            accounts: vec![],
            boot,
            records_seen: 1,
        };
        let mut run =
            RegistryBackupRun::new(ParseConfig::default(), Arc::new(AtomicBool::new(false)));
        run.stats.insert("sam".into(), ParseStats::default());
        run.stats.insert("system".into(), ParseStats::default());
        run.hives = vec![sam, system];
        let mut sink = CollectingSink::default();
        run.finish(&mut sink).unwrap();
        let hash = sink
            .artifacts
            .iter()
            .find(|(_, a)| a.artifact_type == "security.password_hash_material")
            .unwrap();
        assert_eq!(hash.1.attributes["same_context_system_hive_present"], false);
        let boot = sink
            .artifacts
            .iter()
            .find(|(_, a)| a.artifact_type == "security.boot_key_material")
            .unwrap();
        assert_eq!(boot.1.attributes["same_context_sam_hive_present"], false);
    }
}
