//! Read-only Windows local-account extraction from SAM, SOFTWARE, and SYSTEM.
//!
//! The parser deliberately does not decrypt or emit password hashes, password
//! hints, supplemental credentials, or security-question answers.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{Datelike, SecondsFormat, TimeZone, Utc};
use notatin::{
    cell_key_node::CellKeyNode, cell_key_value::CellKeyValueDataTypes, cell_value::CellValue,
    parser::ParserIterator, parser_builder::ParserBuilder,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

mod question_metadata;
use question_metadata::QuestionMetadata;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.accounts";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const HARD_MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_TOTAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_ARTIFACTS: u64 = (i64::MAX - 1) as u64;
pub const HARD_MAX_RECORDS: u64 = (i64::MAX - 1) as u64;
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
    pub max_artifacts: u64,
    pub max_records: u64,
    pub max_text_bytes: usize,
    pub progress_interval: u64,
    pub include_backup_hives: bool,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: (i64::MAX - 1) as u64,
            max_total_bytes: (i64::MAX - 1) as u64,
            max_artifacts: (i64::MAX - 1) as u64,
            max_records: (i64::MAX - 1) as u64,
            max_text_bytes: (isize::MAX - 1) as usize,
            progress_interval: 500,
            include_backup_hives: false,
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
        if let Some(v) = value.get("maxArtifacts") {
            config.max_artifacts = bounded(v, 1, HARD_MAX_ARTIFACTS, "maxArtifacts")?;
        }
        if let Some(v) = value.get("maxRecords") {
            config.max_records = bounded(v, 1, HARD_MAX_RECORDS, "maxRecords")?;
        }
        if let Some(v) = value.get("maxTextBytes") {
            config.max_text_bytes =
                bounded(v, 256, HARD_MAX_TEXT_BYTES as u64, "maxTextBytes")? as usize;
        }
        if let Some(v) = value.get("progressInterval") {
            config.progress_interval = bounded(v, 1, 100_000, "progressInterval")?;
        }
        if let Some(v) = value.get("includeBackupHives") {
            config.include_backup_hives = v.as_bool().ok_or_else(|| {
                PluginError::InvalidConfig("includeBackupHives must be boolean".into())
            })?;
        }
        Ok(config)
    }
}

fn bounded(value: &Value, min: u64, max: u64, name: &str) -> Result<u64, PluginError> {
    let n = value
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
    fn artifact(&mut self, input_id: &str, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push((input_id.to_owned(), artifact));
        Ok(())
    }
    fn warning(&mut self, input_id: &str, warning: Warning) -> Result<(), PluginError> {
        self.warnings.push((input_id.to_owned(), warning));
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct SourceRef {
    input_id: String,
    object_id: Option<Value>,
    source: String,
    hive: String,
    key: String,
    value: Option<String>,
    key_offset: u64,
    value_offset: Option<u64>,
}
impl SourceRef {
    fn locator(&self) -> String {
        match &self.value {
            Some(v) => format!("registry:{}\\{} value {:?}", self.hive, self.key, v),
            None => format!("registry:{}\\{}", self.hive, self.key),
        }
    }
    fn field(&self, role: &str) -> Value {
        json!({"role":role,"hive":self.hive,"registry_key":self.key,"registry_value":self.value,"byte_offset":self.value_offset.unwrap_or(self.key_offset)})
    }
}

#[derive(Debug, Clone, Default)]
struct TimestampValue {
    raw: Option<String>,
    normalized: Option<String>,
    encoding: &'static str,
    source: Option<SourceRef>,
    derived: bool,
}
impl TimestampValue {
    fn json(&self) -> Value {
        let mut out = Map::new();
        if let Some(raw) = &self.raw {
            out.insert("raw".into(), Value::String(raw.clone()));
        }
        if let Some(normalized) = &self.normalized {
            out.insert("normalized".into(), Value::String(normalized.clone()));
        }
        out.insert("encoding".into(), Value::String(self.encoding.into()));
        if self.derived {
            out.insert("derived".into(), Value::Bool(true));
        }
        if let Some(source) = &self.source {
            out.insert("source".into(), source.field("timestamp"));
        }
        Value::Object(out)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum FixedRecordState {
    #[default]
    Missing,
    Parsed,
    Truncated,
    UnsupportedValueType,
}
impl FixedRecordState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Missing => "MISSING",
            Self::Parsed => "PARSED",
            Self::Truncated => "TRUNCATED",
            Self::UnsupportedValueType => "UNSUPPORTED_VALUE_TYPE",
        }
    }
}

#[derive(Debug, Clone, Default)]
struct SamUser {
    rid: u32,
    embedded_rid: Option<u32>,
    username: String,
    full_name: Option<String>,
    comment: Option<String>,
    user_comment: Option<String>,
    home_directory: Option<String>,
    home_drive: Option<String>,
    script_path: Option<String>,
    profile_path: Option<String>,
    workstations: Option<String>,
    account_type_hint: Option<String>,
    account_control: Option<u16>,
    fixed_record_state: FixedRecordState,
    country_code: Option<u16>,
    code_page: Option<u16>,
    login_count: Option<u16>,
    bad_password_count: Option<u16>,
    question_metadata: QuestionMetadata,
    timestamps: BTreeMap<String, TimestampValue>,
    source: Option<SourceRef>,
    source_fields: Vec<Value>,
}

#[derive(Debug, Clone, Default)]
struct SamGroup {
    rid: u32,
    name: String,
    comment: Option<String>,
    member_sids: Vec<String>,
    timestamp: Option<TimestampValue>,
    source: Option<SourceRef>,
    source_fields: Vec<Value>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum ProfileTimeState {
    #[default]
    NotPresent,
    CompleteRaw,
    IncompletePair,
    UnsupportedComponent,
}
impl ProfileTimeState {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotPresent => "NOT_PRESENT_IN_SELECTED_RECORD",
            Self::CompleteRaw => "COMPLETE_RAW",
            Self::IncompletePair => "INCOMPLETE_PAIR",
            Self::UnsupportedComponent => "UNSUPPORTED_COMPONENT",
        }
    }
    fn raw_known(self) -> bool {
        self == Self::CompleteRaw
    }
}

const PROFILE_TIME_NAMES: [&str; 4] = [
    "ProfileLoadTimeHigh",
    "ProfileLoadTimeLow",
    "ProfileUnloadTimeHigh",
    "ProfileUnloadTimeLow",
];
const PROFILE_TIME_SEMANTICS: &str = "Recorded ProfileList configuration timestamps; not proof of interactive logon, logoff or session duration";

// Metadata only for four allowlisted numeric values, never raw value payloads.
#[derive(Debug, Clone)]
struct ProfileTimeValue {
    value_name: String,
    value_offset: usize,
    data_type_raw: u32,
    data_size_raw: u32,
    bytes_len: Option<usize>,
    decoded_dword: Option<u32>,
    duplicate: bool,
}
impl ProfileTimeValue {
    fn strict_dword(&self) -> Option<u32> {
        (self.data_type_raw == CellKeyValueDataTypes::REG_DWORD as u32
            && self.data_size_raw & 0x7fff_ffff == 4
            && self.bytes_len == Some(4)
            && !self.duplicate)
            .then_some(self.decoded_dword)
            .flatten()
    }
}
type ProfileTimeSnapshot = HashMap<&'static str, ProfileTimeValue>;

#[derive(Debug, Clone, Default)]
struct UserProfile {
    sid: String,
    path_raw: Option<String>,
    path_normalized: Option<String>,
    flags: Option<u64>,
    state: Option<u64>,
    ref_count: Option<u64>,
    timestamps: BTreeMap<String, TimestampValue>,
    load_time_state: ProfileTimeState,
    unload_time_state: ProfileTimeState,
    source: Option<SourceRef>,
    source_fields: Vec<Value>,
}

#[derive(Debug, Default)]
struct SamContext {
    source_input: Option<InputMessage>,
    users: Vec<SamUser>,
    groups: Vec<SamGroup>,
    names: HashMap<String, TimestampValue>,
    machine_sid: Option<String>,
    machine_sid_source: Option<SourceRef>,
    domain_max_password_age_ticks: Option<i64>,
    domain_creation: Option<TimestampValue>,
}
#[derive(Debug, Default)]
struct SoftwareContext {
    source_input: Option<InputMessage>,
    machine_guid: Option<String>,
    machine_guid_source: Option<SourceRef>,
    profiles: Vec<UserProfile>,
}
#[derive(Debug, Default)]
struct SystemContext {
    source_input: Option<InputMessage>,
    current_control_set: Option<u32>,
    names: HashMap<u32, (String, SourceRef)>,
}

pub struct AccountRun {
    config: ParseConfig,
    cancelled: Arc<AtomicBool>,
    total_bytes: u64,
    stats_by_input: BTreeMap<String, ParseStats>,
    warnings: Vec<(String, Warning)>,
    sam: SamContext,
    software: SoftwareContext,
    system: SystemContext,
}

impl AccountRun {
    pub fn new(config: ParseConfig, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            config,
            cancelled,
            total_bytes: 0,
            stats_by_input: BTreeMap::new(),
            warnings: Vec::new(),
            sam: SamContext::default(),
            software: SoftwareContext::default(),
            system: SystemContext::default(),
        }
    }

    pub fn ingest(&mut self, input: InputMessage) -> Result<(), PluginError> {
        check_cancelled(&self.cancelled)?;
        let meta = std::fs::metadata(&input.staged_path)?;
        if !meta.is_file() {
            return Err(PluginError::UnsupportedInput(format!(
                "{} is not a regular file",
                input.staged_path.display()
            )));
        }
        let mut bytes = meta.len();
        if bytes > self.config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: bytes,
                limit: self.config.max_input_bytes,
            });
        }
        for companion in transaction_logs(&input) {
            bytes = bytes
                .checked_add(std::fs::metadata(companion)?.len())
                .ok_or(PluginError::InputTooLarge {
                    actual: u64::MAX,
                    limit: self.config.max_input_bytes,
                })?;
            if bytes > self.config.max_input_bytes {
                return Err(PluginError::InputTooLarge {
                    actual: bytes,
                    limit: self.config.max_input_bytes,
                });
            }
        }
        self.total_bytes = self
            .total_bytes
            .checked_add(bytes)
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
        let basename = input
            .metadata
            .get("basename")
            .and_then(Value::as_str)
            .or_else(|| input.staged_path.file_name().and_then(|v| v.to_str()))
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !matches!(basename.as_str(), "sam" | "software" | "system") {
            return Err(PluginError::UnsupportedInput(basename));
        }
        let source = source_name(&input).replace('\\', "/");
        if is_backup_path(&source) && !self.config.include_backup_hives {
            self.warnings.push((
                input.input_id.clone(),
                Warning {
                    code: "BACKUP_REGISTRY_HIVE_SKIPPED".into(),
                    message: format!(
                        "{} is a backup/snapshot hive and was excluded from current host identity",
                        source
                    ),
                },
            ));
            self.stats_by_input.insert(
                input.input_id.clone(),
                ParseStats {
                    bytes_read: bytes,
                    warnings: 1,
                    ..Default::default()
                },
            );
            return Ok(());
        }
        let duplicate = match basename.as_str() {
            "sam" => self.sam.source_input.is_some(),
            "software" => self.software.source_input.is_some(),
            "system" => self.system.source_input.is_some(),
            _ => false,
        };
        if duplicate {
            self.warnings.push((input.input_id.clone(), Warning { code: "DUPLICATE_ACTIVE_HIVE_SKIPPED".into(), message: format!("a {basename} hive was already parsed in this run; refusing to merge identities from multiple installations") }));
            self.stats_by_input.insert(
                input.input_id.clone(),
                ParseStats {
                    bytes_read: bytes,
                    warnings: 1,
                    ..Default::default()
                },
            );
            return Ok(());
        }
        let stats = match basename.as_str() {
            "sam" => parse_sam(&input, self.config, &self.cancelled, &mut self.sam)?,
            "software" => parse_software(&input, self.config, &self.cancelled, &mut self.software)?,
            "system" => parse_system(&input, self.config, &self.cancelled, &mut self.system)?,
            _ => unreachable!(),
        };
        let mut stats = stats;
        stats.bytes_read = bytes;
        self.stats_by_input.insert(input.input_id.clone(), stats);
        Ok(())
    }

    pub fn input_ids(&self) -> impl Iterator<Item = &String> {
        self.stats_by_input.keys()
    }
    pub fn stats_for(&self, input_id: &str) -> Option<&ParseStats> {
        self.stats_by_input.get(input_id)
    }

    pub fn finish(
        &mut self,
        sink: &mut dyn ArtifactSink,
    ) -> Result<BTreeMap<String, ParseStats>, PluginError> {
        check_cancelled(&self.cancelled)?;
        for (input_id, warning) in std::mem::take(&mut self.warnings) {
            sink.warning(&input_id, warning)?;
        }
        self.correlate();
        let host_name = self.current_computer_name();
        let machine_sid = self.sam.machine_sid.clone();
        let host_id = host_id(
            self.software.machine_guid.as_deref(),
            machine_sid.as_deref(),
        );
        let realm_id = machine_sid
            .as_ref()
            .map(|sid| format!("windows:local-realm:{sid}"));
        if self.sam.source_input.is_none()
            && self.software.source_input.is_none()
            && self.system.source_input.is_none()
        {
            return Ok(self.stats_by_input.clone());
        }

        if host_id.is_some() || host_name.is_some() || machine_sid.is_some() {
            let source = self
                .software
                .machine_guid_source
                .as_ref()
                .or(self.sam.machine_sid_source.as_ref())
                .or_else(|| self.system.names.values().next().map(|(_, s)| s))
                .expect("host evidence source")
                .clone();
            let mut attrs = Map::new();
            if let Some(id) = &host_id {
                attrs.insert("id".into(), Value::String(id.clone()));
            }
            if let Some(name) = &host_name {
                attrs.insert("name".into(), Value::String(name.clone()));
            }
            if let Some(guid) = &self.software.machine_guid {
                attrs.insert("machine_guid".into(), Value::String(guid.clone()));
            }
            if let Some(sid) = &machine_sid {
                attrs.insert("machine_sid".into(), Value::String(sid.clone()));
            }
            attrs.insert(
                "identity_scope".into(),
                Value::String("local_windows_host".into()),
            );
            self.emit(
                &source,
                Artifact {
                    artifact_type: "os.host_identity".into(),
                    category: "data".into(),
                    timestamp: None,
                    attributes: attrs,
                    provenance: prov(&source, None),
                    sensitivity: "internal".into(),
                },
                sink,
            )?;
        }
        if let Some(realm_id) = &realm_id {
            let source = self
                .sam
                .machine_sid_source
                .as_ref()
                .expect("realm SID source")
                .clone();
            let mut attrs = Map::new();
            attrs.insert("id".into(), Value::String(realm_id.clone()));
            attrs.insert("kind".into(), Value::String("windows_local".into()));
            attrs.insert(
                "machine_sid".into(),
                Value::String(machine_sid.clone().unwrap()),
            );
            if let Some(id) = &host_id {
                attrs.insert("host_id".into(), Value::String(id.clone()));
            }
            if let Some(name) = &host_name {
                attrs.insert("name".into(), Value::String(name.clone()));
            }
            self.emit(
                &source,
                Artifact {
                    artifact_type: "os.account_realm".into(),
                    category: "data".into(),
                    timestamp: None,
                    attributes: attrs,
                    provenance: prov(&source, None),
                    sensitivity: "internal".into(),
                },
                sink,
            )?;
        }

        let profile_by_sid: HashMap<String, Vec<String>> = self
            .software
            .profiles
            .iter()
            .map(|p| (p.sid.clone(), vec![profile_id(p, host_id.as_deref())]))
            .collect();
        let user_sids: BTreeSet<String> = self
            .sam
            .users
            .iter()
            .filter_map(|u| {
                machine_sid
                    .as_ref()
                    .map(|prefix| format!("{prefix}-{}", u.rid))
            })
            .collect();
        let mut group_ids_by_member: HashMap<String, Vec<String>> = HashMap::new();
        for group in &self.sam.groups {
            let gid = group_id(group.rid, realm_id.as_deref(), host_id.as_deref());
            for sid in &group.member_sids {
                group_ids_by_member
                    .entry(sid.clone())
                    .or_default()
                    .push(gid.clone());
            }
        }

        for profile in self.software.profiles.clone() {
            let source = profile.source.as_ref().expect("profile source");
            let pid = profile_id(&profile, host_id.as_deref());
            let account_id = user_sids
                .contains(&profile.sid)
                .then(|| account_id(&profile.sid));
            let mut attrs = Map::new();
            attrs.insert("id".into(), Value::String(pid.clone()));
            attrs.insert("sid".into(), Value::String(profile.sid.clone()));
            if let Some(v) = &profile.path_raw {
                attrs.insert("path_raw".into(), Value::String(v.clone()));
            }
            if let Some(v) = &profile.path_normalized {
                attrs.insert("path".into(), Value::String(v.clone()));
            }
            if let Some(v) = profile.flags {
                attrs.insert("flags_raw".into(), Value::String(v.to_string()));
            }
            if let Some(v) = profile.state {
                attrs.insert("state_raw".into(), Value::String(v.to_string()));
            }
            if let Some(v) = profile.ref_count {
                attrs.insert("ref_count_raw".into(), Value::String(v.to_string()));
            }
            if let Some(v) = &account_id {
                attrs.insert("account_id".into(), Value::String(v.clone()));
            }
            if let Some(v) = &host_id {
                attrs.insert("host_id".into(), Value::String(v.clone()));
            }
            if let Some(v) = &realm_id {
                attrs.insert("realm_id".into(), Value::String(v.clone()));
            }
            for (role, state) in [
                ("profile_load", profile.load_time_state),
                ("profile_unload", profile.unload_time_state),
            ] {
                attrs.insert(
                    format!("{role}_time_state"),
                    Value::String(state.as_str().into()),
                );
                attrs.insert(
                    format!("{role}_time_raw_known"),
                    Value::Bool(state.raw_known()),
                );
            }
            attrs.insert(
                "profile_time_semantics".into(),
                Value::String(PROFILE_TIME_SEMANTICS.into()),
            );
            put_timestamps(&mut attrs, &profile.timestamps);
            attrs.insert(
                "source_fields".into(),
                Value::Array(profile.source_fields.clone()),
            );
            let timestamp = timestamp_role(&profile.timestamps, "profile_key_last_write");
            self.emit(
                source,
                Artifact {
                    artifact_type: "os.user_profile".into(),
                    category: "data".into(),
                    timestamp,
                    attributes: attrs,
                    provenance: prov(source, None),
                    sensitivity: "private".into(),
                },
                sink,
            )?;
        }

        for user in self.sam.users.clone() {
            let source = user.source.as_ref().expect("user source");
            let sid = machine_sid
                .as_ref()
                .map(|prefix| format!("{prefix}-{}", user.rid));
            let aid = sid.as_ref().map(|s| account_id(s)).unwrap_or_else(|| {
                format!(
                    "windows:sam-rid:{}:{}",
                    stable_source_token(&source.source),
                    user.rid
                )
            });
            let mut attrs = Map::new();
            attrs.insert("id".into(), Value::String(aid));
            attrs.insert("account_type".into(), Value::String("user".into()));
            attrs.insert("username".into(), Value::String(user.username.clone()));
            attrs.insert("rid".into(), Value::String(user.rid.to_string()));
            if let Some(v) = &sid {
                attrs.insert("sid".into(), Value::String(v.clone()));
            }
            if let Some(v) = user.embedded_rid {
                attrs.insert("embedded_rid".into(), Value::String(v.to_string()));
                attrs.insert("rid_consistent".into(), Value::Bool(v == user.rid));
            }
            for (key, value) in [
                ("full_name", &user.full_name),
                ("comment", &user.comment),
                ("user_comment", &user.user_comment),
                ("home_directory", &user.home_directory),
                ("home_drive", &user.home_drive),
                ("script_path", &user.script_path),
                ("profile_path", &user.profile_path),
                ("workstations", &user.workstations),
                ("account_type_hint", &user.account_type_hint),
            ] {
                if let Some(v) = value {
                    attrs.insert(key.into(), Value::String(v.clone()));
                }
            }
            attrs.insert(
                "fixed_record_processing_state".into(),
                Value::String(user.fixed_record_state.as_str().into()),
            );
            attrs.insert(
                "fixed_record_known".into(),
                Value::Bool(user.fixed_record_state == FixedRecordState::Parsed),
            );
            attrs.insert(
                "account_control_known".into(),
                Value::Bool(user.account_control.is_some()),
            );
            if let Some(control) = user.account_control {
                attrs.insert(
                    "account_control_raw".into(),
                    Value::String(control.to_string()),
                );
                attrs.insert(
                    "flags".into(),
                    serde_json::to_value(account_flags(control))?,
                );
                attrs.insert(
                    "status".into(),
                    Value::String(
                        if control & 0x0001 != 0 {
                            "disabled"
                        } else if control & 0x0400 != 0 {
                            "locked"
                        } else {
                            "active"
                        }
                        .into(),
                    ),
                );
            } else {
                attrs.insert("status".into(), Value::String("unknown".into()));
            }
            if let Some(count) = user.login_count {
                attrs.insert("login_count".into(), Value::String(count.to_string()));
            }
            if let Some(count) = user.bad_password_count {
                attrs.insert(
                    "bad_password_count".into(),
                    Value::String(count.to_string()),
                );
            }
            if let Some(v) = user.country_code {
                attrs.insert("country_code_raw".into(), Value::String(v.to_string()));
            }
            if let Some(v) = user.code_page {
                attrs.insert("code_page_raw".into(), Value::String(v.to_string()));
            }
            user.question_metadata.add_attributes(&mut attrs);
            attrs.insert(
                "credential_processing_state".into(),
                Value::String("NOT_EXTRACTED".into()),
            );
            attrs.insert("password_hashes_emitted".into(), Value::Bool(false));
            attrs.insert("security_answers_emitted".into(), Value::Bool(false));
            if let Some(v) = &host_id {
                attrs.insert("host_id".into(), Value::String(v.clone()));
            }
            if let Some(v) = &realm_id {
                attrs.insert("realm_id".into(), Value::String(v.clone()));
            }
            if let Some(sid) = &sid {
                if let Some(v) = profile_by_sid.get(sid) {
                    attrs.insert("profile_ids".into(), serde_json::to_value(v)?);
                }
                if let Some(v) = group_ids_by_member.get(sid) {
                    attrs.insert("group_ids".into(), serde_json::to_value(v)?);
                }
            }
            put_timestamps(&mut attrs, &user.timestamps);
            attrs.insert(
                "source_fields".into(),
                Value::Array(user.source_fields.clone()),
            );
            let timestamp = timestamp_role(&user.timestamps, "account_created");
            self.emit(
                source,
                Artifact {
                    artifact_type: "os.account".into(),
                    category: "data".into(),
                    timestamp,
                    attributes: attrs,
                    provenance: prov(source, None),
                    sensitivity: "private".into(),
                },
                sink,
            )?;
        }

        for group in self.sam.groups.clone() {
            let source = group.source.as_ref().expect("group source");
            let gid = group_id(group.rid, realm_id.as_deref(), host_id.as_deref());
            let mut attrs = Map::new();
            attrs.insert("id".into(), Value::String(gid.clone()));
            attrs.insert("account_type".into(), Value::String("group".into()));
            attrs.insert(
                "sid".into(),
                Value::String(format!("S-1-5-32-{}", group.rid)),
            );
            attrs.insert("rid".into(), Value::String(group.rid.to_string()));
            attrs.insert("name".into(), Value::String(group.name.clone()));
            if let Some(v) = &group.comment {
                attrs.insert("comment".into(), Value::String(v.clone()));
            }
            attrs.insert(
                "member_sids".into(),
                serde_json::to_value(&group.member_sids)?,
            );
            attrs.insert(
                "member_count".into(),
                Value::String(group.member_sids.len().to_string()),
            );
            if let Some(v) = &host_id {
                attrs.insert("host_id".into(), Value::String(v.clone()));
            }
            if let Some(v) = &realm_id {
                attrs.insert("realm_id".into(), Value::String(v.clone()));
            }
            if let Some(ts) = &group.timestamp {
                let mut times = Map::new();
                times.insert("group_key_last_write".into(), ts.json());
                attrs.insert("timestamps".into(), Value::Object(times));
            }
            attrs.insert(
                "source_fields".into(),
                Value::Array(group.source_fields.clone()),
            );
            self.emit(
                source,
                Artifact {
                    artifact_type: "os.account".into(),
                    category: "data".into(),
                    timestamp: group.timestamp.as_ref().and_then(|t| t.normalized.clone()),
                    attributes: attrs,
                    provenance: prov(source, None),
                    sensitivity: "internal".into(),
                },
                sink,
            )?;
            for member_sid in &group.member_sids {
                let mut rel = Map::new();
                rel.insert("group_id".into(), Value::String(gid.clone()));
                rel.insert("member_sid".into(), Value::String(member_sid.clone()));
                if user_sids.contains(member_sid) {
                    rel.insert("account_id".into(), Value::String(account_id(member_sid)));
                }
                if let Some(v) = &host_id {
                    rel.insert("host_id".into(), Value::String(v.clone()));
                }
                if let Some(v) = &realm_id {
                    rel.insert("realm_id".into(), Value::String(v.clone()));
                }
                self.emit(
                    source,
                    Artifact {
                        artifact_type: "os.account_membership".into(),
                        category: "data".into(),
                        timestamp: None,
                        attributes: rel,
                        provenance: prov(source, None),
                        sensitivity: "internal".into(),
                    },
                    sink,
                )?;
            }
        }
        Ok(self.stats_by_input.clone())
    }

    fn correlate(&mut self) {
        for user in &mut self.sam.users {
            if let Some(created) = self.sam.names.get(&user.username.to_ascii_lowercase()) {
                user.timestamps
                    .insert("account_created".into(), created.clone());
            }
            if user
                .account_control
                .is_some_and(|control| control & 0x0200 == 0)
            {
                if let (Some(set), Some(age)) = (
                    user.timestamps.get("password_set").cloned(),
                    self.sam.domain_max_password_age_ticks,
                ) {
                    if age != 0 && age != i64::MIN {
                        if let Some(raw) = set.raw.as_deref().and_then(|v| v.parse::<u64>().ok()) {
                            let delta = age.unsigned_abs();
                            if let Some(expiry) = raw.checked_add(delta) {
                                let mut ts = filetime_timestamp(expiry, set.source.clone());
                                ts.derived = true;
                                user.timestamps.insert("password_expiry".into(), ts);
                            }
                        }
                    }
                }
            }
        }
    }

    fn current_computer_name(&self) -> Option<String> {
        self.system
            .current_control_set
            .and_then(|n| self.system.names.get(&n).map(|v| v.0.clone()))
            .or_else(|| self.system.names.values().next().map(|v| v.0.clone()))
    }

    fn emit(
        &mut self,
        source: &SourceRef,
        artifact: Artifact,
        sink: &mut dyn ArtifactSink,
    ) -> Result<(), PluginError> {
        let total: u64 = self.stats_by_input.values().map(|s| s.artifacts).sum();
        if total >= self.config.max_artifacts {
            return Err(PluginError::ArtifactLimit(self.config.max_artifacts));
        }
        sink.artifact(&source.input_id, artifact.clone())?;
        let stats = self
            .stats_by_input
            .entry(source.input_id.clone())
            .or_default();
        stats.record(&artifact.artifact_type);
        if stats
            .artifacts
            .is_multiple_of(self.config.progress_interval)
        {
            sink.progress(
                &source.input_id,
                stats.artifacts,
                None,
                "Emitting Windows account artifacts",
            )?;
        }
        Ok(())
    }
}

fn parse_sam(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    out: &mut SamContext,
) -> Result<ParseStats, PluginError> {
    let parser = registry_parser(input, config)?;
    let mut stats = ParseStats::default();
    out.source_input = Some(input.clone());
    for key in ParserIterator::new(&parser) {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let path = clean_key_path(&key);
        let lower = path.to_ascii_lowercase();
        if path_ends(&lower, r"sam\domains\account") || path_ends(&lower, r"domains\account") {
            let values = key_values(&key);
            if let Some((CellValue::Binary(v), offset)) = get_value(&values, "V") {
                if v.len() >= 12 {
                    let tail = &v[v.len() - 12..];
                    let a = le_u32(tail, 0);
                    let b = le_u32(tail, 4);
                    let c = le_u32(tail, 8);
                    if a != 0 || b != 0 || c != 0 {
                        out.machine_sid = Some(format!("S-1-5-21-{a}-{b}-{c}"));
                        out.machine_sid_source = Some(source_ref(
                            input,
                            "SAM",
                            &path,
                            Some("V"),
                            &key,
                            Some(*offset),
                        ));
                    }
                }
            }
            if let Some((CellValue::Binary(f), offset)) = get_value(&values, "F") {
                if f.len() >= 40 {
                    out.domain_creation = Some(filetime_timestamp(
                        le_u64(f, 8),
                        Some(source_ref(
                            input,
                            "SAM",
                            &path,
                            Some("F"),
                            &key,
                            Some(*offset),
                        )),
                    ));
                    out.domain_max_password_age_ticks = Some(le_i64(f, 24));
                }
            }
        } else if is_sam_name_key(&lower) {
            let username = path.rsplit('\\').next().unwrap_or_default();
            let source = source_ref(input, "SAM", &path, None, &key, None);
            let dt = key_timestamp(&key, Some(source));
            out.names.insert(username.to_ascii_lowercase(), dt);
        } else if let Some(rid) = sam_user_rid(&lower) {
            let values = key_values(&key);
            if let Some(user) = parse_sam_user(input, &key, &path, rid, &values, config)? {
                out.users.push(user);
            }
        } else if let Some(rid) = sam_alias_rid(&lower) {
            let values = key_values(&key);
            if let Some((CellValue::Binary(c), offset)) = get_value(&values, "C") {
                if let Some(group) = parse_group(input, &key, &path, rid, c, *offset, config) {
                    out.groups.push(group);
                }
            }
        }
    }
    if out.users.is_empty() {
        stats.warnings += 1;
    }
    Ok(stats)
}

fn parse_sam_user(
    input: &InputMessage,
    key: &CellKeyNode,
    path: &str,
    rid: u32,
    values: &HashMap<String, (CellValue, usize)>,
    config: ParseConfig,
) -> Result<Option<SamUser>, PluginError> {
    let Some((CellValue::Binary(v), v_offset)) = get_value(values, "V") else {
        return Ok(None);
    };
    if v.len() < 0xCC {
        return Ok(None);
    }
    let source = source_ref(input, "SAM", path, Some("V"), key, Some(*v_offset));
    let mut fields = Vec::new();
    let username = v_field(v, 0x0c, 0x10, config.max_text_bytes).unwrap_or_default();
    if username.is_empty() {
        return Ok(None);
    }
    fields.push(source.field("username"));
    let mut user = SamUser {
        rid,
        username,
        source: Some(source.clone()),
        full_name: v_field(v, 0x18, 0x1c, config.max_text_bytes),
        comment: v_field(v, 0x24, 0x28, config.max_text_bytes),
        user_comment: v_field(v, 0x30, 0x34, config.max_text_bytes),
        home_directory: v_field(v, 0x48, 0x4c, config.max_text_bytes),
        home_drive: v_field(v, 0x54, 0x58, config.max_text_bytes),
        script_path: v_field(v, 0x60, 0x64, config.max_text_bytes),
        profile_path: v_field(v, 0x6c, 0x70, config.max_text_bytes),
        workstations: v_field(v, 0x78, 0x7c, config.max_text_bytes),
        account_type_hint: account_type_hint(le_u32(v, 4)).map(str::to_owned),
        source_fields: fields,
        ..Default::default()
    };
    for (role, value) in [
        ("full_name", &user.full_name),
        ("comment", &user.comment),
        ("user_comment", &user.user_comment),
        ("home_directory", &user.home_directory),
        ("home_drive", &user.home_drive),
        ("script_path", &user.script_path),
        ("profile_path", &user.profile_path),
        ("workstations", &user.workstations),
    ] {
        if value.is_some() {
            user.source_fields.push(source.field(role));
        }
    }
    user.fixed_record_state = match get_value(values, "F") {
        None => FixedRecordState::Missing,
        Some((CellValue::Binary(f), _)) if f.len() < 68 => FixedRecordState::Truncated,
        Some((CellValue::Binary(_), _)) => FixedRecordState::Parsed,
        Some(_) => FixedRecordState::UnsupportedValueType,
    };
    let fixed_source = match get_value(values, "F") {
        Some((_, offset)) => source_ref(input, "SAM", path, Some("F"), key, Some(*offset)),
        None => source_ref(input, "SAM", path, None, key, None),
    };
    for role in [
        "fixed_record_processing_state",
        "fixed_record_known",
        "account_control_known",
    ] {
        user.source_fields.push(fixed_source.field(role));
    }
    if let Some((CellValue::Binary(f), f_offset)) = get_value(values, "F") {
        if f.len() >= 68 {
            let fs = source_ref(input, "SAM", path, Some("F"), key, Some(*f_offset));
            user.timestamps.insert(
                "last_login".into(),
                filetime_timestamp(le_u64(f, 8), Some(fs.clone())),
            );
            user.timestamps.insert(
                "password_set".into(),
                filetime_timestamp(le_u64(f, 24), Some(fs.clone())),
            );
            user.timestamps.insert(
                "account_expiry".into(),
                filetime_timestamp(le_u64(f, 32), Some(fs.clone())),
            );
            user.timestamps.insert(
                "bad_password_time".into(),
                filetime_timestamp(le_u64(f, 40), Some(fs.clone())),
            );
            user.embedded_rid = Some(le_u32(f, 48));
            user.account_control = Some(le_u16(f, 56));
            user.country_code = Some(le_u16(f, 60));
            user.code_page = Some(le_u16(f, 62));
            user.bad_password_count = Some(le_u16(f, 64));
            user.login_count = Some(le_u16(f, 66));
            user.source_fields.extend([
                fs.field("last_login"),
                fs.field("password_set"),
                fs.field("account_expiry"),
                fs.field("bad_password_time"),
                fs.field("rid"),
                fs.field("account_control"),
                fs.field("bad_password_count"),
                fs.field("login_count"),
            ]);
        }
    }
    let reset = get_value(values, "ResetData");
    user.question_metadata = QuestionMetadata::parse(reset.map(|(value, _)| value), config);
    let reset_source = match reset {
        Some((_, offset)) => source_ref(input, "SAM", path, Some("ResetData"), key, Some(*offset)),
        None => source_ref(input, "SAM", path, None, key, None),
    };
    for role in [
        "reset_data_present",
        "security_question_processing_state",
        "security_question_count_known",
    ] {
        user.source_fields.push(reset_source.field(role));
    }
    if user.question_metadata.count.is_some() {
        user.source_fields
            .push(reset_source.field("security_question_count"));
    }
    if !user.question_metadata.questions.is_empty() {
        user.source_fields
            .push(reset_source.field("security_questions"));
    }
    Ok(Some(user))
}

fn parse_group(
    input: &InputMessage,
    key: &CellKeyNode,
    path: &str,
    rid: u32,
    c: &[u8],
    offset: usize,
    config: ParseConfig,
) -> Option<SamGroup> {
    if c.len() < 0x34 {
        return None;
    }
    let base = 0x34usize;
    let name = variable_utf16(
        c,
        base,
        le_u32(c, 16) as usize,
        le_u32(c, 20) as usize,
        config.max_text_bytes,
    )?;
    let comment = variable_utf16(
        c,
        base,
        le_u32(c, 28) as usize,
        le_u32(c, 32) as usize,
        config.max_text_bytes,
    );
    let users_offset = le_u32(c, 40) as usize;
    let declared = le_u32(c, 48) as usize;
    let mut cursor = base.checked_add(users_offset)?;
    let mut members = Vec::new();
    for _ in 0..declared.min(100_000) {
        if cursor >= c.len() {
            break;
        }
        if c[cursor] == 0 && cursor + 1 < c.len() && c[cursor + 1] == 1 {
            cursor += 1;
        }
        let (sid, len) = parse_sid(&c[cursor..])?;
        members.push(sid);
        cursor = cursor.checked_add(len)?;
    }
    let source = source_ref(input, "SAM", path, Some("C"), key, Some(offset));
    Some(SamGroup {
        rid,
        name,
        comment,
        member_sids: members,
        timestamp: Some(key_timestamp(key, Some(source.clone()))),
        source: Some(source.clone()),
        source_fields: vec![
            source.field("name"),
            source.field("comment"),
            source.field("members"),
        ],
    })
}

fn snapshot_profile_times(key: &CellKeyNode) -> ProfileTimeSnapshot {
    let mut snapshot = ProfileTimeSnapshot::new();
    for value in key.value_iter() {
        let name = value.detail.value_name();
        let Some(&canonical) = PROFILE_TIME_NAMES
            .iter()
            .find(|field| name.eq_ignore_ascii_case(field))
        else {
            continue;
        };
        if let Some(previous) = snapshot.get_mut(canonical) {
            previous.duplicate = true;
            continue;
        }
        let mut component = ProfileTimeValue {
            value_name: name,
            value_offset: value.file_offset_absolute,
            data_type_raw: value.detail.data_type_raw(),
            data_size_raw: value.detail.data_size_raw(),
            bytes_len: None,
            decoded_dword: None,
            duplicate: false,
        };
        // Inspect payload metadata/content only after the native DWORD/length
        // gate, never clone unrelated or wrong-type opaque value payloads.
        if component.data_type_raw == CellKeyValueDataTypes::REG_DWORD as u32
            && component.data_size_raw & 0x7fff_ffff == 4
        {
            component.bytes_len = value.detail.value_bytes().as_ref().map(|bytes| bytes.len());
            if component.bytes_len == Some(4) {
                if let CellValue::U32(number) = value.get_content().0 {
                    component.decoded_dword = Some(number);
                }
            }
        }
        snapshot.insert(canonical, component);
    }
    snapshot
}

fn profile_from_values(
    input: &InputMessage,
    key: &CellKeyNode,
    path: &str,
    sid: String,
    values: &HashMap<String, (CellValue, usize)>,
    times: &ProfileTimeSnapshot,
    config: ParseConfig,
) -> UserProfile {
    let source = source_ref(input, "SOFTWARE", path, None, key, None);
    let path_raw = get_value(values, "ProfileImagePath")
        .and_then(|(v, _)| cell_string(v, config.max_text_bytes));
    let mut fields = vec![source.field("sid")];
    if path_raw.is_some() {
        fields.push(source.field("profile_path"));
    }
    let mut timestamps = BTreeMap::new();
    timestamps.insert(
        "profile_key_last_write".into(),
        key_timestamp(key, Some(source.clone())),
    );
    let mut add_time = |role: &str, high_name: &str, low_name: &str| {
        let high = times.get(high_name);
        let low = times.get(low_name);
        for (component, suffix) in [(high, "high"), (low, "low")] {
            if let Some(component) = component {
                let reference = source_ref(
                    input,
                    "SOFTWARE",
                    path,
                    Some(&component.value_name),
                    key,
                    Some(component.value_offset),
                );
                fields.push(reference.field(&format!("{role}_{suffix}")));
            }
        }
        fields.push(source.field(&format!("{role}_time_state")));
        fields.push(source.field(&format!("{role}_time_raw_known")));
        if high.is_none() && low.is_none() {
            return ProfileTimeState::NotPresent;
        }
        if high.is_some_and(|v| v.strict_dword().is_none())
            || low.is_some_and(|v| v.strict_dword().is_none())
        {
            return ProfileTimeState::UnsupportedComponent;
        }
        match (
            high.and_then(ProfileTimeValue::strict_dword),
            low.and_then(ProfileTimeValue::strict_dword),
        ) {
            (Some(high), Some(low)) => {
                let raw = (u64::from(high) << 32) | u64::from(low);
                timestamps.insert(role.into(), filetime_timestamp(raw, Some(source.clone())));
                ProfileTimeState::CompleteRaw
            }
            _ => ProfileTimeState::IncompletePair,
        }
    };
    let load_time_state = add_time("profile_load", "ProfileLoadTimeHigh", "ProfileLoadTimeLow");
    let unload_time_state = add_time(
        "profile_unload",
        "ProfileUnloadTimeHigh",
        "ProfileUnloadTimeLow",
    );
    UserProfile {
        sid,
        path_normalized: path_raw.as_ref().map(|value| normalize_windows_path(value)),
        path_raw,
        flags: value_u64(values, "Flags"),
        state: value_u64(values, "State"),
        ref_count: value_u64(values, "RefCount"),
        timestamps,
        load_time_state,
        unload_time_state,
        source: Some(source),
        source_fields: fields,
    }
}

fn parse_software(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    out: &mut SoftwareContext,
) -> Result<ParseStats, PluginError> {
    let parser = registry_parser(input, config)?;
    let mut stats = ParseStats::default();
    out.source_input = Some(input.clone());
    for key in ParserIterator::new(&parser) {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let path = clean_key_path(&key);
        let lower = path.to_ascii_lowercase();
        let is_crypto = path_ends(&lower, r"microsoft\cryptography");
        let sid = profile_sid(&path, &lower);
        if !is_crypto && sid.is_none() {
            continue;
        }
        let values = key_values(&key);
        if is_crypto {
            if let Some((v, off)) = get_value(&values, "MachineGuid") {
                if let Some(guid) = cell_string(v, config.max_text_bytes) {
                    out.machine_guid = Some(
                        guid.trim_matches(|c| c == '{' || c == '}')
                            .to_ascii_lowercase(),
                    );
                    out.machine_guid_source = Some(source_ref(
                        input,
                        "SOFTWARE",
                        &path,
                        Some("MachineGuid"),
                        &key,
                        Some(*off),
                    ));
                }
            }
        }
        if let Some(sid) = sid {
            let times = snapshot_profile_times(&key);
            out.profiles.push(profile_from_values(
                input, &key, &path, sid, &values, &times, config,
            ));
        }
    }
    Ok(stats)
}

fn parse_system(
    input: &InputMessage,
    config: ParseConfig,
    cancelled: &AtomicBool,
    out: &mut SystemContext,
) -> Result<ParseStats, PluginError> {
    let parser = registry_parser(input, config)?;
    let mut stats = ParseStats::default();
    out.source_input = Some(input.clone());
    for key in ParserIterator::new(&parser) {
        check_cancelled(cancelled)?;
        stats.records_seen += 1;
        if stats.records_seen > config.max_records {
            return Err(PluginError::RecordLimit(config.max_records));
        }
        let path = clean_key_path(&key);
        let lower = path.to_ascii_lowercase();
        let is_select = path_ends(&lower, "select");
        let control = if lower.ends_with(r"\control\computername\computername")
            || lower.ends_with(r"\control\computername\activecomputername")
        {
            control_set_number(&lower)
        } else {
            None
        };
        if !is_select && control.is_none() {
            continue;
        }
        let values = key_values(&key);
        if is_select {
            out.current_control_set =
                value_u64(&values, "Current").and_then(|v| u32::try_from(v).ok());
        }
        if let Some(control) = control {
            if let Some((value, off)) = get_value(&values, "ComputerName") {
                if let Some(name) = cell_string(value, config.max_text_bytes) {
                    out.names.insert(
                        control,
                        (
                            name,
                            source_ref(
                                input,
                                "SYSTEM",
                                &path,
                                Some("ComputerName"),
                                &key,
                                Some(*off),
                            ),
                        ),
                    );
                }
            }
        }
    }
    Ok(stats)
}

fn registry_parser(
    input: &InputMessage,
    config: ParseConfig,
) -> Result<notatin::parser::Parser, PluginError> {
    let mut builder = ParserBuilder::from_path(input.staged_path.clone());
    let mut total = std::fs::metadata(&input.staged_path)?.len();
    for log in transaction_logs(input) {
        total =
            total
                .checked_add(std::fs::metadata(log)?.len())
                .ok_or(PluginError::InputTooLarge {
                    actual: u64::MAX,
                    limit: config.max_input_bytes,
                })?;
        if total > config.max_input_bytes {
            return Err(PluginError::InputTooLarge {
                actual: total,
                limit: config.max_input_bytes,
            });
        }
        builder.with_transaction_log(log.clone());
    }
    builder.recover_deleted(false);
    builder
        .build()
        .map_err(|e| PluginError::Registry(e.to_string()))
}
fn transaction_logs(input: &InputMessage) -> Vec<&PathBuf> {
    let mut log1 = None;
    let mut log2 = None;
    for path in &input.companions {
        let Some(name) = path
            .file_name()
            .and_then(|v| v.to_str())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        if std::fs::metadata(path)
            .map(|m| m.len() == 0)
            .unwrap_or(true)
        {
            continue;
        }
        if name.ends_with(".log1") && log1.is_none() {
            log1 = Some(path);
        } else if name.ends_with(".log2") && log2.is_none() {
            log2 = Some(path);
        }
    }
    log1.into_iter().chain(log2).collect()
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
fn get_value<'a>(
    values: &'a HashMap<String, (CellValue, usize)>,
    name: &str,
) -> Option<&'a (CellValue, usize)> {
    values
        .iter()
        .find_map(|(n, v)| n.eq_ignore_ascii_case(name).then_some(v))
}
fn value_u64(values: &HashMap<String, (CellValue, usize)>, name: &str) -> Option<u64> {
    get_value(values, name).and_then(|(v, _)| match v {
        CellValue::U32(n) => Some((*n).into()),
        CellValue::U64(n) => Some(*n),
        CellValue::I32(n) if *n >= 0 => Some(*n as u64),
        CellValue::I64(n) if *n >= 0 => Some(*n as u64),
        CellValue::String(n) => n.parse().ok(),
        _ => None,
    })
}
fn cell_string(value: &CellValue, max: usize) -> Option<String> {
    let value = match value {
        CellValue::String(v) => v.trim_end_matches('\0').to_owned(),
        CellValue::MultiString(v) => v.join("; "),
        CellValue::U32(v) => v.to_string(),
        CellValue::I32(v) => v.to_string(),
        CellValue::U64(v) => v.to_string(),
        CellValue::I64(v) => v.to_string(),
        CellValue::Binary(v) => decode_utf16(v, max)?,
        _ => return None,
    };
    Some(truncate(&value, max))
}
fn clean_key_path(key: &CellKeyNode) -> String {
    key.get_pretty_path().trim_start_matches('\\').to_owned()
}
fn path_ends(path: &str, suffix: &str) -> bool {
    path == suffix || path.ends_with(&format!("\\{suffix}"))
}
fn is_sam_name_key(lower: &str) -> bool {
    lower.contains(r"sam\domains\account\users\names\")
        || lower.contains(r"domains\account\users\names\")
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
fn sam_alias_rid(lower: &str) -> Option<u32> {
    let marker = r"\domains\builtin\aliases\";
    let pos = lower.find(marker)?;
    let tail = &lower[pos + marker.len()..];
    if tail.contains('\\') || tail.eq_ignore_ascii_case("names") || tail.len() != 8 {
        return None;
    }
    u32::from_str_radix(tail, 16).ok()
}
fn profile_sid(path: &str, lower: &str) -> Option<String> {
    let marker = r"microsoft\windows nt\currentversion\profilelist\";
    let pos = lower.find(marker)?;
    let tail = &path[pos + marker.len()..];
    if tail.contains('\\') || !tail.to_ascii_uppercase().starts_with("S-1-") {
        return None;
    }
    Some(tail.to_owned())
}
fn control_set_number(lower: &str) -> Option<u32> {
    let pos = lower.find("controlset")? + 10;
    let digits = lower.get(pos..pos + 3)?;
    digits.parse().ok()
}

fn v_field(v: &[u8], off_pos: usize, len_pos: usize, max: usize) -> Option<String> {
    if len_pos + 4 > v.len() {
        return None;
    }
    variable_utf16(
        v,
        0xCC,
        le_u32(v, off_pos) as usize,
        le_u32(v, len_pos) as usize,
        max,
    )
}
fn variable_utf16(
    data: &[u8],
    base: usize,
    offset: usize,
    len: usize,
    max: usize,
) -> Option<String> {
    if len == 0 {
        return None;
    }
    if len > max {
        return None;
    }
    let start = base.checked_add(offset)?;
    let end = start.checked_add(len)?;
    decode_utf16(data.get(start..end)?, max)
}
fn decode_utf16(data: &[u8], max: usize) -> Option<String> {
    if data.len() > max || data.len() % 2 != 0 {
        return None;
    }
    let words = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|v| *v != 0);
    Some(String::from_utf16_lossy(&words.collect::<Vec<_>>()))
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
fn le_u16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2)
        .map(|v| u16::from_le_bytes([v[0], v[1]]))
        .unwrap_or(0)
}
fn le_u32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4)
        .map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
        .unwrap_or(0)
}
fn le_u64(b: &[u8], o: usize) -> u64 {
    b.get(o..o + 8)
        .map(|v| u64::from_le_bytes(v.try_into().unwrap()))
        .unwrap_or(0)
}
fn le_i64(b: &[u8], o: usize) -> i64 {
    b.get(o..o + 8)
        .map(|v| i64::from_le_bytes(v.try_into().unwrap()))
        .unwrap_or(0)
}
fn parse_sid(data: &[u8]) -> Option<(String, usize)> {
    if data.len() < 8 || data[0] != 1 {
        return None;
    }
    let count = data[1] as usize;
    if count > 15 {
        return None;
    }
    let len = 8usize.checked_add(count.checked_mul(4)?)?;
    if data.len() < len {
        return None;
    }
    let authority = data[2..8]
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let mut sid = format!("S-{}-{authority}", data[0]);
    for chunk in data[8..len].chunks_exact(4) {
        sid.push_str(&format!(
            "-{}",
            u32::from_le_bytes(chunk.try_into().unwrap())
        ));
    }
    Some((sid, len))
}
fn account_type_hint(v: u32) -> Option<&'static str> {
    match v {
        0xbc => Some("default_administrator"),
        0xd4 => Some("custom_local_account"),
        0xb0 => Some("default_guest"),
        _ => None,
    }
}
fn account_flags(v: u16) -> Vec<&'static str> {
    [
        (0x0001, "disabled"),
        (0x0002, "home_directory_required"),
        (0x0004, "password_not_required"),
        (0x0008, "temporary_duplicate"),
        (0x0010, "normal_account"),
        (0x0020, "mns_logon"),
        (0x0040, "interdomain_trust"),
        (0x0080, "workstation_trust"),
        (0x0100, "server_trust"),
        (0x0200, "password_does_not_expire"),
        (0x0400, "auto_locked"),
        (0x0800, "encrypted_text_password_allowed"),
        (0x1000, "smartcard_required"),
        (0x2000, "trusted_for_delegation"),
        (0x4000, "not_delegated"),
        (0x8000, "des_keys_only"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (v & bit != 0).then_some(name))
    .collect()
}

fn key_timestamp(key: &CellKeyNode, source: Option<SourceRef>) -> TimestampValue {
    let raw = key.detail.last_key_written_date_and_time();
    TimestampValue {
        raw: Some(raw.to_string()),
        normalized: filetime_to_rfc3339(raw),
        encoding: "windows-filetime",
        source,
        derived: false,
    }
}
fn filetime_timestamp(raw: u64, source: Option<SourceRef>) -> TimestampValue {
    TimestampValue {
        raw: Some(raw.to_string()),
        normalized: filetime_to_rfc3339(raw),
        encoding: "windows-filetime",
        source,
        derived: false,
    }
}
fn filetime_to_rfc3339(raw: u64) -> Option<String> {
    if raw == 0 || raw == u64::MAX {
        return None;
    }
    let unix_ticks = i128::from(raw) - FILETIME_UNIX_EPOCH;
    if unix_ticks < 0 {
        return None;
    }
    let seconds = unix_ticks / FILETIME_TICKS_PER_SECOND;
    let nanos = (unix_ticks % FILETIME_TICKS_PER_SECOND) * 100;
    if seconds > i128::from(i64::MAX) {
        return None;
    }
    Utc.timestamp_opt(seconds as i64, nanos as u32)
        .single()
        .filter(|d| d.year() >= 1601 && d.year() <= 9999)
        .map(|d| d.to_rfc3339_opts(SecondsFormat::Nanos, true))
}
fn put_timestamps(attrs: &mut Map<String, Value>, timestamps: &BTreeMap<String, TimestampValue>) {
    let mut values = Map::new();
    for (role, ts) in timestamps {
        values.insert(role.clone(), ts.json());
    }
    if !values.is_empty() {
        attrs.insert("timestamps".into(), Value::Object(values));
    }
}
fn timestamp_role(timestamps: &BTreeMap<String, TimestampValue>, role: &str) -> Option<String> {
    timestamps.get(role).and_then(|v| v.normalized.clone())
}

fn source_name(input: &InputMessage) -> String {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| input.staged_path.display().to_string())
}
fn source_ref(
    input: &InputMessage,
    hive: &str,
    key: &str,
    value: Option<&str>,
    node: &CellKeyNode,
    value_offset: Option<usize>,
) -> SourceRef {
    SourceRef {
        input_id: input.input_id.clone(),
        object_id: input.object_id.clone(),
        source: source_name(input),
        hive: hive.into(),
        key: key.into(),
        value: value.map(str::to_owned),
        key_offset: node.file_offset_absolute as u64,
        value_offset: value_offset.map(|v| v as u64),
    }
}
fn prov(source: &SourceRef, length: Option<u64>) -> Provenance {
    Provenance {
        source: source.source.clone(),
        source_object_id: source.object_id.clone(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        format: "windows-registry-hive".into(),
        locator: source.locator(),
        schema_version: Some("windows-registry/v1".into()),
        byte_offset: source.value_offset.or(Some(source.key_offset)),
        byte_length: length,
    }
}
fn normalize_windows_path(value: &str) -> String {
    let mut v = value.trim_end_matches('\0').replace('\\', "/");
    while v.contains("//") {
        v = v.replace("//", "/");
    }
    v
}
fn stable_source_token(value: &str) -> String {
    value
        .replace('\\', "/")
        .to_ascii_lowercase()
        .replace(|c: char| !c.is_ascii_alphanumeric(), "-")
        .trim_matches('-')
        .to_owned()
}
fn host_id(guid: Option<&str>, sid: Option<&str>) -> Option<String> {
    guid.filter(|v| !v.is_empty())
        .map(|v| format!("windows:machine-guid:{}", v.to_ascii_lowercase()))
        .or_else(|| sid.map(|v| format!("windows:machine-sid:{v}")))
}
fn account_id(sid: &str) -> String {
    format!("windows:sid:{sid}")
}
fn group_id(rid: u32, realm_id: Option<&str>, host_id: Option<&str>) -> String {
    let scope = realm_id.or(host_id).unwrap_or("unknown-host");
    format!("windows:local-group:{}:{rid}", stable_source_token(scope))
}
fn profile_id(profile: &UserProfile, host_id: Option<&str>) -> String {
    format!(
        "windows:profile:{}:{}:{}",
        stable_source_token(host_id.unwrap_or("unknown-host")),
        profile.sid,
        stable_source_token(profile.path_normalized.as_deref().unwrap_or("unknown"))
    )
}
fn is_backup_path(source: &str) -> bool {
    let p = source.replace('\\', "/").to_ascii_lowercase();
    p.contains("/regback/")
        || p.contains("/repair/")
        || p.contains("/system volume information/")
        || p.contains("/windows.old/")
        || p.contains("/vss/")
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
    #[test]
    fn parses_user_v_fields_without_hash_area() {
        let v = include_bytes!("../fixtures/sam-user-v.bin");
        assert_eq!(
            v_field(v, 0x0c, 0x10, 1024).as_deref(),
            Some("Fixture User")
        );
        assert_eq!(
            v_field(v, 0x18, 0x1c, 1024).as_deref(),
            Some("Fixture Full Name")
        );
        assert_eq!(
            account_type_hint(le_u32(v, 4)),
            Some("custom_local_account")
        );
    }
    #[test]
    fn parses_sid_filetime_and_user_f() {
        let sid = [
            1, 5, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 0xf4, 1, 0, 0,
        ];
        assert_eq!(parse_sid(&sid).unwrap().0, "S-1-5-21-1-2-3-500");
        assert_eq!(
            filetime_to_rfc3339(116444736000000000).as_deref(),
            Some("1970-01-01T00:00:00.000000000Z")
        );
        let f = include_bytes!("../fixtures/sam-user-f.bin");
        assert_eq!(le_u32(f, 48), 1001);
        assert_eq!(le_u16(f, 56), 0x10);
        assert_eq!(le_u16(f, 64), 2);
        assert_eq!(le_u16(f, 66), 17);
    }
}

#[cfg(test)]
mod metadata_tests;
