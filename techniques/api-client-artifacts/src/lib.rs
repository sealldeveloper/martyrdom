//! Opt-in offline API client forensics and secret classification for Martyrdom.
//!
//! Supports:
//! - **Postman**: local backups (`backup-*.json`), exported collections (`*.postman_collection.json`),
//!   exported environments (`*.postman_environment.json`), and Chromium IndexedDB LevelDB (`CURRENT`
//!   + `.ldb`/`.sst`/`.log` with bounded Snappy decompression).
//! - **Insomnia**: NeDB JSON-lines databases (`insomnia.Request.db`, `insomnia.Environment.db`,
//!   `insomnia.Workspace.db`).
//! - **Bruno**: `.bru` DSL files (requests, environments, collection files) and `bruno.json`
//!   collection manifests.

pub mod bruno;
pub mod classify;
pub mod insomnia;
pub mod leveldb;
pub mod postman;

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

pub const PLUGIN_ID: &str = "org.martyrdom.dev.api-clients";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_WORKSPACE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_BRUNO_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CURRENT_BYTES: u64 = 1024 * 1024;
pub const MAX_LEVELDB_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 50_000;
pub const HARD_MAX_RECORDS: usize = 200_000;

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
    pub requests: u64,
    pub credentials: u64,
    pub warnings: u64,
    pub bytes_read: u64,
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

#[derive(Clone, Copy, Debug)]
pub struct ParseConfig {
    pub max_file_bytes: u64,
    pub max_bruno_bytes: u64,
    pub max_leveldb_total_bytes: u64,
    pub max_records: usize,
}

impl Default for ParseConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: MAX_FILE_BYTES,
            max_bruno_bytes: MAX_BRUNO_BYTES,
            max_leveldb_total_bytes: MAX_LEVELDB_TOTAL_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl ParseConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "maxFileBytes",
            "maxBrunoBytes",
            "maxLevelDbTotalBytes",
            "maxRecords",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let max_file_bytes = o.get("maxFileBytes").map_or(Ok(MAX_FILE_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_FILE_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_bruno_bytes = o.get("maxBrunoBytes").map_or(Ok(MAX_BRUNO_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_BRUNO_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_leveldb_total_bytes = o.get("maxLevelDbTotalBytes").map_or(
            Ok(MAX_LEVELDB_TOTAL_BYTES),
            |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= MAX_LEVELDB_TOTAL_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            },
        )?;
        let max_records = o.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= HARD_MAX_RECORDS as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;
        Ok(Self {
            max_file_bytes,
            max_bruno_bytes,
            max_leveldb_total_bytes,
            max_records,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid API client forensics configuration")]
    InvalidConfig,
    #[error("invalid input metadata or companion context")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit")]
    InputLimit,
    #[error("record count exceeds bounded limit ({0})")]
    RecordLimit(usize),
    #[error("API client input is malformed or unsupported")]
    Malformed,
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
            Self::UnsupportedInput => "UNSUPPORTED_INPUT",
            Self::InputLimit => "INPUT_LIMIT",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::Malformed => "MALFORMED_INPUT",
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiClient {
    Postman,
    Insomnia,
    Bruno,
}

impl ApiClient {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Postman => "Postman",
            Self::Insomnia => "Insomnia",
            Self::Bruno => "Bruno",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageFormat {
    PostmanBackup,
    PostmanCollection,
    PostmanEnvironment,
    PostmanIndexedDbLevelDb,
    InsomniaRequestDb,
    InsomniaEnvironmentDb,
    InsomniaWorkspaceDb,
    BrunoBru,
    BrunoCollectionJson,
}

impl StorageFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PostmanBackup => "postman_backup",
            Self::PostmanCollection => "postman_collection",
            Self::PostmanEnvironment => "postman_environment",
            Self::PostmanIndexedDbLevelDb => "postman_indexeddb_leveldb",
            Self::InsomniaRequestDb => "insomnia_request_db",
            Self::InsomniaEnvironmentDb => "insomnia_environment_db",
            Self::InsomniaWorkspaceDb => "insomnia_workspace_db",
            Self::BrunoBru => "bruno_bru",
            Self::BrunoCollectionJson => "bruno_collection_json",
        }
    }

    pub fn operation(self) -> &'static str {
        match self {
            Self::PostmanBackup => "offline Postman local backup JSON forensics and secret classification",
            Self::PostmanCollection => "offline Postman collection JSON forensics and secret classification",
            Self::PostmanEnvironment => "offline Postman environment JSON forensics and secret classification",
            Self::PostmanIndexedDbLevelDb => "offline Postman IndexedDB LevelDB forensics and secret classification",
            Self::InsomniaRequestDb => "offline Insomnia Request NeDB forensics and secret classification",
            Self::InsomniaEnvironmentDb => "offline Insomnia Environment NeDB forensics and secret classification",
            Self::InsomniaWorkspaceDb => "offline Insomnia Workspace NeDB metadata extraction",
            Self::BrunoBru => "offline Bruno .bru DSL forensics and secret classification",
            Self::BrunoCollectionJson => "offline Bruno bruno.json collection metadata extraction",
        }
    }
}

pub struct ExtractedRequest {
    pub client: ApiClient,
    pub storage_format: StorageFormat,
    pub record_kind: &'static str,
    pub name: Option<String>,
    pub method: Option<String>,
    pub url: Option<String>,
    pub url_host: Option<String>,
    pub header_names: Vec<String>,
    pub auth_type: Option<String>,
    pub has_credentials: bool,
    pub timestamp: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
    pub collection_name: Option<String>,
    pub folder_path: Option<String>,
    pub workspace_id: Option<String>,
    pub description: Option<String>,
    pub variable_keys: Vec<String>,
    pub is_deleted: bool,
}

pub struct ExtractedCredential {
    pub client: ApiClient,
    pub storage_format: StorageFormat,
    pub credential_kind: &'static str,
    pub target_url: Option<String>,
    pub target_host: Option<String>,
    pub key_name: Option<String>,
    pub username: Option<String>,
    pub secret: Zeroizing<String>,
    pub source_item_name: Option<String>,
    pub environment_name: Option<String>,
    pub timestamp: Option<String>,
}

#[derive(Default)]
pub struct ParsedOutput {
    pub requests: Vec<ExtractedRequest>,
    pub credentials: Vec<ExtractedCredential>,
    pub warnings: u64,
}

impl ParsedOutput {
    pub fn check_limit(&self, max_records: usize) -> Result<(), PluginError> {
        let total = self.requests.len().saturating_add(self.credentials.len());
        if total >= max_records {
            Err(PluginError::RecordLimit(max_records))
        } else {
            Ok(())
        }
    }
}

pub fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut f = File::open(path)?;
    let mut out = Vec::with_capacity(meta.len().min(65536) as usize);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if (out.len() as u64).saturating_add(n as u64) > limit {
            return Err(PluginError::InputLimit);
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

pub fn parse_input(
    input: &InputMessage,
    config: &ParseConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = resolve_source_path(input)?;
    let meta = std::fs::symlink_metadata(&input.staged_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }

    let basename = extract_basename(&source, &input.staged_path);
    let lower = basename.to_ascii_lowercase();

    let (parsed, bytes_read, sha256) = if lower == "current" {
        let current_bytes = read_bounded(&input.staged_path, MAX_CURRENT_BYTES)?;
        let sha256 = hex::encode(Sha256::digest(&current_bytes));
        let (parsed, ldb_bytes) = postman::parse_postman_indexeddb(input, config, &cancelled)?;
        (
            parsed,
            (current_bytes.len() as u64).saturating_add(ldb_bytes),
            sha256,
        )
    } else if lower == "insomnia.request.db" {
        let bytes = read_bounded(&input.staged_path, config.max_file_bytes)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let parsed = insomnia::parse_insomnia_db(
            &bytes,
            insomnia::InsomniaDbKind::Request,
            config.max_records,
            &cancelled,
        )?;
        (parsed, len, sha256)
    } else if lower == "insomnia.environment.db" {
        let bytes = read_bounded(&input.staged_path, config.max_file_bytes)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let parsed = insomnia::parse_insomnia_db(
            &bytes,
            insomnia::InsomniaDbKind::Environment,
            config.max_records,
            &cancelled,
        )?;
        (parsed, len, sha256)
    } else if lower == "insomnia.workspace.db" {
        let limit = config.max_file_bytes.min(MAX_WORKSPACE_BYTES);
        let bytes = read_bounded(&input.staged_path, limit)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let parsed = insomnia::parse_insomnia_db(
            &bytes,
            insomnia::InsomniaDbKind::Workspace,
            config.max_records,
            &cancelled,
        )?;
        (parsed, len, sha256)
    } else if lower.ends_with(".bru") {
        let bytes = read_bounded(&input.staged_path, config.max_bruno_bytes)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let stem = Path::new(&basename)
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|s| !s.is_empty());
        let parsed = bruno::parse_bru_file(&bytes, stem, config.max_records, &cancelled)?;
        (parsed, len, sha256)
    } else if lower == "bruno.json" {
        let bytes = read_bounded(&input.staged_path, config.max_bruno_bytes)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let parsed = bruno::parse_bruno_json(&bytes, config.max_records, &cancelled)?;
        (parsed, len, sha256)
    } else if lower.ends_with(".json") {
        let bytes = read_bounded(&input.staged_path, config.max_file_bytes)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        let len = bytes.len() as u64;
        let parsed = postman::parse_postman_json(&bytes, &lower, config.max_records, &cancelled)?;
        (parsed, len, sha256)
    } else {
        return Err(PluginError::UnsupportedInput);
    };

    check(&cancelled)?;
    let total = (parsed.requests.len() + parsed.credentials.len()) as u64;
    let mut stats = ParseStats {
        bytes_read,
        warnings: parsed.warnings,
        ..Default::default()
    };

    if total == 0 {
        sink.progress(bytes_read, Some(bytes_read), "No API client artifacts found")?;
        return Ok(stats);
    }

    for req in parsed.requests {
        check(&cancelled)?;
        let artifact = build_request_artifact(req, &source, &input.input_id, &sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.requests += 1;
        if stats.artifacts.is_multiple_of(128) {
            sink.progress(stats.artifacts, Some(total), "Emitting API client artifacts")?;
        }
    }

    for cred in parsed.credentials {
        check(&cancelled)?;
        let artifact = build_credential_artifact(cred, &source, &input.input_id, &sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        stats.credentials += 1;
        if stats.artifacts.is_multiple_of(128) {
            sink.progress(stats.artifacts, Some(total), "Emitting classified API credentials")?;
        }
    }

    sink.progress(total, Some(total), "API client artifact extraction complete")?;
    Ok(stats)
}

fn build_request_artifact(
    req: ExtractedRequest,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("client".into(), json!(req.client.as_str()));
    attributes.insert("storage_format".into(), json!(req.storage_format.as_str()));
    attributes.insert("record_kind".into(), json!(req.record_kind));
    attributes.insert("name".into(), opt_str(&req.name));
    attributes.insert("method".into(), opt_str(&req.method));
    attributes.insert("url".into(), opt_str(&req.url));
    attributes.insert("url_host".into(), opt_str(&req.url_host));
    attributes.insert("header_names".into(), json!(req.header_names));
    attributes.insert("auth_type".into(), opt_str(&req.auth_type));
    attributes.insert("has_credentials".into(), json!(req.has_credentials));
    if let Some(ref ts) = req.timestamp {
        attributes.insert("timestamp".into(), json!(ts));
    }
    if let Some(ref created) = req.created_at {
        attributes.insert("created_at".into(), json!(created));
    }
    if let Some(ref updated) = req.updated_at {
        attributes.insert("updated_at".into(), json!(updated));
    }
    if let Some(ref coll) = req.collection_name {
        attributes.insert("collection_name".into(), json!(coll));
    }
    if let Some(ref folder) = req.folder_path {
        attributes.insert("folder_path".into(), json!(folder));
    }
    if let Some(ref ws) = req.workspace_id {
        attributes.insert("workspace_id".into(), json!(ws));
    }
    if let Some(ref desc) = req.description {
        attributes.insert("description".into(), json!(desc));
    }
    if !req.variable_keys.is_empty() {
        attributes.insert("variable_keys".into(), json!(req.variable_keys));
    }
    if req.is_deleted {
        attributes.insert("is_deleted".into(), json!(true));
    }

    Artifact {
        artifact_type: "dev.api_request".into(),
        category: "developer".into(),
        timestamp: req.timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: req.storage_format.operation().into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "private".into(),
    }
}

fn build_credential_artifact(
    cred: ExtractedCredential,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> Artifact {
    let mut attributes = Map::new();
    attributes.insert("secret_fields".into(), json!(["secret"]));
    attributes.insert("client".into(), json!(cred.client.as_str()));
    attributes.insert(
        "storage_format".into(),
        json!(cred.storage_format.as_str()),
    );
    attributes.insert("credential_kind".into(), json!(cred.credential_kind));
    attributes.insert("target_url".into(), opt_str(&cred.target_url));
    if let Some(ref host) = cred.target_host {
        attributes.insert("target_host".into(), json!(host));
    }
    attributes.insert("key_name".into(), opt_str(&cred.key_name));
    attributes.insert("username".into(), opt_str(&cred.username));
    attributes.insert("secret".into(), json!(cred.secret.as_str()));
    if let Some(ref item) = cred.source_item_name {
        attributes.insert("source_item_name".into(), json!(item));
    }
    if let Some(ref env) = cred.environment_name {
        attributes.insert("environment_name".into(), json!(env));
    }
    drop(cred.secret);

    Artifact {
        artifact_type: "app.credential".into(),
        category: "credential-access".into(),
        timestamp: cred.timestamp,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: cred.storage_format.operation().into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: "secret".into(),
    }
}

fn opt_str(v: &Option<String>) -> Value {
    v.as_deref().map(|s| json!(s)).unwrap_or(Value::Null)
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    for key in ["path", "source_path", "source", "original_path", "filename"] {
        if let Some(val) = input.metadata.get(key) {
            let s = val.as_str().ok_or(PluginError::InvalidContext)?;
            if s.is_empty() || s.len() > 4096 || s.chars().any(|c| c == '\0' || c.is_control()) {
                return Err(PluginError::InvalidContext);
            }
            return Ok(s.to_owned());
        }
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.contains('\0') {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn extract_basename(source: &str, staged_path: &Path) -> String {
    let from_source = source
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty());
    if let Some(name) = from_source {
        return name.to_owned();
    }
    staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned()
}
