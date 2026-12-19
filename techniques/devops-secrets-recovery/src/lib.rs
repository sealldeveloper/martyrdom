//! Opt-in offline forensic recovery for DevOps and enterprise secret stores:
//! - Jenkins (`credentials.xml` + `secrets/master.key` + `secrets/hudson.util.Secret`)
//! - Ansible Vault (`$ANSIBLE_VAULT;1.1;AES256` & `$ANSIBLE_VAULT;1.2;AES256;<vault_id>`, standalone and inline YAML `!vault |`)
//! - SQL Server Management Studio (`SqlStudio.bin` MS-NRBF + Windows DPAPI companion)
//! - Terraform State (`terraform.tfstate` / `terraform.tfstate.backup`)

pub mod ansible;
pub mod dpapi;
pub mod jenkins;
pub mod ssms;
pub mod terraform;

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

pub const PLUGIN_ID: &str = "org.martyrdom.dev.devops-secrets-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 10_000;
pub const HARD_MAX_RECORDS: usize = 100_000;
pub const MAX_SECRET_OUTPUT_BYTES: usize = 16 * 1024;
const MAX_PASSWORD_BYTES: usize = 1024;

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
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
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
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> {
        Ok(())
    }
}

pub struct RecoveryConfig {
    ansible_vault_password: Option<Zeroizing<String>>,
    dpapi_password: Option<Zeroizing<String>>,
    dpapi_nt_hash: Option<Zeroizing<[u8; 16]>>,
    dpapi_prekey: Option<Zeroizing<[u8; 20]>>,
    pub max_input_bytes: u64,
    pub max_records: usize,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            ansible_vault_password: None,
            dpapi_password: None,
            dpapi_nt_hash: None,
            dpapi_prekey: None,
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "ansibleVaultPassword",
            "dpapiPassword",
            "dpapiNtHashHex",
            "dpapiPrekeyHex",
            "maxInputBytes",
            "maxRecords",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let ansible_vault_password = parse_secret_string(obj.get("ansibleVaultPassword"))?;
        let dpapi_password = parse_secret_string(obj.get("dpapiPassword"))?;
        let dpapi_nt_hash = decode_fixed_hex::<16>(obj.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let dpapi_prekey = decode_fixed_hex::<20>(obj.get("dpapiPrekeyHex"))?.map(Zeroizing::new);

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj
            .get("maxRecords")
            .map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
                v.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_RECORDS as u64)
                    .map(|n| n as usize)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            ansible_vault_password,
            dpapi_password,
            dpapi_nt_hash,
            dpapi_prekey,
            max_input_bytes,
            max_records,
        })
    }

    pub fn ansible_vault_password(&self) -> Option<&str> {
        self.ansible_vault_password.as_deref().map(String::as_str)
    }

    pub fn dpapi_password(&self) -> Option<&str> {
        self.dpapi_password.as_deref().map(String::as_str)
    }

    pub fn dpapi_nt_hash(&self) -> Option<&[u8; 16]> {
        self.dpapi_nt_hash.as_deref()
    }

    pub fn dpapi_prekey(&self) -> Option<&[u8; 20]> {
        self.dpapi_prekey.as_deref()
    }

    pub fn has_dpapi_unlock_material(&self) -> bool {
        self.dpapi_password.is_some()
            || self.dpapi_nt_hash.is_some()
            || self.dpapi_prekey.is_some()
    }
}

fn parse_secret_string(value: Option<&Value>) -> Result<Option<Zeroizing<String>>, PluginError> {
    let Some(v) = value else {
        return Ok(None);
    };
    let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
    if s.is_empty() || s.len() > MAX_PASSWORD_BYTES || s.contains('\0') {
        return Err(PluginError::InvalidConfig);
    }
    Ok(Some(Zeroizing::new(s.to_owned())))
}

fn decode_fixed_hex<const N: usize>(value: Option<&Value>) -> Result<Option<[u8; N]>, PluginError> {
    let Some(v) = value else {
        return Ok(None);
    };
    let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig);
    }
    let decoded = Zeroizing::new(hex::decode(s).map_err(|_| PluginError::InvalidConfig)?);
    let arr: [u8; N] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| PluginError::InvalidConfig)?;
    Ok(Some(arr))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral DevOps secrets recovery configuration")]
    InvalidConfig,
    #[error("invalid input metadata or companion context")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit")]
    InputLimit,
    #[error("record count exceeds bounded limit ({0})")]
    RecordLimit(usize),
    #[error("input document is malformed or disallowed")]
    Malformed,
    #[error("cryptographic authentication or decryption failed")]
    DecryptionFailed,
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
            Self::DecryptionFailed => "DECRYPTION_FAILED",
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
pub enum CredentialClient {
    Jenkins,
    AnsibleVault,
    Terraform,
}

impl CredentialClient {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jenkins => "Jenkins",
            Self::AnsibleVault => "Ansible Vault",
            Self::Terraform => "Terraform",
        }
    }

    pub fn operation(self) -> &'static str {
        match self {
            Self::Jenkins => "offline Jenkins credentials.xml decryption and inventory",
            Self::AnsibleVault => "offline Ansible Vault authenticated decryption and inventory",
            Self::Terraform => "offline Terraform state sensitive credential extraction",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecryptionStatus {
    Decrypted,
    Plaintext,
    Locked,
    DecryptionFailed,
    NoPassword,
}

impl DecryptionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Decrypted => "decrypted",
            Self::Plaintext => "plaintext",
            Self::Locked => "locked",
            Self::DecryptionFailed => "decryption_failed",
            Self::NoPassword => "no_password",
        }
    }
}

pub struct CredentialRecord {
    pub client: CredentialClient,
    pub decryption_status: DecryptionStatus,
    pub credential_kind: &'static str,
    pub credential_id: Option<String>,
    pub description: Option<String>,
    pub username: Option<String>,
    pub key_name: Option<String>,
    pub secret: Option<Zeroizing<String>>,
    pub secret_truncated: bool,
    pub vault_id: Option<String>,
    pub vault_version: Option<String>,
    pub resource_address: Option<String>,
    pub resource_type: Option<String>,
    pub resource_name: Option<String>,
    pub provider: Option<String>,
    pub attribute_path: Option<String>,
    pub terraform_version: Option<String>,
    pub state_serial: Option<u64>,
    pub state_lineage: Option<String>,
    pub decryption_method: Option<&'static str>,
}

pub struct DbConnectionRecord {
    pub client: &'static str,
    pub decryption_status: DecryptionStatus,
    pub host: Option<String>,
    pub username: Option<String>,
    pub auth_type: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub has_saved_password: bool,
    pub master_key_guid: Option<String>,
    pub decryption_method: Option<&'static str>,
}

pub fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

/// Strictly reject symlinks and non-regular files and enforce a bounded byte read.
pub fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut f = File::open(path)?;
    let mut out = Vec::with_capacity(meta.len().min(65_536) as usize);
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

pub(crate) fn truncate_utf8_secret(s: &str, max_bytes: usize) -> (Zeroizing<String>, bool) {
    if s.len() <= max_bytes {
        return (Zeroizing::new(s.to_owned()), false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (Zeroizing::new(s[..end].to_owned()), true)
}

pub(crate) fn validate_path_no_traversal(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    if path
        .split(['/', '\\'])
        .any(|part| part == "." || part == "..")
    {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

pub(crate) fn companion_source_path<'a>(
    value: &'a Value,
    staged: &Path,
    index: usize,
) -> Result<&'a str, PluginError> {
    match value {
        Value::Object(map) => {
            let basename = staged
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(PluginError::InvalidContext)?;
            let mut matches = map
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case(basename));
            let path = matches
                .next()
                .and_then(|(_, v)| v.as_str())
                .ok_or(PluginError::InvalidContext)?;
            if matches.next().is_some() {
                return Err(PluginError::InvalidContext);
            }
            Ok(path)
        }
        Value::Array(arr) => arr
            .get(index)
            .and_then(Value::as_str)
            .ok_or(PluginError::InvalidContext),
        _ => Err(PluginError::InvalidContext),
    }
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = resolve_source_path(input)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    let sha256 = hex::encode(Sha256::digest(&bytes));
    check(&cancelled)?;

    let basename = extract_basename(&source, &input.staged_path);
    let lower = basename.to_ascii_lowercase();

    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    if lower == "credentials.xml" {
        let parsed = jenkins::parse_jenkins_credentials_xml(
            &bytes,
            input,
            None,
            config.max_records,
            &cancelled,
        )?;
        stats.warnings = parsed.warnings;
        emit_credentials(
            parsed.credentials,
            &source,
            &input.input_id,
            &sha256,
            &cancelled,
            sink,
            &mut stats,
        )?;
    } else if lower == "hudson.util.secret" {
        let parsed = jenkins::parse_jenkins_hudson_secret_input(
            &bytes,
            input,
            config.max_input_bytes,
            config.max_records,
            &cancelled,
        )?;
        stats.warnings = parsed.warnings;
        emit_credentials(
            parsed.credentials,
            &source,
            &input.input_id,
            &sha256,
            &cancelled,
            sink,
            &mut stats,
        )?;
    } else if lower == "sqlstudio.bin" {
        let parsed = ssms::parse_ssms_sqlstudio(
            &bytes,
            input,
            &source,
            config,
            config.max_records,
            &cancelled,
        )?;
        stats.warnings = parsed.warnings;
        emit_db_connections(
            parsed.connections,
            &source,
            &input.input_id,
            &sha256,
            &cancelled,
            sink,
            &mut stats,
        )?;
    } else if lower == "terraform.tfstate" || lower == "terraform.tfstate.backup" {
        let parsed = terraform::parse_terraform_state(&bytes, config.max_records, &cancelled)?;
        stats.warnings = parsed.warnings;
        emit_credentials(
            parsed.credentials,
            &source,
            &input.input_id,
            &sha256,
            &cancelled,
            sink,
            &mut stats,
        )?;
    } else if lower.ends_with(".yml") || lower.ends_with(".yaml") || lower.ends_with(".vault") {
        let parsed = ansible::parse_ansible_vault_bytes(
            &bytes,
            config.ansible_vault_password(),
            config.max_records,
            &cancelled,
        )?;
        stats.warnings = parsed.warnings;
        emit_credentials(
            parsed.credentials,
            &source,
            &input.input_id,
            &sha256,
            &cancelled,
            sink,
            &mut stats,
        )?;
    } else if looks_like_ansible_vault(&bytes) {
        let parsed = ansible::parse_ansible_vault_bytes(
            &bytes,
            config.ansible_vault_password(),
            config.max_records,
            &cancelled,
        )?;
        stats.warnings = parsed.warnings;
        emit_credentials(
            parsed.credentials,
            &source,
            &input.input_id,
            &sha256,
            &cancelled,
            sink,
            &mut stats,
        )?;
    } else {
        return Err(PluginError::UnsupportedInput);
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "DevOps secrets recovery complete",
    )?;
    Ok(stats)
}

fn looks_like_ansible_vault(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes)
        .ok()
        .is_some_and(|s| s.contains(ansible::ANSIBLE_VAULT_PREFIX))
}

fn emit_credentials(
    credentials: Vec<CredentialRecord>,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let total = credentials.len() as u64;
    for (idx, record) in credentials.into_iter().enumerate() {
        check(cancelled)?;
        let (artifact, recovered) = build_credential_artifact(record, source, input_id, sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if recovered {
            stats.recovered += 1;
        }
        if (idx + 1).is_multiple_of(128) {
            sink.progress(
                (idx + 1) as u64,
                Some(total),
                "Emitting DevOps credential artifacts",
            )?;
        }
    }
    Ok(())
}

fn emit_db_connections(
    connections: Vec<DbConnectionRecord>,
    source: &str,
    input_id: &str,
    sha256: &str,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    stats: &mut ParseStats,
) -> Result<(), PluginError> {
    let total = connections.len() as u64;
    for (idx, record) in connections.into_iter().enumerate() {
        check(cancelled)?;
        let (artifact, recovered) = build_db_connection_artifact(record, source, input_id, sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if recovered {
            stats.recovered += 1;
        }
        if (idx + 1).is_multiple_of(128) {
            sink.progress(
                (idx + 1) as u64,
                Some(total),
                "Emitting SSMS connection artifacts",
            )?;
        }
    }
    Ok(())
}

fn build_credential_artifact(
    rec: CredentialRecord,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> (Artifact, bool) {
    let mut attributes = Map::new();
    attributes.insert("client".into(), json!(rec.client.as_str()));
    attributes.insert(
        "decryption_status".into(),
        json!(rec.decryption_status.as_str()),
    );
    attributes.insert("credential_kind".into(), json!(rec.credential_kind));
    attributes.insert("credential_id".into(), opt_str(&rec.credential_id));
    attributes.insert("description".into(), opt_str(&rec.description));
    attributes.insert("username".into(), opt_str(&rec.username));
    attributes.insert("key_name".into(), opt_str(&rec.key_name));
    attributes.insert("vault_id".into(), opt_str(&rec.vault_id));
    attributes.insert("resource_address".into(), opt_str(&rec.resource_address));

    if let Some(ref ver) = rec.vault_version {
        attributes.insert("vault_version".into(), json!(ver));
    }
    if let Some(ref rt) = rec.resource_type {
        attributes.insert("resource_type".into(), json!(rt));
    }
    if let Some(ref rn) = rec.resource_name {
        attributes.insert("resource_name".into(), json!(rn));
    }
    if let Some(ref prov) = rec.provider {
        attributes.insert("provider".into(), json!(prov));
    }
    if let Some(ref ap) = rec.attribute_path {
        attributes.insert("attribute_path".into(), json!(ap));
    }
    if let Some(ref tfv) = rec.terraform_version {
        attributes.insert("terraform_version".into(), json!(tfv));
    }
    if let Some(serial) = rec.state_serial {
        attributes.insert("state_serial".into(), json!(serial));
    }
    if let Some(ref lineage) = rec.state_lineage {
        attributes.insert("state_lineage".into(), json!(lineage));
    }
    if let Some(method) = rec.decryption_method {
        attributes.insert("decryption_method".into(), json!(method));
    }
    if rec.secret_truncated {
        attributes.insert("secret_truncated".into(), json!(true));
    }

    let (sensitivity, recovered) = if let Some(secret) = rec.secret {
        attributes.insert("secret".into(), json!(secret.as_str()));
        attributes.insert("secret_fields".into(), json!(["secret"]));
        drop(secret);
        ("secret", true)
    } else {
        ("private", false)
    };

    let artifact = Artifact {
        artifact_type: "app.credential".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: rec.client.operation().into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: sensitivity.into(),
    };

    (artifact, recovered)
}

fn build_db_connection_artifact(
    rec: DbConnectionRecord,
    source: &str,
    input_id: &str,
    sha256: &str,
) -> (Artifact, bool) {
    let mut attributes = Map::new();
    attributes.insert("client".into(), json!(rec.client));
    attributes.insert(
        "decryption_status".into(),
        json!(rec.decryption_status.as_str()),
    );
    attributes.insert("host".into(), opt_str(&rec.host));
    attributes.insert("username".into(), opt_str(&rec.username));
    attributes.insert("auth_type".into(), opt_str(&rec.auth_type));
    attributes.insert("has_saved_password".into(), json!(rec.has_saved_password));
    attributes.insert("master_key_guid".into(), opt_str(&rec.master_key_guid));
    if let Some(method) = rec.decryption_method {
        attributes.insert("decryption_method".into(), json!(method));
    }

    let (sensitivity, recovered) = if let Some(password) = rec.password {
        attributes.insert("password".into(), json!(password.as_str()));
        attributes.insert("secret_fields".into(), json!(["password"]));
        drop(password);
        ("secret", true)
    } else {
        ("private", false)
    };

    let artifact = Artifact {
        artifact_type: "db.saved_connection".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source: source.to_owned(),
            input_id: input_id.to_owned(),
            operation: "offline SSMS SqlStudio.bin connection and DPAPI credential recovery".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: sha256.to_owned(),
        },
        sensitivity: sensitivity.into(),
    };

    (artifact, recovered)
}

fn opt_str(v: &Option<String>) -> Value {
    v.as_deref().map(|s| json!(s)).unwrap_or(Value::Null)
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    for key in ["source_path", "sourcePath", "path", "source", "original_path", "filename"] {
        if let Some(val) = input.metadata.get(key) {
            let s = val.as_str().ok_or(PluginError::InvalidContext)?;
            validate_path_no_traversal(s)?;
            return Ok(s.to_owned());
        }
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    validate_path_no_traversal(&fallback)?;
    Ok(fallback)
}

fn extract_basename(source: &str, staged_path: &Path) -> String {
    if let Some(name) = source
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
    {
        return name.to_owned();
    }
    staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned()
}
