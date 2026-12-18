//! Bounded, opt-in and authenticated offline Windows Credential Manager recovery.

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
    DpapiCryptoError, decrypt_credential_blob, decrypt_dpapi_masterkey_file,
    decrypt_vault_attribute, decrypt_vault_policy_keys, derive_dpapi_prekeys_from_nt_hash,
    derive_dpapi_prekeys_from_password, dpapi_system_prekey_candidates,
    parse_classic_dpapi_blob_metadata, parse_credential_file, parse_dpapi_masterkey_file,
    parse_vault_attributes, parse_vault_policy_file, parse_web_credential,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.credential-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_CREDENTIAL_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;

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

#[derive(Clone, Copy, Default, Serialize, PartialEq, Eq)]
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
            .map(|value| {
                let text = value.as_str().ok_or(PluginError::InvalidConfig)?;
                if text.is_empty() || text.len() > 1024 || text.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(text.to_owned()))
            })
            .transpose()?;
        let nt_hash = decode_fixed::<16>(object.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let prekey = decode_fixed::<20>(object.get("dpapiPrekeyHex"))?.map(Zeroizing::new);
        let system_machine =
            decode_fixed::<20>(object.get("dpapiSystemMachineKeyHex"))?.map(Zeroizing::new);
        let system_user =
            decode_fixed::<20>(object.get("dpapiSystemUserKeyHex"))?.map(Zeroizing::new);
        if password.is_none()
            && nt_hash.is_none()
            && prekey.is_none()
            && system_machine.is_none()
            && system_user.is_none()
        {
            return Err(PluginError::InvalidConfig);
        }
        let max_input_bytes =
            object
                .get("maxInputBytes")
                .map_or(Ok(MAX_CREDENTIAL_BYTES), |value| {
                    value
                        .as_u64()
                        .filter(|n| *n > 0 && *n <= MAX_CREDENTIAL_BYTES)
                        .ok_or(PluginError::InvalidConfig)
                })?;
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
    let Some(value) = value else {
        return Ok(None);
    };
    let text = value.as_str().ok_or(PluginError::InvalidConfig)?;
    if text.len() != N * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig);
    }
    Ok(Some(
        hex::decode(text)
            .map_err(|_| PluginError::InvalidConfig)?
            .try_into()
            .map_err(|_| PluginError::InvalidConfig)?,
    ))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral Credential Manager recovery configuration")]
    InvalidConfig,
    #[error("invalid Credential Manager file or companion context")]
    InvalidContext,
    #[error("input exceeds its bounded limit")]
    InputLimit,
    #[error("Credential Manager data is malformed or unsupported")]
    Malformed,
    #[error("Windows Vault policy or record context is invalid")]
    InvalidVault,
    #[error("the referenced DPAPI master key was not supplied")]
    MissingMasterkey,
    #[error("no supplied candidate authenticated the referenced DPAPI master key")]
    Locked,
    #[error("authenticated credential fields are invalid")]
    InvalidSecret,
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
            Self::Malformed => "MALFORMED_CREDENTIAL_DPAPI",
            Self::InvalidVault => "INVALID_VAULT",
            Self::MissingMasterkey => "MASTERKEY_MISSING",
            Self::Locked => "DPAPI_LOCKED",
            Self::InvalidSecret => "INVALID_SECRET",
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
    match source_context(&source)? {
        SourceContext::Credential(context) => {
            recover_credential(input, config, &cancelled, sink, source, context)
        }
        SourceContext::Vault(context) => {
            recover_vault(input, config, &cancelled, sink, source, context)
        }
    }
}

fn recover_credential(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    source: String,
    context: CredentialContext,
) -> Result<ParseStats, PluginError> {
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let blob = parse_credential_file(&bytes).map_err(map_crypto)?;
    let blob_meta = parse_classic_dpapi_blob_metadata(&blob).map_err(map_crypto)?;
    let (master_key, methods) = recover_master_key(
        input,
        config,
        cancelled,
        &context.principal,
        &blob_meta.masterkey_guid,
    )?;
    let credential = decrypt_credential_blob(&blob, &master_key).map_err(map_crypto)?;
    validate_secret_fields(&credential.target, &credential.username, &credential.secret)?;
    emit_credential(
        sink,
        input,
        source,
        &bytes,
        credential.target.as_str(),
        credential.username.as_str(),
        credential.secret.as_str(),
        credential.last_written,
        &blob_meta.masterkey_guid,
        &methods,
        "credential_manager",
        "authenticated offline Credential Manager DPAPI recovery",
    )?;
    sink.progress(
        bytes.len() as u64,
        Some(bytes.len() as u64),
        "Credential Manager DPAPI authentication complete",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        bytes_read: bytes.len() as u64,
        recovered: 1,
        ..Default::default()
    })
}

fn recover_vault(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    source: String,
    context: VaultContext,
) -> Result<ParseStats, PluginError> {
    let policy_bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let policy_blob = parse_vault_policy_file(&policy_bytes).map_err(map_crypto)?;
    let blob_meta = parse_classic_dpapi_blob_metadata(&policy_blob).map_err(map_crypto)?;
    let (master_key, methods) = recover_master_key(
        input,
        config,
        cancelled,
        &context.principal,
        &blob_meta.masterkey_guid,
    )?;
    let keys = decrypt_vault_policy_keys(&policy_blob, &master_key).map_err(map_crypto)?;
    let vault_key: Zeroizing<[u8; 32]> = Zeroizing::new(
        keys.key1
            .as_slice()
            .try_into()
            .map_err(|_| PluginError::Malformed)?,
    );
    let companion_sources = input
        .metadata
        .get("companion_source_paths")
        .ok_or(PluginError::InvalidContext)?;
    let mut records = Vec::new();
    for (index, path) in input.companions.iter().enumerate() {
        check(cancelled)?;
        let companion_source = companion_source_path(companion_sources, path, index)
            .ok_or(PluginError::InvalidContext)?;
        if masterkey_context(companion_source).is_some() {
            continue;
        }
        let record = vault_record_context(companion_source).ok_or(PluginError::InvalidVault)?;
        if record.principal != context.principal || record.vault_id != context.vault_id {
            return Err(PluginError::InvalidVault);
        }
        records.push((path, companion_source.to_owned()));
    }
    if records.is_empty() {
        return Err(PluginError::InvalidVault);
    }
    let mut stats = ParseStats {
        bytes_read: policy_bytes.len() as u64,
        ..Default::default()
    };
    for (path, record_source) in records {
        check(cancelled)?;
        let bytes = read_bounded(path, config.max_input_bytes)?;
        let last_written = validate_web_vault_record(&bytes)?;
        let attributes = parse_vault_attributes(&bytes).map_err(map_crypto)?;
        if attributes.len() != 1 || attributes[0].id != 100 {
            return Err(PluginError::InvalidVault);
        }
        let attribute = &attributes[0];
        let plaintext = decrypt_vault_attribute(&attribute, &vault_key).map_err(map_crypto)?;
        let credential = parse_web_credential(&plaintext).map_err(map_crypto)?;
        validate_secret_fields(
            &credential.resource,
            &credential.username,
            &credential.password,
        )?;
        emit_credential(
            sink,
            input,
            record_source,
            &bytes,
            credential.resource.as_str(),
            credential.username.as_str(),
            credential.password.as_str(),
            last_written,
            &blob_meta.masterkey_guid,
            &methods,
            "windows_vault_web_password",
            "authenticated offline Windows Vault policy and record recovery",
        )?;
        stats.artifacts += 1;
        stats.recovered += 1;
        stats.bytes_read = stats.bytes_read.saturating_add(bytes.len() as u64);
    }
    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "Windows Vault authenticated recovery complete",
    )?;
    let _ = source;
    Ok(stats)
}

fn recover_master_key(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    principal: &Principal,
    required_guid: &str,
) -> Result<(Zeroizing<[u8; 64]>, Vec<&'static str>), PluginError> {
    let companion_sources = input
        .metadata
        .get("companion_source_paths")
        .ok_or(PluginError::InvalidContext)?;
    let mut matching = Vec::new();
    for (index, path) in input.companions.iter().enumerate() {
        check(cancelled)?;
        let companion_source = companion_source_path(companion_sources, path, index)
            .ok_or(PluginError::InvalidContext)?;
        let Some(master_context) = masterkey_context(companion_source) else {
            continue;
        };
        if &master_context.principal != principal || master_context.guid != required_guid {
            continue;
        }
        let master_bytes = read_bounded(path, MAX_MASTERKEY_BYTES)?;
        let parsed = parse_dpapi_masterkey_file(&master_bytes).map_err(map_crypto)?;
        if normalize_guid(&parsed.guid).as_deref() != Some(master_context.guid.as_str()) {
            return Err(PluginError::InvalidContext);
        }
        matching.push((master_context.sid, master_bytes));
    }
    if matching.is_empty() {
        return Err(PluginError::MissingMasterkey);
    }
    if matching.len() != 1 {
        return Err(PluginError::InvalidContext);
    }
    let (sid, master_bytes) = matching.pop().unwrap();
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
        check(cancelled)?;
        match decrypt_dpapi_masterkey_file(&master_bytes, &candidate) {
            Ok(value) => {
                if let Some(existing) = &recovered {
                    if existing.as_ref() != value.key.as_ref() {
                        return Err(PluginError::InvalidContext);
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
    methods.sort_unstable();
    methods.dedup();
    Ok((recovered.ok_or(PluginError::Locked)?, methods))
}

fn validate_secret_fields(target: &str, username: &str, secret: &str) -> Result<(), PluginError> {
    if target.is_empty()
        || target.len() > 4096
        || username.len() > 4096
        || secret.is_empty()
        || secret.len() > 1024 * 1024
        || target.chars().any(char::is_control)
        || username.chars().any(char::is_control)
    {
        return Err(PluginError::InvalidSecret);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_credential(
    sink: &mut dyn ArtifactSink,
    input: &InputMessage,
    source: String,
    bytes: &[u8],
    target: &str,
    username: &str,
    secret: &str,
    last_written: u64,
    masterkey_guid: &str,
    methods: &[&str],
    credential_kind: &str,
    operation: &str,
) -> Result<(), PluginError> {
    let mut attributes = Map::new();
    attributes.insert("target".into(), json!(target));
    attributes.insert("username".into(), json!(username));
    attributes.insert("secret".into(), json!(secret));
    attributes.insert("last_written_filetime".into(), json!(last_written));
    attributes.insert("secret_fields".into(), json!(["secret"]));
    attributes.insert("state".into(), json!("recovered"));
    attributes.insert("credential_kind".into(), json!(credential_kind));
    attributes.insert("recovery_authenticated".into(), json!(true));
    attributes.insert("masterkey_guid".into(), json!(masterkey_guid));
    attributes.insert("unlock_methods".into(), json!(methods));
    sink.artifact(Artifact {
        artifact_type: "os.account_credential".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source,
            input_id: input.input_id.clone(),
            operation: operation.into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: format!("{:x}", Sha256::digest(bytes)),
        },
        sensitivity: "restricted".into(),
    })
}

#[derive(Debug, PartialEq, Eq)]
enum Principal {
    User(String),
    System,
}
enum SourceContext {
    Credential(CredentialContext),
    Vault(VaultContext),
}
struct CredentialContext {
    principal: Principal,
}
struct VaultContext {
    principal: Principal,
    vault_id: String,
}
struct VaultRecordContext {
    principal: Principal,
    vault_id: String,
}
struct MasterContext {
    principal: Principal,
    sid: String,
    guid: String,
}

fn source_context(path: &str) -> Result<SourceContext, PluginError> {
    if let Ok(context) = credential_source_context(path) {
        return Ok(SourceContext::Credential(context));
    }
    vault_policy_context(path).map(SourceContext::Vault)
}

fn has_segment_sequence(parts: &[&str], pattern: &[&str]) -> bool {
    parts.windows(pattern.len()).any(|window| {
        window
            .iter()
            .zip(pattern.iter())
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    })
}

fn credential_source_context(path: &str) -> Result<CredentialContext, PluginError> {
    let parts = normalized_parts(path)?;
    let credentials = parts
        .iter()
        .rposition(|part| part.eq_ignore_ascii_case("Credentials"))
        .ok_or(PluginError::InvalidContext)?;
    if credentials + 2 != parts.len()
        || parts[credentials + 1].is_empty()
        || parts[credentials + 1].len() > 256
    {
        return Err(PluginError::InvalidContext);
    }
    if credentials < 1 || !parts[credentials - 1].eq_ignore_ascii_case("Microsoft") {
        return Err(PluginError::InvalidContext);
    }
    if let Some(users) = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Users"))
    {
        if !has_segment_sequence(&parts, &["appdata", "local", "microsoft", "credentials"])
            && !has_segment_sequence(&parts, &["appdata", "roaming", "microsoft", "credentials"])
        {
            return Err(PluginError::InvalidContext);
        }
        let user = parts
            .get(users + 1)
            .filter(|value| !value.is_empty())
            .ok_or(PluginError::InvalidContext)?;
        return Ok(CredentialContext {
            principal: Principal::User(user.to_ascii_lowercase()),
        });
    }
    if has_segment_sequence(&parts, &["windows", "system32", "config", "systemprofile"]) {
        return Ok(CredentialContext {
            principal: Principal::System,
        });
    }
    Err(PluginError::InvalidContext)
}

fn vault_policy_context(path: &str) -> Result<VaultContext, PluginError> {
    let (principal, vault_id, filename) = vault_path_context(path)?;
    if !filename.eq_ignore_ascii_case("Policy.vpol") {
        return Err(PluginError::InvalidVault);
    }
    Ok(VaultContext {
        principal,
        vault_id,
    })
}

fn vault_record_context(path: &str) -> Option<VaultRecordContext> {
    let (principal, vault_id, filename) = vault_path_context(path).ok()?;
    let stem = filename
        .strip_suffix(".vcrd")
        .or_else(|| filename.strip_suffix(".VCRD"))?;
    if !is_valid_guid_slice(stem.trim_matches(|character| character == '{' || character == '}')) {
        return None;
    }
    Some(VaultRecordContext {
        principal,
        vault_id,
    })
}

fn vault_path_context(path: &str) -> Result<(Principal, String, String), PluginError> {
    let parts = normalized_parts(path)?;
    let vault = parts
        .iter()
        .rposition(|part| part.eq_ignore_ascii_case("Vault"))
        .ok_or(PluginError::InvalidVault)?;
    if vault < 2 || vault + 3 != parts.len() || !parts[vault - 1].eq_ignore_ascii_case("Microsoft")
    {
        return Err(PluginError::InvalidVault);
    }
    let vault_id = normalize_guid(parts[vault + 1]).ok_or(PluginError::InvalidVault)?;
    let filename = parts[vault + 2].to_owned();
    let principal = if let Some(users) = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Users"))
    {
        if !has_segment_sequence(&parts, &["appdata", "local", "microsoft", "vault"])
            && !has_segment_sequence(&parts, &["appdata", "roaming", "microsoft", "vault"])
        {
            return Err(PluginError::InvalidVault);
        }
        Principal::User(
            parts
                .get(users + 1)
                .filter(|value| !value.is_empty())
                .ok_or(PluginError::InvalidVault)?
                .to_ascii_lowercase(),
        )
    } else if has_segment_sequence(
        &parts,
        &[
            "windows",
            "system32",
            "config",
            "systemprofile",
            "appdata",
            "local",
            "microsoft",
            "vault",
        ],
    ) {
        Principal::System
    } else {
        return Err(PluginError::InvalidVault);
    };
    Ok((principal, vault_id, filename))
}

fn validate_web_vault_record(bytes: &[u8]) -> Result<u64, PluginError> {
    // VAULT_SCHEMA_WEB_PASSWORD = 3CCD5499-87A8-4B10-A215-608888DD3B55,
    // stored in Windows GUID byte order in the VCRD header.
    const WEB_PASSWORD_SCHEMA: [u8; 16] = [
        0x99, 0x54, 0xcd, 0x3c, 0xa8, 0x87, 0x10, 0x4b, 0xa2, 0x15, 0x60, 0x88, 0x88, 0xdd, 0x3b,
        0x55,
    ];
    if bytes.get(..16) != Some(WEB_PASSWORD_SCHEMA.as_slice()) {
        return Err(PluginError::InvalidVault);
    }
    let last_written = read_le_u64(bytes, 20)?;
    let friendly_len = read_le_u32(bytes, 36)? as usize;
    let maps_size_offset = 40usize
        .checked_add(friendly_len)
        .ok_or(PluginError::InvalidVault)?;
    let maps_size = read_le_u32(bytes, maps_size_offset)? as usize;
    if maps_size != 12 {
        return Err(PluginError::InvalidVault);
    }
    let maps_start = maps_size_offset
        .checked_add(4)
        .ok_or(PluginError::InvalidVault)?;
    let id = read_le_u32(bytes, maps_start)?;
    let attribute_offset = read_le_u32(bytes, maps_start + 4)? as usize;
    let maps_end = maps_start
        .checked_add(maps_size)
        .ok_or(PluginError::InvalidVault)?;
    if id != 100 || attribute_offset < maps_end || attribute_offset >= bytes.len() {
        return Err(PluginError::InvalidVault);
    }
    if read_le_u32(bytes, attribute_offset)? != id {
        return Err(PluginError::InvalidVault);
    }
    Ok(last_written)
}

fn read_le_u32(bytes: &[u8], offset: usize) -> Result<u32, PluginError> {
    Ok(u32::from_le_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(PluginError::InvalidVault)?
            .try_into()
            .map_err(|_| PluginError::InvalidVault)?,
    ))
}
fn read_le_u64(bytes: &[u8], offset: usize) -> Result<u64, PluginError> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or(PluginError::InvalidVault)?
            .try_into()
            .map_err(|_| PluginError::InvalidVault)?,
    ))
}

fn masterkey_context(path: &str) -> Option<MasterContext> {
    let parts = normalized_parts(path).ok()?;
    let protect = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Protect"))?;
    let sid = *parts.get(protect + 1)?;
    if !valid_sid(sid) {
        return None;
    }
    let tail = &parts[protect + 2..];
    let name = if tail.len() == 1 {
        tail[0]
    } else if tail.len() == 2 && tail[0].eq_ignore_ascii_case("User") {
        tail[1]
    } else {
        return None;
    };
    let guid = normalize_guid(name)?;
    let principal = if sid == "S-1-5-18" {
        if !has_segment_sequence(
            &parts,
            &["windows", "system32", "microsoft", "protect", "s-1-5-18"],
        ) {
            return None;
        }
        Principal::System
    } else {
        if !has_segment_sequence(&parts, &["appdata", "roaming", "microsoft", "protect"]) {
            return None;
        }
        let users = parts
            .iter()
            .position(|part| part.eq_ignore_ascii_case("Users"))?;
        Principal::User(parts.get(users + 1)?.to_ascii_lowercase())
    };
    Some(MasterContext {
        principal,
        sid: sid.to_owned(),
        guid,
    })
}

#[cfg(test)]
fn same_principal(credential: &CredentialContext, master: &MasterContext) -> bool {
    credential.principal == master.principal
}
fn normalized_parts(path: &str) -> Result<Vec<&str>, PluginError> {
    if path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let mut parts = Vec::new();
    for value in path.split(['/', '\\']) {
        if value.is_empty() || value == "." {
            continue;
        }
        if value == ".." {
            return Err(PluginError::InvalidContext);
        }
        parts.push(value);
    }
    Ok(parts)
}
fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
}
fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .filter(|value| value.len() <= 4096 && !value.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or(PluginError::InvalidContext)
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
fn valid_sid(value: &str) -> bool {
    let mut parts = value.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let mut count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 3
}
fn is_valid_guid_slice(value: &str) -> bool {
    let mut groups = value.split('-');
    for expected_len in [8usize, 4, 4, 4, 12] {
        let Some(group) = groups.next() else {
            return false;
        };
        if group.len() != expected_len || !group.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return false;
        }
    }
    groups.next().is_none()
}
fn normalize_guid(value: &str) -> Option<String> {
    let value = value.trim_matches(|character| character == '{' || character == '}');
    is_valid_guid_slice(value).then(|| value.to_ascii_lowercase())
}
fn map_crypto(error: DpapiCryptoError) -> PluginError {
    match error {
        DpapiCryptoError::Integrity
        | DpapiCryptoError::Decryption
        | DpapiCryptoError::BlobIntegrity => PluginError::Locked,
        _ => PluginError::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_is_strict_and_non_reflective() {
        assert!(RecoveryConfig::from_json(&json!({})).is_err());
        let error = RecoveryConfig::from_json(&json!({"dpapiPrekeyHex":"sentinel"}))
            .err()
            .unwrap();
        assert!(!error.to_string().contains("sentinel"));
    }
    #[test]
    fn user_context_must_match() {
        let credential =
            credential_source_context("C:/Users/Alice/AppData/Local/Microsoft/Credentials/ABC")
                .unwrap();
        let same = masterkey_context("C:/Users/alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/00000000-0000-0000-0000-000000000001").unwrap();
        let other = masterkey_context("C:/Users/bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/00000000-0000-0000-0000-000000000001").unwrap();
        assert!(same_principal(&credential, &same));
        assert!(!same_principal(&credential, &other));
    }
    #[test]
    fn vault_context_requires_canonical_vault_and_policy_names() {
        let context = vault_policy_context("C:/Users/alice/AppData/Local/Microsoft/Vault/01234567-89ab-cdef-0123-456789abcdef/Policy.vpol").unwrap();
        assert_eq!(context.principal, Principal::User("alice".into()));
        assert_eq!(context.vault_id, "01234567-89ab-cdef-0123-456789abcdef");
        assert!(
            vault_policy_context(
                "C:/Users/alice/AppData/Local/Microsoft/Vault/not-a-guid/Policy.vpol"
            )
            .is_err()
        );
    }
}
