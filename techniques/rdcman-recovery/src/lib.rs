//! Opt-in, bounded, offline Microsoft RDCMan (`.rdg`) connection and DPAPI credential recovery.

pub mod parser;

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use martyrdom_windows_dpapi::{
    DpapiCryptoError, decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file,
    derive_dpapi_prekeys_from_nt_hash, derive_dpapi_prekeys_from_password,
    dpapi_system_prekey_candidates, parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file,
};
use parser::{ParseError, PasswordValue, RdgEntry, RdgHeader, parse_rdg};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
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

pub const PLUGIN_ID: &str = "org.martyrdom.remote.rdcman-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;
const MAX_PASSWORD_B64_BYTES: usize = 256 * 1024;
const MAX_SECRET_CHARS: usize = 4096;
const OPERATION_LABEL: &str = "offline RDCMan connection and credential recovery";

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

#[derive(Clone, Copy, Default, Serialize, PartialEq, Eq, Debug)]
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
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "dpapiPassword",
            "dpapiNtHashHex",
            "dpapiPrekeyHex",
            "dpapiSystemMachineKeyHex",
            "dpapiSystemUserKeyHex",
            "maxInputBytes",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let password = obj
            .get("dpapiPassword")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;

        let nt_hash = decode_fixed::<16>(obj.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let prekey = decode_fixed::<20>(obj.get("dpapiPrekeyHex"))?.map(Zeroizing::new);
        let system_machine =
            decode_fixed::<20>(obj.get("dpapiSystemMachineKeyHex"))?.map(Zeroizing::new);
        let system_user =
            decode_fixed::<20>(obj.get("dpapiSystemUserKeyHex"))?.map(Zeroizing::new);

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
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

    pub fn has_unlock_material(&self) -> bool {
        self.password.is_some()
            || self.nt_hash.is_some()
            || self.prekey.is_some()
            || self.system_machine.is_some()
            || self.system_user.is_some()
    }
}

fn decode_fixed<const N: usize>(value: Option<&Value>) -> Result<Option<[u8; N]>, PluginError> {
    let Some(v) = value else {
        return Ok(None);
    };
    let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig);
    }
    let decoded = hex::decode(s).map_err(|_| PluginError::InvalidConfig)?;
    let arr: [u8; N] = decoded
        .try_into()
        .map_err(|_| PluginError::InvalidConfig)?;
    Ok(Some(arr))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral RDCMan recovery configuration")]
    InvalidConfig,
    #[error("invalid RDCMan input or DPAPI companion context")]
    InvalidContext,
    #[error("input exceeds its bounded limit or is not a regular file")]
    InputLimit,
    #[error("RDCMan .rdg XML document is malformed or disallowed")]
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
            Self::InputLimit => "INPUT_LIMIT",
            Self::Malformed => "MALFORMED_RDCMAN_XML",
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

struct StagedMasterKey {
    staged_path: PathBuf,
    sid: String,
    guid: String,
}

enum MasterKeyResolution {
    Missing,
    Locked,
    Decrypted {
        key: Zeroizing<[u8; 64]>,
        unlock_methods: Vec<&'static str>,
    },
}

struct MasterKeyStore {
    companions_by_guid: HashMap<String, StagedMasterKey>,
    cache: HashMap<String, MasterKeyResolution>,
}

impl MasterKeyStore {
    fn from_input(input: &InputMessage, source: &str) -> Result<Self, PluginError> {
        let owner_user = extract_windows_user(source)?;
        let mut companions_by_guid = HashMap::new();

        if !input.companions.is_empty() {
            let companion_sources = input
                .metadata
                .get("companion_source_paths")
                .ok_or(PluginError::InvalidContext)?;

            for (index, staged_path) in input.companions.iter().enumerate() {
                let comp_source = companion_source_path(companion_sources, staged_path, index)?;
                validate_path_no_traversal(comp_source)?;

                let Some(ctx) = masterkey_context(comp_source)? else {
                    continue;
                };

                if let Some(ref owner) = owner_user
                    && ctx.user.as_deref() != Some(owner.as_str())
                {
                    continue;
                }

                if companions_by_guid.contains_key(&ctx.guid) {
                    return Err(PluginError::InvalidContext);
                }

                companions_by_guid.insert(
                    ctx.guid.clone(),
                    StagedMasterKey {
                        staged_path: staged_path.clone(),
                        sid: ctx.sid,
                        guid: ctx.guid,
                    },
                );
            }
        }

        Ok(Self {
            companions_by_guid,
            cache: HashMap::new(),
        })
    }

    fn resolve(
        &mut self,
        guid: &str,
        config: &RecoveryConfig,
        cancelled: &AtomicBool,
    ) -> Result<&MasterKeyResolution, PluginError> {
        if !self.cache.contains_key(guid) {
            let resolution = self.decrypt_uncached(guid, config, cancelled)?;
            self.cache.insert(guid.to_owned(), resolution);
        }
        Ok(self
            .cache
            .get(guid)
            .expect("cached masterkey entry must exist"))
    }

    fn decrypt_uncached(
        &self,
        guid: &str,
        config: &RecoveryConfig,
        cancelled: &AtomicBool,
    ) -> Result<MasterKeyResolution, PluginError> {
        let Some(staged) = self.companions_by_guid.get(guid) else {
            return Ok(MasterKeyResolution::Missing);
        };

        check(cancelled)?;
        let master_bytes = Zeroizing::new(read_bounded(&staged.staged_path, MAX_MASTERKEY_BYTES)?);
        let parsed =
            parse_dpapi_masterkey_file(&master_bytes).map_err(|_| PluginError::InvalidContext)?;
        if normalize_guid(&parsed.guid).as_deref() != Some(staged.guid.as_str()) {
            return Err(PluginError::InvalidContext);
        }

        let candidates = build_prekey_candidates(config, &staged.sid)?;
        let mut recovered: Option<Zeroizing<[u8; 64]>> = None;
        let mut methods: Vec<&'static str> = Vec::new();

        for (method, candidate) in candidates {
            check(cancelled)?;
            match decrypt_dpapi_masterkey_file(&master_bytes, &candidate) {
                Ok(mk) => {
                    if let Some(existing) = &recovered {
                        if existing.as_ref() != mk.key.as_ref() {
                            return Err(PluginError::InvalidContext);
                        }
                    } else {
                        recovered = Some(mk.key);
                    }
                    methods.push(method);
                }
                Err(DpapiCryptoError::Integrity | DpapiCryptoError::Decryption) => {}
                Err(_) => return Err(PluginError::InvalidContext),
            }
        }

        match recovered {
            Some(key) => {
                methods.sort_unstable();
                methods.dedup();
                Ok(MasterKeyResolution::Decrypted {
                    key,
                    unlock_methods: methods,
                })
            }
            None => Ok(MasterKeyResolution::Locked),
        }
    }
}

fn build_prekey_candidates(
    config: &RecoveryConfig,
    sid: &str,
) -> Result<Vec<(&'static str, Zeroizing<[u8; 20]>)>, PluginError> {
    let mut candidates = Vec::new();
    if let Some(v) = &config.prekey {
        candidates.push(("supplied_prekey", Zeroizing::new(**v)));
    }
    if let Some(v) = &config.password {
        let derived = derive_dpapi_prekeys_from_password(v.as_str(), sid)
            .map_err(|_| PluginError::InvalidConfig)?;
        candidates.push(("password_local", derived.local));
        candidates.push(("password_domain", derived.domain));
        candidates.push(("password_protected_user", derived.protected_user));
    }
    if let Some(v) = &config.nt_hash {
        let derived =
            derive_dpapi_prekeys_from_nt_hash(v, sid).map_err(|_| PluginError::InvalidConfig)?;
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
    Ok(candidates)
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    let mut masterkeys = MasterKeyStore::from_input(input, &source)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let sha256 = format!("{:x}", Sha256::digest(&bytes));
    check(&cancelled)?;

    let parsed = parse_rdg(&bytes).map_err(map_parse_error)?;
    let mut stats = ParseStats {
        bytes_read: bytes.len() as u64,
        ..Default::default()
    };

    let provenance = Provenance {
        source,
        input_id: input.input_id.clone(),
        operation: OPERATION_LABEL.into(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256,
    };

    for entry in &parsed.entries {
        check(&cancelled)?;
        let artifact = build_entry_artifact(
            entry,
            &parsed.header,
            config,
            &mut masterkeys,
            &provenance,
            &cancelled,
            &mut stats,
        )?;
        sink.artifact(artifact)?;
        stats.artifacts += 1;
    }

    sink.progress(
        stats.bytes_read,
        Some(stats.bytes_read),
        "RDCMan recovery complete",
    )?;
    Ok(stats)
}

fn build_entry_artifact(
    entry: &RdgEntry,
    header: &RdgHeader,
    config: &RecoveryConfig,
    masterkeys: &mut MasterKeyStore,
    provenance: &Provenance,
    cancelled: &AtomicBool,
    stats: &mut ParseStats,
) -> Result<Artifact, PluginError> {
    let mut attributes = Map::new();
    attributes.insert("client".into(), Value::String("RDCMan".into()));
    attributes.insert(
        "entry_kind".into(),
        Value::String(entry.entry_kind.as_str().into()),
    );
    attributes.insert("name".into(), opt_str(entry.name.as_deref()));
    attributes.insert("hostname".into(), opt_str(entry.hostname.as_deref()));
    attributes.insert(
        "port".into(),
        entry.port.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("protocol".into(), Value::String("RDP".into()));
    attributes.insert("username".into(), opt_str(entry.username.as_deref()));
    attributes.insert("domain".into(), opt_str(entry.domain.as_deref()));
    attributes.insert("comment".into(), opt_str(entry.comment.as_deref()));
    attributes.insert("folder_path".into(), opt_str(entry.folder_path.as_deref()));
    attributes.insert(
        "credential_profile".into(),
        opt_str(entry.credential_profile.as_deref()),
    );
    attributes.insert(
        "program_version".into(),
        opt_str(header.program_version.as_deref()),
    );
    attributes.insert(
        "schema_version".into(),
        opt_str(header.schema_version.as_deref()),
    );

    let sensitivity = match &entry.password {
        PasswordValue::None => {
            attributes.insert("store_as_clear_text".into(), Value::Bool(false));
            attributes.insert("has_encrypted_password".into(), Value::Bool(false));
            attributes.insert(
                "decryption_state".into(),
                Value::String("no_password".into()),
            );
            "private"
        }
        PasswordValue::ClearText(plain) => {
            attributes.insert("store_as_clear_text".into(), Value::Bool(true));
            attributes.insert("has_encrypted_password".into(), Value::Bool(false));
            if plain.is_empty() {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("no_password".into()),
                );
                "private"
            } else if plain.chars().count() > MAX_SECRET_CHARS
                || plain.chars().any(char::is_control)
            {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("decryption_failed".into()),
                );
                stats.warnings += 1;
                "private"
            } else {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("stored_plaintext".into()),
                );
                attributes.insert("password".into(), Value::String(plain.as_str().into()));
                attributes.insert("secret_fields".into(), json!(["password"]));
                attributes.insert(
                    "decryption_method".into(),
                    Value::String("plaintext".into()),
                );
                attributes.insert("decryption_authenticated".into(), Value::Bool(false));
                stats.recovered += 1;
                "secret"
            }
        }
        PasswordValue::Encrypted(enc_b64) => {
            attributes.insert("store_as_clear_text".into(), Value::Bool(false));
            attributes.insert("has_encrypted_password".into(), Value::Bool(true));

            let Some(blob) = decode_dpapi_base64(enc_b64.as_str()) else {
                attributes.insert("masterkey_guid".into(), Value::Null);
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("decryption_failed".into()),
                );
                stats.warnings += 1;
                return Ok(Artifact {
                    artifact_type: "remote.saved_session".into(),
                    category: "remote-access".into(),
                    timestamp: None,
                    attributes,
                    provenance: provenance.clone(),
                    sensitivity: "private".into(),
                });
            };

            let Ok(blob_meta) = parse_classic_dpapi_blob_metadata(&blob) else {
                attributes.insert("masterkey_guid".into(), Value::Null);
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("decryption_failed".into()),
                );
                stats.warnings += 1;
                return Ok(Artifact {
                    artifact_type: "remote.saved_session".into(),
                    category: "remote-access".into(),
                    timestamp: None,
                    attributes,
                    provenance: provenance.clone(),
                    sensitivity: "private".into(),
                });
            };

            let guid = blob_meta.masterkey_guid;
            attributes.insert("masterkey_guid".into(), Value::String(guid.clone()));

            if !config.has_unlock_material() {
                attributes.insert(
                    "decryption_state".into(),
                    Value::String("secret_required".into()),
                );
                "private"
            } else {
                match masterkeys.resolve(&guid, config, cancelled)? {
                    MasterKeyResolution::Missing => {
                        attributes.insert(
                            "decryption_state".into(),
                            Value::String("secret_required".into()),
                        );
                        "private"
                    }
                    MasterKeyResolution::Locked => {
                        attributes.insert(
                            "decryption_state".into(),
                            Value::String("decryption_failed".into()),
                        );
                        stats.warnings += 1;
                        "private"
                    }
                    MasterKeyResolution::Decrypted {
                        key,
                        unlock_methods,
                    } => match decrypt_classic_dpapi_blob(&blob, key, None) {
                        Ok(raw_plaintext) => match decode_dpapi_utf16le_password(&raw_plaintext) {
                            Some(plain) if plain.is_empty() => {
                                attributes.insert(
                                    "decryption_state".into(),
                                    Value::String("no_password".into()),
                                );
                                "private"
                            }
                            Some(plain) => {
                                attributes.insert(
                                    "decryption_state".into(),
                                    Value::String("decrypted".into()),
                                );
                                attributes.insert(
                                    "password".into(),
                                    Value::String(plain.as_str().into()),
                                );
                                attributes.insert("secret_fields".into(), json!(["password"]));
                                attributes.insert(
                                    "decryption_method".into(),
                                    Value::String("windows_dpapi".into()),
                                );
                                attributes.insert(
                                    "decryption_authenticated".into(),
                                    Value::Bool(true),
                                );
                                attributes
                                    .insert("unlock_methods".into(), json!(unlock_methods));
                                stats.recovered += 1;
                                "secret"
                            }
                            None => {
                                attributes.insert(
                                    "decryption_state".into(),
                                    Value::String("decryption_failed".into()),
                                );
                                stats.warnings += 1;
                                "private"
                            }
                        },
                        Err(_) => {
                            attributes.insert(
                                "decryption_state".into(),
                                Value::String("decryption_failed".into()),
                            );
                            stats.warnings += 1;
                            "private"
                        }
                    },
                }
            }
        }
    };

    Ok(Artifact {
        artifact_type: "remote.saved_session".into(),
        category: "remote-access".into(),
        timestamp: None,
        attributes,
        provenance: provenance.clone(),
        sensitivity: sensitivity.into(),
    })
}

fn decode_dpapi_base64(encoded: &str) -> Option<Zeroizing<Vec<u8>>> {
    if encoded.len() > MAX_PASSWORD_B64_BYTES {
        return None;
    }
    let cleaned = Zeroizing::new(
        encoded
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    if cleaned.is_empty() {
        return None;
    }
    BASE64.decode(cleaned.as_bytes()).ok().map(Zeroizing::new)
}

fn decode_dpapi_utf16le_password(bytes: &[u8]) -> Option<Zeroizing<String>> {
    if !bytes.len().is_multiple_of(2) || bytes.len() > MAX_SECRET_CHARS * 4 + 2 {
        return None;
    }
    let mut units = Zeroizing::new(
        bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect::<Vec<u16>>(),
    );
    if units.last() == Some(&0) {
        units.pop();
    }
    let text = Zeroizing::new(String::from_utf16(&units).ok()?);
    if text.chars().count() > MAX_SECRET_CHARS || text.chars().any(char::is_control) {
        return None;
    }
    Some(text)
}

fn opt_str(value: Option<&str>) -> Value {
    value
        .map(|s| Value::String(s.to_owned()))
        .unwrap_or(Value::Null)
}

fn check(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

fn source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = raw
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
            .ok_or(PluginError::InvalidContext)?;
        validate_path_no_traversal(s)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.display().to_string();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    validate_path_no_traversal(&fallback)?;
    Ok(fallback)
}

fn validate_path_no_traversal(path: &str) -> Result<(), PluginError> {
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

fn split_normalized_parts(path: &str) -> Result<Vec<&str>, PluginError> {
    validate_path_no_traversal(path)?;
    Ok(path.split(['/', '\\']).filter(|p| !p.is_empty()).collect())
}

fn extract_windows_user(path: &str) -> Result<Option<String>, PluginError> {
    let parts = split_normalized_parts(path)?;
    let Some(idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Users")) else {
        return Ok(None);
    };
    let Some(user) = parts.get(idx + 1) else {
        return Err(PluginError::InvalidContext);
    };
    if user.is_empty() || user.len() > 256 {
        return Err(PluginError::InvalidContext);
    }
    Ok(Some(user.to_ascii_lowercase()))
}

struct MasterKeyPathContext {
    user: Option<String>,
    sid: String,
    guid: String,
}

fn masterkey_context(path: &str) -> Result<Option<MasterKeyPathContext>, PluginError> {
    let parts = split_normalized_parts(path)?;
    let Some(protect_idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Protect")) else {
        return Ok(None);
    };
    if protect_idx == 0 || !parts[protect_idx - 1].eq_ignore_ascii_case("Microsoft") {
        return Ok(None);
    }

    let Some(sid) = parts.get(protect_idx + 1) else {
        return Ok(None);
    };
    if !valid_sid(sid) {
        return Ok(None);
    }

    let Some(first_after_sid) = parts.get(protect_idx + 2) else {
        return Ok(None);
    };
    let guid_segment = match parts.get(protect_idx + 3) {
        None => *first_after_sid,
        Some(second) => {
            if !first_after_sid.eq_ignore_ascii_case("User") || parts.len() != protect_idx + 4 {
                return Ok(None);
            }
            *second
        }
    };
    let Some(guid) = normalize_guid(guid_segment) else {
        return Ok(None);
    };

    let user = if let Some(users_idx) = parts.iter().position(|p| p.eq_ignore_ascii_case("Users")) {
        let Some(u) = parts.get(users_idx + 1) else {
            return Err(PluginError::InvalidContext);
        };
        if u.is_empty() || u.len() > 256 {
            return Err(PluginError::InvalidContext);
        }
        // User Protect paths must sit under Users/<user>/AppData/Roaming/Microsoft/Protect/<SID>/<GUID>.
        if protect_idx != users_idx + 5
            || !parts[users_idx + 2].eq_ignore_ascii_case("AppData")
            || !parts[users_idx + 3].eq_ignore_ascii_case("Roaming")
            || !parts[users_idx + 4].eq_ignore_ascii_case("Microsoft")
        {
            return Ok(None);
        }
        Some(u.to_ascii_lowercase())
    } else {
        None
    };

    Ok(Some(MasterKeyPathContext {
        user,
        sid: (*sid).to_owned(),
        guid,
    }))
}

fn companion_source_path<'a>(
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

fn valid_sid(s: &str) -> bool {
    let mut parts = s.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let mut count = 0usize;
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        count += 1;
    }
    count >= 3
}

fn normalize_guid(v: &str) -> Option<String> {
    let v = v.trim_matches(['{', '}']);
    let mut groups = v.split('-');
    for expected_len in [8usize, 4, 4, 4, 12] {
        let group = groups.next()?;
        if group.len() != expected_len || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    groups.next().is_none().then(|| v.to_ascii_lowercase())
}

fn map_parse_error(err: ParseError) -> PluginError {
    match err {
        ParseError::Malformed => PluginError::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_strict_and_never_reflects_secrets() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(
            RecoveryConfig::from_json(&json!({
                "dpapiPassword": "UserPass123",
                "dpapiNtHashHex": "aa".repeat(16),
                "dpapiPrekeyHex": "bb".repeat(20),
                "dpapiSystemMachineKeyHex": "cc".repeat(20),
                "dpapiSystemUserKeyHex": "dd".repeat(20),
                "maxInputBytes": 4096
            }))
            .is_ok()
        );

        let sentinel = "do-not-reflect-secret-sentinel";
        for bad in [
            json!({"dpapiPassword": format!("{sentinel}\0")}),
            json!({"dpapiPrekeyHex": sentinel}),
            json!({"dpapiNtHashHex": sentinel}),
            json!({"unknownField": sentinel}),
        ] {
            let err = RecoveryConfig::from_json(&bad).err().unwrap();
            assert!(!err.to_string().contains(sentinel));
        }

        assert!(RecoveryConfig::from_json(&json!({"dpapiPassword": ""})).is_err());
        assert!(RecoveryConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({"maxInputBytes": MAX_INPUT_BYTES + 1})).is_err()
        );
    }

    #[test]
    fn masterkey_context_validates_user_and_system_paths() {
        let user_ctx = masterkey_context(
            "C:/Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-100-200-1001/5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6",
        )
        .unwrap()
        .unwrap();
        assert_eq!(user_ctx.user.as_deref(), Some("alice"));
        assert_eq!(user_ctx.sid, "S-1-5-21-100-200-1001");
        assert_eq!(user_ctx.guid, "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6");

        let sys_ctx = masterkey_context(
            "C:\\Windows\\System32\\Microsoft\\Protect\\S-1-5-18\\User\\5E9FF133-40E3-4ABE-8A2E-2B4E62BD0CC6",
        )
        .unwrap()
        .unwrap();
        assert_eq!(sys_ctx.user, None);
        assert_eq!(sys_ctx.sid, "S-1-5-18");
        assert_eq!(sys_ctx.guid, "5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6");

        // Path traversal rejected
        assert!(
            masterkey_context(
                "C:/Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/../5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6"
            )
            .is_err()
        );
    }

    #[test]
    fn utf16le_decoder_handles_optional_trailing_nul() {
        let mut with_nul: Vec<u8> = "Secret!1"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(
            decode_dpapi_utf16le_password(&with_nul).unwrap().as_str(),
            "Secret!1"
        );
        with_nul.extend_from_slice(&[0, 0]);
        assert_eq!(
            decode_dpapi_utf16le_password(&with_nul).unwrap().as_str(),
            "Secret!1"
        );
        // Interior NUL rejected
        with_nul.extend_from_slice(&[b'x', 0]);
        assert!(decode_dpapi_utf16le_password(&with_nul).is_none());
        // Odd byte length rejected
        assert!(decode_dpapi_utf16le_password(&[b'a', 0, b'b']).is_none());
    }
}
