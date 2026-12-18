//! Opt-in, bounded and authenticated offline Windows WireGuard `.conf.dpapi` recovery.

use martyrdom_windows_account_secrets::recover_dpapi_system_keys;
use martyrdom_windows_dpapi::{
    DpapiCryptoError, decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file,
    derive_dpapi_prekeys_from_nt_hash, derive_dpapi_prekeys_from_password,
    dpapi_system_prekey_candidates, parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file,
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

pub const PLUGIN_ID: &str = "org.martyrdom.windows.wireguard-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_CONFIG_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;

const MAX_INI_LINES: usize = 4096;
const MAX_PEERS: usize = 1024;
const MAX_LIST_ITEMS: usize = 256;
const MAX_VALUE_LEN: usize = 4096;
const MAX_ENDPOINT_LEN: usize = 512;
const MAX_TUNNEL_NAME_LEN: usize = 128;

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
    password: Option<Zeroizing<String>>,
    nt_hash: Option<Zeroizing<[u8; 16]>>,
    prekey: Option<Zeroizing<[u8; 20]>>,
    system_machine: Option<Zeroizing<[u8; 20]>>,
    system_user: Option<Zeroizing<[u8; 20]>>,
    pub max_input_bytes: u64,
}

impl RecoveryConfig {
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "dpapiPassword",
            "dpapiNtHashHex",
            "dpapiPrekeyHex",
            "dpapiSystemMachineKeyHex",
            "dpapiSystemUserKeyHex",
            "maxInputBytes",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }
        let password = o
            .get("dpapiPassword")
            .map(|v| {
                let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
                if s.is_empty() || s.len() > 1024 || s.contains('\0') {
                    return Err(PluginError::InvalidConfig);
                }
                Ok(Zeroizing::new(s.to_owned()))
            })
            .transpose()?;
        let nt_hash = decode_fixed::<16>(o.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let prekey = decode_fixed::<20>(o.get("dpapiPrekeyHex"))?.map(Zeroizing::new);
        let system_machine =
            decode_fixed::<20>(o.get("dpapiSystemMachineKeyHex"))?.map(Zeroizing::new);
        let system_user = decode_fixed::<20>(o.get("dpapiSystemUserKeyHex"))?.map(Zeroizing::new);
        let max_input_bytes = o.get("maxInputBytes").map_or(Ok(MAX_CONFIG_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_CONFIG_BYTES)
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

fn decode_fixed<const N: usize>(v: Option<&Value>) -> Result<Option<[u8; N]>, PluginError> {
    let Some(v) = v else { return Ok(None) };
    let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
    if s.len() != N * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(PluginError::InvalidConfig);
    }
    Ok(Some(
        hex::decode(s)
            .map_err(|_| PluginError::InvalidConfig)?
            .try_into()
            .map_err(|_| PluginError::InvalidConfig)?,
    ))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral WireGuard recovery configuration")]
    InvalidConfig,
    #[error("invalid WireGuard configuration or companion context")]
    InvalidContext,
    #[error("input exceeds its bounded limit")]
    InputLimit,
    #[error("protected WireGuard DPAPI blob is malformed or unsupported")]
    MalformedBlob,
    #[error("decrypted WireGuard configuration is malformed")]
    MalformedConfig,
    #[error("the referenced DPAPI master key was not supplied")]
    MissingMasterkey,
    #[error("no supplied candidate authenticated the referenced DPAPI master key")]
    Locked,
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
            Self::MalformedBlob => "MALFORMED_WIREGUARD_DPAPI",
            Self::MalformedConfig => "MALFORMED_WIREGUARD_CONFIG",
            Self::MissingMasterkey => "MASTERKEY_MISSING",
            Self::Locked => "DPAPI_LOCKED",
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

struct WireGuardPeer {
    public_key: String,
    preshared_key: Option<Zeroizing<String>>,
    endpoint: Option<String>,
    allowed_ips: Vec<String>,
    persistent_keepalive: Option<u16>,
}

struct WireGuardConfig {
    private_key: Zeroizing<String>,
    address: Vec<String>,
    listen_port: Option<u16>,
    dns: Vec<String>,
    mtu: Option<u32>,
    peers: Vec<WireGuardPeer>,
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    let tunnel_name = validate_source_context(&source)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let blob_meta = parse_classic_dpapi_blob_metadata(&bytes).map_err(map_crypto)?;

    let companion_sources = input
        .metadata
        .get("companion_source_paths")
        .ok_or(PluginError::InvalidContext)?;

    let mut matching = Vec::new();
    for (index, path) in input.companions.iter().enumerate() {
        check(&cancelled)?;
        let companion_source = companion_source_path(companion_sources, path, index)
            .ok_or(PluginError::InvalidContext)?;
        let Some((sid, guid)) = masterkey_context(companion_source) else {
            continue;
        };
        if guid != blob_meta.masterkey_guid {
            continue;
        }
        let master_bytes = read_bounded(path, MAX_MASTERKEY_BYTES)?;
        let parsed = parse_dpapi_masterkey_file(&master_bytes).map_err(map_crypto)?;
        if normalize_guid(&parsed.guid).as_deref() != Some(guid.as_str()) {
            return Err(PluginError::InvalidContext);
        }
        matching.push((sid, master_bytes, companion_source.to_owned()));
    }
    if matching.is_empty() {
        return Err(PluginError::MissingMasterkey);
    }
    if matching.len() != 1 {
        return Err(PluginError::InvalidContext);
    }
    let (sid, master_bytes, master_source) = matching.pop().unwrap();

    let auto_system_keys = if sid.eq_ignore_ascii_case("S-1-5-18")
        && config.password.is_none()
        && config.nt_hash.is_none()
        && config.prekey.is_none()
        && config.system_machine.is_none()
        && config.system_user.is_none()
    {
        staged_system_keys(
            input,
            &source,
            &master_source,
            companion_sources,
            &cancelled,
            &|system, security, system_logs, security_logs, cancelled| {
                ensure_regular_file(system)?;
                ensure_regular_file(security)?;
                for log in system_logs.iter().chain(security_logs.iter()) {
                    ensure_regular_file(log)?;
                }
                recover_dpapi_system_keys(system, security, system_logs, security_logs, cancelled)
                    .map_err(|_| PluginError::Locked)
            },
        )?
    } else {
        None
    };

    let mut candidates: Vec<(&'static str, Zeroizing<[u8; 20]>)> = Vec::new();
    if let Some((machine, user)) = auto_system_keys {
        let derived = dpapi_system_prekey_candidates(&machine, &user);
        candidates.push(("same_image_dpapi_system_machine", derived.machine));
        candidates.push(("same_image_dpapi_system_user", derived.user));
    }
    if let Some(v) = &config.prekey {
        candidates.push(("supplied_prekey", Zeroizing::new(**v)));
    }
    if let Some(v) = &config.password {
        let d = derive_dpapi_prekeys_from_password(v.as_str(), &sid).map_err(map_crypto)?;
        candidates.push(("password_local", d.local));
        candidates.push(("password_domain", d.domain));
        candidates.push(("password_protected_user", d.protected_user));
    }
    if let Some(v) = &config.nt_hash {
        let d = derive_dpapi_prekeys_from_nt_hash(&**v, &sid).map_err(map_crypto)?;
        candidates.push(("nt_hash_domain", d.domain));
        candidates.push(("nt_hash_protected_user", d.protected_user));
    }
    if config.system_machine.is_some() || config.system_user.is_some() {
        let machine = config.system_machine.as_deref().copied().unwrap_or([0; 20]);
        let user = config.system_user.as_deref().copied().unwrap_or([0; 20]);
        let d = dpapi_system_prekey_candidates(&machine, &user);
        if config.system_machine.is_some() {
            candidates.push(("dpapi_system_machine", d.machine));
        }
        if config.system_user.is_some() {
            candidates.push(("dpapi_system_user", d.user));
        }
    }

    let mut recovered: Option<Zeroizing<[u8; 64]>> = None;
    let mut methods = Vec::new();
    for (method, candidate) in candidates {
        check(&cancelled)?;
        match decrypt_dpapi_masterkey_file(&master_bytes, &candidate) {
            Ok(v) => {
                if let Some(existing) = &recovered {
                    if existing.as_ref() != v.key.as_ref() {
                        return Err(PluginError::InvalidContext);
                    }
                } else {
                    recovered = Some(v.key);
                }
                methods.push(method);
            }
            Err(DpapiCryptoError::Integrity | DpapiCryptoError::Decryption) => {}
            Err(e) => return Err(map_crypto(e)),
        }
    }

    let key = recovered.ok_or(PluginError::Locked)?;
    check(&cancelled)?;
    let plaintext = decrypt_classic_dpapi_blob(&bytes, &key, None).map_err(map_crypto)?;
    let parsed = parse_wireguard_config(&plaintext)?;
    drop(plaintext);

    methods.sort_unstable();
    methods.dedup();

    let mut peers_json = Vec::with_capacity(parsed.peers.len());
    let mut preshared_keys_json = Vec::new();
    for (peer_index, peer) in parsed.peers.iter().enumerate() {
        let has_preshared_key = peer.preshared_key.is_some();
        if let Some(psk) = &peer.preshared_key {
            preshared_keys_json.push(json!({
                "peer_index": peer_index,
                "preshared_key": psk.as_str(),
            }));
        }
        peers_json.push(json!({
            "public_key": peer.public_key,
            "endpoint": peer.endpoint,
            "allowed_ips": peer.allowed_ips,
            "persistent_keepalive": peer.persistent_keepalive,
            "has_preshared_key": has_preshared_key,
        }));
    }

    let mut secret_fields = vec!["private_key"];
    let mut attributes = Map::new();
    attributes.insert("vpn_client".into(), json!("wireguard"));
    attributes.insert("tunnel_name".into(), json!(tunnel_name));
    attributes.insert("address".into(), json!(parsed.address));
    attributes.insert(
        "listen_port".into(),
        parsed.listen_port.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("dns".into(), json!(parsed.dns));
    attributes.insert(
        "mtu".into(),
        parsed.mtu.map(Value::from).unwrap_or(Value::Null),
    );
    attributes.insert("private_key".into(), json!(parsed.private_key.as_str()));
    attributes.insert("peers".into(), Value::Array(peers_json));
    attributes.insert("peer_count".into(), json!(parsed.peers.len()));
    if !preshared_keys_json.is_empty() {
        attributes.insert("preshared_keys".into(), Value::Array(preshared_keys_json));
        secret_fields.push("preshared_keys");
    }
    attributes.insert("secret_fields".into(), json!(secret_fields));
    attributes.insert("decryption_state".into(), json!("recovered"));
    attributes.insert("decryption_authenticated".into(), json!(true));
    attributes.insert("masterkey_guid".into(), json!(blob_meta.masterkey_guid));
    attributes.insert("unlock_methods".into(), json!(methods));

    sink.artifact(Artifact {
        artifact_type: "network.vpn_config".into(),
        category: "network".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source,
            input_id: input.input_id.clone(),
            operation: "authenticated offline WireGuard DPAPI recovery".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: format!("{:x}", Sha256::digest(&bytes)),
        },
        sensitivity: "secret".into(),
    })?;
    sink.progress(
        bytes.len() as u64,
        Some(bytes.len() as u64),
        "WireGuard DPAPI authentication complete",
    )?;
    Ok(ParseStats {
        artifacts: 1,
        bytes_read: bytes.len() as u64,
        recovered: 1,
        ..Default::default()
    })
}

fn check(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn ensure_regular_file(path: &Path) -> Result<(), PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if m.file_type().is_symlink() || !m.is_file() {
        return Err(PluginError::InvalidContext);
    }
    if m.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let f = File::open(path)?;
    let mut b = Vec::with_capacity(m.len() as usize);
    f.take(limit + 1).read_to_end(&mut b)?;
    if b.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(b)
}

fn source_path(i: &InputMessage) -> Result<String, PluginError> {
    i.metadata
        .get("source_path")
        .or_else(|| i.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or(PluginError::InvalidContext)
}

fn validate_source_context(source: &str) -> Result<String, PluginError> {
    let parts: Vec<&str> = source.split(['/', '\\']).filter(|p| !p.is_empty()).collect();
    if parts.is_empty() || parts.iter().any(|p| *p == "." || *p == "..") {
        return Err(PluginError::InvalidContext);
    }
    let filename = *parts.last().unwrap();
    const SUFFIX: &[u8] = b".conf.dpapi";
    let fn_bytes = filename.as_bytes();
    if fn_bytes.len() <= SUFFIX.len()
        || !fn_bytes[fn_bytes.len() - SUFFIX.len()..].eq_ignore_ascii_case(SUFFIX)
    {
        return Err(PluginError::InvalidContext);
    }
    let stem = filename[..filename.len() - SUFFIX.len()].trim();
    if stem.is_empty()
        || stem == "."
        || stem == ".."
        || stem.len() > MAX_TUNNEL_NAME_LEN
        || stem.chars().any(|c| c.is_control() || c == '/' || c == '\\')
    {
        return Err(PluginError::InvalidContext);
    }
    let is_standard_location = path_contains_ci(source, "/wireguard/data/configurations/")
        || source
            .replace('\\', "/")
            .to_ascii_lowercase()
            .trim_start_matches('/')
            .starts_with("wireguard/data/configurations/");
    let is_shallow_triage = parts.len() <= 2;
    if !is_standard_location && !is_shallow_triage {
        return Err(PluginError::InvalidContext);
    }
    Ok(stem.to_owned())
}

fn installation_root(source: &str) -> Result<Option<String>, PluginError> {
    let lower = source.replace('\\', "/").to_ascii_lowercase();
    let lower = lower.trim_start_matches('/');
    const MARKERS: &[&str] = &[
        "program files/wireguard/data/configurations/",
        "program files (x86)/wireguard/data/configurations/",
        "programdata/wireguard/data/configurations/",
    ];
    for marker in MARKERS {
        let slashed = format!("/{marker}");
        if let Some(index) = lower.find(&slashed) {
            let root = &lower[..index + 1];
            if root.split('/').any(|part| part == "." || part == "..") {
                return Err(PluginError::InvalidContext);
            }
            return Ok(Some(root.to_owned()));
        }
        if lower.starts_with(marker) {
            return Ok(Some(String::new()));
        }
    }
    // Check per-user installation: [root/]users/<username>/appdata/local/wireguard/data/configurations/
    let user_suffix = "/appdata/local/wireguard/data/configurations/";
    if let Some(suffix_idx) = lower.find(user_suffix) {
        let before_suffix = &lower[..suffix_idx];
        if let Some(users_slash) = before_suffix.rfind("/users/") {
            let username = &before_suffix[users_slash + "/users/".len()..];
            if !username.is_empty() && !username.contains('/') {
                let root = &lower[..users_slash + 1];
                if root.split('/').any(|part| part == "." || part == "..") {
                    return Err(PluginError::InvalidContext);
                }
                return Ok(Some(root.to_owned()));
            }
        } else if let Some(username) = before_suffix.strip_prefix("users/")
            && !username.is_empty()
            && !username.contains('/')
        {
            return Ok(Some(String::new()));
        }
    }
    Ok(None)
}

fn is_hive_companion_path(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let Some(pos) = lower.rfind("windows/system32/config/") else {
        return false;
    };
    let basename = &lower[pos + "windows/system32/config/".len()..];
    matches!(
        basename,
        "system"
            | "security"
            | "system.log1"
            | "system.log2"
            | "security.log1"
            | "security.log2"
    )
}

/// Hives are only accepted from the same installation root as the WireGuard
/// configuration. The coordinator must additionally confine disk-image members
/// to the same filesystem object and reject ambiguous active hive matches.
fn staged_system_keys(
    input: &InputMessage,
    source: &str,
    master_source: &str,
    companion_sources: &Value,
    cancelled: &AtomicBool,
    extract: &impl Fn(
        &Path,
        &Path,
        &[PathBuf],
        &[PathBuf],
        &AtomicBool,
    ) -> Result<(Zeroizing<[u8; 20]>, Zeroizing<[u8; 20]>), PluginError>,
) -> Result<Option<(Zeroizing<[u8; 20]>, Zeroizing<[u8; 20]>)>, PluginError> {
    let Some(root) = installation_root(source)? else {
        // Direct shallow triage path has no installation root to verify
        // same-installation hive provenance. Reject staged hives; allow
        // non-hive runs to report DPAPI_LOCKED cleanly.
        for (index, staged) in input.companions.iter().enumerate() {
            let source_path = companion_source_path(companion_sources, staged, index)
                .ok_or(PluginError::InvalidContext)?;
            if is_hive_companion_path(source_path) {
                return Err(PluginError::InvalidContext);
            }
        }
        return Ok(None);
    };

    let expected_master = format!("{root}windows/system32/microsoft/protect/s-1-5-18/");
    if !master_source
        .replace('\\', "/")
        .to_ascii_lowercase()
        .trim_start_matches('/')
        .starts_with(&expected_master)
    {
        return Err(PluginError::InvalidContext);
    }

    let expected = format!("{root}windows/system32/config/");
    let mut system = None;
    let mut security = None;
    let mut system_logs = Vec::new();
    let mut security_logs = Vec::new();
    let mut seen_logs = Vec::new();

    for (index, staged) in input.companions.iter().enumerate() {
        let source_path = companion_source_path(companion_sources, staged, index)
            .ok_or(PluginError::InvalidContext)?
            .replace('\\', "/")
            .to_ascii_lowercase();
        let Some(basename) = source_path.trim_start_matches('/').strip_prefix(&expected) else {
            continue;
        };
        match basename {
            "system" if system.replace(staged).is_none() => {}
            "security" if security.replace(staged).is_none() => {}
            "system.log1" | "system.log2" | "security.log1" | "security.log2" => {
                if seen_logs.iter().any(|name| name == basename) {
                    return Err(PluginError::InvalidContext);
                }
                seen_logs.push(basename.to_owned());
                if basename.starts_with("system.") {
                    system_logs.push(staged.clone());
                } else {
                    security_logs.push(staged.clone());
                }
            }
            "system" | "security" => return Err(PluginError::InvalidContext),
            _ => {}
        }
    }

    match (system, security) {
        (None, None) if system_logs.is_empty() && security_logs.is_empty() => Ok(None),
        (Some(system), Some(security)) => {
            extract(system, security, &system_logs, &security_logs, cancelled).map(Some)
        }
        _ => Err(PluginError::InvalidContext),
    }
}

fn parse_wireguard_config(plaintext: &[u8]) -> Result<WireGuardConfig, PluginError> {
    if plaintext.is_empty() || (plaintext.len() as u64) > MAX_CONFIG_BYTES {
        return Err(PluginError::MalformedConfig);
    }
    let body = plaintext.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(plaintext);
    let text = std::str::from_utf8(body).map_err(|_| PluginError::MalformedConfig)?;
    if text
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\r' | '\n' | '\t')))
    {
        return Err(PluginError::MalformedConfig);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Section {
        None,
        Interface,
        Peer,
    }

    struct PendingPeer {
        public_key: Option<String>,
        preshared_key: Option<Zeroizing<String>>,
        endpoint: Option<String>,
        allowed_ips: Vec<String>,
        persistent_keepalive: Option<u16>,
    }

    impl PendingPeer {
        fn new() -> Self {
            Self {
                public_key: None,
                preshared_key: None,
                endpoint: None,
                allowed_ips: Vec::new(),
                persistent_keepalive: None,
            }
        }

        fn finalize(self) -> Result<WireGuardPeer, PluginError> {
            let public_key = self.public_key.ok_or(PluginError::MalformedConfig)?;
            Ok(WireGuardPeer {
                public_key,
                preshared_key: self.preshared_key,
                endpoint: self.endpoint,
                allowed_ips: self.allowed_ips,
                persistent_keepalive: self.persistent_keepalive,
            })
        }
    }

    let mut section = Section::None;
    let mut seen_interface = false;
    let mut private_key: Option<Zeroizing<String>> = None;
    let mut address: Vec<String> = Vec::new();
    let mut listen_port: Option<u16> = None;
    let mut dns: Vec<String> = Vec::new();
    let mut mtu: Option<u32> = None;

    let mut peers: Vec<WireGuardPeer> = Vec::new();
    let mut current_peer: Option<PendingPeer> = None;

    for (line_count, raw_line) in text.split('\n').enumerate() {
        if line_count >= MAX_INI_LINES {
            return Err(PluginError::MalformedConfig);
        }
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let without_comment = line.split('#').next().unwrap_or("");
        let trimmed = without_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some(name) = rest.strip_suffix(']') else {
                return Err(PluginError::MalformedConfig);
            };
            let name = name.trim();
            if name.eq_ignore_ascii_case("interface") {
                if seen_interface {
                    return Err(PluginError::MalformedConfig);
                }
                if let Some(peer) = current_peer.take() {
                    peers.push(peer.finalize()?);
                }
                seen_interface = true;
                section = Section::Interface;
            } else if name.eq_ignore_ascii_case("peer") {
                if let Some(peer) = current_peer.take() {
                    peers.push(peer.finalize()?);
                }
                if peers.len() >= MAX_PEERS {
                    return Err(PluginError::MalformedConfig);
                }
                current_peer = Some(PendingPeer::new());
                section = Section::Peer;
            } else {
                return Err(PluginError::MalformedConfig);
            }
            continue;
        }

        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(PluginError::MalformedConfig);
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() || val.is_empty() || val.len() > MAX_VALUE_LEN {
            return Err(PluginError::MalformedConfig);
        }

        match section {
            Section::None => return Err(PluginError::MalformedConfig),
            Section::Interface => {
                if key.eq_ignore_ascii_case("privatekey") {
                    if private_key.is_some() || !is_valid_wireguard_key(val) {
                        return Err(PluginError::MalformedConfig);
                    }
                    private_key = Some(Zeroizing::new(val.to_owned()));
                } else if key.eq_ignore_ascii_case("address") {
                    extend_csv(&mut address, val)?;
                } else if key.eq_ignore_ascii_case("dns") {
                    extend_csv(&mut dns, val)?;
                } else if key.eq_ignore_ascii_case("listenport") {
                    if listen_port.is_some() {
                        return Err(PluginError::MalformedConfig);
                    }
                    let port: u16 = val.parse().map_err(|_| PluginError::MalformedConfig)?;
                    listen_port = Some(port);
                } else if key.eq_ignore_ascii_case("mtu") {
                    if mtu.is_some() {
                        return Err(PluginError::MalformedConfig);
                    }
                    let parsed_mtu: u32 = val.parse().map_err(|_| PluginError::MalformedConfig)?;
                    if parsed_mtu == 0 || parsed_mtu > 65535 {
                        return Err(PluginError::MalformedConfig);
                    }
                    mtu = Some(parsed_mtu);
                } else if key.eq_ignore_ascii_case("table")
                    || key.eq_ignore_ascii_case("preup")
                    || key.eq_ignore_ascii_case("postup")
                    || key.eq_ignore_ascii_case("predown")
                    || key.eq_ignore_ascii_case("postdown")
                    || key.eq_ignore_ascii_case("saveconfig")
                    || key.eq_ignore_ascii_case("fwmark")
                {
                    // Recognized optional WireGuard [Interface] directives.
                } else {
                    return Err(PluginError::MalformedConfig);
                }
            }
            Section::Peer => {
                let peer = current_peer.as_mut().ok_or(PluginError::MalformedConfig)?;
                if key.eq_ignore_ascii_case("publickey") {
                    if peer.public_key.is_some() || !is_valid_wireguard_key(val) {
                        return Err(PluginError::MalformedConfig);
                    }
                    peer.public_key = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("presharedkey") {
                    if peer.preshared_key.is_some() || !is_valid_wireguard_key(val) {
                        return Err(PluginError::MalformedConfig);
                    }
                    peer.preshared_key = Some(Zeroizing::new(val.to_owned()));
                } else if key.eq_ignore_ascii_case("endpoint") {
                    if peer.endpoint.is_some()
                        || val.len() > MAX_ENDPOINT_LEN
                        || val.chars().any(char::is_whitespace)
                    {
                        return Err(PluginError::MalformedConfig);
                    }
                    peer.endpoint = Some(val.to_owned());
                } else if key.eq_ignore_ascii_case("allowedips") {
                    extend_csv(&mut peer.allowed_ips, val)?;
                } else if key.eq_ignore_ascii_case("persistentkeepalive") {
                    if peer.persistent_keepalive.is_some() {
                        return Err(PluginError::MalformedConfig);
                    }
                    let keepalive = if val.eq_ignore_ascii_case("off") {
                        0
                    } else {
                        val.parse::<u16>()
                            .map_err(|_| PluginError::MalformedConfig)?
                    };
                    peer.persistent_keepalive = Some(keepalive);
                } else {
                    return Err(PluginError::MalformedConfig);
                }
            }
        }
    }

    if let Some(peer) = current_peer.take() {
        peers.push(peer.finalize()?);
    }

    if !seen_interface || peers.is_empty() {
        return Err(PluginError::MalformedConfig);
    }
    let private_key = private_key.ok_or(PluginError::MalformedConfig)?;

    Ok(WireGuardConfig {
        private_key,
        address,
        listen_port,
        dns,
        mtu,
        peers,
    })
}

fn extend_csv(target: &mut Vec<String>, raw: &str) -> Result<(), PluginError> {
    let mut added = 0usize;
    for part in raw.split(',') {
        let item = part.trim();
        if item.is_empty() || item.chars().any(char::is_whitespace) {
            return Err(PluginError::MalformedConfig);
        }
        if target.len() >= MAX_LIST_ITEMS {
            return Err(PluginError::MalformedConfig);
        }
        target.push(item.to_owned());
        added += 1;
    }
    if added == 0 {
        return Err(PluginError::MalformedConfig);
    }
    Ok(())
}

/// Validates a canonical 32-byte WireGuard Curve25519 key in standard Base64 (44 chars).
fn is_valid_wireguard_key(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 44 || b[43] != b'=' {
        return false;
    }
    let mut last_val = 0u8;
    for (i, &ch) in b[..43].iter().enumerate() {
        let val = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return false,
        };
        if i == 42 {
            last_val = val;
        }
    }
    // 32 bytes = 256 bits = 42 * 6 + 4 bits, so the low 2 padding bits of char 42 must be zero.
    (last_val & 0x03) == 0
}

fn path_contains_ci(path: &str, needle_lower: &str) -> bool {
    let hay = path.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|window| {
        window.iter().zip(needle.iter()).all(|(&h, &n)| {
            let norm = if h == b'\\' {
                b'/'
            } else {
                h.to_ascii_lowercase()
            };
            norm == n
        })
    })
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

fn masterkey_context(path: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = path.split(['/', '\\']).filter(|v| !v.is_empty()).collect();
    if parts.iter().any(|p| *p == "." || *p == "..") {
        return None;
    }
    for (i, pair) in parts.windows(2).enumerate() {
        if pair[0].eq_ignore_ascii_case("Microsoft") && pair[1].eq_ignore_ascii_case("Protect") {
            let sid = *parts.get(i + 2)?;
            if !valid_sid(sid) {
                return None;
            }
            let rest = parts.get(i + 3..)?;
            let name = match rest {
                [single] => *single,
                [sub, guid] if sub.eq_ignore_ascii_case("User") => *guid,
                _ => return None,
            };
            return Some((sid.to_owned(), normalize_guid(name)?));
        }
    }
    None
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
    let v = v.trim_matches(|c| c == '{' || c == '}');
    let mut groups = v.split('-');
    for expected_len in [8usize, 4, 4, 4, 12] {
        let group = groups.next()?;
        if group.len() != expected_len || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
    }
    groups.next().is_none().then(|| v.to_ascii_lowercase())
}

fn map_crypto(e: DpapiCryptoError) -> PluginError {
    match e {
        DpapiCryptoError::Integrity
        | DpapiCryptoError::Decryption
        | DpapiCryptoError::BlobIntegrity => PluginError::Locked,
        DpapiCryptoError::InputTooLarge
        | DpapiCryptoError::BlobInputTooLarge
        | DpapiCryptoError::PlaintextTooLarge => PluginError::InputLimit,
        _ => PluginError::MalformedBlob,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIV_KEY: &str = "gM3h5s8wP5T2k6Y7b8N9q0R1t2V3w4X5y6Z7a8B9c0E=";
    const PUB_KEY_1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const PUB_KEY_2: &str = "//////////////////////////////////////////8=";
    const PSK_1: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    #[test]
    fn config_is_strict_and_redacted() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        assert!(RecoveryConfig::from_json(&json!({"maxInputBytes": 65536})).is_ok());
        assert!(RecoveryConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
        assert!(
            RecoveryConfig::from_json(&json!({"maxInputBytes": MAX_CONFIG_BYTES + 1})).is_err()
        );
        assert!(RecoveryConfig::from_json(&json!({"unknownField": "x"})).is_err());
        let e = RecoveryConfig::from_json(&json!({"dpapiPrekeyHex": "sentinel-secret"}))
            .err()
            .unwrap();
        assert!(!e.to_string().contains("sentinel-secret"));
    }

    #[test]
    fn source_context_accepts_kape_and_shallow_triage_and_rejects_deep_unrelated() {
        assert_eq!(
            validate_source_context(
                "C:/Program Files/WireGuard/Data/Configurations/corp-vpn.conf.dpapi"
            )
            .unwrap(),
            "corp-vpn"
        );
        assert_eq!(
            validate_source_context(
                "C:\\Users\\Alice\\AppData\\Local\\WireGuard\\Data\\Configurations\\home.CONF.DPAPI"
            )
            .unwrap(),
            "home"
        );
        assert_eq!(validate_source_context("wg0.conf.dpapi").unwrap(), "wg0");
        assert_eq!(
            validate_source_context("triage/office_01.conf.dpapi").unwrap(),
            "office_01"
        );
        assert!(validate_source_context("a/b/c/wg0.conf.dpapi").is_err());
        assert!(validate_source_context("C:/Program Files/WireGuard/Data/Configurations/wg0.conf").is_err());
        assert!(validate_source_context(".conf.dpapi").is_err());
        assert!(validate_source_context("../wg0.conf.dpapi").is_err());
        assert!(validate_source_context("€€€€").is_err());
        assert_eq!(validate_source_context("café.conf.dpapi").unwrap(), "café");
    }

    #[test]
    fn contexts_accept_user_and_system_masterkey_paths() {
        assert_eq!(
            masterkey_context(
                "C:/Users/a/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/00000000-0000-0000-0000-000000000001"
            )
            .unwrap()
            .0,
            "S-1-5-21-1"
        );
        assert_eq!(
            masterkey_context(
                "C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/00000000-0000-0000-0000-000000000001"
            )
            .unwrap(),
            (
                "S-1-5-18".into(),
                "00000000-0000-0000-0000-000000000001".into()
            )
        );
        assert!(
            masterkey_context(
                "C:/Windows/System32/Microsoft/Protect/S-1-5-18/00000000-0000-0000-0000-000000000001"
            )
            .is_some()
        );
        assert!(
            masterkey_context(
                "C:/Other/Protect/S-1-5-18/User/00000000-0000-0000-0000-000000000001"
            )
            .is_none()
        );
    }

    #[test]
    fn parses_multi_peer_wireguard_ini_with_comments_and_preshared_keys() {
        let ini = format!(
            "\u{feff}# WireGuard tunnel configuration\r\n\
            \r\n\
            [Interface]\r\n\
            PrivateKey = {PRIV_KEY} # secret key\r\n\
            Address = 10.66.66.2/32, fd42:42:42::2/128\r\n\
            ListenPort = 51820\r\n\
            DNS = 1.1.1.1, 9.9.9.9\r\n\
            MTU = 1420\r\n\
            Table = auto\r\n\
            \r\n\
            [Peer]\r\n\
            PublicKey = {PUB_KEY_1}\r\n\
            PresharedKey = {PSK_1}\r\n\
            Endpoint = vpn1.example.com:51820\r\n\
            AllowedIPs = 10.66.66.0/24, 192.168.1.0/24\r\n\
            PersistentKeepalive = 25\r\n\
            \r\n\
            [Peer]\r\n\
            PublicKey = {PUB_KEY_2}\r\n\
            AllowedIPs = ::/0\r\n\
            PersistentKeepalive = off\r\n"
        );
        let parsed = parse_wireguard_config(ini.as_bytes()).unwrap();
        assert_eq!(parsed.private_key.as_str(), PRIV_KEY);
        assert_eq!(parsed.address, vec!["10.66.66.2/32", "fd42:42:42::2/128"]);
        assert_eq!(parsed.listen_port, Some(51820));
        assert_eq!(parsed.dns, vec!["1.1.1.1", "9.9.9.9"]);
        assert_eq!(parsed.mtu, Some(1420));
        assert_eq!(parsed.peers.len(), 2);
        assert_eq!(parsed.peers[0].public_key, PUB_KEY_1);
        assert_eq!(
            parsed.peers[0].preshared_key.as_deref().map(String::as_str),
            Some(PSK_1)
        );
        assert_eq!(
            parsed.peers[0].endpoint.as_deref(),
            Some("vpn1.example.com:51820")
        );
        assert_eq!(
            parsed.peers[0].allowed_ips,
            vec!["10.66.66.0/24", "192.168.1.0/24"]
        );
        assert_eq!(parsed.peers[0].persistent_keepalive, Some(25));
        assert_eq!(parsed.peers[1].public_key, PUB_KEY_2);
        assert!(parsed.peers[1].preshared_key.is_none());
        assert!(parsed.peers[1].endpoint.is_none());
        assert_eq!(parsed.peers[1].allowed_ips, vec!["::/0"]);
        assert_eq!(parsed.peers[1].persistent_keepalive, Some(0));
    }

    #[test]
    fn rejects_malformed_wireguard_configs() {
        // Missing [Peer]
        let no_peer = format!("[Interface]\nPrivateKey = {PRIV_KEY}\n");
        assert!(matches!(
            parse_wireguard_config(no_peer.as_bytes()),
            Err(PluginError::MalformedConfig)
        ));
        // Duplicate [Interface]
        let dup_iface = format!(
            "[Interface]\nPrivateKey = {PRIV_KEY}\n[Interface]\nPrivateKey = {PRIV_KEY}\n[Peer]\nPublicKey = {PUB_KEY_1}\n"
        );
        assert!(parse_wireguard_config(dup_iface.as_bytes()).is_err());
        // NUL byte
        let with_nul = format!("[Interface]\nPrivateKey = {PRIV_KEY}\0\n[Peer]\nPublicKey = {PUB_KEY_1}\n");
        assert!(parse_wireguard_config(with_nul.as_bytes()).is_err());
        // Invalid base64 key padding bits (last char 'B' = 1, low 2 bits != 0)
        let bad_key = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n";
        assert!(parse_wireguard_config(bad_key.as_bytes()).is_err());
        // Unknown section
        let unknown_sec = format!(
            "[Interface]\nPrivateKey = {PRIV_KEY}\n[Peer]\nPublicKey = {PUB_KEY_1}\n[Bogus]\nFoo = Bar\n"
        );
        assert!(parse_wireguard_config(unknown_sec.as_bytes()).is_err());
        // Key before section
        let stray_key = format!("PrivateKey = {PRIV_KEY}\n[Interface]\n[Peer]\nPublicKey = {PUB_KEY_1}\n");
        assert!(parse_wireguard_config(stray_key.as_bytes()).is_err());
        // Non-INI garbage
        assert!(parse_wireguard_config(b"<html>not wireguard</html>").is_err());
    }

    #[test]
    fn auto_hives_require_the_exact_installation_root() {
        let input = InputMessage {
            input_id: "test".into(),
            object_id: None,
            staged_path: PathBuf::from("wg0.conf.dpapi"),
            companions: vec![PathBuf::from("/staging/SYSTEM")],
            metadata: Map::new(),
        };
        let paths = json!({"SYSTEM": "Windows/System32/config/SYSTEM"});
        assert!(matches!(
            staged_system_keys(
                &input,
                "Program Files/WireGuard/Data/Configurations/wg0.conf.dpapi",
                "Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
                &paths,
                &AtomicBool::new(false),
                &|_, _, _, _, _| unreachable!()
            ),
            Err(PluginError::InvalidContext)
        ));
        let unrelated = json!({"SYSTEM": "Other/Windows/System32/config/SYSTEM"});
        assert!(
            staged_system_keys(
                &input,
                "Program Files/WireGuard/Data/Configurations/wg0.conf.dpapi",
                "Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
                &unrelated,
                &AtomicBool::new(false),
                &|_, _, _, _, _| unreachable!()
            )
            .unwrap()
            .is_none()
        );
    }

    #[test]
    fn synthetic_hive_handoff_selects_same_installation_keys_without_serializing_them() {
        let input = InputMessage {
            input_id: "test".into(),
            object_id: None,
            staged_path: PathBuf::from("wg0.conf.dpapi"),
            companions: vec![
                PathBuf::from("/staging/master"),
                PathBuf::from("/staging/SYSTEM"),
                PathBuf::from("/staging/SECURITY"),
                PathBuf::from("/staging/SYSTEM.LOG1"),
            ],
            metadata: Map::new(),
        };
        let paths = json!({
            "master": "C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
            "SYSTEM": "C:/Windows/System32/config/SYSTEM",
            "SECURITY": "C:/Windows/System32/config/SECURITY",
            "SYSTEM.LOG1": "C:/Windows/System32/config/SYSTEM.LOG1",
        });
        let prekey: [u8; 20] = hex::decode("e71d3b00909db78ad315f60171cf4f0873ecb9fe")
            .unwrap()
            .try_into()
            .unwrap();
        let (machine, user) = staged_system_keys(
            &input,
            "C:/Program Files/WireGuard/Data/Configurations/wg0.conf.dpapi",
            "C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
            &paths,
            &AtomicBool::new(false),
            &|system, security, system_logs, security_logs, _| {
                assert_eq!(system, Path::new("/staging/SYSTEM"));
                assert_eq!(security, Path::new("/staging/SECURITY"));
                assert_eq!(system_logs, &[PathBuf::from("/staging/SYSTEM.LOG1")]);
                assert!(security_logs.is_empty());
                Ok((Zeroizing::new([0x42; 20]), Zeroizing::new(prekey)))
            },
        )
        .unwrap()
        .unwrap();
        let candidates = dpapi_system_prekey_candidates(&machine, &user);
        assert_eq!(*candidates.user, prekey);

        // Shallow triage file with hives must fail closed (no installation root provenance).
        assert!(matches!(
            staged_system_keys(
                &input,
                "wg0.conf.dpapi",
                "C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
                &paths,
                &AtomicBool::new(false),
                &|_, _, _, _, _| unreachable!()
            ),
            Err(PluginError::InvalidContext)
        ));
    }
}
