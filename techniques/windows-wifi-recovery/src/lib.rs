//! Opt-in, bounded and authenticated offline Windows WLAN secret recovery.

use martyrdom_windows_account_secrets::recover_dpapi_system_keys;
use martyrdom_windows_dpapi::{
    DpapiCryptoError, decrypt_dpapi_masterkey_file, decrypt_wlan_key_material,
    derive_dpapi_prekeys_from_nt_hash, derive_dpapi_prekeys_from_password,
    dpapi_system_prekey_candidates, parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file,
};
use roxmltree::{Document, Node, ParsingOptions};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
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

pub const PLUGIN_ID: &str = "org.martyrdom.windows.wifi-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_PROFILE_BYTES: u64 = (i64::MAX - 1) as u64;
pub const MAX_MASTERKEY_BYTES: u64 = 1024 * 1024;
const WLAN_NS: &str = "http://www.microsoft.com/networking/WLAN/profile/v1";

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
        let max_input_bytes = o.get("maxInputBytes").map_or(Ok(MAX_PROFILE_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_PROFILE_BYTES)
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
    };
    Ok(Some(
        hex::decode(s)
            .map_err(|_| PluginError::InvalidConfig)?
            .try_into()
            .map_err(|_| PluginError::InvalidConfig)?,
    ))
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral WLAN recovery configuration")]
    InvalidConfig,
    #[error("invalid WLAN profile or companion context")]
    InvalidContext,
    #[error("input exceeds its bounded limit")]
    InputLimit,
    #[error("protected WLAN key material is malformed or unsupported")]
    Malformed,
    #[error("the referenced DPAPI master key was not supplied")]
    MissingMasterkey,
    #[error("no supplied candidate authenticated the referenced DPAPI master key")]
    Locked,
    #[error("authenticated WLAN secret has an invalid representation")]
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
            Self::Malformed => "MALFORMED_WLAN_DPAPI",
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

struct Profile {
    profile_name: Option<String>,
    ssid_name: Option<String>,
    authentication: Option<String>,
    encryption: Option<String>,
    key_type: Option<String>,
    key_material: String,
}

pub fn recover_input(
    input: &InputMessage,
    config: &RecoveryConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(&cancelled)?;
    let source = source_path(input)?;
    if !path_contains_ci(&source, "/microsoft/wlansvc/profiles/interfaces/") {
        return Err(PluginError::InvalidContext);
    }
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let profile = parse_profile(&bytes)?;
    let blob = hex::decode(&profile.key_material).map_err(|_| PluginError::Malformed)?;
    let blob_meta = parse_classic_dpapi_blob_metadata(&blob).map_err(map_crypto)?;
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
        };
        let master_bytes = read_bounded(path, MAX_MASTERKEY_BYTES)?;
        let parsed = parse_dpapi_masterkey_file(&master_bytes).map_err(map_crypto)?;
        if normalize_guid(&parsed.guid).as_deref() != Some(guid.as_str()) {
            return Err(PluginError::InvalidContext);
        };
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
        && config.password.is_none() && config.nt_hash.is_none()
        && config.prekey.is_none() && config.system_machine.is_none()
        && config.system_user.is_none()
    {
        staged_system_keys(input, &source, &master_source, companion_sources, &cancelled,
            &|system, security, system_logs, security_logs, cancelled| {
                recover_dpapi_system_keys(system, security, system_logs, security_logs, cancelled)
                    .map_err(|_| PluginError::Locked)
            })?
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
        candidates.push(("supplied_prekey", Zeroizing::new(**v)))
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
            candidates.push(("dpapi_system_machine", d.machine))
        }
        if config.system_user.is_some() {
            candidates.push(("dpapi_system_user", d.user))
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
                    recovered = Some(v.key)
                }
                methods.push(method)
            }
            Err(DpapiCryptoError::Integrity | DpapiCryptoError::Decryption) => {}
            Err(e) => return Err(map_crypto(e)),
        }
    }
    let key = recovered.ok_or(PluginError::Locked)?;
    let password = decrypt_wlan_key_material(&profile.key_material, &key).map_err(map_crypto)?;
    if password.is_empty() || password.len() > 4096 || password.chars().any(char::is_control) {
        return Err(PluginError::InvalidSecret);
    }
    methods.sort_unstable();
    methods.dedup();
    let mut attributes = Map::new();
    for (k, v) in [
        ("profile_name", profile.profile_name),
        ("ssid_name", profile.ssid_name),
        ("authentication", profile.authentication),
        ("encryption", profile.encryption),
        ("key_type", profile.key_type),
    ] {
        attributes.insert(k.into(), v.map(Value::String).unwrap_or(Value::Null));
    }
    attributes.insert("password".into(), json!(password.as_str()));
    attributes.insert("secret_fields".into(), json!(["password"]));
    attributes.insert("state".into(), json!("recovered"));
    attributes.insert("recovery_authenticated".into(), json!(true));
    attributes.insert("masterkey_guid".into(), json!(blob_meta.masterkey_guid));
    attributes.insert("unlock_methods".into(), json!(methods));
    sink.artifact(Artifact {
        artifact_type: "network.wifi_secret".into(),
        category: "credential-access".into(),
        timestamp: None,
        attributes,
        provenance: Provenance {
            source,
            input_id: input.input_id.clone(),
            operation: "authenticated offline WLAN DPAPI recovery".into(),
            parser: PLUGIN_ID.into(),
            parser_version: PLUGIN_VERSION.into(),
            sha256: format!("{:x}", Sha256::digest(&bytes)),
        },
        sensitivity: "restricted".into(),
    })?;
    sink.progress(
        bytes.len() as u64,
        Some(bytes.len() as u64),
        "WLAN DPAPI authentication complete",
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
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.is_file() || m.file_type().is_symlink() || m.len() > limit {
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
/// Hives are only accepted from the same installation root as the WLAN profile.
/// The coordinator must additionally confine disk-image members to the same
/// filesystem object and reject ambiguous active hive matches.
fn staged_system_keys(
    input: &InputMessage,
    source: &str,
    master_source: &str,
    companion_sources: &Value,
    cancelled: &AtomicBool,
    extract: &impl Fn(&Path, &Path, &[PathBuf], &[PathBuf], &AtomicBool)
        -> Result<(Zeroizing<[u8; 20]>, Zeroizing<[u8; 20]>), PluginError>,
) -> Result<Option<(Zeroizing<[u8; 20]>, Zeroizing<[u8; 20]>)>, PluginError> {
    let lower = source.replace('\\', "/").to_ascii_lowercase();
    let lower = lower.trim_start_matches('/');
    let marker = "/programdata/microsoft/wlansvc/profiles/interfaces/";
    let root = if let Some(index) = lower.find(marker) {
        &lower[..index + 1]
    } else if lower.starts_with("programdata/microsoft/wlansvc/profiles/interfaces/") {
        ""
    } else {
        return Err(PluginError::InvalidContext);
    };
    if root.split('/').any(|part| part == "." || part == "..") {
        return Err(PluginError::InvalidContext);
    }
    let expected_master = format!("{root}windows/system32/microsoft/protect/s-1-5-18/user/");
    if !master_source.replace('\\', "/").to_ascii_lowercase().trim_start_matches('/').starts_with(&expected_master) {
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
        let Some(basename) = source_path.trim_start_matches('/').strip_prefix(&expected) else { continue };
        match basename {
            "system" if system.replace(staged).is_none() => {},
            "security" if security.replace(staged).is_none() => {},
            "system.log1" | "system.log2" | "security.log1" | "security.log2" => {
                if seen_logs.iter().any(|name| name == basename) { return Err(PluginError::InvalidContext); }
                seen_logs.push(basename.to_owned());
                if basename.starts_with("system.") { system_logs.push(staged.clone()); }
                else { security_logs.push(staged.clone()); }
            },
            "system" | "security" => return Err(PluginError::InvalidContext),
            _ => {},
        }
    }
    match (system, security) {
        (None, None) if system_logs.is_empty() && security_logs.is_empty() => Ok(None),
        (Some(system), Some(security)) => extract(
            system, security, &system_logs, &security_logs, cancelled,
        ).map(Some),
        _ => Err(PluginError::InvalidContext),
    }
}

fn source_path(i: &InputMessage) -> Result<String, PluginError> {
    i.metadata
        .get("source_path")
        .or_else(|| i.metadata.get("sourcePath"))
        .and_then(Value::as_str)
        .filter(|s| s.len() <= 4096 && !s.chars().any(char::is_control))
        .map(str::to_owned)
        .ok_or(PluginError::InvalidContext)
}
fn parse_profile(bytes: &[u8]) -> Result<Profile, PluginError> {
    let text = decode_text(bytes)?;
    let doc = Document::parse_with_options(
        &text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 8192,
        },
    )
    .map_err(|_| PluginError::Malformed)?;
    let root = doc.root_element();
    if root.tag_name().name() != "WLANProfile"
        || root.tag_name().namespace() != Some(WLAN_NS)
        || root
            .descendants()
            .any(|n| n.ancestors().take(33).count() > 32)
    {
        return Err(PluginError::Malformed);
    }
    let ssid = child(root, "SSIDConfig")?.and_then(|n| child(n, "SSID").ok().flatten());
    let security = child(root, "MSM")?
        .and_then(|n| child(n, "security").ok().flatten())
        .ok_or(PluginError::Malformed)?;
    let auth = child(security, "authEncryption")?;
    let shared = child(security, "sharedKey")?.ok_or(PluginError::Malformed)?;
    if text_field(shared, "protected")?.as_deref() != Some("true") {
        return Err(PluginError::Malformed);
    }
    let key_material = text_field(shared, "keyMaterial")?
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 1024 * 1024 * 2
                && s.len() % 2 == 0
                && s.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .ok_or(PluginError::Malformed)?;
    Ok(Profile {
        profile_name: text_field(root, "name")?,
        ssid_name: ssid.map(|n| text_field(n, "name")).transpose()?.flatten(),
        authentication: auth
            .map(|n| text_field(n, "authentication"))
            .transpose()?
            .flatten(),
        encryption: auth
            .map(|n| text_field(n, "encryption"))
            .transpose()?
            .flatten(),
        key_type: text_field(shared, "keyType")?,
        key_material,
    })
}
fn child<'a, 'i>(n: Node<'a, 'i>, name: &str) -> Result<Option<Node<'a, 'i>>, PluginError> {
    let mut m = n.children().filter(|c| {
        c.is_element() && c.tag_name().name() == name && c.tag_name().namespace() == Some(WLAN_NS)
    });
    let first = m.next();
    if m.next().is_some() {
        Err(PluginError::Malformed)
    } else {
        Ok(first)
    }
}
fn text_field(n: Node<'_, '_>, name: &str) -> Result<Option<String>, PluginError> {
    let Some(f) = child(n, name)? else {
        return Ok(None);
    };
    if f.children().any(|c| c.is_element()) {
        return Err(PluginError::Malformed);
    }
    let s: String = f
        .children()
        .filter_map(|c| c.text().filter(|_| c.is_text()))
        .collect();
    let s = s.trim();
    if s.len() > 4096
        || s.chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return Err(PluginError::Malformed);
    }
    Ok(Some(s.to_owned()))
}
fn decode_text(b: &[u8]) -> Result<Cow<'_, str>, PluginError> {
    if b.starts_with(&[0xff, 0xfe]) || b.starts_with(&[0xfe, 0xff]) {
        if b.len() % 2 != 0 {
            return Err(PluginError::Malformed);
        }
        let le = b[0] == 0xff;
        let payload = &b[2..];
        let mut out = String::with_capacity(payload.len() / 2);
        let iter = payload.chunks_exact(2).map(|p| {
            if le {
                u16::from_le_bytes([p[0], p[1]])
            } else {
                u16::from_be_bytes([p[0], p[1]])
            }
        });
        for decoded in char::decode_utf16(iter) {
            out.push(decoded.map_err(|_| PluginError::Malformed)?);
        }
        Ok(Cow::Owned(out))
    } else {
        std::str::from_utf8(b.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(b))
            .map(Cow::Borrowed)
            .map_err(|_| PluginError::Malformed)
    }
}
fn path_contains_ci(path: &str, needle_lower: &str) -> bool {
    let hay = path.as_bytes();
    let needle = needle_lower.as_bytes();
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    hay.windows(needle.len()).any(|window| {
        window.iter().zip(needle.iter()).all(|(&h, &n)| {
            let norm = if h == b'\\' { b'/' } else { h.to_ascii_lowercase() };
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
    let mut iter = path.split(['/', '\\']).filter(|v| !v.is_empty());
    while let Some(part) = iter.next() {
        if part.eq_ignore_ascii_case("Protect") {
            let sid = iter.next()?;
            if !valid_sid(sid) {
                return None;
            }
            let first = iter.next()?;
            let name = match iter.next() {
                None => first,
                Some(second) => {
                    if !first.eq_ignore_ascii_case("User") || iter.next().is_some() {
                        return None;
                    }
                    second
                }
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
        _ => PluginError::Malformed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn config_is_strict_and_redacted() {
        assert!(RecoveryConfig::from_json(&json!({})).is_ok());
        let e = RecoveryConfig::from_json(&json!({"dpapiPrekeyHex":"sentinel"}))
            .err()
            .unwrap();
        assert!(!e.to_string().contains("sentinel"));
    }
    #[test]
    fn contexts_accept_user_and_system_user_paths() {
        assert_eq!(masterkey_context("C:/Users/a/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/00000000-0000-0000-0000-000000000001").unwrap().0,"S-1-5-21-1");
        assert!(masterkey_context("C:/Windows/System32/Microsoft/Protect/S-1-5-18/User/00000000-0000-0000-0000-000000000001").is_some());
    }
    #[test]
    fn companion_sources_prefer_object_and_accept_array() {
        let p = Path::new("/staged/MASTER");
        assert_eq!(
            companion_source_path(&json!({"master":"original"}), p, 0),
            Some("original")
        );
        assert_eq!(
            companion_source_path(&json!(["future"]), p, 0),
            Some("future")
        );
    }
    #[test]
    fn auto_hives_require_the_exact_profile_installation() {
        let input = InputMessage {
            input_id: "test".into(), object_id: None,
            staged_path: PathBuf::from("profile.xml"),
            companions: vec![PathBuf::from("/staging/SYSTEM")],
            metadata: Map::new(),
        };
        let paths = json!({"SYSTEM": "Windows/System32/config/SYSTEM"});
        assert!(matches!(
            staged_system_keys(&input, "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/id/p.xml", "Windows/System32/Microsoft/Protect/S-1-5-18/User/master", &paths, &AtomicBool::new(false), &|_, _, _, _, _| unreachable!()),
            Err(PluginError::InvalidContext)
        ));
        let unrelated = json!({"SYSTEM": "Other/Windows/System32/config/SYSTEM"});
        assert!(staged_system_keys(&input, "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/id/p.xml", "Windows/System32/Microsoft/Protect/S-1-5-18/User/master", &unrelated, &AtomicBool::new(false), &|_, _, _, _, _| unreachable!()).unwrap().is_none());
    }
    #[test]
    fn synthetic_hive_handoff_selects_same_installation_keys_without_serializing_them() {
        // Synthetic, deliberately non-hive files: the extractor seam models a
        // verified SYSTEM/SECURITY pair. The separate account-secrets library
        // tests validate actual registry decoding; this tests path selection
        // and the transient prekey handoff, not a real hive parser fixture.
        let input = InputMessage {
            input_id: "test".into(), object_id: None,
            staged_path: PathBuf::from("profile.xml"),
            companions: vec![PathBuf::from("/staging/master"),
                PathBuf::from("/staging/SYSTEM"), PathBuf::from("/staging/SECURITY")],
            metadata: Map::new(),
        };
        let paths = json!({
            "master": "Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
            "SYSTEM": "Windows/System32/config/SYSTEM",
            "SECURITY": "Windows/System32/config/SECURITY",
        });
        let prekey: [u8; 20] = hex::decode("e71d3b00909db78ad315f60171cf4f0873ecb9fe")
            .unwrap().try_into().unwrap();
        let mut calls = 0;
        let (machine, user) = staged_system_keys(
            &input, "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/p.xml",
            "Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
            &paths, &AtomicBool::new(false),
            &|system, security, system_logs, security_logs, _| {
                assert_eq!(system, Path::new("/staging/SYSTEM"));
                assert_eq!(security, Path::new("/staging/SECURITY"));
                assert!(system_logs.is_empty() && security_logs.is_empty());
                Ok((Zeroizing::new([0x42; 20]), Zeroizing::new(prekey)))
            },
        ).unwrap().unwrap();
        calls += 1;
        let candidates = dpapi_system_prekey_candidates(&machine, &user);
        assert_eq!(*candidates.user, prekey);
        assert_eq!(calls, 1);
        let foreign = json!({
            "master": "Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
            "SYSTEM": "Other/Windows/System32/config/SYSTEM",
            "SECURITY": "Other/Windows/System32/config/SECURITY",
        });
        assert!(staged_system_keys(
            &input, "ProgramData/Microsoft/Wlansvc/Profiles/Interfaces/i/p.xml",
            "Windows/System32/Microsoft/Protect/S-1-5-18/User/master",
            &foreign, &AtomicBool::new(false), &|_, _, _, _, _| unreachable!(),
        ).unwrap().is_none());
    }
    #[test]
    fn rejects_plaintext_profile() {
        let x=br#"<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1"><name>x</name><MSM><security><sharedKey><protected>false</protected><keyMaterial>4141</keyMaterial></sharedKey></security></MSM></WLANProfile>"#;
        assert!(parse_profile(x).is_err());
    }
}
