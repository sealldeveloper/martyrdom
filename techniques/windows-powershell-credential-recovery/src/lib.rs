//! Narrow, opt-in, offline recovery of Windows PowerShell Export-Clixml credentials.
//! The coordinator must stage the exact Protect companion; neither key is emitted.
use std::{fs::File, io::Read, path::{Path, PathBuf}, sync::atomic::{AtomicBool, Ordering}};
use martyrdom_windows_dpapi::{decrypt_classic_dpapi_blob, decrypt_dpapi_masterkey_file, derive_dpapi_prekeys_from_nt_hash, derive_dpapi_prekeys_from_password, dpapi_system_prekey_candidates, parse_classic_dpapi_blob_metadata, parse_dpapi_masterkey_file};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.windows.powershell-credential-recovery";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_XML: u64 = 2 * 1024 * 1024;
const MAX_MASTERKEY: u64 = 1024 * 1024;
const MAX_SECRET: usize = 64 * 1024;
const CLIXML_NS: &str = "http://schemas.microsoft.com/powershell/2004/04";

#[derive(Clone, Deserialize)]
pub struct InputMessage {
    pub input_id: String,
    pub staged_path: PathBuf,
    #[serde(default)] pub companions: Vec<PathBuf>,
    #[serde(default)] pub metadata: Map<String, Value>,
}
#[derive(Serialize)]
pub struct Artifact {
    #[serde(rename = "type")] pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}
#[derive(Serialize)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
}
#[derive(Default, Serialize)]
pub struct ParseStats { pub artifacts: u64, pub warnings: u64, pub bytes_read: u64, pub recovered: u64, pub cancelled: bool }
pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str) -> Result<(), PluginError>;
}
#[derive(Default)] pub struct CollectingSink { pub artifacts: Vec<Artifact> }
impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> { self.artifacts.push(artifact); Ok(()) }
    fn progress(&mut self, _: u64, _: Option<u64>, _: &str) -> Result<(), PluginError> { Ok(()) }
}
pub struct RecoveryConfig {
    password: Option<Zeroizing<String>>,
    nt_hash: Option<Zeroizing<[u8; 16]>>,
    prekey: Option<Zeroizing<[u8; 20]>>,
    machine: Option<Zeroizing<[u8; 20]>>,
    user: Option<Zeroizing<[u8; 20]>>,
    max_input_bytes: u64,
}
impl RecoveryConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let o = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const KEYS: &[&str] = &["dpapiPassword", "dpapiNtHashHex", "dpapiPrekeyHex", "dpapiSystemMachineKeyHex", "dpapiSystemUserKeyHex", "maxInputBytes"];
        if o.keys().any(|k| !KEYS.contains(&k.as_str())) { return Err(PluginError::InvalidConfig); }
        let password = o.get("dpapiPassword").map(|v| {
            let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
            if s.is_empty() || s.len() > 1024 || s.contains('\0') { return Err(PluginError::InvalidConfig); }
            Ok(Zeroizing::new(s.to_owned()))
        }).transpose()?;
        let nt_hash = fixed::<16>(o.get("dpapiNtHashHex"))?.map(Zeroizing::new);
        let prekey = fixed::<20>(o.get("dpapiPrekeyHex"))?.map(Zeroizing::new);
        let machine = fixed::<20>(o.get("dpapiSystemMachineKeyHex"))?.map(Zeroizing::new);
        let user = fixed::<20>(o.get("dpapiSystemUserKeyHex"))?.map(Zeroizing::new);
        if password.is_none() && nt_hash.is_none() && prekey.is_none() && machine.is_none() && user.is_none() { return Err(PluginError::InvalidConfig); }
        let max_input_bytes = o.get("maxInputBytes").map_or(Some(MAX_XML), Value::as_u64).filter(|n| *n > 0 && *n <= MAX_XML).ok_or(PluginError::InvalidConfig)?;
        Ok(Self { password, nt_hash, prekey, machine, user, max_input_bytes })
    }
}
fn fixed<const N: usize>(v: Option<&Value>) -> Result<Option<[u8; N]>, PluginError> {
    let Some(v) = v else { return Ok(None) };
    let s = v.as_str().ok_or(PluginError::InvalidConfig)?;
    if s.len() != N*2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(PluginError::InvalidConfig); }
    Ok(Some(hex::decode(s).map_err(|_| PluginError::InvalidConfig)?.try_into().map_err(|_| PluginError::InvalidConfig)?))
}
#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid ephemeral PowerShell credential recovery configuration")] InvalidConfig,
    #[error("untrusted or ambiguous profile/companion context")] InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")] InputLimit,
    #[error("unsupported or malformed PowerShell CLIXML credential")] Malformed,
    #[error("exact referenced DPAPI master key not supplied")] MissingMasterkey,
    #[error("supplied material did not authenticate the credential")] Locked,
    #[error("operation cancelled")] Cancelled,
    #[error("protocol output exceeded limit")] OutputLimit,
    #[error("I/O failure")] Io(#[from] std::io::Error),
    #[error("JSON failure")] Json(#[from] serde_json::Error),
}
impl PluginError {
    pub fn code(&self) -> &'static str { match self { Self::InvalidConfig => "INVALID_CONFIG", Self::InvalidContext => "INVALID_CONTEXT", Self::InputLimit => "INPUT_LIMIT", Self::Malformed => "MALFORMED_CLIXML", Self::MissingMasterkey => "MASTERKEY_MISSING", Self::Locked => "DPAPI_LOCKED", Self::Cancelled => "CANCELLED", Self::OutputLimit => "OUTPUT_LIMIT", Self::Io(_) => "IO_ERROR", Self::Json(_) => "JSON_ERROR" } }
    pub fn recoverable(&self) -> bool { !matches!(self, Self::InvalidConfig | Self::OutputLimit | Self::Json(_)) }
}
fn check(cancelled: &AtomicBool) -> Result<(), PluginError> { if cancelled.load(Ordering::Relaxed) { Err(PluginError::Cancelled) } else { Ok(()) } }
fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit { return Err(PluginError::InputLimit); }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit { return Err(PluginError::InputLimit); }
    Ok(bytes)
}
fn parts(path: &str) -> Result<Vec<String>, PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) { return Err(PluginError::InvalidContext); }
    let normalized = path.replace('\\', "/");
    let parts: Vec<String> = normalized.split('/').filter(|p| !p.is_empty()).map(str::to_owned).collect();
    if parts.iter().any(|p| p == "." || p == "..") { return Err(PluginError::InvalidContext); }
    Ok(parts)
}
fn source_user(path: &str) -> Result<String, PluginError> {
    let p = parts(path)?;
    let u = p.iter().position(|v| v.eq_ignore_ascii_case("Users")).ok_or(PluginError::InvalidContext)?;
    if u+1 >= p.len() || p[u+1].is_empty() || p[u+1].len() > 256 { return Err(PluginError::InvalidContext); }
    Ok(p[u+1].to_ascii_lowercase())
}
fn guid(value: &str) -> Option<String> {
    let v = value.trim_matches(['{', '}']);
    (v.len() == 36 && v.bytes().enumerate().all(|(i, b)| if [8, 13, 18, 23].contains(&i) { b == b'-' } else { b.is_ascii_hexdigit() })).then(|| v.to_ascii_lowercase())
}
fn master_context(path: &str) -> Result<(String, String, String), PluginError> {
    let p = parts(path)?;
    let i = p.iter().position(|v| v.eq_ignore_ascii_case("Protect")).ok_or(PluginError::InvalidContext)?;
    if i < 2 || !p[i-1].eq_ignore_ascii_case("Microsoft") || i+3 != p.len() || i < 3 || !p[i-2].eq_ignore_ascii_case("Roaming") || !p[i-3].eq_ignore_ascii_case("AppData") { return Err(PluginError::InvalidContext); }
    let sid = &p[i+1];
    if sid.split('-').count() < 4 || !sid.starts_with("S-") || !sid[2..].split('-').all(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())) { return Err(PluginError::InvalidContext); }
    let user = source_user(path)?;
    Ok((user, sid.clone(), guid(&p[i+2]).ok_or(PluginError::InvalidContext)?))
}
fn companion_source<'a>(metadata: &'a Map<String, Value>, staged: &Path, index: usize) -> Result<&'a str, PluginError> {
    let value = metadata.get("companion_source_paths").ok_or(PluginError::InvalidContext)?;
    match value {
        Value::Array(v) => v.get(index).and_then(Value::as_str).ok_or(PluginError::InvalidContext),
        Value::Object(v) => {
            let name = staged.file_name().and_then(|s| s.to_str()).ok_or(PluginError::InvalidContext)?;
            let mut matches = v.iter().filter(|(key, _)| key.eq_ignore_ascii_case(name));
            let path = matches.next().and_then(|(_, path)| path.as_str()).ok_or(PluginError::InvalidContext)?;
            if matches.next().is_some() { return Err(PluginError::InvalidContext); }
            Ok(path)
        }
        _ => Err(PluginError::InvalidContext),
    }
}
fn clixml(xml: &str) -> Result<(Option<String>, Zeroizing<String>), PluginError> {
    // No DTD, entity expansion, namespaces, nested XML secret nodes, or references.
    let without_declaration = if xml.starts_with("<?xml ") {
        xml.split_once("?>").map(|(_, rest)| rest).ok_or(PluginError::Malformed)?
    } else { xml };
    if xml.contains("<!") || without_declaration.contains("<?") { return Err(PluginError::Malformed); }
    let doc = roxmltree::Document::parse_with_options(xml, roxmltree::ParsingOptions { allow_dtd: false, ..Default::default() }).map_err(|_| PluginError::Malformed)?;
    let root = doc.root_element();
    if root.tag_name().name() != "Objs" || root.tag_name().namespace() != Some(CLIXML_NS) { return Err(PluginError::Malformed); }
    let objects: Vec<_> = root.children().filter(|n| n.is_element()).collect();
    if objects.len() != 1 { return Err(PluginError::Malformed); }
    let obj = objects[0];
    if obj.tag_name().namespace() != Some(CLIXML_NS) { return Err(PluginError::Malformed); }
    if obj.tag_name().name() == "SS" {
        if obj.children().any(|n| n.is_element()) || obj.attributes().any(|a| a.name() != "N") { return Err(PluginError::Malformed); }
        return Ok((None, Zeroizing::new(obj.text().ok_or(PluginError::Malformed)?.to_owned())));
    }
    if obj.tag_name().name() != "Obj" { return Err(PluginError::Malformed); }
    let type_nodes: Vec<_> = obj.children().filter(|n| n.is_element() && n.tag_name().name() == "TN").collect();
    if type_nodes.len() != 1 || type_nodes[0].tag_name().namespace() != Some(CLIXML_NS) { return Err(PluginError::Malformed); }
    let types: Vec<_> = type_nodes[0].children().filter(|n| n.is_element()).collect();
    if types.len() != 2 || types.iter().any(|n| n.tag_name().name() != "T" || n.tag_name().namespace() != Some(CLIXML_NS) || n.children().any(|c| c.is_element())) || types[0].text() != Some("System.Management.Automation.PSCredential") || types[1].text() != Some("System.Object") { return Err(PluginError::Malformed); }
    let properties: Vec<_> = obj.children().filter(|n| n.is_element() && n.tag_name().name() == "Props").collect();
    if properties.len() != 1 || properties[0].tag_name().namespace() != Some(CLIXML_NS) { return Err(PluginError::Malformed); }
    let fields: Vec<_> = properties[0].children().filter(|n| n.is_element()).collect();
    if fields.len() != 2 || fields.iter().any(|f| f.tag_name().namespace() != Some(CLIXML_NS) || f.children().any(|n| n.is_element())) { return Err(PluginError::Malformed); }
    let username = fields.iter().find(|f| f.tag_name().name() == "S" && f.attribute("N") == Some("UserName")).ok_or(PluginError::Malformed)?;
    let password = fields.iter().find(|f| f.tag_name().name() == "SS" && f.attribute("N") == Some("Password")).ok_or(PluginError::Malformed)?;
    if fields.iter().any(|f| f.id() != username.id() && f.id() != password.id()) { return Err(PluginError::Malformed); }
    let name = username.text().ok_or(PluginError::Malformed)?;
    if name.is_empty() || name.len() > 4096 || name.chars().any(char::is_control) { return Err(PluginError::Malformed); }
    Ok((Some(name.to_owned()), Zeroizing::new(password.text().ok_or(PluginError::Malformed)?.to_owned())))
}
fn decode_xml(bytes: &[u8]) -> Result<Zeroizing<String>, PluginError> {
    if let Some(rest) = bytes.strip_prefix(&[0xff, 0xfe]) {
        if rest.len() % 2 != 0 { return Err(PluginError::Malformed); }
        let units = Zeroizing::new(rest.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>());
        return Ok(Zeroizing::new(String::from_utf16(&units).map_err(|_| PluginError::Malformed)?));
    }
    if bytes.starts_with(&[0xfe, 0xff]) { return Err(PluginError::Malformed); }
    let bytes = bytes.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(bytes);
    Ok(Zeroizing::new(std::str::from_utf8(bytes).map_err(|_| PluginError::Malformed)?.to_owned()))
}
fn utf16_secret(bytes: &[u8]) -> Result<Zeroizing<String>, PluginError> {
    if bytes.is_empty() || bytes.len() > MAX_SECRET || bytes.len() % 2 != 0 { return Err(PluginError::Malformed); }
    let units = Zeroizing::new(bytes.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>());
    let text = Zeroizing::new(String::from_utf16(&units).map_err(|_| PluginError::Malformed)?);
    if text.is_empty() || text.chars().any(|c| c == '\0') { return Err(PluginError::Malformed); }
    Ok(text)
}
pub fn recover_input(input: &InputMessage, config: &RecoveryConfig, cancelled: &AtomicBool, sink: &mut dyn ArtifactSink) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let source = input.metadata.get("source_path").and_then(Value::as_str).ok_or(PluginError::InvalidContext)?;
    let owner = source_user(source)?;
    let xml = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let text = decode_xml(&xml)?;
    let (username, encrypted) = clixml(&text)?;
    if encrypted.len() > MAX_XML as usize * 2 || encrypted.len() < 96 || encrypted.len() % 2 != 0 || !encrypted.bytes().all(|b| b.is_ascii_hexdigit()) { return Err(PluginError::Malformed); }
    let blob = Zeroizing::new(hex::decode(encrypted).map_err(|_| PluginError::Malformed)?);
    let referenced = parse_classic_dpapi_blob_metadata(&blob).map_err(|_| PluginError::Malformed)?.masterkey_guid;
    if input.companions.len() != 1 { return Err(PluginError::MissingMasterkey); }
    let companion = &input.companions[0];
    let companion_path = companion_source(&input.metadata, companion, 0)?;
    let (companion_user, sid, filename_guid) = master_context(companion_path)?;
    if companion_user != owner || filename_guid != referenced || companion.file_name().and_then(|s| s.to_str()).and_then(guid).as_deref() != Some(filename_guid.as_str()) { return Err(PluginError::InvalidContext); }
    let mk_bytes = Zeroizing::new(read_bounded(companion, MAX_MASTERKEY)?);
    let mk = parse_dpapi_masterkey_file(&mk_bytes).map_err(|_| PluginError::Malformed)?;
    if guid(&mk.guid).as_deref() != Some(filename_guid.as_str()) { return Err(PluginError::InvalidContext); }
    let mut candidates: Vec<(&str, Zeroizing<[u8;20]>)> = Vec::new();
    if let Some(key) = &config.prekey { candidates.push(("supplied_prekey", Zeroizing::new(**key))); }
    if let Some(password) = &config.password {
        let keys = derive_dpapi_prekeys_from_password(password, &sid).map_err(|_| PluginError::InvalidConfig)?;
        candidates.extend([("password_local", keys.local), ("password_domain", keys.domain), ("password_protected_user", keys.protected_user)]);
    }
    if let Some(hash) = &config.nt_hash {
        let keys = derive_dpapi_prekeys_from_nt_hash(hash, &sid).map_err(|_| PluginError::InvalidConfig)?;
        candidates.extend([("nt_hash_domain", keys.domain), ("nt_hash_protected_user", keys.protected_user)]);
    }
    if config.machine.is_some() || config.user.is_some() {
        let keys = dpapi_system_prekey_candidates(&config.machine.as_deref().copied().unwrap_or([0;20]), &config.user.as_deref().copied().unwrap_or([0;20]));
        if config.machine.is_some() { candidates.push(("dpapi_system_machine", keys.machine)); }
        if config.user.is_some() { candidates.push(("dpapi_system_user", keys.user)); }
    }
    let mut plaintext = None;
    let mut methods = Vec::new();
    for (method, candidate) in candidates {
        check(cancelled)?;
        if let Ok(master) = decrypt_dpapi_masterkey_file(&mk_bytes, &candidate) {
            if let Ok(value) = decrypt_classic_dpapi_blob(&blob, &master.key, None) {
                let decoded = utf16_secret(&value)?;
                if plaintext.as_ref().is_some_and(|existing: &Zeroizing<String>| existing != &decoded) { return Err(PluginError::InvalidContext); }
                plaintext = Some(decoded);
                methods.push(method);
            }
        }
    }
    let plaintext = plaintext.ok_or(PluginError::Locked)?;
    let mut attributes = Map::new();
    attributes.insert("credential_kind".into(), json!(if username.is_some() { "powershell_pscredential" } else { "powershell_securestring" }));
    attributes.insert("state".into(), json!("recovered"));
    attributes.insert("recovery_authenticated".into(), json!(true));
    attributes.insert("masterkey_guid".into(), json!(referenced));
    attributes.insert("unlock_methods".into(), json!(methods));
    if let Some(username) = username {
        attributes.insert("username".into(), json!(username));
        attributes.insert("secret_fields".into(), json!(["username", "secret"]));
    } else { attributes.insert("secret_fields".into(), json!(["secret"])); }
    attributes.insert("secret".into(), json!(plaintext.as_str()));
    sink.artifact(Artifact {
        artifact_type: "os.account_credential".into(), category: "credential-access".into(), timestamp: None,
        attributes,
        provenance: Provenance { source: source.to_owned(), input_id: input.input_id.clone(), operation: "authenticated offline PowerShell CLIXML DPAPI recovery".into(), parser: PLUGIN_ID.into(), parser_version: PLUGIN_VERSION.into(), sha256: format!("{:x}", Sha256::digest(&xml)) },
        sensitivity: "secret".into(),
    })?;
    check(cancelled)?;
    sink.progress(xml.len() as u64, Some(xml.len() as u64), "PowerShell credential authentication complete")?;
    Ok(ParseStats { artifacts: 1, recovered: 1, bytes_read: xml.len() as u64, ..Default::default() })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_clixml_shapes() {
        let xml = include_str!("../tests/fixtures/pscredential.clixml");
        let (username, secret) = clixml(xml).unwrap();
        assert_eq!(username.as_deref(), Some("alice&bob"));
        assert_eq!(secret.as_str(), "010203");
        let (username, secret) = clixml("<Objs xmlns=\"http://schemas.microsoft.com/powershell/2004/04\"><SS>010203</SS></Objs>").unwrap();
        assert_eq!(username, None);
        assert_eq!(secret.as_str(), "010203");
        assert!(clixml("<!DOCTYPE Objs [<!ENTITY x 'password'>]><Objs><SS>&x;</SS></Objs>").is_err());
        assert!(clixml("<Objs><SS>ok</SS><SS>other</SS></Objs>").is_err());
        assert!(clixml(&xml.replace("PSCredential", "NotCredential")).is_err());
        assert!(clixml(&xml.replace("http://schemas.microsoft.com/powershell/2004/04", "https://untrusted.invalid/")).is_err());
        assert!(clixml(&xml.replace("<SS N=\"Password\">", "<S N=\"Password\">" )).is_err());
    }
    #[test]
    fn utf16_and_profile_identity_are_strict() {
        assert_eq!(utf16_secret(&[b'p', 0, b'w', 0]).unwrap().as_str(), "pw");
        assert_eq!(decode_xml(&[0xff, 0xfe, b'<', 0, b'/', 0, b'>', 0]).unwrap().as_str(), "</>");
        assert!(decode_xml(&[0xff, 0xfe, 0x00]).is_err());
        assert!(utf16_secret(b"p").is_err());
        assert!(utf16_secret(&[0, 0]).is_err());
        assert_eq!(master_context("C:/Users/Alice/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6").unwrap().0, "alice");
        assert!(master_context("C:/Users/Bob/AppData/Roaming/Microsoft/Protect/S-1-5-21-1/../5e9ff133-40e3-4abe-8a2e-2b4e62bd0cc6").is_err());
    }
}
