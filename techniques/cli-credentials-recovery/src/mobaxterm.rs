//! Offline MobaXterm saved session and credential recovery.
//!
//! Supports:
//! - `MobaXterm.ini` (`[Bookmarks*]`, `[Passwords]`, `[Credentials]`, `[Misc]`)
//! - `NTUSER.DAT\Software\Mobatek\MobaXterm` (`Bookmarks*`, `P`, `C`, `M`, `SessionP`)
//! - Documented MobaXterm `VariantBase64` + 2-byte rolling keystream (`mobaxtermSessionP`)
//! - Documented MobaXterm AES-256-CBC with SHA-512 key derivation (`mobaxtermMasterPassword`)

use crate::{
    Artifact, ArtifactSink, InputMessage, MAX_ENTRIES_PER_FILE, MAX_MOBAXTERM_INI_BYTES,
    ParseStats, PluginError, RecoveryConfig, check, decode_text, hash_file_streaming,
    make_provenance, read_bounded, sha256_hex,
};
use aes::Aes256;
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use cbc::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use notatin::{
    cell_key_node::CellKeyNode, cell_value::CellValue, parser_builder::ParserBuilder,
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha512};
use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
};
use zeroize::Zeroizing;

const MAX_LINE_BYTES: usize = (isize::MAX - 1) as usize;
const MAX_LOG_BYTES: u64 = (i64::MAX - 1) as u64;
const MAX_LOGS: usize = 2;
const MAX_VALUE_BYTES: usize = 64 * 1024;
const MOBAXTERM_REG_PATH: &str = r"Software\Mobatek\MobaXterm";

const VARIANT_B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const ROLLING_INIT_KEY: u16 = 0x0D6F;
const ROLLING_MULT: u16 = 0xCE6D;
const ROLLING_ADD: u16 = 0x58BF;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MobaStorageFormat {
    Ini,
    NtuserRegistry,
}

impl MobaStorageFormat {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ini => "mobaxterm_ini",
            Self::NtuserRegistry => "windows_registry_ntuser",
        }
    }

    fn operation(self) -> &'static str {
        match self {
            Self::Ini => "offline MobaXterm.ini session and credential recovery",
            Self::NtuserRegistry => "offline NTUSER.DAT MobaXterm session and credential recovery",
        }
    }
}

struct MobaSession {
    session_name: String,
    folder: Option<String>,
    protocol: String,
    host_name: Option<String>,
    port_number: Option<u16>,
    user_name: Option<String>,
    registry_key_path: Option<String>,
    timestamp: Option<String>,
}

struct MobaCredentialEntry {
    kind: &'static str,
    entry_name: String,
    username: Option<String>,
    host: Option<String>,
    ciphertext: Zeroizing<String>,
    registry_key_path: Option<String>,
    timestamp: Option<String>,
}

#[derive(Default)]
struct ParsedMobaStore {
    has_session_p: bool,
    master_password_enabled: bool,
    sessions: Vec<MobaSession>,
    credentials: Vec<MobaCredentialEntry>,
}

enum MobaDecryptOutcome {
    SecretRequired,
    DecryptionFailed,
    Recovered {
        plaintext: Zeroizing<String>,
        method: &'static str,
        authenticated: bool,
    },
}

pub fn recover_mobaxterm_ini(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let limit = config.effective_file_limit(MAX_MOBAXTERM_INI_BYTES);
    let raw = Zeroizing::new(read_bounded(&input.staged_path, limit)?);
    let bytes_read = raw.len() as u64;
    let sha256 = sha256_hex(&raw);

    let text = decode_text(&raw)?;
    let store = parse_mobaxterm_ini(&text, cancelled)?;

    emit_mobaxterm_store(
        store,
        MobaStorageFormat::Ini,
        source,
        &input.input_id,
        &sha256,
        bytes_read,
        config,
        cancelled,
        sink,
    )
}

pub fn recover_ntuser_hive(
    input: &InputMessage,
    source: &str,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check(cancelled)?;
    let limit = config.effective_hive_limit();
    let (store, bytes_read) = parse_ntuser_mobaxterm(
        &input.staged_path,
        &input.companions,
        limit,
        cancelled,
    )?;

    if store.sessions.is_empty() && store.credentials.is_empty() {
        sink.progress(bytes_read, Some(bytes_read), "No MobaXterm registry entries found")?;
        return Ok(ParseStats {
            artifacts: 0,
            warnings: 0,
            bytes_read,
            recovered: 0,
            cancelled: false,
        });
    }

    let sha256 = hash_file_streaming(&input.staged_path, limit, cancelled)?;
    emit_mobaxterm_store(
        store,
        MobaStorageFormat::NtuserRegistry,
        source,
        &input.input_id,
        &sha256,
        bytes_read,
        config,
        cancelled,
        sink,
    )
}

#[allow(clippy::too_many_arguments)]
fn emit_mobaxterm_store(
    store: ParsedMobaStore,
    format: MobaStorageFormat,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    config: &RecoveryConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };

    for session in store.sessions {
        check(cancelled)?;
        let mut attrs = Map::new();
        attrs.insert("application".into(), json!("MobaXterm"));
        attrs.insert("storage_format".into(), json!(format.as_str()));
        attrs.insert("session_name".into(), json!(session.session_name));
        attrs.insert(
            "folder".into(),
            session.folder.map(Value::String).unwrap_or(Value::Null),
        );
        attrs.insert("protocol".into(), json!(session.protocol));
        attrs.insert(
            "host_name".into(),
            session.host_name.map(Value::String).unwrap_or(Value::Null),
        );
        attrs.insert(
            "port_number".into(),
            session
                .port_number
                .map(|p| json!(p))
                .unwrap_or(Value::Null),
        );
        attrs.insert(
            "user_name".into(),
            session.user_name.map(Value::String).unwrap_or(Value::Null),
        );
        if let Some(ref kp) = session.registry_key_path {
            attrs.insert("registry_key_path".into(), json!(kp));
        }

        sink.artifact(Artifact {
            artifact_type: "remote.saved_session".into(),
            category: "remote-access".into(),
            timestamp: session.timestamp,
            attributes: attrs,
            provenance: make_provenance(source, input_id, format.operation(), sha256),
            sensitivity: "private".into(),
        })?;
        stats.artifacts += 1;
    }

    for cred in store.credentials {
        check(cancelled)?;
        let outcome = decrypt_mobaxterm_credential(cred.ciphertext.as_str(), config);

        let mut attrs = Map::new();
        attrs.insert("app".into(), json!("mobaxterm"));
        attrs.insert("credential_kind".into(), json!(cred.kind));
        attrs.insert("source_store".into(), json!(format.as_str()));
        attrs.insert("entry_name".into(), json!(cred.entry_name));
        attrs.insert("has_session_p".into(), json!(store.has_session_p));
        attrs.insert(
            "master_password_enabled".into(),
            json!(store.master_password_enabled),
        );
        if let Some(ref u) = cred.username {
            attrs.insert("username".into(), json!(u));
        }
        if let Some(ref h) = cred.host {
            attrs.insert("host".into(), json!(h));
        }
        if let Some(ref kp) = cred.registry_key_path {
            attrs.insert("registry_key_path".into(), json!(kp));
        }

        let sensitivity = match outcome {
            MobaDecryptOutcome::SecretRequired => {
                attrs.insert("decryption_state".into(), json!("secret_required"));
                attrs.insert("decryption_authenticated".into(), json!(false));
                "private"
            }
            MobaDecryptOutcome::DecryptionFailed => {
                attrs.insert("decryption_state".into(), json!("decryption_failed"));
                attrs.insert("decryption_authenticated".into(), json!(false));
                stats.warnings += 1;
                "private"
            }
            MobaDecryptOutcome::Recovered {
                plaintext,
                method,
                authenticated,
            } => {
                attrs.insert("decryption_state".into(), json!("recovered"));
                attrs.insert("decryption_method".into(), json!(method));
                attrs.insert("decryption_authenticated".into(), json!(authenticated));
                attrs.insert("secret".into(), json!(plaintext.as_str()));
                attrs.insert("secret_fields".into(), json!(["secret"]));
                stats.recovered += 1;
                drop(plaintext);
                "secret"
            }
        };

        sink.artifact(Artifact {
            artifact_type: "app.credential".into(),
            category: "credential-access".into(),
            timestamp: cred.timestamp,
            attributes: attrs,
            provenance: make_provenance(source, input_id, format.operation(), sha256),
            sensitivity: sensitivity.into(),
        })?;
        stats.artifacts += 1;
    }

    sink.progress(bytes_read, Some(bytes_read), "MobaXterm recovery complete")?;
    Ok(stats)
}

fn parse_mobaxterm_ini(text: &str, cancelled: &AtomicBool) -> Result<ParsedMobaStore, PluginError> {
    let mut store = ParsedMobaStore::default();
    let mut current_section = String::new();
    let mut current_folder: Option<String> = None;

    for raw_line in text.lines() {
        check(cancelled)?;
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(PluginError::Malformed);
        }
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            current_section = trimmed[1..trimmed.len() - 1].trim().to_owned();
            current_folder = None;
            continue;
        }
        let Some((raw_k, raw_v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = raw_k.trim();
        let val = raw_v.trim();
        if key.is_empty() {
            continue;
        }

        let sec_lower = current_section.to_ascii_lowercase();
        if sec_lower == "misc" {
            if key.eq_ignore_ascii_case("SessionP") && !val.is_empty() {
                store.has_session_p = true;
            } else if key.eq_ignore_ascii_case("MasterPassword")
                || key.eq_ignore_ascii_case("UseMasterPassword")
            {
                if val == "1" || val.eq_ignore_ascii_case("true") {
                    store.master_password_enabled = true;
                }
            }
        } else if sec_lower == "bookmarks" || sec_lower.starts_with("bookmarks_") {
            if key.eq_ignore_ascii_case("SubRep") {
                current_folder = (!val.is_empty()).then(|| val.to_owned());
                continue;
            }
            if key.eq_ignore_ascii_case("ImgNum") {
                continue;
            }
            if store.sessions.len() >= MAX_ENTRIES_PER_FILE {
                return Err(PluginError::EntryLimit);
            }
            if let Some(session) = parse_bookmark_value(key, val, current_folder.clone(), None, None)
            {
                store.sessions.push(session);
            }
        } else if sec_lower == "passwords" {
            if val.is_empty() {
                continue;
            }
            if store.credentials.len() >= MAX_ENTRIES_PER_FILE {
                return Err(PluginError::EntryLimit);
            }
            let (username, host) = parse_password_entry_name(key);
            store.credentials.push(MobaCredentialEntry {
                kind: "mobaxterm_password",
                entry_name: key.to_owned(),
                username,
                host,
                ciphertext: Zeroizing::new(val.to_owned()),
                registry_key_path: None,
                timestamp: None,
            });
        } else if sec_lower == "credentials" {
            if val.is_empty() {
                continue;
            }
            if store.credentials.len() >= MAX_ENTRIES_PER_FILE {
                return Err(PluginError::EntryLimit);
            }
            let (username, cipher) = match val.split_once(':') {
                Some((u, c)) if !c.is_empty() => ((!u.is_empty()).then(|| u.to_owned()), c),
                _ => (None, val),
            };
            store.credentials.push(MobaCredentialEntry {
                kind: "mobaxterm_credential",
                entry_name: key.to_owned(),
                username,
                host: None,
                ciphertext: Zeroizing::new(cipher.to_owned()),
                registry_key_path: None,
                timestamp: None,
            });
        }
    }

    Ok(store)
}

fn parse_bookmark_value(
    session_name: &str,
    value: &str,
    folder: Option<String>,
    registry_key_path: Option<String>,
    timestamp: Option<String>,
) -> Option<MobaSession> {
    // MobaXterm bookmark format: `#<icon_id>#<protocol>%<host>%<port>%<user>%...#<terminal>#...`
    let connection_block = if let Some(rest) = value.strip_prefix('#') {
        let (_icon, after_icon) = rest.split_once('#')?;
        after_icon.split('#').next().unwrap_or(after_icon)
    } else if value.contains('%') {
        value.split('#').next().unwrap_or(value)
    } else {
        return None;
    };

    let fields: Vec<&str> = connection_block.split('%').collect();
    let proto_raw = fields.first().copied().unwrap_or("").trim();
    if proto_raw.is_empty() {
        return None;
    }

    let protocol = match proto_raw {
        "0" => "SSH",
        "1" => "Telnet",
        "2" => "Rsh",
        "3" => "Xdmcp",
        "4" => "RDP",
        "5" => "VNC",
        "6" => "FTP",
        "7" => "SFTP",
        "8" => "Serial",
        "9" => "File",
        "10" => "Shell",
        "11" => "Browser",
        "12" => "Mosh",
        "13" => "S3",
        "14" => "WSL",
        other => {
            if other.chars().all(|c| c.is_ascii_alphanumeric()) {
                other
            } else {
                "Unknown"
            }
        }
    }
    .to_owned();

    let field = |idx: usize| -> Option<String> {
        fields
            .get(idx)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };

    let (host_name, port_number, user_name) = match proto_raw {
        "0" | "1" | "2" | "4" | "6" | "7" | "12" => {
            let host = field(1);
            let port = field(2).and_then(|s| s.parse::<u16>().ok());
            let user = field(3);
            (host, port, user)
        }
        "5" => {
            let host = field(1);
            let port = field(2).and_then(|s| s.parse::<u16>().ok());
            (host, port, None)
        }
        "3" => (field(1), None, None),
        _ => (field(1), field(2).and_then(|s| s.parse::<u16>().ok()), field(3)),
    };

    Some(MobaSession {
        session_name: session_name.to_owned(),
        folder,
        protocol,
        host_name,
        port_number,
        user_name,
        registry_key_path,
        timestamp,
    })
}

fn parse_password_entry_name(name: &str) -> (Option<String>, Option<String>) {
    // Pattern 1: `user@host` or `user@host:port`
    if let Some((u, h)) = name.split_once('@') {
        if !u.is_empty() && !h.is_empty() {
            return (Some(u.to_owned()), Some(h.to_owned()));
        }
    }
    // Pattern 2: `host (user)`
    if let Some(open) = name.rfind('(') {
        if let Some(close) = name.rfind(')') {
            if close > open + 1 {
                let host = name[..open].trim();
                let user = name[open + 1..close].trim();
                if !host.is_empty() && !user.is_empty() {
                    return (Some(user.to_owned()), Some(host.to_owned()));
                }
            }
        }
    }
    (None, None)
}

fn parse_ntuser_mobaxterm(
    path: &Path,
    companions: &[PathBuf],
    max_hive_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(ParsedMobaStore, u64), PluginError> {
    check(cancelled)?;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    let file_size = meta.len();
    if file_size > max_hive_bytes {
        return Err(PluginError::InputLimit);
    }
    if file_size < 4096 {
        return Err(PluginError::Malformed);
    }
    {
        let mut f = File::open(path)?;
        let mut magic = [0u8; 4];
        f.read_exact(&mut magic)?;
        if &magic != b"regf" {
            return Err(PluginError::Malformed);
        }
    }

    let logs = collect_transaction_logs(companions)?;
    let mut builder = ParserBuilder::from_path(path.to_path_buf());
    for log in logs {
        builder.with_transaction_log(log);
    }
    builder.recover_deleted(false);
    let mut parser = builder.build().map_err(|_| PluginError::Malformed)?;

    let mut store = ParsedMobaStore::default();
    let Some(mut root_key) = parser
        .get_key(MOBAXTERM_REG_PATH, false)
        .map_err(|_| PluginError::Malformed)?
    else {
        return Ok((store, file_size));
    };

    for value in root_key.value_iter() {
        let name = value.detail.value_name();
        if name.eq_ignore_ascii_case("SessionP") {
            if cell_to_string(&value.get_content().0).is_some() {
                store.has_session_p = true;
            }
        }
    }

    let subkeys = root_key.read_sub_keys(&mut parser);
    for subkey in subkeys {
        check(cancelled)?;
        let key_name = subkey.key_name.clone();
        let key_lower = key_name.to_ascii_lowercase();
        let pretty_path = subkey
            .get_pretty_path()
            .trim_start_matches('\\')
            .to_owned();
        let ts = Some(
            subkey
                .last_key_written_date_and_time()
                .format("%Y-%m-%dT%H:%M:%SZ")
                .to_string(),
        );

        if key_lower == "m" {
            if subkey.value_iter().next().is_some() {
                store.master_password_enabled = true;
            }
        } else if key_lower == "p" || key_lower == "passwords" {
            for value in subkey.value_iter() {
                check(cancelled)?;
                if store.credentials.len() >= MAX_ENTRIES_PER_FILE {
                    return Err(PluginError::EntryLimit);
                }
                let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
                if declared > MAX_VALUE_BYTES {
                    continue;
                }
                let entry_name = value.detail.value_name();
                if entry_name.is_empty() {
                    continue;
                }
                let Some(cipher) = cell_to_string(&value.get_content().0) else {
                    continue;
                };
                let (username, host) = parse_password_entry_name(&entry_name);
                store.credentials.push(MobaCredentialEntry {
                    kind: "mobaxterm_password",
                    entry_name,
                    username,
                    host,
                    ciphertext: Zeroizing::new(cipher),
                    registry_key_path: Some(pretty_path.clone()),
                    timestamp: ts.clone(),
                });
            }
        } else if key_lower == "c" || key_lower == "credentials" {
            for value in subkey.value_iter() {
                check(cancelled)?;
                if store.credentials.len() >= MAX_ENTRIES_PER_FILE {
                    return Err(PluginError::EntryLimit);
                }
                let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
                if declared > MAX_VALUE_BYTES {
                    continue;
                }
                let entry_name = value.detail.value_name();
                if entry_name.is_empty() {
                    continue;
                }
                let Some(raw_val) = cell_to_string(&value.get_content().0) else {
                    continue;
                };
                let (username, cipher) = match raw_val.split_once(':') {
                    Some((u, c)) if !c.is_empty() => ((!u.is_empty()).then(|| u.to_owned()), c),
                    _ => (None, raw_val.as_str()),
                };
                store.credentials.push(MobaCredentialEntry {
                    kind: "mobaxterm_credential",
                    entry_name,
                    username,
                    host: None,
                    ciphertext: Zeroizing::new(cipher.to_owned()),
                    registry_key_path: Some(pretty_path.clone()),
                    timestamp: ts.clone(),
                });
            }
        } else if key_lower == "bookmarks" || key_lower.starts_with("bookmarks_") {
            let folder = read_string_value(&subkey, "SubRep");
            for value in subkey.value_iter() {
                check(cancelled)?;
                let vname = value.detail.value_name();
                if vname.is_empty()
                    || vname.eq_ignore_ascii_case("SubRep")
                    || vname.eq_ignore_ascii_case("ImgNum")
                {
                    continue;
                }
                let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
                if declared > MAX_VALUE_BYTES {
                    continue;
                }
                let Some(raw_val) = cell_to_string(&value.get_content().0) else {
                    continue;
                };
                if store.sessions.len() >= MAX_ENTRIES_PER_FILE {
                    return Err(PluginError::EntryLimit);
                }
                if let Some(session) = parse_bookmark_value(
                    &vname,
                    &raw_val,
                    folder.clone(),
                    Some(pretty_path.clone()),
                    ts.clone(),
                ) {
                    store.sessions.push(session);
                }
            }
        }
    }

    Ok((store, file_size))
}

fn collect_transaction_logs(companions: &[PathBuf]) -> Result<Vec<PathBuf>, PluginError> {
    let mut logs = Vec::new();
    for path in companions {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !lower.ends_with(".log1") && !lower.ends_with(".log2") {
            continue;
        }
        if logs.len() >= MAX_LOGS {
            return Err(PluginError::InvalidContext);
        }
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(PluginError::UnsupportedInput);
        }
        if meta.len() > MAX_LOG_BYTES {
            return Err(PluginError::InputLimit);
        }
        logs.push(path.clone());
    }
    Ok(logs)
}

fn read_string_value(key: &CellKeyNode, wanted: &str) -> Option<String> {
    key.value_iter().find_map(|value| {
        if !value.detail.value_name().eq_ignore_ascii_case(wanted) {
            return None;
        }
        let declared = (value.detail.data_size_raw() & 0x7FFF_FFFF) as usize;
        if declared > MAX_VALUE_BYTES {
            return None;
        }
        cell_to_string(&value.get_content().0)
    })
}

fn cell_to_string(val: &CellValue) -> Option<String> {
    let s = match val {
        CellValue::String(s) => s.trim_end_matches('\0').to_owned(),
        CellValue::Binary(b) => {
            if b.is_empty() || !b.len().is_multiple_of(2) || b.len() > MAX_VALUE_BYTES {
                return None;
            }
            let units = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]));
            let mut out = String::new();
            for ch in char::decode_utf16(units) {
                out.push(ch.ok()?);
            }
            out.trim_end_matches('\0').to_owned()
        }
        _ => return None,
    };
    if s.is_empty() || s.len() > MAX_VALUE_BYTES {
        None
    } else {
        Some(s)
    }
}

fn decrypt_mobaxterm_credential(ciphertext: &str, config: &RecoveryConfig) -> MobaDecryptOutcome {
    let master = config.mobaxterm_master_password();
    let session_p = config.mobaxterm_session_p();
    if master.is_none() && session_p.is_none() {
        return MobaDecryptOutcome::SecretRequired;
    }

    if let Some(mp) = master {
        if let Ok(plain) = decrypt_master_password_aes256_cbc(mp, ciphertext) {
            return MobaDecryptOutcome::Recovered {
                plaintext: plain,
                method: "mobaxterm_master_password_aes256_cbc",
                authenticated: false,
            };
        }
    }

    if let Some(sp) = session_p {
        if let Ok(plain) = decrypt_syskey_rolling(sp, ciphertext) {
            return MobaDecryptOutcome::Recovered {
                plaintext: plain,
                method: "mobaxterm_syskey_rolling",
                authenticated: false,
            };
        }
    }

    MobaDecryptOutcome::DecryptionFailed
}

/// Encodes bytes using MobaXterm's documented `VariantBase64` (little-endian 24-bit chunks, no `=` padding).
pub fn variant_base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let v = (chunk[0] as u32) | ((chunk[1] as u32) << 8) | ((chunk[2] as u32) << 16);
        out.push(VARIANT_B64_ALPHABET[(v & 0x3F) as usize] as char);
        out.push(VARIANT_B64_ALPHABET[((v >> 6) & 0x3F) as usize] as char);
        out.push(VARIANT_B64_ALPHABET[((v >> 12) & 0x3F) as usize] as char);
        out.push(VARIANT_B64_ALPHABET[((v >> 18) & 0x3F) as usize] as char);
    }
    match chunks.remainder() {
        [b0] => {
            let v = *b0 as u32;
            out.push(VARIANT_B64_ALPHABET[(v & 0x3F) as usize] as char);
            out.push(VARIANT_B64_ALPHABET[((v >> 6) & 0x3F) as usize] as char);
        }
        [b0, b1] => {
            let v = (*b0 as u32) | ((*b1 as u32) << 8);
            out.push(VARIANT_B64_ALPHABET[(v & 0x3F) as usize] as char);
            out.push(VARIANT_B64_ALPHABET[((v >> 6) & 0x3F) as usize] as char);
            out.push(VARIANT_B64_ALPHABET[((v >> 12) & 0x3F) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Decodes MobaXterm's documented `VariantBase64`.
pub fn variant_base64_decode(input: &str) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 == 1 {
        return Err(PluginError::Malformed);
    }
    let mut out = Zeroizing::new(Vec::with_capacity((bytes.len() * 3) / 4));
    let mut chunks = bytes.chunks_exact(4);
    for chunk in &mut chunks {
        let v0 = decode_b64_char(chunk[0])? as u32;
        let v1 = decode_b64_char(chunk[1])? as u32;
        let v2 = decode_b64_char(chunk[2])? as u32;
        let v3 = decode_b64_char(chunk[3])? as u32;
        let v = v0 | (v1 << 6) | (v2 << 12) | (v3 << 18);
        out.push((v & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push(((v >> 16) & 0xFF) as u8);
    }
    match chunks.remainder() {
        [] => {}
        [c0, c1] => {
            let v0 = decode_b64_char(*c0)? as u32;
            let v1 = decode_b64_char(*c1)? as u32;
            let v = v0 | (v1 << 6);
            out.push((v & 0xFF) as u8);
        }
        [c0, c1, c2] => {
            let v0 = decode_b64_char(*c0)? as u32;
            let v1 = decode_b64_char(*c1)? as u32;
            let v2 = decode_b64_char(*c2)? as u32;
            let v = v0 | (v1 << 6) | (v2 << 12);
            out.push((v & 0xFF) as u8);
            out.push(((v >> 8) & 0xFF) as u8);
        }
        _ => return Err(PluginError::Malformed),
    }
    Ok(out)
}

fn decode_b64_char(b: u8) -> Result<u8, PluginError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(PluginError::Malformed),
    }
}

fn derive_rolling_key(session_p: &str) -> u16 {
    let mut key = ROLLING_INIT_KEY;
    for &b in session_p.as_bytes() {
        key = key
            .wrapping_add(b as u16)
            .wrapping_mul(ROLLING_MULT)
            .wrapping_add(ROLLING_ADD);
    }
    key
}

/// Encrypts a password using MobaXterm's VariantBase64 + 2-byte rolling keystream.
pub fn encrypt_syskey_rolling(session_p: &str, plaintext: &str) -> String {
    let mut key = derive_rolling_key(session_p);
    let mut cipher = Zeroizing::new(Vec::with_capacity(plaintext.len()));
    for &b in plaintext.as_bytes() {
        let c = b ^ ((key >> 8) as u8);
        cipher.push(c);
        key = (c as u16)
            .wrapping_add(key)
            .wrapping_mul(ROLLING_MULT)
            .wrapping_add(ROLLING_ADD);
    }
    variant_base64_encode(&cipher)
}

/// Decrypts a password using MobaXterm's VariantBase64 + 2-byte rolling keystream.
pub fn decrypt_syskey_rolling(
    session_p: &str,
    ciphertext: &str,
) -> Result<Zeroizing<String>, PluginError> {
    let raw = variant_base64_decode(ciphertext)?;
    let mut key = derive_rolling_key(session_p);
    let mut plain = Zeroizing::new(Vec::with_capacity(raw.len()));
    for &c in raw.iter() {
        let p = c ^ ((key >> 8) as u8);
        plain.push(p);
        key = (c as u16)
            .wrapping_add(key)
            .wrapping_mul(ROLLING_MULT)
            .wrapping_add(ROLLING_ADD);
    }
    validate_decrypted_password(&plain)
}

/// Decrypts a MobaXterm MasterPassword-protected secret (AES-256-CBC with SHA-512 key derivation).
pub fn decrypt_master_password_aes256_cbc(
    master_password: &str,
    ciphertext_b64: &str,
) -> Result<Zeroizing<String>, PluginError> {
    let mut buf = Zeroizing::new(
        BASE64_STANDARD
            .decode(ciphertext_b64)
            .map_err(|_| PluginError::Malformed)?,
    );
    if buf.is_empty() || !buf.len().is_multiple_of(16) {
        return Err(PluginError::Malformed);
    }
    let digest = Zeroizing::new(<[u8; 64]>::from(Sha512::digest(master_password.as_bytes())));
    let aes_key = &digest[..32];
    let iv = &digest[32..48];

    let decryptor = cbc::Decryptor::<Aes256>::new_from_slices(aes_key, iv)
        .map_err(|_| PluginError::Malformed)?;
    let plain = decryptor
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| PluginError::Malformed)?;
    validate_decrypted_password(plain)
}

fn validate_decrypted_password(bytes: &[u8]) -> Result<Zeroizing<String>, PluginError> {
    if bytes.is_empty() {
        return Err(PluginError::Malformed);
    }
    let s = std::str::from_utf8(bytes).map_err(|_| PluginError::Malformed)?;
    if s.chars().any(|c| c.is_control() && c != '\t') {
        return Err(PluginError::Malformed);
    }
    Ok(Zeroizing::new(s.to_owned()))
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use cbc::cipher::BlockEncryptMut;

    pub fn encrypt_master_password_aes256_cbc(master_password: &str, plaintext: &str) -> String {
        let digest = Sha512::digest(master_password.as_bytes());
        let aes_key = &digest[..32];
        let iv = &digest[32..48];
        let ct = cbc::Encryptor::<Aes256>::new_from_slices(aes_key, iv)
            .unwrap()
            .encrypt_padded_vec_mut::<Pkcs7>(plaintext.as_bytes());
        BASE64_STANDARD.encode(&ct)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn variant_base64_and_rolling_cipher_roundtrip() {
        for sample in ["a", "ab", "abc", "SyntheticPass!99", "longer-secret-token-2026"] {
            let encoded = variant_base64_encode(sample.as_bytes());
            assert!(!encoded.contains('='));
            let decoded = variant_base64_decode(&encoded).unwrap();
            assert_eq!(decoded.as_slice(), sample.as_bytes());

            let cipher = encrypt_syskey_rolling("ALICE@WORKSTATION01", sample);
            let recovered = decrypt_syskey_rolling("ALICE@WORKSTATION01", &cipher).unwrap();
            assert_eq!(recovered.as_str(), sample);
        }
    }

    #[test]
    fn master_password_aes256_cbc_roundtrip_and_wrong_password() {
        let ct = test_helpers::encrypt_master_password_aes256_cbc(
            "MobaMaster!2026",
            "SshSecret#42",
        );
        let recovered = decrypt_master_password_aes256_cbc("MobaMaster!2026", &ct).unwrap();
        assert_eq!(recovered.as_str(), "SshSecret#42");
        assert!(decrypt_master_password_aes256_cbc("WrongMaster!", &ct).is_err());
    }

    #[test]
    fn bookmark_parser_handles_ssh_rdp_vnc_sftp() {
        let ssh = parse_bookmark_value(
            "Prod Web",
            "#109#0%10.0.1.50%22%deploy%%-1%-1#MobaFont#0",
            Some("Linux".into()),
            None,
            None,
        )
        .unwrap();
        assert_eq!(ssh.protocol, "SSH");
        assert_eq!(ssh.host_name.as_deref(), Some("10.0.1.50"));
        assert_eq!(ssh.port_number, Some(22));
        assert_eq!(ssh.user_name.as_deref(), Some("deploy"));
        assert_eq!(ssh.folder.as_deref(), Some("Linux"));

        let rdp = parse_bookmark_value(
            "DC01",
            "#91#4%10.0.2.10%3389%CORP\\admin%%0#MobaFont#0",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(rdp.protocol, "RDP");
        assert_eq!(rdp.host_name.as_deref(), Some("10.0.2.10"));
        assert_eq!(rdp.port_number, Some(3389));
        assert_eq!(rdp.user_name.as_deref(), Some("CORP\\admin"));

        let vnc = parse_bookmark_value(
            "KVM01",
            "#128#5%10.0.3.5%5901%%0#MobaFont#0",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(vnc.protocol, "VNC");
        assert_eq!(vnc.host_name.as_deref(), Some("10.0.3.5"));
        assert_eq!(vnc.port_number, Some(5901));

        let sftp = parse_bookmark_value(
            "Dropzone",
            "#142#7%sftp.corp.test%2222%svc-upload%%0#MobaFont#0",
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(sftp.protocol, "SFTP");
        assert_eq!(sftp.host_name.as_deref(), Some("sftp.corp.test"));
        assert_eq!(sftp.port_number, Some(2222));
        assert_eq!(sftp.user_name.as_deref(), Some("svc-upload"));
    }

    mod test_hive {
        pub enum RegVal {
            Sz(String),
        }

        pub struct KeySpec {
            pub name: String,
            pub timestamp_filetime: u64,
            pub values: Vec<(String, RegVal)>,
            pub subkeys: Vec<KeySpec>,
        }

        impl KeySpec {
            pub fn new(name: &str) -> Self {
                Self {
                    name: name.to_owned(),
                    timestamp_filetime: 134_129_466_000_000_000,
                    values: Vec::new(),
                    subkeys: Vec::new(),
                }
            }
        }

        struct HiveBuilder {
            cells: Vec<u8>,
        }

        impl HiveBuilder {
            fn new() -> Self {
                Self { cells: Vec::new() }
            }

            fn alloc_cell(&mut self, payload: &[u8]) -> u32 {
                let rel_offset = (0x20 + self.cells.len()) as u32;
                let raw_size = 4 + payload.len();
                let padded_size = (raw_size + 7) & !7;
                let neg_size = -(padded_size as i32);
                self.cells.extend_from_slice(&neg_size.to_le_bytes());
                self.cells.extend_from_slice(payload);
                self.cells
                    .resize(self.cells.len() + (padded_size - raw_size), 0);
                rel_offset
            }

            fn write_value(&mut self, name: &str, val: &RegVal) -> u32 {
                let RegVal::Sz(s) = val;
                let mut utf16: Vec<u8> = s
                    .encode_utf16()
                    .chain(std::iter::once(0u16))
                    .flat_map(u16::to_le_bytes)
                    .collect();
                if utf16.is_empty() {
                    utf16.extend_from_slice(&[0, 0]);
                }
                let data_off = self.alloc_cell(&utf16);
                let name_bytes = name.as_bytes();
                let mut vk = Vec::with_capacity(20 + name_bytes.len());
                vk.extend_from_slice(b"vk");
                vk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
                vk.extend_from_slice(&(utf16.len() as u32).to_le_bytes());
                vk.extend_from_slice(&data_off.to_le_bytes());
                vk.extend_from_slice(&1u32.to_le_bytes());
                vk.extend_from_slice(&0x0001u16.to_le_bytes());
                vk.extend_from_slice(&0u16.to_le_bytes());
                vk.extend_from_slice(name_bytes);
                self.alloc_cell(&vk)
            }

            fn write_key(&mut self, spec: &KeySpec, parent_offset: u32, is_root: bool) -> u32 {
                let name_bytes = spec.name.as_bytes();
                let flags: u16 = if is_root { 0x002C } else { 0x0020 };
                let mut nk = Vec::with_capacity(76 + name_bytes.len());
                nk.extend_from_slice(b"nk");
                nk.extend_from_slice(&flags.to_le_bytes());
                nk.extend_from_slice(&spec.timestamp_filetime.to_le_bytes());
                nk.extend_from_slice(&0u32.to_le_bytes());
                nk.extend_from_slice(&parent_offset.to_le_bytes());
                nk.extend_from_slice(&(spec.subkeys.len() as u32).to_le_bytes());
                nk.extend_from_slice(&0u32.to_le_bytes());
                nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                nk.extend_from_slice(&(spec.values.len() as u32).to_le_bytes());
                nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                nk.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
                nk.extend_from_slice(&0u32.to_le_bytes());
                nk.extend_from_slice(&0u32.to_le_bytes());
                nk.extend_from_slice(&0u32.to_le_bytes());
                nk.extend_from_slice(&0u32.to_le_bytes());
                nk.extend_from_slice(&0u32.to_le_bytes());
                nk.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
                nk.extend_from_slice(&0u16.to_le_bytes());
                nk.extend_from_slice(name_bytes);
                let my_offset = self.alloc_cell(&nk);
                let cell_payload_start = (my_offset as usize - 0x20) + 4;

                let subkey_offsets: Vec<u32> = spec
                    .subkeys
                    .iter()
                    .map(|child| self.write_key(child, my_offset, false))
                    .collect();
                if !subkey_offsets.is_empty() {
                    let mut li = Vec::with_capacity(4 + subkey_offsets.len() * 4);
                    li.extend_from_slice(b"li");
                    li.extend_from_slice(&(subkey_offsets.len() as u16).to_le_bytes());
                    for off in &subkey_offsets {
                        li.extend_from_slice(&off.to_le_bytes());
                    }
                    let subkey_list_offset = self.alloc_cell(&li);
                    self.cells[cell_payload_start + 28..cell_payload_start + 32]
                        .copy_from_slice(&subkey_list_offset.to_le_bytes());
                }

                let value_offsets: Vec<u32> = spec
                    .values
                    .iter()
                    .map(|(k, v)| self.write_value(k, v))
                    .collect();
                if !value_offsets.is_empty() {
                    let mut vl = Vec::with_capacity(value_offsets.len() * 4);
                    for off in &value_offsets {
                        vl.extend_from_slice(&off.to_le_bytes());
                    }
                    let value_list_offset = self.alloc_cell(&vl);
                    self.cells[cell_payload_start + 40..cell_payload_start + 44]
                        .copy_from_slice(&value_list_offset.to_le_bytes());
                }
                my_offset
            }

            pub fn build(root: &KeySpec) -> Vec<u8> {
                let mut builder = Self::new();
                let root_offset = builder.write_key(root, 0xFFFF_FFFF, true);
                let raw_hbin_len = 0x20 + builder.cells.len();
                let hbin_size = raw_hbin_len.div_ceil(4096) * 4096;
                let free_bytes = hbin_size - raw_hbin_len;

                let mut hbin = Vec::with_capacity(hbin_size);
                hbin.extend_from_slice(b"hbin");
                hbin.extend_from_slice(&0u32.to_le_bytes());
                hbin.extend_from_slice(&(hbin_size as u32).to_le_bytes());
                hbin.extend_from_slice(&0u32.to_le_bytes());
                hbin.extend_from_slice(&0u32.to_le_bytes());
                hbin.extend_from_slice(&root.timestamp_filetime.to_le_bytes());
                hbin.extend_from_slice(&0u32.to_le_bytes());
                hbin.extend_from_slice(&builder.cells);
                if free_bytes >= 4 {
                    hbin.extend_from_slice(&(free_bytes as i32).to_le_bytes());
                }
                hbin.resize(hbin_size, 0);

                let mut base = vec![0u8; 4096];
                base[0..4].copy_from_slice(b"regf");
                base[4..8].copy_from_slice(&1u32.to_le_bytes());
                base[8..12].copy_from_slice(&1u32.to_le_bytes());
                base[12..20].copy_from_slice(&root.timestamp_filetime.to_le_bytes());
                base[20..24].copy_from_slice(&1u32.to_le_bytes());
                base[24..28].copy_from_slice(&5u32.to_le_bytes());
                base[28..32].copy_from_slice(&0u32.to_le_bytes());
                base[32..36].copy_from_slice(&1u32.to_le_bytes());
                base[36..40].copy_from_slice(&(root_offset as i32).to_le_bytes());
                base[40..44].copy_from_slice(&(hbin_size as u32).to_le_bytes());
                base[44..48].copy_from_slice(&1u32.to_le_bytes());
                let mut xsum = 0u32;
                for chunk in base[..508].chunks_exact(4) {
                    xsum ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                }
                let checksum = match xsum {
                    0 => 1,
                    0xFFFF_FFFF => 0xFFFF_FFFE,
                    v => v,
                };
                base[508..512].copy_from_slice(&checksum.to_le_bytes());

                let mut hive = Vec::with_capacity(4096 + hbin.len());
                hive.extend_from_slice(&base);
                hive.extend_from_slice(&hbin);
                hive
            }
        }

        pub fn build_hive(root: &KeySpec) -> Vec<u8> {
            HiveBuilder::build(root)
        }
    }

    #[test]
    fn ntuser_mobaxterm_hive_recovers_sessions_and_decrypts_credentials() {
        use crate::CollectingSink;
        use tempfile::tempdir;
        use test_hive::{KeySpec, RegVal, build_hive};

        let ct = encrypt_syskey_rolling("ALICE@LAB01", "RegMobaPass!9");
        let mut p_key = KeySpec::new("P");
        p_key
            .values
            .push(("ops@bastion.corp".into(), RegVal::Sz(ct)));

        let mut b_key = KeySpec::new("Bookmarks");
        b_key.values.push((
            "Bastion".into(),
            RegVal::Sz("#109#0%bastion.corp%22%ops%%0#MobaFont#0".into()),
        ));

        let mut moba = KeySpec::new("MobaXterm");
        moba.values
            .push(("SessionP".into(), RegVal::Sz("present".into())));
        moba.subkeys.push(p_key);
        moba.subkeys.push(b_key);

        let mut mobatek = KeySpec::new("Mobatek");
        mobatek.subkeys.push(moba);

        let mut software = KeySpec::new("Software");
        software.subkeys.push(mobatek);

        let mut root = KeySpec::new("ROOT");
        root.subkeys.push(software);

        let dir = tempdir().unwrap();
        let hive_path = dir.path().join("NTUSER.DAT");
        std::fs::write(&hive_path, build_hive(&root)).unwrap();

        let input = InputMessage {
            input_id: "reg-1".into(),
            object_id: None,
            staged_path: hive_path,
            companions: vec![],
            metadata: Map::new(),
        };
        let cfg = RecoveryConfig::from_json(&json!({ "mobaxtermSessionP": "ALICE@LAB01" })).unwrap();
        let mut sink = CollectingSink::default();
        let stats = recover_ntuser_hive(
            &input,
            "C:/Users/Alice/NTUSER.DAT",
            &cfg,
            &AtomicBool::new(false),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 2);
        assert_eq!(stats.recovered, 1);
        assert_eq!(sink.artifacts[0].artifact_type, "remote.saved_session");
        assert_eq!(sink.artifacts[0].attributes["host_name"], "bastion.corp");
        assert_eq!(sink.artifacts[1].artifact_type, "app.credential");
        assert_eq!(sink.artifacts[1].attributes["secret"], "RegMobaPass!9");
        assert_eq!(sink.artifacts[1].sensitivity, "secret");
    }
}
