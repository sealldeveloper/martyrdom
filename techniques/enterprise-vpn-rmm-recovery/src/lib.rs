//! Opt-in offline enterprise VPN and RMM credential, configuration, and log recovery
//! covering TeamViewer, AnyDesk, FortiClient, Cisco AnyConnect, Palo Alto GlobalProtect,
//! and Cyberduck / Mountain Duck for Martyrdom.

pub mod anyconnect;
pub mod anydesk;
pub mod crypto;
pub mod cyberduck;
pub mod forticlient;
pub mod globalprotect;
pub mod registry;
pub mod teamviewer;
pub mod time;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, Read},
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.remote.enterprise-vpn-rmm";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const HARD_MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_HIVE_BYTES: u64 = 512 * 1024 * 1024;
pub const HARD_MAX_HIVE_BYTES: u64 = 512 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 50_000;
pub const HARD_MAX_RECORDS: usize = 200_000;
pub const MAX_LOG_LINE_BYTES: usize = 64 * 1024;
const MAX_MESSAGE_CHARS: usize = 1024;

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

#[derive(Clone, Debug, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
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

pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_hive_bytes: u64,
    pub max_records: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_hive_bytes: DEFAULT_MAX_HIVE_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl ParserConfig {
    /// Strict `start.config` allowlist (`maxInputBytes`, `maxHiveBytes`, `maxRecords`).
    /// Never reflects unknown keys or values in errors.
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxHiveBytes", "maxRecords"];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = o
            .get("maxInputBytes")
            .map_or(Ok(DEFAULT_MAX_INPUT_BYTES), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_INPUT_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;
        let max_hive_bytes = o
            .get("maxHiveBytes")
            .map_or(Ok(DEFAULT_MAX_HIVE_BYTES), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_HIVE_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;
        let max_records = o
            .get("maxRecords")
            .map_or(Ok(DEFAULT_MAX_RECORDS), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_RECORDS as u64)
                    .map(|n| n as usize)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            max_input_bytes,
            max_hive_bytes,
            max_records,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid enterprise VPN/RMM recovery configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit")]
    InputLimit,
    #[error("record count exceeds bounded limit ({0})")]
    RecordLimit(usize),
    #[error("input file is malformed or unsupported")]
    Malformed,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} bytes")]
    OutputLimit(u64),
    #[error("I/O failure")]
    Io(#[from] std::io::Error),
    #[error("JSON failure")]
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
enum InputKind {
    RegistryHive,
    TeamViewerConnectionsIncoming,
    TeamViewerLog,
    AnyDeskConf,
    AnyDeskConnectionTrace,
    AnyDeskAdTrace,
    FortiClientConf,
    AnyConnectXml,
    GlobalProtectLog,
    CyberduckPlist,
}

/// Parse a staged enterprise VPN/RMM file and emit artifacts into `sink`.
pub fn recover_input(
    input: &InputMessage,
    config: &ParserConfig,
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
    let is_regf = peek_is_regf(&input.staged_path)?;
    let kind = classify_input(&source, &basename, is_regf)?;

    match kind {
        InputKind::RegistryHive => {
            let parsed = registry::parse_hive(
                &input.staged_path,
                &input.companions,
                &basename,
                config.max_hive_bytes,
                config.max_records,
                &cancelled,
            )?;
            check(&cancelled)?;
            let total_items = parsed.teamviewer.len() + parsed.forticlient.len();
            if total_items == 0 {
                sink.progress(
                    parsed.bytes_read,
                    Some(parsed.bytes_read),
                    "No TeamViewer or FortiClient registry artifacts found",
                )?;
                return Ok(ParseStats {
                    artifacts: 0,
                    warnings: 0,
                    bytes_read: parsed.bytes_read,
                    recovered: 0,
                    cancelled: false,
                });
            }
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_hive_bytes, &cancelled)?;
            let mut stats = ParseStats {
                bytes_read: parsed.bytes_read,
                ..Default::default()
            };
            let total = total_items as u64;

            for rec in &parsed.teamviewer {
                check(&cancelled)?;
                if stats.artifacts as usize >= config.max_records {
                    return Err(PluginError::RecordLimit(config.max_records));
                }
                let (artifact, recovered) = teamviewer::build_registry_artifact(
                    rec,
                    parsed.hive_kind,
                    &source,
                    &input.input_id,
                    &sha256,
                );
                sink.artifact(artifact)?;
                stats.artifacts += 1;
                if recovered {
                    stats.recovered += 1;
                }
            }

            for rec in &parsed.forticlient {
                check(&cancelled)?;
                if stats.artifacts as usize >= config.max_records {
                    return Err(PluginError::RecordLimit(config.max_records));
                }
                let (artifact, recovered) = forticlient::build_tunnel_artifact(
                    rec,
                    parsed.hive_kind.as_str(),
                    &source,
                    &input.input_id,
                    &sha256,
                );
                sink.artifact(artifact)?;
                stats.artifacts += 1;
                if recovered {
                    stats.recovered += 1;
                }
            }

            sink.progress(total, Some(total), "Registry VPN/RMM recovery complete")?;
            Ok(stats)
        }
        InputKind::TeamViewerConnectionsIncoming => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            teamviewer::parse_connections_incoming(
                &input.staged_path,
                config.max_input_bytes,
                config.max_records,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::TeamViewerLog => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            teamviewer::parse_logfile(
                &input.staged_path,
                config.max_input_bytes,
                config.max_records,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::AnyDeskConf => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            anydesk::parse_conf(
                &bytes,
                &basename,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::AnyDeskConnectionTrace => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            anydesk::parse_connection_trace(
                &input.staged_path,
                config.max_input_bytes,
                config.max_records,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::AnyDeskAdTrace => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            anydesk::parse_ad_trace(
                &input.staged_path,
                config.max_input_bytes,
                config.max_records,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::FortiClientConf => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            forticlient::parse_conf_file(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_records,
                &cancelled,
                sink,
            )
        }
        InputKind::AnyConnectXml => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            anyconnect::parse_xml(
                &bytes,
                &basename,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::GlobalProtectLog => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            globalprotect::parse_log_file(
                &input.staged_path,
                &basename,
                config.max_input_bytes,
                config.max_records,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::CyberduckPlist => {
            let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
            let sha256 = sha256_hex(&bytes);
            cyberduck::parse_duck_plist(
                &bytes,
                &basename,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
    }
}

fn classify_input(source: &str, basename: &str, is_regf: bool) -> Result<InputKind, PluginError> {
    let base_lower = basename.to_ascii_lowercase();
    let src_lower = source.to_ascii_lowercase();

    if is_regf {
        return Ok(InputKind::RegistryHive);
    }
    if base_lower == "software" || base_lower == "ntuser.dat" {
        return Err(PluginError::Malformed);
    }
    if base_lower == "connections_incoming.txt" {
        return Ok(InputKind::TeamViewerConnectionsIncoming);
    }
    if base_lower.starts_with("teamviewer") && base_lower.ends_with(".log") {
        return Ok(InputKind::TeamViewerLog);
    }
    if base_lower == "connection_trace.txt" {
        return Ok(InputKind::AnyDeskConnectionTrace);
    }
    if base_lower == "ad.trace" {
        return Ok(InputKind::AnyDeskAdTrace);
    }
    if base_lower.ends_with(".conf") {
        if src_lower.contains("forticlient")
            || base_lower.contains("forticlient")
            || base_lower.contains("forti")
        {
            return Ok(InputKind::FortiClientConf);
        }
        if base_lower == "service.conf"
            || base_lower == "system.conf"
            || base_lower == "user.conf"
            || src_lower.contains("anydesk")
        {
            return Ok(InputKind::AnyDeskConf);
        }
    }
    if base_lower == "preferences.xml"
        || base_lower == "preferences_global.xml"
        || (base_lower.ends_with(".xml")
            && (src_lower.contains("cisco")
                || src_lower.contains("anyconnect")
                || src_lower.contains("/profile/")
                || src_lower.contains("\\profile\\")))
    {
        return Ok(InputKind::AnyConnectXml);
    }
    if base_lower == "pangps.log" || base_lower == "pangpa.log" {
        return Ok(InputKind::GlobalProtectLog);
    }
    if base_lower.ends_with(".duck") {
        return Ok(InputKind::CyberduckPlist);
    }

    Err(PluginError::UnsupportedInput)
}

pub(crate) fn check(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

pub(crate) fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub(crate) fn opt_str(v: Option<&str>) -> Value {
    match v {
        Some(s) => Value::String(s.to_owned()),
        None => Value::Null,
    }
}

pub(crate) fn push_unique(list: &mut Vec<String>, item: String) {
    if !item.is_empty() && !list.iter().any(|existing| existing == &item) {
        list.push(item);
    }
}

pub(crate) fn build_provenance(
    source: &str,
    input_id: &str,
    operation: &str,
    sha256: &str,
    location: Option<String>,
) -> Provenance {
    Provenance {
        source: source.to_owned(),
        input_id: input_id.to_owned(),
        operation: operation.to_owned(),
        parser: PLUGIN_ID.into(),
        parser_version: PLUGIN_VERSION.into(),
        sha256: sha256.to_owned(),
        location,
    }
}

/// Extract unique IPv4/IPv6 addresses from a log line.
pub(crate) fn extract_ip_addresses(line: &str) -> Vec<String> {
    let mut ips = Vec::new();
    for raw_tok in line.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '"' | '\'' | '{' | '}' | '<' | '>')
    }) {
        if raw_tok.is_empty() {
            continue;
        }
        let tok = raw_tok
            .split_once('=')
            .map_or(raw_tok, |(_, rhs)| rhs)
            .split('/')
            .next()
            .unwrap_or(raw_tok)
            .trim_end_matches(['.', ':']);
        if let Ok(sock) = tok.parse::<SocketAddr>() {
            push_unique(&mut ips, sock.ip().to_string());
            continue;
        }
        let unbracketed = tok
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(tok);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            push_unique(&mut ips, ip.to_string());
        }
    }
    ips
}

/// Sanitize a generic log line (strip control characters and bound length).
pub(crate) fn sanitize_log_message(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.chars().count() > MAX_MESSAGE_CHARS {
        let mut out: String = trimmed.chars().take(MAX_MESSAGE_CHARS).collect();
        out.push_str("...");
        out
    } else {
        trimmed.to_owned()
    }
}

/// Read one newline-delimited line up to `MAX_LOG_LINE_BYTES`, discarding excess bytes on
/// adversarially long lines so memory remains strictly bounded.
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
) -> Result<Option<usize>, PluginError> {
    out.clear();
    let mut total_consumed: usize = 0;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if total_consumed == 0 {
                return Ok(None);
            }
            return Ok(Some(total_consumed));
        }

        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=nl];
            let room = MAX_LOG_LINE_BYTES.saturating_sub(out.len());
            if room > 0 {
                let take = chunk.len().min(room);
                out.extend_from_slice(&chunk[..take]);
            }
            let consumed = nl + 1;
            reader.consume(consumed);
            total_consumed = total_consumed.saturating_add(consumed);
            return Ok(Some(total_consumed));
        }

        let room = MAX_LOG_LINE_BYTES.saturating_sub(out.len());
        if room > 0 {
            let take = available.len().min(room);
            out.extend_from_slice(&available[..take]);
        }
        let len = available.len();
        reader.consume(len);
        total_consumed = total_consumed.saturating_add(len);
    }
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(val) = input
        .metadata
        .get("source_path")
        .or_else(|| input.metadata.get("sourcePath"))
    {
        let s = val.as_str().ok_or(PluginError::InvalidContext)?;
        if s.is_empty() || s.len() > 4096 || s.chars().any(char::is_control) {
            return Err(PluginError::InvalidContext);
        }
        return Ok(s.replace('\\', "/"));
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback.replace('\\', "/"))
}

fn extract_basename(source: &str, staged_path: &Path) -> String {
    if let Some(name) = source.rsplit(['/', '\\']).find(|part| !part.is_empty()) {
        return name.to_owned();
    }
    staged_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_owned()
}

fn peek_is_regf(path: &Path) -> Result<bool, PluginError> {
    let mut f = File::open(path)?;
    let mut magic = [0u8; 4];
    let mut read = 0usize;
    while read < 4 {
        let n = f.read(&mut magic[read..])?;
        if n == 0 {
            return Ok(false);
        }
        read += n;
    }
    Ok(&magic == b"regf")
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len().min(1024 * 1024) as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(PluginError::InputLimit);
    }
    if buf.is_empty() {
        return Err(PluginError::Malformed);
    }
    Ok(buf)
}

fn hash_file_streaming(
    path: &Path,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check(cancelled)?;
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        crypto::{encrypt_forticlient_3des, encrypt_forticlient_aes128, encrypt_teamviewer_aes},
        registry::test_hive::{KeySpec, RegVal, build_hive},
    };
    use serde_json::json;
    use tempfile::tempdir;

    fn make_input(id: &str, staged: PathBuf, source_path: &str) -> InputMessage {
        let mut metadata = Map::new();
        metadata.insert("source_path".into(), json!(source_path));
        InputMessage {
            input_id: id.into(),
            object_id: None,
            staged_path: staged,
            companions: Vec::new(),
            metadata,
        }
    }

    #[test]
    fn strict_config_allowlist_and_bounds() {
        assert!(ParserConfig::from_json(&Value::Null).is_ok());
        assert!(ParserConfig::from_json(&json!({})).is_ok());
        assert!(
            ParserConfig::from_json(&json!({
                "maxInputBytes": 1024 * 1024,
                "maxHiveBytes": 64 * 1024 * 1024,
                "maxRecords": 500
            }))
            .is_ok()
        );

        let err = ParserConfig::from_json(&json!({"secretKey": "do-not-leak"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secretKey"));
        assert!(!err.to_string().contains("do-not-leak"));

        assert!(ParserConfig::from_json(&json!({"maxInputBytes": 0})).is_err());
        assert!(
            ParserConfig::from_json(&json!({"maxHiveBytes": HARD_MAX_HIVE_BYTES + 1})).is_err()
        );
        assert!(ParserConfig::from_json(&json!({"maxRecords": HARD_MAX_RECORDS + 1})).is_err());
    }

    #[test]
    fn recovers_teamviewer_registry_and_connections_incoming() {
        let dir = tempdir().unwrap();

        // Build synthetic SOFTWARE hive with WOW6432Node\TeamViewer\Version15
        let mut root = KeySpec::new("ROOT");
        let mut wow = KeySpec::new("WOW6432Node");
        let mut tv = KeySpec::new("TeamViewer");
        tv.values.push(("ClientID".into(), RegVal::Dword(987654321)));
        tv.values.push(("Version".into(), RegVal::Sz("15.42.4".into())));
        tv.values.push((
            "SecurityPasswordAES".into(),
            RegVal::Binary(encrypt_teamviewer_aes("TvSecret!2025")),
        ));
        wow.subkeys.push(tv);
        root.subkeys.push(wow);

        let hive_path = dir.path().join("SOFTWARE");
        std::fs::write(&hive_path, build_hive(&root)).unwrap();

        let input = make_input(
            "tv-reg",
            hive_path,
            "C:/Windows/System32/config/SOFTWARE",
        );
        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &input,
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 1);
        assert_eq!(stats.recovered, 1);
        let art = &sink.artifacts[0];
        assert_eq!(art.artifact_type, "remote.saved_session");
        assert_eq!(art.sensitivity, "secret");
        assert_eq!(art.attributes["application"], "TeamViewer");
        assert_eq!(art.attributes["client_id"], "987654321");
        assert_eq!(art.attributes["version"], "15.42.4");
        assert_eq!(art.attributes["password"], "TvSecret!2025");
        assert_eq!(art.attributes["secret_fields"], json!(["password"]));
        assert_eq!(
            art.attributes["decryption_method"],
            "teamviewer_static_aes128_cbc"
        );

        // TeamViewer Connections_incoming.txt
        let incoming_path = dir.path().join("Connections_incoming.txt");
        std::fs::write(
            &incoming_path,
            "123456789\tADMIN-WS01\t12-04-2025 14:22:05\t12-04-2025 14:35:10\tCORP\\alice\tRemoteControl\t{550e8400-e29b-41d4-a716-446655440000}\n\
             987654321\tHELP-DESK\t13-04-2025 09:00:00\t13-04-2025 09:04:12\tCORP\\bob\tFileTransfer\t{660e8400-e29b-41d4-a716-446655440001}\n",
        )
        .unwrap();

        let mut sink2 = CollectingSink::default();
        let stats2 = recover_input(
            &make_input(
                "tv-inc",
                incoming_path,
                "C:/Program Files/TeamViewer/Connections_incoming.txt",
            ),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink2,
        )
        .unwrap();

        assert_eq!(stats2.artifacts, 2);
        assert_eq!(sink2.artifacts[0].artifact_type, "remote.rmm_event");
        assert_eq!(sink2.artifacts[0].category, "remote-access");
        assert_eq!(sink2.artifacts[0].sensitivity, "private");
        assert_eq!(
            sink2.artifacts[0].timestamp.as_deref(),
            Some("2025-04-12T14:22:05Z")
        );
        assert_eq!(sink2.artifacts[0].attributes["remote_id"], "123456789");
        assert_eq!(sink2.artifacts[0].attributes["display_name"], "ADMIN-WS01");
        assert_eq!(sink2.artifacts[0].attributes["windows_user"], "CORP\\alice");
        assert_eq!(sink2.artifacts[1].attributes["event_type"], "file_transfer");
    }

    #[test]
    fn parses_anydesk_conf_connection_trace_and_ad_trace_preserving_hash_and_salt() {
        let dir = tempdir().unwrap();

        let raw_hash = "deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567";
        let raw_salt = "cafebabe00112233445566778899aabb";
        let conf_path = dir.path().join("service.conf");
        std::fs::write(
            &conf_path,
            format!(
                "ad.anynet.id=555123456\n\
                 ad.security.pwd_hash={raw_hash}\n\
                 ad.security.pwd_salt={raw_salt}\n\
                 ad.security.interactive_access=1\n\
                 ad.security.acl=111222333;admin@ad\n\
                 ad.roster.items=222333444,ops@ad,workstation;333444555,db@ad,server\n"
            ),
        )
        .unwrap();

        let mut sink = CollectingSink::default();
        recover_input(
            &make_input("ad-conf", conf_path, "C:/ProgramData/AnyDesk/service.conf"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(sink.artifacts.len(), 1);
        let art = &sink.artifacts[0];
        assert_eq!(art.artifact_type, "remote.saved_session");
        assert_eq!(art.sensitivity, "private");
        assert_eq!(art.attributes["client_id"], "555123456");
        assert_eq!(art.attributes["has_unattended_password"], true);
        assert_eq!(art.attributes["password_hash_present"], true);
        assert_eq!(
            art.attributes["acl_entries"],
            json!(["111222333", "admin@ad"])
        );
        assert_eq!(
            art.attributes["recent_peers"],
            json!(["222333444 (ops@ad)", "333444555 (db@ad)"])
        );
        assert_eq!(art.attributes["pwd_hash"], raw_hash);
        assert_eq!(art.attributes["pwd_salt"], raw_salt);
        let serialized = serde_json::to_string(art).unwrap();
        assert!(serialized.contains(raw_hash));
        assert!(serialized.contains(raw_salt));
        assert!(art.attributes.get("password").is_none());

        // connection_trace.txt
        let trace_path = dir.path().join("connection_trace.txt");
        std::fs::write(
            &trace_path,
            "Incoming  2025-04-12, 14:22:05  Password  111222333 (admin@ad)\n\
             Outgoing  2025-04-12, 15:01:11  User      222333444\n\
             Incoming  2025-04-12, 16:10:00  Rejected  999888777\n",
        )
        .unwrap();
        let mut sink2 = CollectingSink::default();
        recover_input(
            &make_input(
                "ad-ctrace",
                trace_path,
                "C:/ProgramData/AnyDesk/connection_trace.txt",
            ),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink2,
        )
        .unwrap();
        assert_eq!(sink2.artifacts.len(), 3);
        assert_eq!(sink2.artifacts[0].artifact_type, "remote.rmm_event");
        assert_eq!(sink2.artifacts[0].attributes["event_type"], "password_accepted");
        assert_eq!(sink2.artifacts[0].attributes["remote_id"], "111222333");
        assert_eq!(sink2.artifacts[0].attributes["remote_alias"], "admin@ad");
        assert_eq!(sink2.artifacts[1].attributes["direction"], "outgoing");
        assert_eq!(
            sink2.artifacts[2].attributes["event_type"],
            "connection_rejected"
        );

        // ad.trace
        let ad_trace_path = dir.path().join("ad.trace");
        std::fs::write(
            &ad_trace_path,
            "info 2025-04-12 14:22:01.100 back main 100 200 Connected to relay-f1234.net.anydesk.com (198.51.100.44:443)\n\
             info 2025-04-12 14:22:05.500 back main 100 200 Incoming session request from 111222333 (203.0.113.10)\n\
             info 2025-04-12 14:30:00.000 back main 100 200 Session closed by remote peer\n",
        )
        .unwrap();
        let mut sink3 = CollectingSink::default();
        recover_input(
            &make_input("ad-trace", ad_trace_path, "C:/ProgramData/AnyDesk/ad.trace"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink3,
        )
        .unwrap();
        assert_eq!(sink3.artifacts.len(), 3);
        assert_eq!(
            sink3.artifacts[0].attributes["relay_endpoint"],
            "relay-f1234.net.anydesk.com"
        );
        assert_eq!(
            sink3.artifacts[0].attributes["ip_addresses"],
            json!(["198.51.100.44"])
        );
        assert_eq!(sink3.artifacts[1].attributes["event_type"], "session_start");
        assert_eq!(sink3.artifacts[2].attributes["event_type"], "session_end");
    }

    #[test]
    fn recovers_forticlient_registry_encrypted_tunnel_passwords() {
        let dir = tempdir().unwrap();

        let mut root = KeySpec::new("ROOT");
        let mut fortinet = KeySpec::new("Fortinet");
        let mut fc = KeySpec::new("FortiClient");

        let mut sslvpn = KeySpec::new("Sslvpn");
        let mut ssl_tunnels = KeySpec::new("Tunnels");
        let mut corp = KeySpec::new("CorpSSL");
        corp.values
            .push(("Server".into(), RegVal::Sz("vpn.corp.example:10443".into())));
        corp.values.push((
            "DATA1".into(),
            RegVal::Sz(encrypt_forticlient_aes128("jdoe", [0x11, 0x22, 0x33, 0x44])),
        ));
        corp.values.push((
            "DATA2".into(),
            RegVal::Sz(encrypt_forticlient_aes128(
                "VpnPass#2025",
                [0x55, 0x66, 0x77, 0x88],
            )),
        ));
        ssl_tunnels.subkeys.push(corp);
        sslvpn.subkeys.push(ssl_tunnels);

        let mut ipsec = KeySpec::new("IPSec");
        let mut ipsec_tunnels = KeySpec::new("Tunnels");
        let mut site = KeySpec::new("SiteToSite");
        site.values
            .push(("Server".into(), RegVal::Sz("203.0.113.50".into())));
        site.values.push((
            "DATA3".into(),
            RegVal::Sz(encrypt_forticlient_3des(
                "IpsecPsk!77",
                [0xde, 0xad, 0xbe, 0xef],
            )),
        ));
        ipsec_tunnels.subkeys.push(site);
        ipsec.subkeys.push(ipsec_tunnels);

        fc.subkeys.push(sslvpn);
        fc.subkeys.push(ipsec);
        fortinet.subkeys.push(fc);
        root.subkeys.push(fortinet);

        let hive_path = dir.path().join("SOFTWARE");
        std::fs::write(&hive_path, build_hive(&root)).unwrap();

        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &make_input("fc-reg", hive_path, "C:/Windows/System32/config/SOFTWARE"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 2);
        assert_eq!(stats.recovered, 2);

        let ssl = &sink.artifacts[0];
        assert_eq!(ssl.artifact_type, "network.vpn_config");
        assert_eq!(ssl.category, "network");
        assert_eq!(ssl.sensitivity, "secret");
        assert_eq!(ssl.attributes["vpn_client"], "forticlient");
        assert_eq!(ssl.attributes["tunnel_name"], "CorpSSL");
        assert_eq!(ssl.attributes["user_name"], "jdoe");
        assert_eq!(ssl.attributes["password"], "VpnPass#2025");
        assert_eq!(ssl.attributes["secret_fields"], json!(["password"]));

        let ipsec_art = &sink.artifacts[1];
        assert_eq!(ipsec_art.sensitivity, "secret");
        assert_eq!(ipsec_art.attributes["preshared_key"], "IpsecPsk!77");
        assert_eq!(
            ipsec_art.attributes["secret_fields"],
            json!(["preshared_key"])
        );
    }

    #[test]
    fn parses_anyconnect_xml_and_rejects_dtd() {
        let dir = tempdir().unwrap();

        let prefs_path = dir.path().join("preferences.xml");
        std::fs::write(
            &prefs_path,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<AnyConnectPreferences>
  <DefaultUser>alice@corp.example</DefaultUser>
  <DefaultHostName>Corp Primary</DefaultHostName>
  <DefaultHostAddress>vpn.corp.example</DefaultHostAddress>
  <LastLoginTime>2025-04-12 10:15:00</LastLoginTime>
</AnyConnectPreferences>"#,
        )
        .unwrap();

        let mut sink = CollectingSink::default();
        recover_input(
            &make_input(
                "ac-pref",
                prefs_path,
                "C:/Users/alice/AppData/Local/Cisco/Cisco AnyConnect Secure Mobility Client/preferences.xml",
            ),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(sink.artifacts.len(), 1);
        let art = &sink.artifacts[0];
        assert_eq!(art.artifact_type, "network.vpn_config");
        assert_eq!(art.sensitivity, "private");
        assert_eq!(art.attributes["default_user"], "alice@corp.example");
        assert_eq!(art.attributes["default_host_address"], "vpn.corp.example");
        assert_eq!(art.timestamp.as_deref(), Some("2025-04-12T10:15:00Z"));

        // Profile/*.xml
        let prof_path = dir.path().join("corp.xml");
        std::fs::write(
            &prof_path,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<AnyConnectProfile>
  <ServerList>
    <HostEntry>
      <HostName>US-East</HostName>
      <HostAddress>us-east.vpn.corp.example</HostAddress>
      <UserGroup>Employees</UserGroup>
      <BackupServerList>
        <HostAddress>us-west.vpn.corp.example</HostAddress>
      </BackupServerList>
    </HostEntry>
  </ServerList>
</AnyConnectProfile>"#,
        )
        .unwrap();

        let mut sink2 = CollectingSink::default();
        recover_input(
            &make_input(
                "ac-prof",
                prof_path,
                "C:/ProgramData/Cisco/Cisco Secure Client/VPN/Profile/corp.xml",
            ),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink2,
        )
        .unwrap();
        assert_eq!(sink2.artifacts.len(), 1);
        assert_eq!(
            sink2.artifacts[0].attributes["endpoints"],
            json!(["us-east.vpn.corp.example", "us-west.vpn.corp.example"])
        );

        // DTD rejection test
        let xxe_path = dir.path().join("preferences_xxe.xml");
        std::fs::write(
            &xxe_path,
            r#"<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<AnyConnectPreferences><DefaultUser>&xxe;</DefaultUser></AnyConnectPreferences>"#,
        )
        .unwrap();

        let mut sink3 = CollectingSink::default();
        let err = recover_input(
            &make_input(
                "ac-xxe",
                xxe_path,
                "C:/ProgramData/Cisco/Cisco AnyConnect/preferences.xml",
            ),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink3,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "MALFORMED_INPUT");
    }

    #[test]
    fn parses_globalprotect_log_preserving_saml_cookie_jwt_and_password() {
        let dir = tempdir().unwrap();
        let saml_secret = "SUPER_SECRET_SAML_ASSERTION_BASE64_VALUE_XYZ123";
        let cookie_secret = "PORTAL_COOKIE_SECRET_998877665544332211";
        let jwt_secret = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.SIGNATURE_SECRET_PART";

        let log_path = dir.path().join("PanGPS.log");
        std::fs::write(
            &log_path,
            format!(
                "P1012-T2048 04/12/2025 14:22:05:123 Info ( 100): Connecting to portal=portal.corp.example user=CORP\\alice <portal-userauthcookie>{cookie_secret}</portal-userauthcookie> SAMLResponse={saml_secret}\n\
                 P1012-T2048 04/12/2025 14:22:07:456 Info ( 200): Connecting to gateway=gw-us.corp.example (198.51.100.77) authcookie={cookie_secret} Bearer {jwt_secret}\n\
                 P1012-T2048 04/12/2025 14:22:08:789 Info ( 250): SetIpAddress assigned IP 10.200.1.42 for user=alice\n\
                 P1012-T2048 04/12/2025 14:22:09:001 Info ( 300): VPN connected to gateway=gw-us.corp.example\n\
                 P1012-T2048 04/12/2025 15:00:00:000 Error( 400): Authentication failed for user=bob portal=portal.corp.example password=LeakedPassword123!\n"
            ),
        )
        .unwrap();

        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &make_input(
                "gp-log",
                log_path,
                "C:/Program Files/Palo Alto Networks/GlobalProtect/PanGPS.log",
            ),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();

        assert_eq!(stats.artifacts, 5);
        assert_eq!(sink.artifacts[0].artifact_type, "network.vpn_event");
        assert_eq!(sink.artifacts[0].category, "network");
        assert_eq!(sink.artifacts[0].attributes["portal"], "portal.corp.example");
        assert_eq!(sink.artifacts[0].attributes["user_name"], "CORP\\alice");
        assert_eq!(sink.artifacts[1].attributes["gateway"], "gw-us.corp.example");
        assert_eq!(sink.artifacts[2].attributes["event_type"], "ip_assigned");
        assert_eq!(sink.artifacts[2].attributes["tunnel_ip"], "10.200.1.42");
        assert_eq!(sink.artifacts[3].attributes["event_type"], "connected");
        assert_eq!(sink.artifacts[4].attributes["event_type"], "auth_failed");

        let dumped = serde_json::to_string(&sink.artifacts).unwrap();
        assert!(dumped.contains(saml_secret));
        assert!(dumped.contains(cookie_secret));
        assert!(dumped.contains(jwt_secret));
        assert!(dumped.contains("LeakedPassword123!"));
        assert!(!dumped.contains("[REDACTED"));
    }

    #[test]
    fn parses_cyberduck_xml_and_binary_duck_plist() {
        let dir = tempdir().unwrap();

        let xml_duck = dir.path().join("sftp_prod.duck");
        std::fs::write(
            &xml_duck,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Protocol</key>
  <string>sftp</string>
  <key>Nickname</key>
  <string>Prod SFTP</string>
  <key>Hostname</key>
  <string>sftp.corp.example</string>
  <key>Port</key>
  <string>2222</string>
  <key>Username</key>
  <string>deploy</string>
  <key>Path</key>
  <string>/srv/releases</string>
  <key>UUID</key>
  <string>11112222-3333-4444-5555-666677778888</string>
  <key>Access Timestamp</key>
  <string>1744467725000</string>
</dict>
</plist>"#,
        )
        .unwrap();

        let mut sink = CollectingSink::default();
        recover_input(
            &make_input(
                "duck-xml",
                xml_duck,
                "C:/Users/alice/AppData/Roaming/Cyberduck/Bookmarks/sftp_prod.duck",
            ),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(sink.artifacts.len(), 1);
        let art = &sink.artifacts[0];
        assert_eq!(art.artifact_type, "remote.saved_session");
        assert_eq!(art.category, "network");
        assert_eq!(art.sensitivity, "private");
        assert_eq!(art.attributes["application"], "Cyberduck");
        assert_eq!(art.attributes["protocol"], "sftp");
        assert_eq!(art.attributes["host_name"], "sftp.corp.example");
        assert_eq!(art.attributes["port_number"], 2222);
        assert_eq!(art.attributes["user_name"], "deploy");
        assert_eq!(art.attributes["remote_path"], "/srv/releases");
        assert_eq!(art.timestamp.as_deref(), Some("2025-04-12T14:22:05Z"));

        // Binary plist variant for Mountain Duck
        let mut dict = plist::Dictionary::new();
        dict.insert("Protocol".into(), plist::Value::String("s3".into()));
        dict.insert("Nickname".into(), plist::Value::String("Archive Bucket".into()));
        dict.insert("Hostname".into(), plist::Value::String("s3.amazonaws.com".into()));
        dict.insert("Port".into(), plist::Value::Integer(443.into()));
        dict.insert("Username".into(), plist::Value::String("AKIAEXAMPLE".into()));
        dict.insert("UUID".into(), plist::Value::String("aaaa-bbbb".into()));
        let bin_duck = dir.path().join("bucket.duck");
        plist::Value::Dictionary(dict)
            .to_file_binary(&bin_duck)
            .unwrap();

        let mut sink2 = CollectingSink::default();
        recover_input(
            &make_input(
                "duck-bin",
                bin_duck,
                "Users/alice/Library/Group Containers/G69SCX94XU.duck/Mountain Duck/Bookmarks/bucket.duck",
            ),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink2,
        )
        .unwrap();
        assert_eq!(sink2.artifacts.len(), 1);
        assert_eq!(sink2.artifacts[0].attributes["application"], "Mountain Duck");
        assert_eq!(sink2.artifacts[0].attributes["protocol"], "s3");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlinks_and_respects_cancellation() {
        use std::os::unix::fs::symlink;

        let dir = tempdir().unwrap();
        let real = dir.path().join("real.duck");
        std::fs::write(&real, b"<plist><dict><key>Hostname</key><string>a</string></dict></plist>")
            .unwrap();
        let link = dir.path().join("link.duck");
        symlink(&real, &link).unwrap();

        let mut sink = CollectingSink::default();
        let err = recover_input(
            &make_input("sym", link, "Cyberduck/Bookmarks/link.duck"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "UNSUPPORTED_INPUT");

        // Pre-cancelled input stops immediately.
        let cancelled = Arc::new(AtomicBool::new(true));
        let err2 = recover_input(
            &make_input("can", real, "Cyberduck/Bookmarks/real.duck"),
            &ParserConfig::default(),
            cancelled,
            &mut sink,
        )
        .err()
        .unwrap();
        assert_eq!(err2.code(), "CANCELLED");
    }

    #[test]
    fn covers_teamviewer_logfile_forticlient_conf_ntuser_and_clean_hive() {
        let dir = tempdir().unwrap();

        // 1. TeamViewer*_Logfile.log
        let tv_log = dir.path().join("TeamViewer15_Logfile.log");
        std::fs::write(
            &tv_log,
            "2025/04/12 14:22:05.123  1234  5678 S0   Incoming connection from RemoteID=555666777 198.51.100.20:5938\n\
             2025/04/12 14:22:10.000  1234  5678 S0   Authentication failed wrong password for RemoteID=555666777\n\
             2025/04/12 14:30:00.500  1234  5678 S0   Session ended\n",
        )
        .unwrap();
        let mut sink = CollectingSink::default();
        let stats = recover_input(
            &make_input("tv-log", tv_log, "C:/Program Files/TeamViewer/TeamViewer15_Logfile.log"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink,
        )
        .unwrap();
        assert_eq!(stats.artifacts, 3);
        assert_eq!(sink.artifacts[0].artifact_type, "remote.rmm_event");
        assert_eq!(sink.artifacts[0].attributes["remote_id"], "555666777");
        assert_eq!(sink.artifacts[1].attributes["event_type"], "auth_failed");
        assert_eq!(sink.artifacts[2].attributes["event_type"], "session_end");

        // 2. FortiClient XML .conf with encrypted password + DTD rejection
        let fc_conf = dir.path().join("forti_backup.conf");
        let enc_pw = encrypt_forticlient_aes128("ConfSecret#1", [0x01, 0x02, 0x03, 0x04]);
        std::fs::write(
            &fc_conf,
            format!(
                r#"<?xml version="1.0" encoding="utf-8"?>
<forticlient_configuration>
  <vpn>
    <sslvpn>
      <connections>
        <connection>
          <name>BranchVPN</name>
          <server>branch.corp.example:443</server>
          <username>ops_user</username>
          <password>{enc_pw}</password>
        </connection>
      </connections>
    </sslvpn>
  </vpn>
</forticlient_configuration>"#
            ),
        )
        .unwrap();
        let mut sink2 = CollectingSink::default();
        let stats2 = recover_input(
            &make_input("fc-conf", fc_conf, "C:/ProgramData/FortiClient/forti_backup.conf"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink2,
        )
        .unwrap();
        assert_eq!(stats2.artifacts, 1);
        assert_eq!(stats2.recovered, 1);
        assert_eq!(sink2.artifacts[0].sensitivity, "secret");
        assert_eq!(sink2.artifacts[0].attributes["password"], "ConfSecret#1");
        assert_eq!(
            sink2.artifacts[0].attributes["secret_fields"],
            json!(["password"])
        );

        // 3. Clean NTUSER.DAT hive without TeamViewer/FortiClient keys returns 0 artifacts cleanly
        let mut clean_root = KeySpec::new("ROOT");
        clean_root.subkeys.push(KeySpec::new("Software"));
        let clean_hive = dir.path().join("NTUSER.DAT");
        std::fs::write(&clean_hive, build_hive(&clean_root)).unwrap();
        let mut sink3 = CollectingSink::default();
        let stats3 = recover_input(
            &make_input("clean-hive", clean_hive, "C:/Users/alice/NTUSER.DAT"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink3,
        )
        .unwrap();
        assert_eq!(stats3.artifacts, 0);

        // 4. Cyberduck XML plist with <!ENTITY is rejected
        let xxe_duck = dir.path().join("evil.duck");
        std::fs::write(
            &xxe_duck,
            r#"<?xml version="1.0"?><!DOCTYPE plist [ <!ENTITY e "x"> ]><plist><dict><key>Hostname</key><string>&e;</string></dict></plist>"#,
        )
        .unwrap();
        let mut sink4 = CollectingSink::default();
        let err = recover_input(
            &make_input("xxe-duck", xxe_duck, "Cyberduck/Bookmarks/evil.duck"),
            &ParserConfig::default(),
            Arc::new(AtomicBool::new(false)),
            &mut sink4,
        )
        .err()
        .unwrap();
        assert_eq!(err.code(), "MALFORMED_INPUT");
    }
}
