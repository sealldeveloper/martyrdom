//! Opt-in offline VPN client configuration, state, and connection log parser
//! covering Tailscale, OpenVPN, Mullvad VPN, and ProtonVPN for Martyrdom.
//!
//! Security invariant: raw private keys (`privkey:...`, `nlpriv:...`, inline PEM `<key>`,
//! `<tls-auth>`, `<tls-crypt>`), Mullvad account numbers/tokens, and ProtonVPN auth tokens
//! are held in `Zeroizing` buffers only and are NEVER emitted in artifacts, errors, or logs.

pub mod mullvad;
pub mod openvpn;
pub mod protonvpn;
pub mod tailscale;
pub mod time;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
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

pub const PLUGIN_ID: &str = "org.martyrdom.network.vpn-clients";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const MAX_TAILSCALE_STATE_BYTES: u64 = 33_554_432;
pub const MAX_OVPN_BYTES: u64 = 4_194_304;
pub const MAX_MULLVAD_SETTINGS_BYTES: u64 = 16_777_216;
pub const MAX_PROTON_CONFIG_BYTES: u64 = 4_194_304;
pub const MAX_LOG_BYTES: u64 = 67_108_864;
pub const DEFAULT_MAX_ARTIFACTS: usize = 50_000;
pub const HARD_MAX_ARTIFACTS: usize = 200_000;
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
    pub max_tailscale_state_bytes: u64,
    pub max_ovpn_bytes: u64,
    pub max_mullvad_settings_bytes: u64,
    pub max_proton_config_bytes: u64,
    pub max_log_bytes: u64,
    pub max_artifacts: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_tailscale_state_bytes: MAX_TAILSCALE_STATE_BYTES,
            max_ovpn_bytes: MAX_OVPN_BYTES,
            max_mullvad_settings_bytes: MAX_MULLVAD_SETTINGS_BYTES,
            max_proton_config_bytes: MAX_PROTON_CONFIG_BYTES,
            max_log_bytes: MAX_LOG_BYTES,
            max_artifacts: DEFAULT_MAX_ARTIFACTS,
        }
    }
}

impl ParserConfig {
    /// Parse bounded start configuration strictly without reflecting unknown keys or values in errors.
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "maxTailscaleStateBytes",
            "maxOvpnBytes",
            "maxMullvadSettingsBytes",
            "maxProtonConfigBytes",
            "maxLogBytes",
            "maxArtifacts",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_tailscale_state_bytes =
            bounded_u64(o.get("maxTailscaleStateBytes"), MAX_TAILSCALE_STATE_BYTES)?;
        let max_ovpn_bytes = bounded_u64(o.get("maxOvpnBytes"), MAX_OVPN_BYTES)?;
        let max_mullvad_settings_bytes =
            bounded_u64(o.get("maxMullvadSettingsBytes"), MAX_MULLVAD_SETTINGS_BYTES)?;
        let max_proton_config_bytes =
            bounded_u64(o.get("maxProtonConfigBytes"), MAX_PROTON_CONFIG_BYTES)?;
        let max_log_bytes = bounded_u64(o.get("maxLogBytes"), MAX_LOG_BYTES)?;
        let max_artifacts = o
            .get("maxArtifacts")
            .map_or(Ok(DEFAULT_MAX_ARTIFACTS), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_ARTIFACTS as u64)
                    .map(|n| n as usize)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            max_tailscale_state_bytes,
            max_ovpn_bytes,
            max_mullvad_settings_bytes,
            max_proton_config_bytes,
            max_log_bytes,
            max_artifacts,
        })
    }
}

fn bounded_u64(v: Option<&Value>, max: u64) -> Result<u64, PluginError> {
    v.map_or(Ok(max), |val| {
        val.as_u64()
            .filter(|n| *n > 0 && *n <= max)
            .ok_or(PluginError::InvalidConfig)
    })
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid VPN client parser configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded limit or is empty")]
    InputLimit,
    #[error("artifact count exceeds bounded limit ({0})")]
    ArtifactLimit(usize),
    #[error("VPN configuration, state, or log file is malformed")]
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
            Self::ArtifactLimit(_) => "ARTIFACT_LIMIT",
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
    TailscaleState { is_server_mode: bool },
    TailscaleLog,
    OpenVpnConfig,
    OpenVpnLog,
    MullvadSettings,
    MullvadLog,
    ProtonVpnConfig,
    ProtonVpnLog,
}

/// Parse a staged VPN client configuration, state, or log file and emit artifacts.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;
    let meta = std::fs::symlink_metadata(&input.staged_path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() == 0 {
        return Err(PluginError::InputLimit);
    }

    let basename = extract_basename(&source, &input.staged_path);
    let kind = classify_input(&source, &basename)?;

    match kind {
        InputKind::TailscaleState { is_server_mode } => {
            let bytes = read_bounded(&input.staged_path, config.max_tailscale_state_bytes)?;
            let sha256 = sha256_hex(&bytes);
            tailscale::parse_state_file(
                &bytes,
                is_server_mode,
                &source,
                &input.input_id,
                &sha256,
                config.max_artifacts,
                &cancelled,
                sink,
            )
        }
        InputKind::OpenVpnConfig => {
            let bytes = read_bounded(&input.staged_path, config.max_ovpn_bytes)?;
            let sha256 = sha256_hex(&bytes);
            openvpn::parse_config_file(
                &bytes,
                &basename,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::MullvadSettings => {
            let bytes = read_bounded(&input.staged_path, config.max_mullvad_settings_bytes)?;
            let sha256 = sha256_hex(&bytes);
            mullvad::parse_settings_file(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::ProtonVpnConfig => {
            let bytes = read_bounded(&input.staged_path, config.max_proton_config_bytes)?;
            let sha256 = sha256_hex(&bytes);
            protonvpn::parse_user_config(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::TailscaleLog => {
            let sha256 = hash_file_streaming(&input.staged_path, config.max_log_bytes, &cancelled)?;
            tailscale::parse_log_file(
                &input.staged_path,
                config.max_log_bytes,
                config.max_artifacts,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::OpenVpnLog => {
            let sha256 = hash_file_streaming(&input.staged_path, config.max_log_bytes, &cancelled)?;
            openvpn::parse_log_file(
                &input.staged_path,
                config.max_log_bytes,
                config.max_artifacts,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::MullvadLog => {
            let sha256 = hash_file_streaming(&input.staged_path, config.max_log_bytes, &cancelled)?;
            mullvad::parse_daemon_log(
                &input.staged_path,
                config.max_log_bytes,
                config.max_artifacts,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::ProtonVpnLog => {
            let sha256 = hash_file_streaming(&input.staged_path, config.max_log_bytes, &cancelled)?;
            protonvpn::parse_log_file(
                &input.staged_path,
                config.max_log_bytes,
                config.max_artifacts,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
    }
}

fn classify_input(source: &str, basename: &str) -> Result<InputKind, PluginError> {
    let base_lower = basename.to_ascii_lowercase();
    let src_lower = source.to_ascii_lowercase();

    if base_lower == "tailscaled.state" {
        return Ok(InputKind::TailscaleState {
            is_server_mode: false,
        });
    }
    if base_lower == "server-mode-state.json" {
        return Ok(InputKind::TailscaleState {
            is_server_mode: true,
        });
    }
    if base_lower.ends_with(".ovpn") {
        return Ok(InputKind::OpenVpnConfig);
    }
    if base_lower.ends_with(".conf")
        && (src_lower.contains("openvpn") || base_lower.starts_with("openvpn"))
    {
        return Ok(InputKind::OpenVpnConfig);
    }
    if base_lower == "settings.json" && src_lower.contains("mullvad") {
        return Ok(InputKind::MullvadSettings);
    }
    if base_lower == "daemon.log" && src_lower.contains("mullvad") {
        return Ok(InputKind::MullvadLog);
    }
    if base_lower == "user.config"
        && (src_lower.contains("protonvpn") || src_lower.contains("proton"))
    {
        return Ok(InputKind::ProtonVpnConfig);
    }
    if base_lower.ends_with(".txt")
        && (src_lower.contains("protonvpn")
            || src_lower.contains("proton")
            || base_lower == "app-logs.txt"
            || base_lower == "service-logs.txt")
    {
        return Ok(InputKind::ProtonVpnLog);
    }
    if base_lower.ends_with(".log") {
        if src_lower.contains("mullvad") {
            return Ok(InputKind::MullvadLog);
        }
        if src_lower.contains("protonvpn") || src_lower.contains("proton") {
            return Ok(InputKind::ProtonVpnLog);
        }
        if src_lower.contains("tailscale") || base_lower.starts_with("tailscaled") {
            return Ok(InputKind::TailscaleLog);
        }
        if src_lower.contains("openvpn") || base_lower.starts_with("openvpn") {
            return Ok(InputKind::OpenVpnLog);
        }
    }

    Err(PluginError::UnsupportedInput)
}

pub(crate) fn check_cancelled(c: &AtomicBool) -> Result<(), PluginError> {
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_event_artifact(
    vpn_client: &str,
    event_type: &str,
    timestamp: Option<String>,
    raw_timestamp: Option<String>,
    timestamp_assumed_utc: bool,
    remote_ip: Option<String>,
    remote_port: Option<u16>,
    remote_host: Option<String>,
    country: Option<String>,
    city: Option<String>,
    protocol: Option<String>,
    message: String,
    line_number: u64,
    provenance: Provenance,
) -> Artifact {
    let mut attrs = Map::new();
    attrs.insert("vpn_client".into(), json!(vpn_client));
    attrs.insert("event_type".into(), json!(event_type));
    attrs.insert("remote_ip".into(), opt_str(remote_ip.as_deref()));
    if let Some(port) = remote_port {
        attrs.insert("remote_port".into(), json!(port));
    }
    attrs.insert("remote_host".into(), opt_str(remote_host.as_deref()));
    attrs.insert("country".into(), opt_str(country.as_deref()));
    if let Some(ref c) = city {
        attrs.insert("city".into(), json!(c));
    }
    attrs.insert("protocol".into(), opt_str(protocol.as_deref()));
    attrs.insert("message".into(), json!(message));
    attrs.insert("raw_timestamp".into(), opt_str(raw_timestamp.as_deref()));
    if timestamp.is_some() {
        attrs.insert("timestamp_assumed_utc".into(), json!(timestamp_assumed_utc));
    }
    attrs.insert("line_number".into(), json!(line_number));

    Artifact {
        artifact_type: "network.vpn_event".into(),
        category: "network".into(),
        timestamp,
        attributes: attrs,
        provenance,
        sensitivity: "private".into(),
    }
}

/// Extract the first IPv4 or IPv6 address (and optional port) from a log line.
pub(crate) fn extract_first_ip_and_port(text: &str) -> (Option<String>, Option<u16>) {
    for raw_tok in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '(' | ')' | ',' | ';' | '"' | '\'' | '{' | '}')
    }) {
        if raw_tok.is_empty() {
            continue;
        }
        // Strip leading `[AF_INET]`/`[AF_INET6]` and trailing `/UDP` or `/TCP` or CIDR `/32`.
        let tok = raw_tok
            .strip_prefix("[AF_INET6]")
            .or_else(|| raw_tok.strip_prefix("[AF_INET]"))
            .unwrap_or(raw_tok);
        let tok = tok.split('/').next().unwrap_or(tok);
        let tok = tok.trim_end_matches(['.', ':']);

        if let Ok(sock) = tok.parse::<SocketAddr>() {
            return (Some(sock.ip().to_string()), Some(sock.port()));
        }
        let unbracketed = tok
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(tok);
        if let Ok(ip) = unbracketed.parse::<IpAddr>() {
            return (Some(ip.to_string()), None);
        }
        // Handle `key=1.2.3.4:51820` or `IP:1.2.3.4`
        if let Some((_, rhs)) = tok.split_once('=') {
            if let Ok(sock) = rhs.parse::<SocketAddr>() {
                return (Some(sock.ip().to_string()), Some(sock.port()));
            }
            if let Ok(ip) = rhs.parse::<IpAddr>() {
                return (Some(ip.to_string()), None);
            }
        }
    }
    (None, None)
}

/// Sanitize a log message by removing control chars, redacting accidental secret tokens,
/// and bounding its length.
pub(crate) fn sanitize_log_message(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let redacted = redact_secret_substrings(&cleaned);
    let trimmed = redacted.trim();
    if trimmed.chars().count() > MAX_MESSAGE_CHARS {
        let mut out: String = trimmed.chars().take(MAX_MESSAGE_CHARS).collect();
        out.push_str("...");
        out
    } else {
        trimmed.to_owned()
    }
}

fn redact_secret_substrings(input: &str) -> String {
    let mut result = input.to_owned();
    for prefix in ["privkey:", "nlpriv:", "tskey-"] {
        while let Some(pos) = result.find(prefix) {
            let start_secret = pos + prefix.len();
            let end_secret = result[start_secret..]
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
                .map_or(result.len(), |rel| start_secret + rel);
            if &result[start_secret..end_secret] == "[REDACTED]" {
                break;
            }
            result.replace_range(pos..end_secret, "[REDACTED_KEY]");
        }
    }
    result
}

/// Read one newline-delimited line up to `MAX_LOG_LINE_BYTES`, discarding any excess bytes on
/// an adversarially long line so memory usage remains strictly bounded.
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

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(meta.len().min(1024 * 1024) as usize));
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.is_empty() || buf.len() as u64 > max_bytes {
        return Err(PluginError::InputLimit);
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
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check_cancelled(cancelled)?;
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
    if total == 0 {
        return Err(PluginError::InputLimit);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_config_rejects_unknown_or_out_of_bounds_values() {
        assert!(ParserConfig::from_json(&Value::Null).is_ok());
        assert!(ParserConfig::from_json(&json!({})).is_ok());
        assert!(
            ParserConfig::from_json(&json!({
                "maxLogBytes": 1024 * 1024,
                "maxArtifacts": 1000
            }))
            .is_ok()
        );

        let err = ParserConfig::from_json(&json!({"unknownKey": "secret-val"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secret-val"));

        let err = ParserConfig::from_json(&json!({"maxOvpnBytes": MAX_OVPN_BYTES + 1}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
    }

    #[test]
    fn redacts_key_tokens_from_log_messages() {
        let msg = "control: loaded privkey:0123456789abcdef0123456789abcdef and tskey-auth-k12345-ABCDEF";
        let sanitized = sanitize_log_message(msg);
        assert!(!sanitized.contains("privkey:"));
        assert!(!sanitized.contains("0123456789abcdef"));
        assert!(!sanitized.contains("tskey-"));
        assert!(sanitized.contains("[REDACTED_KEY]"));
    }
}
