//! Opt-in offline web server, reverse proxy, Docker, containerd, and Kubernetes forensic parser
//! for Martyrdom (`org.martyrdom.server.web-container-logs`).
//!
//! Supported artifacts:
//! - `server.http_access` (`category: "network"`, `sensitivity: "private"`):
//!   Apache/Nginx Common & Combined logs, Caddy structured JSON logs (preserving headers verbatim),
//!   HAProxy HTTP/TCP syslog logs (preserving captured cookies verbatim), and Squid native `access.log`.
//! - `server.container_record` (`category: "system"`, `sensitivity: "private"`):
//!   Docker `config.v2.json` & `hostconfig.json` (preserving bounded environment `KEY=VALUE` entries
//!   alongside `env_keys`) and containerd `meta.db` via a pure-Rust read-only BoltDB / bbolt parser.
//! - `server.container_log` (`category: "system"`, `sensitivity: "private"`):
//!   Docker `*-json.log` and Kubernetes CRI pod logs.

pub mod bolt;
pub mod container_logs;
pub mod docker;
pub mod http_access;
pub mod time;

use crate::{
    container_logs::ContainerLogFormat,
    http_access::AccessLogFormat,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{BufRead, BufReader, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use thiserror::Error;
use zeroize::Zeroizing;

pub const PLUGIN_ID: &str = "org.martyrdom.server.web-container-logs";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_MAX_BOLT_BYTES: u64 = 128 * 1024 * 1024;
pub const HARD_MAX_BOLT_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_DOCKER_CONFIG_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 50_000;
pub const HARD_MAX_RECORDS: usize = 200_000;
pub const DEFAULT_MAX_LINE_BYTES: usize = 64 * 1024;
pub const HARD_MAX_LINE_BYTES: usize = 1024 * 1024;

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
    pub http_access: u64,
    pub container_records: u64,
    pub container_logs: u64,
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
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_bolt_bytes: u64,
    pub max_records: usize,
    pub max_line_bytes: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_bolt_bytes: DEFAULT_MAX_BOLT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
        }
    }
}

impl ParserConfig {
    /// Parse `start.config` with a strict allowlist without echoing unknown keys or values.
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "maxInputBytes",
            "maxBoltBytes",
            "maxRecords",
            "maxLineBytes",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = bounded_u64(o.get("maxInputBytes"), MAX_INPUT_BYTES, MAX_INPUT_BYTES)?;
        let max_bolt_bytes = bounded_u64(
            o.get("maxBoltBytes"),
            DEFAULT_MAX_BOLT_BYTES,
            HARD_MAX_BOLT_BYTES,
        )?;
        let max_records = bounded_usize(
            o.get("maxRecords"),
            DEFAULT_MAX_RECORDS,
            HARD_MAX_RECORDS,
        )?;
        let max_line_bytes = bounded_usize(
            o.get("maxLineBytes"),
            DEFAULT_MAX_LINE_BYTES,
            HARD_MAX_LINE_BYTES,
        )?;

        Ok(Self {
            max_input_bytes,
            max_bolt_bytes,
            max_records,
            max_line_bytes,
        })
    }
}

fn bounded_u64(v: Option<&Value>, default: u64, hard_max: u64) -> Result<u64, PluginError> {
    v.map_or(Ok(default), |val| {
        val.as_u64()
            .filter(|n| *n > 0 && *n <= hard_max)
            .ok_or(PluginError::InvalidConfig)
    })
}

fn bounded_usize(v: Option<&Value>, default: usize, hard_max: usize) -> Result<usize, PluginError> {
    v.map_or(Ok(default), |val| {
        val.as_u64()
            .filter(|n| *n > 0 && *n <= hard_max as u64)
            .map(|n| n as usize)
            .ok_or(PluginError::InvalidConfig)
    })
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid web server / container log parser configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit or is empty")]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    AccessLog(AccessLogFormat),
    DockerConfigV2,
    DockerHostConfig,
    ContainerdBoltDb,
    ContainerLog(ContainerLogFormat),
}

/// Parse a staged web server, proxy, Docker, containerd, or Kubernetes file and emit artifacts.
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
    let kind = classify_input(&source, &basename, &input.staged_path)?;

    match kind {
        InputKind::DockerConfigV2 => {
            let limit = config.max_input_bytes.min(MAX_DOCKER_CONFIG_BYTES);
            let bytes = read_bounded(&input.staged_path, limit)?;
            let sha256 = sha256_hex(&bytes);
            docker::parse_config_v2(
                &bytes,
                &input.companions,
                limit,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::DockerHostConfig => {
            let limit = config.max_input_bytes.min(MAX_DOCKER_CONFIG_BYTES);
            let bytes = read_bounded(&input.staged_path, limit)?;
            let sha256 = sha256_hex(&bytes);
            docker::parse_hostconfig(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::ContainerdBoltDb => {
            let limit = config.max_bolt_bytes.min(config.max_input_bytes);
            let bytes = read_bounded(&input.staged_path, limit)?;
            let sha256 = sha256_hex(&bytes);
            bolt::parse_containerd_meta_db(
                &bytes,
                config.max_records,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::AccessLog(format) => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            http_access::parse_access_log_file(
                &input.staged_path,
                format,
                config.max_input_bytes,
                config.max_line_bytes,
                config.max_records,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
        InputKind::ContainerLog(format) => {
            let sha256 =
                hash_file_streaming(&input.staged_path, config.max_input_bytes, &cancelled)?;
            container_logs::parse_container_log_file(
                &input.staged_path,
                format,
                config.max_input_bytes,
                config.max_line_bytes,
                config.max_records,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
                sink,
            )
        }
    }
}

fn classify_input(
    source: &str,
    basename: &str,
    staged_path: &Path,
) -> Result<InputKind, PluginError> {
    let base_lower = basename.to_ascii_lowercase();
    let src_lower = source.to_ascii_lowercase();

    if base_lower == "config.v2.json" {
        return Ok(InputKind::DockerConfigV2);
    }
    if base_lower == "hostconfig.json" {
        return Ok(InputKind::DockerHostConfig);
    }
    if base_lower == "meta.db" || src_lower.contains("io.containerd.metadata.v1.bolt") {
        return Ok(InputKind::ContainerdBoltDb);
    }
    if base_lower.ends_with("-json.log") {
        return Ok(InputKind::ContainerLog(ContainerLogFormat::DockerJson));
    }
    if src_lower.contains("/pods/") {
        return Ok(InputKind::ContainerLog(ContainerLogFormat::KubernetesCri));
    }
    if src_lower.contains("/caddy/") || base_lower.starts_with("caddy") {
        return Ok(InputKind::AccessLog(AccessLogFormat::CaddyJson));
    }
    if src_lower.contains("/haproxy") || base_lower.starts_with("haproxy") {
        return Ok(InputKind::AccessLog(AccessLogFormat::HaProxy));
    }
    if src_lower.contains("/squid/") || base_lower.starts_with("squid") {
        return Ok(InputKind::AccessLog(AccessLogFormat::Squid));
    }
    if src_lower.contains("/nginx/") {
        return Ok(InputKind::AccessLog(AccessLogFormat::ApacheNginx {
            server_hint: "nginx",
        }));
    }
    if src_lower.contains("/apache") || src_lower.contains("/httpd/") {
        return Ok(InputKind::AccessLog(AccessLogFormat::ApacheNginx {
            server_hint: "apache",
        }));
    }

    // Content sniffing fallback for generic root filenames like `access.log` or `0.log`.
    sniff_input_kind(staged_path)
}

fn sniff_input_kind(path: &Path) -> Result<InputKind, PluginError> {
    let mut file = File::open(path)?;
    let mut header = [0u8; 4096];
    let n = file.read(&mut header)?;
    if n == 0 {
        return Err(PluginError::InputLimit);
    }
    let slice = &header[..n];

    // Check BoltDB magic `0xED0CDAED` at offset 16 (page 0 meta payload).
    if slice.len() >= 20 {
        let magic = u32::from_le_bytes([slice[16], slice[17], slice[18], slice[19]]);
        if magic == bolt::BOLT_MAGIC {
            return Ok(InputKind::ContainerdBoltDb);
        }
    }

    // Inspect the first non-empty, non-comment text line.
    let mut reader = BufReader::new(slice);
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if http_access::parse_caddy_json_line(trimmed, 1).is_some() {
                return Ok(InputKind::AccessLog(AccessLogFormat::CaddyJson));
            }
            if container_logs::parse_docker_json_line(trimmed).is_some() {
                return Ok(InputKind::ContainerLog(ContainerLogFormat::DockerJson));
            }
            if container_logs::parse_cri_line(trimmed).is_some() {
                return Ok(InputKind::ContainerLog(ContainerLogFormat::KubernetesCri));
            }
            if http_access::parse_squid_line(trimmed, 1).is_some() {
                return Ok(InputKind::AccessLog(AccessLogFormat::Squid));
            }
            if http_access::parse_haproxy_line(trimmed, 1).is_some() {
                return Ok(InputKind::AccessLog(AccessLogFormat::HaProxy));
            }
            if http_access::parse_apache_nginx_line(trimmed, "apache_nginx", 1).is_some() {
                return Ok(InputKind::AccessLog(AccessLogFormat::ApacheNginx {
                    server_hint: "apache_nginx",
                }));
            }
            break;
        }
        line.clear();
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

/// Sanitize control characters and truncate safely on a UTF-8 char boundary to `<= max_bytes`.
pub(crate) fn sanitize_bounded(raw: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_bytes));
    for ch in raw.chars() {
        let mapped = if ch.is_control() { ' ' } else { ch };
        if out.len() + mapped.len_utf8() > max_bytes {
            break;
        }
        out.push(mapped);
    }
    out.trim().to_owned()
}

/// Read one newline-delimited line up to `max_line_bytes`, discarding excess bytes so memory stays bounded.
pub(crate) fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_line_bytes: usize,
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
            let room = max_line_bytes.saturating_sub(out.len());
            if room > 0 {
                let take = chunk.len().min(room);
                out.extend_from_slice(&chunk[..take]);
            }
            let consumed = nl + 1;
            reader.consume(consumed);
            total_consumed = total_consumed.saturating_add(consumed);
            return Ok(Some(total_consumed));
        }

        let room = max_line_bytes.saturating_sub(out.len());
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

pub(crate) fn read_bounded(path: &Path, max_bytes: u64) -> Result<Zeroizing<Vec<u8>>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() == 0 || meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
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
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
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
    use serde_json::json;

    #[test]
    fn strict_config_allowlist_and_bounds() {
        assert!(ParserConfig::from_json(&Value::Null).is_ok());
        assert!(ParserConfig::from_json(&json!({})).is_ok());
        let ok = ParserConfig::from_json(&json!({
            "maxInputBytes": 1024 * 1024,
            "maxBoltBytes": 512 * 1024,
            "maxRecords": 500,
            "maxLineBytes": 8192
        }))
        .unwrap();
        assert_eq!(ok.max_input_bytes, 1024 * 1024);
        assert_eq!(ok.max_bolt_bytes, 512 * 1024);
        assert_eq!(ok.max_records, 500);
        assert_eq!(ok.max_line_bytes, 8192);

        let err = ParserConfig::from_json(&json!({"secretKey": "do-not-echo"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("do-not-echo"));

        let err_zero = ParserConfig::from_json(&json!({"maxRecords": 0}))
            .err()
            .unwrap();
        assert_eq!(err_zero.code(), "INVALID_CONFIG");

        let err_over = ParserConfig::from_json(&json!({"maxLineBytes": HARD_MAX_LINE_BYTES + 1}))
            .err()
            .unwrap();
        assert_eq!(err_over.code(), "INVALID_CONFIG");
    }
}
