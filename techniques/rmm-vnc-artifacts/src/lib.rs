//! Opt-in offline RMM (ScreenConnect, Splashtop, MeshAgent) and VNC forensic parser
//! and password recoverer for Martyrdom.

pub mod meshagent;
pub mod registry;
pub mod screenconnect;
pub mod splashtop;
pub mod text;
pub mod vnc;
pub mod vnc_crypto;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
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

pub const PLUGIN_ID: &str = "org.martyrdom.remote.rmm-vnc";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const MAX_VNC_BYTES: u64 = 1_048_576;
pub const MAX_CONFIG_BYTES: u64 = 4_194_304;
pub const MAX_LOG_BYTES: u64 = 67_108_864;
pub const MAX_HIVE_BYTES: u64 = 536_870_912;
pub const DEFAULT_MAX_ARTIFACTS: usize = 50_000;
pub const HARD_MAX_ARTIFACTS: usize = 200_000;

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
    pub max_vnc_bytes: u64,
    pub max_config_bytes: u64,
    pub max_log_bytes: u64,
    pub max_hive_bytes: u64,
    pub max_artifacts: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_vnc_bytes: MAX_VNC_BYTES,
            max_config_bytes: MAX_CONFIG_BYTES,
            max_log_bytes: MAX_LOG_BYTES,
            max_hive_bytes: MAX_HIVE_BYTES,
            max_artifacts: DEFAULT_MAX_ARTIFACTS,
        }
    }
}

impl ParserConfig {
    /// Parse bounded start configuration without reflecting unknown keys or values in errors.
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let o = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "maxVncBytes",
            "maxConfigBytes",
            "maxLogBytes",
            "maxHiveBytes",
            "maxArtifacts",
        ];
        if o.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_vnc_bytes = o.get("maxVncBytes").map_or(Ok(MAX_VNC_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_VNC_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_config_bytes = o.get("maxConfigBytes").map_or(Ok(MAX_CONFIG_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_CONFIG_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_log_bytes = o.get("maxLogBytes").map_or(Ok(MAX_LOG_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_LOG_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_hive_bytes = o.get("maxHiveBytes").map_or(Ok(MAX_HIVE_BYTES), |val| {
            val.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_HIVE_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;
        let max_artifacts = o
            .get("maxArtifacts")
            .map_or(Ok(DEFAULT_MAX_ARTIFACTS), |val| {
                val.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_ARTIFACTS as u64)
                    .map(|n| n as usize)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            max_vnc_bytes,
            max_config_bytes,
            max_log_bytes,
            max_hive_bytes,
            max_artifacts,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid RMM/VNC parser configuration")]
    InvalidConfig,
    #[error("invalid input metadata or companion context")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds its bounded size limit")]
    InputLimit,
    #[error("artifact count exceeds bounded limit ({0})")]
    ArtifactLimit(usize),
    #[error("input file is malformed or unsupported")]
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
    RegistryHive,
    VncIni,
    UltraVncIni,
    MeshAgentMsh,
    MeshAgentLog,
    ScreenConnectUserConfig,
    ScreenConnectLog,
    SplashtopLog,
}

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
            let parsed = registry::parse_vnc_hive(
                &input.staged_path,
                &input.companions,
                &basename,
                config.max_hive_bytes,
                config.max_artifacts,
                &cancelled,
            )?;
            check(&cancelled)?;
            if parsed.sessions.is_empty() {
                sink.progress(parsed.bytes_read, Some(parsed.bytes_read), "No VNC registry artifacts found")?;
                return Ok(ParseStats {
                    artifacts: 0,
                    warnings: 0,
                    bytes_read: parsed.bytes_read,
                    recovered: 0,
                    cancelled: false,
                });
            }
            let sha256 = hash_file_streaming(&input.staged_path, config.max_hive_bytes, &cancelled)?;
            let mut stats = ParseStats {
                bytes_read: parsed.bytes_read,
                ..Default::default()
            };
            let total = parsed.sessions.len() as u64;
            for (idx, session) in parsed.sessions.iter().enumerate() {
                check(&cancelled)?;
                let (artifact, recovered) = vnc::build_vnc_session_artifact(
                    session,
                    parsed.storage_format,
                    &source,
                    &input.input_id,
                    &sha256,
                );
                sink.artifact(artifact)?;
                stats.artifacts += 1;
                if recovered {
                    stats.recovered += 1;
                }
                if (idx + 1) % 64 == 0 {
                    sink.progress((idx + 1) as u64, Some(total), "Recovering VNC registry artifacts")?;
                }
            }
            sink.progress(total, Some(total), "VNC registry recovery complete")?;
            Ok(stats)
        }
        InputKind::VncIni => {
            let bytes = read_bounded(&input.staged_path, config.max_vnc_bytes)?;
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let bytes_read = bytes.len() as u64;
            let sessions = vnc::parse_vnc_file(&bytes, &basename, &cancelled)?;
            emit_vnc_sessions(
                &sessions,
                vnc::VncStorageFormat::VncIni,
                &source,
                &input.input_id,
                &sha256,
                bytes_read,
                &cancelled,
                sink,
            )
        }
        InputKind::UltraVncIni => {
            let bytes = read_bounded(&input.staged_path, config.max_config_bytes)?;
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let bytes_read = bytes.len() as u64;
            let sessions = vnc::parse_ultravnc_ini(&bytes, &cancelled)?;
            emit_vnc_sessions(
                &sessions,
                vnc::VncStorageFormat::UltraVncIni,
                &source,
                &input.input_id,
                &sha256,
                bytes_read,
                &cancelled,
                sink,
            )
        }
        InputKind::MeshAgentMsh => {
            let bytes = read_bounded(&input.staged_path, config.max_config_bytes)?;
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let bytes_read = bytes.len() as u64;
            let artifacts = meshagent::parse_msh(&bytes, &source, &input.input_id, &sha256, &cancelled)?;
            emit_generic_artifacts(artifacts, 0, bytes_read, &cancelled, sink, "MeshAgent config complete")
        }
        InputKind::MeshAgentLog => {
            let bytes = read_bounded(&input.staged_path, config.max_log_bytes)?;
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let bytes_read = bytes.len() as u64;
            let (artifacts, warnings) = meshagent::parse_log(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_artifacts,
                &cancelled,
            )?;
            emit_generic_artifacts(artifacts, warnings, bytes_read, &cancelled, sink, "MeshAgent log complete")
        }
        InputKind::ScreenConnectUserConfig => {
            let bytes = read_bounded(&input.staged_path, config.max_config_bytes)?;
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let bytes_read = bytes.len() as u64;
            let artifacts = screenconnect::parse_user_config(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                &cancelled,
            )?;
            emit_generic_artifacts(
                artifacts,
                0,
                bytes_read,
                &cancelled,
                sink,
                "ScreenConnect user.config complete",
            )
        }
        InputKind::ScreenConnectLog => {
            let bytes = read_bounded(&input.staged_path, config.max_log_bytes)?;
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let bytes_read = bytes.len() as u64;
            let (artifacts, warnings) = screenconnect::parse_log(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_artifacts,
                &cancelled,
            )?;
            emit_generic_artifacts(
                artifacts,
                warnings,
                bytes_read,
                &cancelled,
                sink,
                "ScreenConnect log complete",
            )
        }
        InputKind::SplashtopLog => {
            let bytes = read_bounded(&input.staged_path, config.max_log_bytes)?;
            let sha256 = format!("{:x}", Sha256::digest(&bytes));
            let bytes_read = bytes.len() as u64;
            let (artifacts, warnings) = splashtop::parse_log(
                &bytes,
                &source,
                &input.input_id,
                &sha256,
                config.max_artifacts,
                &cancelled,
            )?;
            emit_generic_artifacts(
                artifacts,
                warnings,
                bytes_read,
                &cancelled,
                sink,
                "Splashtop log complete",
            )
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_vnc_sessions(
    sessions: &[vnc::RawVncSession],
    storage_format: vnc::VncStorageFormat,
    source: &str,
    input_id: &str,
    sha256: &str,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    let mut stats = ParseStats {
        bytes_read,
        ..Default::default()
    };
    let total = sessions.len() as u64;
    for session in sessions {
        check(cancelled)?;
        let (artifact, recovered) =
            vnc::build_vnc_session_artifact(session, storage_format, source, input_id, sha256);
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if recovered {
            stats.recovered += 1;
        }
    }
    sink.progress(total, Some(total), "VNC recovery complete")?;
    Ok(stats)
}

fn emit_generic_artifacts(
    artifacts: Vec<Artifact>,
    warnings: u64,
    bytes_read: u64,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
    done_msg: &str,
) -> Result<ParseStats, PluginError> {
    let total = artifacts.len() as u64;
    let mut stats = ParseStats {
        warnings,
        bytes_read,
        ..Default::default()
    };
    for (idx, artifact) in artifacts.into_iter().enumerate() {
        check(cancelled)?;
        sink.artifact(artifact)?;
        stats.artifacts += 1;
        if (idx + 1) % 256 == 0 {
            sink.progress((idx + 1) as u64, Some(total), "Emitting RMM artifacts")?;
        }
    }
    sink.progress(total, Some(total), done_msg)?;
    Ok(stats)
}

fn classify_input(source: &str, basename: &str, is_regf: bool) -> Result<InputKind, PluginError> {
    let base_lower = basename.to_ascii_lowercase();
    let src_lower = source.to_ascii_lowercase();

    if is_regf {
        return Ok(InputKind::RegistryHive);
    }
    if base_lower == "ntuser.dat" || base_lower == "software" {
        return Err(PluginError::Malformed);
    }
    if base_lower == "meshagent.msh" {
        return Ok(InputKind::MeshAgentMsh);
    }
    if base_lower == "meshagent.log" {
        return Ok(InputKind::MeshAgentLog);
    }
    if base_lower == "ultravnc.ini" {
        return Ok(InputKind::UltraVncIni);
    }
    if base_lower.ends_with(".vnc") {
        return Ok(InputKind::VncIni);
    }
    if base_lower == "user.config" {
        return Ok(InputKind::ScreenConnectUserConfig);
    }
    if base_lower == "splog.txt"
        || base_lower == "agent_log.txt"
        || base_lower.starts_with("srfeature")
        || (base_lower.ends_with(".log") && src_lower.contains("splashtop"))
    {
        return Ok(InputKind::SplashtopLog);
    }
    if base_lower.ends_with(".log")
        && (src_lower.contains("screenconnect")
            || base_lower.starts_with("screenconnect")
            || base_lower.starts_with("client"))
    {
        return Ok(InputKind::ScreenConnectLog);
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
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.len() > 4096 || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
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
    let n = f.read(&mut magic)?;
    Ok(n == 4 && &magic == b"regf")
}

fn read_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return Err(PluginError::UnsupportedInput);
    }
    if meta.len() > max_bytes {
        return Err(PluginError::InputLimit);
    }
    let mut f = File::open(path)?;
    let mut buf = Vec::with_capacity(meta.len().min(1024 * 1024) as usize);
    let mut handle = f.by_ref().take(max_bytes.saturating_add(1));
    handle.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(PluginError::InputLimit);
    }
    Ok(buf)
}

fn hash_file_streaming(
    path: &Path,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<String, PluginError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        check(cancelled)?;
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(PluginError::InputLimit);
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}
