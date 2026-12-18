//! Opt-in offline Linux auditd log parser and multi-line event correlator for Martyrdom.

pub mod correlator;
pub mod record;
pub mod sockaddr;
pub mod syscalls;
pub mod time;

use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{correlator::EventCorrelator, record::parse_record_line};

pub const PLUGIN_ID: &str = "org.martyrdom.linux.auditd";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
pub const HARD_MAX_INPUT_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_EVENTS: usize = 100_000;
pub const HARD_MAX_EVENTS: usize = 100_000;
pub const DEFAULT_MAX_OPEN_GROUPS: usize = 4_096;
pub const HARD_MAX_OPEN_GROUPS: usize = 16_384;
pub const DEFAULT_MAX_LINE_BYTES: usize = 128 * 1024;
pub const HARD_MAX_LINE_BYTES: usize = 128 * 1024;

const STREAM_BUF_BYTES: usize = 64 * 1024;
const PROGRESS_INTERVAL_EVENTS: u64 = 4_096;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub max_events: usize,
    pub max_open_groups: usize,
    pub max_line_bytes: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_events: DEFAULT_MAX_EVENTS,
            max_open_groups: DEFAULT_MAX_OPEN_GROUPS,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
        }
    }
}

impl ParserConfig {
    /// Parse `start.config` with a strict key allowlist and bounded numeric ranges.
    /// Never reflects untrusted keys or values in error messages.
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let obj = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "maxInputBytes",
            "maxEvents",
            "maxOpenGroups",
            "maxLineBytes",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = bounded_u64(
            obj.get("maxInputBytes"),
            DEFAULT_MAX_INPUT_BYTES,
            HARD_MAX_INPUT_BYTES,
        )?;
        let max_events = bounded_usize(
            obj.get("maxEvents"),
            DEFAULT_MAX_EVENTS,
            HARD_MAX_EVENTS,
        )?;
        let max_open_groups = bounded_usize(
            obj.get("maxOpenGroups"),
            DEFAULT_MAX_OPEN_GROUPS,
            HARD_MAX_OPEN_GROUPS,
        )?;
        let max_line_bytes = bounded_usize(
            obj.get("maxLineBytes"),
            DEFAULT_MAX_LINE_BYTES,
            HARD_MAX_LINE_BYTES,
        )?;

        Ok(Self {
            max_input_bytes,
            max_events,
            max_open_groups,
            max_line_bytes,
        })
    }
}

fn bounded_u64(v: Option<&Value>, default: u64, max: u64) -> Result<u64, PluginError> {
    v.map_or(Ok(default), |val| {
        val.as_u64()
            .filter(|n| *n > 0 && *n <= max)
            .ok_or(PluginError::InvalidConfig)
    })
}

fn bounded_usize(v: Option<&Value>, default: usize, max: usize) -> Result<usize, PluginError> {
    v.map_or(Ok(default), |val| {
        val.as_u64()
            .filter(|n| *n > 0 && *n <= max as u64)
            .map(|n| n as usize)
            .ok_or(PluginError::InvalidConfig)
    })
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid auditd parser configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds bounded size limit")]
    InputLimit,
    #[error("correlated audit event count exceeds bounded limit ({0})")]
    EventLimit(usize),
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
            Self::EventLimit(_) => "EVENT_LIMIT",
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

/// Stream, parse, and correlate a staged Linux `audit.log` file, emitting `linux.audit_event`
/// artifacts to `sink`.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: Arc<AtomicBool>,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(&cancelled)?;
    let source = resolve_source_path(input)?;

    let lmeta = std::fs::symlink_metadata(&input.staged_path)?;
    if lmeta.file_type().is_symlink() || !lmeta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if lmeta.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    let mut file = File::open(&input.staged_path)?;
    let fmeta = file.metadata()?;
    if !fmeta.is_file() {
        return Err(PluginError::UnsupportedInput);
    }
    if fmeta.len() > config.max_input_bytes {
        return Err(PluginError::InputLimit);
    }

    if fmeta.len() == 0 {
        return Ok(ParseStats::default());
    }

    // Pass 1: streaming SHA-256 over the already-opened file descriptor.
    let (sha256, hashed_bytes) =
        hash_open_file(&mut file, config.max_input_bytes, &cancelled)?;
    file.seek(SeekFrom::Start(0))?;

    // Pass 2: line-by-line bounded streaming parse + sliding-window event correlation.
    let mut reader = BufReader::with_capacity(STREAM_BUF_BYTES, file.take(config.max_input_bytes));
    let mut correlator = EventCorrelator::new(config.max_open_groups);
    let mut line_buf = Vec::with_capacity(4096.min(config.max_line_bytes));
    let mut stats = ParseStats {
        bytes_read: hashed_bytes,
        ..Default::default()
    };
    let mut line_number: u64 = 0;

    loop {
        check_cancelled(&cancelled)?;
        let Some((_consumed, truncated)) =
            read_bounded_line(&mut reader, &mut line_buf, config.max_line_bytes)?
        else {
            break;
        };
        line_number = line_number.saturating_add(1);

        if truncated {
            stats.warnings = stats.warnings.saturating_add(1);
            continue;
        }

        let line = String::from_utf8_lossy(&line_buf);
        if line.trim().is_empty() {
            continue;
        }

        let Some(record) = parse_record_line(&line, line_number) else {
            stats.warnings = stats.warnings.saturating_add(1);
            continue;
        };

        let emitted = correlator.push(record, &source, &input.input_id, &sha256);
        for artifact in emitted {
            emit_artifact(artifact, config.max_events, &mut stats, sink)?;
        }
    }

    check_cancelled(&cancelled)?;
    for artifact in correlator.flush_all(&source, &input.input_id, &sha256) {
        check_cancelled(&cancelled)?;
        emit_artifact(artifact, config.max_events, &mut stats, sink)?;
    }

    Ok(stats)
}

fn emit_artifact(
    artifact: Artifact,
    max_events: usize,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
) -> Result<(), PluginError> {
    if stats.artifacts as usize >= max_events {
        return Err(PluginError::EventLimit(max_events));
    }
    sink.artifact(artifact)?;
    stats.artifacts = stats.artifacts.saturating_add(1);
    if stats.artifacts % PROGRESS_INTERVAL_EVENTS == 0 {
        sink.progress(stats.artifacts, None, "correlating auditd events")?;
    }
    Ok(())
}

fn check_cancelled(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn hash_open_file(
    file: &mut File,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(String, u64), PluginError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut total: u64 = 0;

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

    Ok((hex::encode(hasher.finalize()), total))
}

/// Read one `\n`-delimited line up to `max_line_bytes`, discarding any excess bytes so memory
/// stays strictly bounded on adversarially long lines.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_line_bytes: usize,
) -> Result<Option<(usize, bool)>, PluginError> {
    out.clear();
    let mut total_consumed: usize = 0;
    let mut truncated = false;

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if total_consumed == 0 {
                return Ok(None);
            }
            return Ok(Some((total_consumed, truncated)));
        }

        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=nl];
            let room = max_line_bytes.saturating_sub(out.len());
            if chunk.len() > room {
                truncated = true;
            }
            if room > 0 {
                let take = chunk.len().min(room);
                out.extend_from_slice(&chunk[..take]);
            }
            let consumed = nl + 1;
            reader.consume(consumed);
            total_consumed = total_consumed.saturating_add(consumed);
            return Ok(Some((total_consumed, truncated)));
        }

        let room = max_line_bytes.saturating_sub(out.len());
        if available.len() > room {
            truncated = true;
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strict_config_allowlist_and_bounds() {
        assert_eq!(
            ParserConfig::from_json(&Value::Null).unwrap(),
            ParserConfig::default()
        );
        assert_eq!(
            ParserConfig::from_json(&json!({})).unwrap(),
            ParserConfig::default()
        );

        let custom = ParserConfig::from_json(&json!({
            "maxInputBytes": 1_048_576,
            "maxEvents": 500,
            "maxOpenGroups": 128,
            "maxLineBytes": 8_192
        }))
        .unwrap();
        assert_eq!(custom.max_input_bytes, 1_048_576);
        assert_eq!(custom.max_events, 500);
        assert_eq!(custom.max_open_groups, 128);
        assert_eq!(custom.max_line_bytes, 8_192);

        let err = ParserConfig::from_json(&json!({"secretKey": "do-not-echo"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("secretKey"));
        assert!(!err.to_string().contains("do-not-echo"));

        assert!(ParserConfig::from_json(&json!({"maxEvents": 0})).is_err());
        assert!(
            ParserConfig::from_json(&json!({"maxEvents": HARD_MAX_EVENTS + 1})).is_err()
        );
        assert!(
            ParserConfig::from_json(&json!({"maxLineBytes": HARD_MAX_LINE_BYTES + 1})).is_err()
        );
        assert!(
            ParserConfig::from_json(&json!({"maxOpenGroups": HARD_MAX_OPEN_GROUPS + 1})).is_err()
        );
        assert!(
            ParserConfig::from_json(&json!({"maxInputBytes": HARD_MAX_INPUT_BYTES + 1})).is_err()
        );
    }
}
