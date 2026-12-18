//! Opt-in offline network capture (PCAP, PCAPNG) and web archive (HAR, Fiddler SAZ)
//! forensic artifact parser for Martyrdom.

pub mod har;
pub mod pcap;
pub mod protocols;
pub mod redact;
pub mod saz;
pub mod time;

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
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

pub const PLUGIN_ID: &str = "org.martyrdom.network.captures";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub const DEFAULT_MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
pub const HARD_MAX_INPUT_BYTES: u64 = 1024 * 1024 * 1024;
pub const DEFAULT_MAX_PACKETS: usize = 250_000;
pub const HARD_MAX_PACKETS: usize = 250_000;
pub const DEFAULT_MAX_RECORDS: usize = 50_000;
pub const HARD_MAX_RECORDS: usize = 50_000;
pub const DEFAULT_MAX_ZIP_ENTRY_BYTES: u64 = 4 * 1024 * 1024;
pub const HARD_MAX_ZIP_ENTRY_BYTES: u64 = 32 * 1024 * 1024;

const STREAM_BUF_BYTES: usize = 64 * 1024;
const PROGRESS_INTERVAL_RECORDS: u64 = 1_024;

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
    pub packets: u64,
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
    pub max_packets: usize,
    pub max_records: usize,
    pub max_zip_entry_bytes: u64,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_packets: DEFAULT_MAX_PACKETS,
            max_records: DEFAULT_MAX_RECORDS,
            max_zip_entry_bytes: DEFAULT_MAX_ZIP_ENTRY_BYTES,
        }
    }
}

impl ParserConfig {
    /// Parse `start.config` using a strict key allowlist and bounded ranges.
    /// Never reflects untrusted keys or values in error messages.
    pub fn from_json(v: &Value) -> Result<Self, PluginError> {
        if v.is_null() {
            return Ok(Self::default());
        }
        let obj = v.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &[
            "maxInputBytes",
            "maxPackets",
            "maxRecords",
            "maxZipEntryBytes",
        ];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = bounded_u64(
            obj.get("maxInputBytes"),
            DEFAULT_MAX_INPUT_BYTES,
            HARD_MAX_INPUT_BYTES,
        )?;
        let max_packets = bounded_usize(
            obj.get("maxPackets"),
            DEFAULT_MAX_PACKETS,
            HARD_MAX_PACKETS,
        )?;
        let max_records = bounded_usize(
            obj.get("maxRecords"),
            DEFAULT_MAX_RECORDS,
            HARD_MAX_RECORDS,
        )?;
        let max_zip_entry_bytes = bounded_u64(
            obj.get("maxZipEntryBytes"),
            DEFAULT_MAX_ZIP_ENTRY_BYTES,
            HARD_MAX_ZIP_ENTRY_BYTES,
        )?;

        Ok(Self {
            max_input_bytes,
            max_packets,
            max_records,
            max_zip_entry_bytes,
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
    #[error("invalid network capture parser configuration")]
    InvalidConfig,
    #[error("invalid source context metadata")]
    InvalidContext,
    #[error("unsupported staged input file or symlink rejected")]
    UnsupportedInput,
    #[error("input exceeds bounded size limit")]
    InputLimit,
    #[error("packet count exceeds bounded limit ({0})")]
    PacketLimit(usize),
    #[error("artifact record count exceeds bounded limit ({0})")]
    RecordLimit(usize),
    #[error("ZIP archive entry exceeds bounded decompression limit ({0} bytes)")]
    ZipLimit(u64),
    #[error("malformed capture input: {0}")]
    MalformedInput(&'static str),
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
            Self::PacketLimit(_) => "PACKET_LIMIT",
            Self::RecordLimit(_) => "RECORD_LIMIT",
            Self::ZipLimit(_) => "ZIP_LIMIT",
            Self::MalformedInput(_) => "MALFORMED_INPUT",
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

/// Shared execution context passed to format parsers.
pub(crate) struct ParseContext<'a> {
    pub source: &'a str,
    pub input_id: &'a str,
    pub sha256: &'a str,
    pub config: &'a ParserConfig,
    pub cancelled: &'a AtomicBool,
}

impl<'a> ParseContext<'a> {
    pub fn check_cancelled(&self) -> Result<(), PluginError> {
        check_cancelled(self.cancelled)
    }

    pub fn provenance(&self, operation: &str, location: Option<String>) -> Provenance {
        Provenance {
            source: self.source.to_owned(),
            input_id: self.input_id.to_owned(),
            operation: operation.to_owned(),
            parser: PLUGIN_ID.to_owned(),
            parser_version: PLUGIN_VERSION.to_owned(),
            sha256: self.sha256.to_owned(),
            location,
        }
    }
}

pub(crate) fn emit_artifact(
    artifact: Artifact,
    max_records: usize,
    stats: &mut ParseStats,
    sink: &mut dyn ArtifactSink,
    progress_msg: &str,
) -> Result<(), PluginError> {
    if stats.artifacts as usize >= max_records {
        return Err(PluginError::RecordLimit(max_records));
    }
    sink.artifact(artifact)?;
    stats.artifacts = stats.artifacts.saturating_add(1);
    if stats.artifacts % PROGRESS_INTERVAL_RECORDS == 0 {
        sink.progress(stats.artifacts, None, progress_msg)?;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputFormat {
    Pcap,
    PcapNg,
    Har,
    Saz,
}

/// Parse a staged PCAP, PCAPNG, HAR, or Fiddler SAZ file and stream extracted network artifacts.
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

    let (sha256, hashed_bytes, head) =
        hash_and_peek_open_file(&mut file, config.max_input_bytes, &cancelled)?;
    file.seek(SeekFrom::Start(0))?;

    let format = detect_format(&head, &source, &input.staged_path)
        .ok_or(PluginError::UnsupportedInput)?;

    let ctx = ParseContext {
        source: &source,
        input_id: &input.input_id,
        sha256: &sha256,
        config,
        cancelled: &cancelled,
    };
    let mut stats = ParseStats {
        bytes_read: hashed_bytes,
        ..Default::default()
    };

    match format {
        InputFormat::Pcap => pcap::parse_pcap(&mut file, &ctx, &mut stats, sink)?,
        InputFormat::PcapNg => pcap::parse_pcapng(&mut file, &ctx, &mut stats, sink)?,
        InputFormat::Har => har::parse_har(&mut file, &ctx, &mut stats, sink)?,
        InputFormat::Saz => saz::parse_saz(&mut file, &ctx, &mut stats, sink)?,
    }

    Ok(stats)
}

fn detect_format(head: &[u8], source: &str, staged_path: &std::path::Path) -> Option<InputFormat> {
    if head.len() >= 4 {
        let magic = [head[0], head[1], head[2], head[3]];
        if matches!(
            magic,
            [0xa1, 0xb2, 0xc3, 0xd4]
                | [0xd4, 0xc3, 0xb2, 0xa1]
                | [0xa1, 0xb2, 0x3c, 0x4d]
                | [0x4d, 0x3c, 0xb2, 0xa1]
        ) {
            return Some(InputFormat::Pcap);
        }
        if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
            return Some(InputFormat::PcapNg);
        }
        if matches!(magic, [0x50, 0x4b, 0x03, 0x04] | [0x50, 0x4b, 0x05, 0x06]) {
            return Some(InputFormat::Saz);
        }
    }

    // Check extension before generic JSON sniffing so `.pcap` with corrupted bytes routes properly.
    let ext = extract_extension(source).or_else(|| {
        staged_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
    });
    match ext.as_deref() {
        Some("pcap") | Some("cap") => return Some(InputFormat::Pcap),
        Some("pcapng") => return Some(InputFormat::PcapNg),
        Some("saz") => return Some(InputFormat::Saz),
        Some("har") => return Some(InputFormat::Har),
        _ => {}
    }

    // Fallback: JSON object starting with `{` after optional UTF-8 BOM and whitespace.
    let stripped = head.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(head);
    if stripped
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .copied()
        == Some(b'{')
    {
        return Some(InputFormat::Har);
    }

    None
}

fn extract_extension(path: &str) -> Option<String> {
    let base = path.rsplit('/').next()?;
    let (_, ext) = base.rsplit_once('.')?;
    if ext.is_empty() || ext.len() > 16 {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

pub(crate) fn check_cancelled(c: &AtomicBool) -> Result<(), PluginError> {
    if c.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn hash_and_peek_open_file(
    file: &mut File,
    max_bytes: u64,
    cancelled: &AtomicBool,
) -> Result<(String, u64, Vec<u8>), PluginError> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; STREAM_BUF_BYTES];
    let mut head = Vec::with_capacity(64);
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
        if head.len() < 64 {
            let take = (64 - head.len()).min(n);
            head.extend_from_slice(&buf[..take]);
        }
        hasher.update(&buf[..n]);
    }

    Ok((hex::encode(hasher.finalize()), total, head))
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
            "maxInputBytes": 2_097_152,
            "maxPackets": 1_000,
            "maxRecords": 500,
            "maxZipEntryBytes": 65_536
        }))
        .unwrap();
        assert_eq!(custom.max_input_bytes, 2_097_152);
        assert_eq!(custom.max_packets, 1_000);
        assert_eq!(custom.max_records, 500);
        assert_eq!(custom.max_zip_entry_bytes, 65_536);

        let err = ParserConfig::from_json(&json!({"unknownSecret": "do-not-echo"}))
            .err()
            .unwrap();
        assert_eq!(err.code(), "INVALID_CONFIG");
        assert!(!err.to_string().contains("unknownSecret"));
        assert!(!err.to_string().contains("do-not-echo"));

        assert!(ParserConfig::from_json(&json!({"maxPackets": 0})).is_err());
        assert!(
            ParserConfig::from_json(&json!({"maxPackets": HARD_MAX_PACKETS + 1})).is_err()
        );
        assert!(ParserConfig::from_json(&json!({"maxRecords": 0})).is_err());
        assert!(
            ParserConfig::from_json(&json!({"maxRecords": HARD_MAX_RECORDS + 1})).is_err()
        );
        assert!(
            ParserConfig::from_json(&json!({"maxZipEntryBytes": HARD_MAX_ZIP_ENTRY_BYTES + 1}))
                .is_err()
        );
        assert!(
            ParserConfig::from_json(&json!({"maxInputBytes": HARD_MAX_INPUT_BYTES + 1})).is_err()
        );
    }
}
