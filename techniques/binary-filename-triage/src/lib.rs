//! Fast bounded (64 KiB prefix) binary header parser (PE/ELF/Mach-O) and
//! suspicious filename / masquerading triage plugin for Martyrdom.

pub mod elf;
pub mod filename;
pub mod macho;
pub mod pe;

use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{
    elf::parse_elf_header,
    filename::{analyze_suspicious_filename, path_basename},
    macho::parse_macho_header,
    pe::parse_pe_header,
};

pub const PLUGIN_ID: &str = "org.martyrdom.file.binary-filename-triage";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Maximum allowed source file size (1 GiB); only up to `HEADER_READ_BYTES` (64 KiB) is ever read.
pub const MAX_INPUT_BYTES: u64 = 1024 * 1024 * 1024;
/// Strict upper bound on bytes read from any binary file (64 KiB).
pub const HEADER_READ_BYTES: u64 = 64 * 1024;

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

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Artifact {
    #[serde(rename = "type")]
    pub artifact_type: String,
    pub category: String,
    pub timestamp: Option<String>,
    pub attributes: Map<String, Value>,
    pub provenance: Provenance,
    pub sensitivity: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Provenance {
    pub source: String,
    pub input_id: String,
    pub operation: String,
    pub parser: String,
    pub parser_version: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_start: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line_end: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, PartialEq, Eq)]
pub struct ParseStats {
    pub artifacts: u64,
    pub warnings: u64,
    pub bytes_read: u64,
    pub records_extracted: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError>;
}

#[derive(Default)]
pub struct CollectingSink {
    pub artifacts: Vec<Artifact>,
    pub progress_updates: Vec<(u64, Option<u64>, String)>,
}

impl ArtifactSink for CollectingSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError> {
        self.artifacts.push(artifact);
        Ok(())
    }

    fn progress(
        &mut self,
        completed: u64,
        total: Option<u64>,
        message: &str,
    ) -> Result<(), PluginError> {
        self.progress_updates
            .push((completed, total, message.to_owned()));
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParserConfig {
    pub max_input_bytes: u64,
    pub header_read_bytes: u64,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            header_read_bytes: HEADER_READ_BYTES,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "headerReadBytes"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let header_read_bytes = obj
            .get("headerReadBytes")
            .map_or(Ok(HEADER_READ_BYTES), |v| {
                v.as_u64()
                    .filter(|n| *n >= 64 && *n <= HEADER_READ_BYTES)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        Ok(Self {
            max_input_bytes,
            header_read_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid binary triage parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("operation cancelled")]
    Cancelled,
    #[error("protocol output exceeded {0} byte limit")]
    OutputLimit(u64),
    #[error("I/O failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization failure: {0}")]
    Json(#[from] serde_json::Error),
}

impl PluginError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidConfig => "INVALID_CONFIG",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::InputLimit => "INPUT_LIMIT",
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

fn validate_source_path(path: &str) -> Result<(), PluginError> {
    if path.is_empty() || path.len() > 4096 || path.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    let normalized = path.replace('\\', "/");
    if normalized
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err(PluginError::InvalidContext);
    }
    Ok(())
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

/// Read at most `header_limit` bytes (default 64 KiB) from a regular file whose total size
/// does not exceed `max_file_bytes`. Returns `(prefix_bytes, total_file_size)`.
fn read_prefix_bounded(
    path: &Path,
    max_file_bytes: u64,
    header_limit: u64,
) -> Result<(Vec<u8>, u64), PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > max_file_bytes {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() || opened_meta.len() > max_file_bytes {
        return Err(PluginError::InputLimit);
    }
    let total_size = opened_meta.len();
    let to_read = total_size.min(header_limit) as usize;
    let mut bytes = Vec::with_capacity(to_read);
    file.take(header_limit).read_to_end(&mut bytes)?;
    Ok((bytes, total_size))
}

fn resolve_source_path(input: &InputMessage) -> Result<String, PluginError> {
    if let Some(raw) = input.metadata.get("source_path") {
        let s = raw.as_str().ok_or(PluginError::InvalidContext)?;
        validate_source_path(s)?;
        return Ok(s.to_owned());
    }
    let fallback = input.staged_path.to_string_lossy().into_owned();
    if fallback.is_empty() || fallback.chars().any(char::is_control) {
        return Err(PluginError::InvalidContext);
    }
    Ok(fallback)
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

/// Triage a staged file by reading at most 64 KiB for PE/ELF/Mach-O headers and
/// checking `source_path` / `basename` for spoofing and masquerading indicators.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let (prefix, staged_size) = read_prefix_bounded(
        &input.staged_path,
        config.max_input_bytes,
        config.header_read_bytes,
    )?;
    let file_size = input
        .metadata
        .get("size")
        .and_then(Value::as_u64)
        .unwrap_or(staged_size);
    let bytes_read = prefix.len() as u64;
    check_cancelled(cancelled)?;

    // Compute prefix SHA-256 lazily only when an artifact is actually emitted
    // so clean non-binary files (e.g. .js/.bat/.ps1) incur zero hashing overhead.
    let mut prefix_sha256_cache: Option<String> = None;
    let mut prefix_sha256 = || -> String {
        prefix_sha256_cache
            .get_or_insert_with(|| hex::encode(Sha256::digest(&prefix)))
            .clone()
    };
    let basename = path_basename(&source_path).to_owned();
    let mut emitted = 0u64;

    // 1. Binary header inspection (PE, ELF, or Mach-O) on the bounded 64 KiB prefix.
    if let Some(pe) = parse_pe_header(&prefix) {
        let mut attributes = Map::new();
        attributes.insert("format".into(), json!("pe"));
        attributes.insert("pe_kind".into(), json!(pe.pe_kind));
        attributes.insert("machine".into(), json!(pe.machine));
        attributes.insert("time_date_stamp".into(), json!(pe.time_date_stamp));
        insert_opt_str(
            &mut attributes,
            "compile_timestamp",
            pe.compile_timestamp.as_deref(),
        );
        insert_opt_str(&mut attributes, "subsystem", pe.subsystem.as_deref());
        attributes.insert("is_dll".into(), json!(pe.is_dll));
        attributes.insert("is_executable".into(), json!(pe.is_executable));
        attributes.insert("characteristics".into(), json!(pe.characteristics));
        insert_opt_str(
            &mut attributes,
            "dll_characteristics",
            pe.dll_characteristics.as_deref(),
        );
        attributes.insert("number_of_sections".into(), json!(pe.number_of_sections));
        attributes.insert("sections".into(), serde_json::to_value(&pe.sections)?);
        attributes.insert("has_rwx_section".into(), json!(pe.has_rwx_section));
        if !pe.packed_sections.is_empty() {
            attributes.insert("packed_sections".into(), json!(pe.packed_sections));
        }
        attributes.insert(
            "has_authenticode_table".into(),
            json!(pe.has_authenticode_table),
        );
        if let Some(off) = pe.authenticode_table_offset {
            attributes.insert("authenticode_table_offset".into(), json!(off));
        }
        if let Some(sz) = pe.authenticode_table_size {
            attributes.insert("authenticode_table_size".into(), json!(sz));
        }
        insert_opt_str(&mut attributes, "pdb_path", pe.pdb_path.as_deref());
        insert_opt_str(&mut attributes, "pdb_guid", pe.pdb_guid.as_deref());
        if let Some(age) = pe.pdb_age {
            attributes.insert("pdb_age".into(), json!(age));
        }
        attributes.insert("basename".into(), json!(basename));
        attributes.insert("file_size".into(), json!(file_size));
        attributes.insert("header_bytes_read".into(), json!(bytes_read));

        sink.artifact(Artifact {
            artifact_type: "file.binary_header".into(),
            category: "binary_analysis".into(),
            timestamp: pe.compile_timestamp,
            attributes,
            provenance: Provenance {
                source: source_path.clone(),
                input_id: input.input_id.clone(),
                operation: "bounded 64 KiB PE header triage".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: prefix_sha256(),
                line_start: None,
                line_end: None,
            },
            sensitivity: "internal".into(),
        })?;
        emitted += 1;
    } else if let Some(elf) = parse_elf_header(&prefix) {
        let mut attributes = Map::new();
        attributes.insert("format".into(), json!("elf"));
        attributes.insert("bits".into(), json!(elf.bits));
        attributes.insert("endianness".into(), json!(elf.endianness));
        attributes.insert("elf_type".into(), json!(elf.elf_type));
        attributes.insert("machine".into(), json!(elf.machine));
        attributes.insert(
            "program_header_count".into(),
            json!(elf.program_header_count),
        );
        attributes.insert(
            "section_header_count".into(),
            json!(elf.section_header_count),
        );
        attributes.insert("entry_point".into(), json!(elf.entry_point));
        attributes.insert(
            "has_executable_stack".into(),
            json!(elf.has_executable_stack),
        );
        attributes.insert("basename".into(), json!(basename));
        attributes.insert("file_size".into(), json!(file_size));
        attributes.insert("header_bytes_read".into(), json!(bytes_read));

        sink.artifact(Artifact {
            artifact_type: "file.binary_header".into(),
            category: "binary_analysis".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: source_path.clone(),
                input_id: input.input_id.clone(),
                operation: "bounded 64 KiB ELF header triage".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: prefix_sha256(),
                line_start: None,
                line_end: None,
            },
            sensitivity: "internal".into(),
        })?;
        emitted += 1;
    } else if let Some(macho) = parse_macho_header(&prefix) {
        let mut attributes = Map::new();
        attributes.insert("format".into(), json!("macho"));
        if let Some(bits) = macho.bits {
            attributes.insert("bits".into(), json!(bits));
        }
        attributes.insert("endianness".into(), json!(macho.endianness));
        attributes.insert("arch".into(), json!(macho.arch));
        attributes.insert("architectures".into(), json!(macho.architectures));
        attributes.insert("file_type".into(), json!(macho.file_type));
        attributes.insert("load_command_count".into(), json!(macho.load_command_count));
        attributes.insert("has_code_signature".into(), json!(macho.has_code_signature));
        attributes.insert("is_fat".into(), json!(macho.is_fat));
        attributes.insert("basename".into(), json!(basename));
        attributes.insert("file_size".into(), json!(file_size));
        attributes.insert("header_bytes_read".into(), json!(bytes_read));

        sink.artifact(Artifact {
            artifact_type: "file.binary_header".into(),
            category: "binary_analysis".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: source_path.clone(),
                input_id: input.input_id.clone(),
                operation: "bounded 64 KiB Mach-O header triage".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: prefix_sha256(),
                line_start: None,
                line_end: None,
            },
            sensitivity: "internal".into(),
        })?;
        emitted += 1;
    }

    // 2. Suspicious filename & masquerading analyzer (always runs on source_path / basename).
    let findings = analyze_suspicious_filename(&source_path);
    for finding in findings {
        check_cancelled(cancelled)?;
        let mut attributes = Map::new();
        attributes.insert("reason".into(), json!(finding.reason));
        attributes.insert("severity".into(), json!(finding.severity));
        attributes.insert("basename".into(), json!(finding.basename));
        attributes.insert("source_path".into(), json!(source_path));
        attributes.insert("detail".into(), json!(finding.detail));
        attributes.insert("file_size".into(), json!(file_size));

        sink.artifact(Artifact {
            artifact_type: "analysis.suspicious_filename".into(),
            category: "triage".into(),
            timestamp: None,
            attributes,
            provenance: Provenance {
                source: source_path.clone(),
                input_id: input.input_id.clone(),
                operation: "suspicious filename and masquerading triage".into(),
                parser: PLUGIN_ID.into(),
                parser_version: PLUGIN_VERSION.into(),
                sha256: prefix_sha256(),
                line_start: None,
                line_end: None,
            },
            sensitivity: "internal".into(),
        })?;
        emitted += 1;
    }

    sink.progress(
        bytes_read,
        Some(bytes_read),
        "Binary header and filename triage complete",
    )?;

    Ok(ParseStats {
        artifacts: emitted,
        warnings: 0,
        bytes_read,
        records_extracted: emitted,
        truncated: false,
        cancelled: false,
    })
}
