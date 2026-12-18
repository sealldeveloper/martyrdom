//! Opt-in, bounded offline Windows 11 Program Compatibility Assistant (PCA) and
//! Windows Error Reporting (WER) parser for Martyrdom.

pub mod pca;
pub mod text;
pub mod time;
pub mod wer;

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
    pca::{
        looks_like_app_launch_dic, looks_like_general_db, parse_app_launch_dic, parse_general_db,
    },
    text::{decode_text, extract_user_profile, path_basename, validate_source_path},
    wer::{looks_like_wer_report, parse_wer_report},
};

pub const PLUGIN_ID: &str = "org.martyrdom.windows.pca-wer";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
pub const DEFAULT_MAX_RECORDS: usize = 100_000;
pub const MAX_RECORDS_CAP: usize = 100_000;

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
    pub max_records: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj.get("maxRecords").map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_RECORDS_CAP as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            max_input_bytes,
            max_records,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid PCA/WER parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported Windows PCA/WER input: {0}")]
    Malformed(&'static str),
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
            Self::Malformed(_) => "MALFORMED_INPUT",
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
    PcaAppLaunchDic,
    PcaGeneralDb,
    WerReport,
}

fn check_cancelled(cancelled: &AtomicBool) -> Result<(), PluginError> {
    if cancelled.load(Ordering::Relaxed) {
        Err(PluginError::Cancelled)
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, PluginError> {
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() || opened_meta.len() > limit {
        return Err(PluginError::InputLimit);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(PluginError::InputLimit);
    }
    Ok(bytes)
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

fn classify_input(source_path: &str, text: &str) -> Result<InputKind, PluginError> {
    let basename_lower = path_basename(source_path).to_ascii_lowercase();

    if basename_lower == "pcaapplaunchdic.txt" {
        return Ok(InputKind::PcaAppLaunchDic);
    }
    if basename_lower.starts_with("pcageneraldb") && basename_lower.ends_with(".txt") {
        return Ok(InputKind::PcaGeneralDb);
    }
    if basename_lower == "report.wer" || basename_lower.ends_with(".wer") {
        return Ok(InputKind::WerReport);
    }

    if looks_like_wer_report(text) {
        return Ok(InputKind::WerReport);
    }
    if looks_like_general_db(text) {
        return Ok(InputKind::PcaGeneralDb);
    }
    if looks_like_app_launch_dic(text) {
        return Ok(InputKind::PcaAppLaunchDic);
    }

    Err(PluginError::Malformed(
        "file is neither a Windows PCA log nor a WER report",
    ))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

/// Parse a staged Windows PCA (`PcaAppLaunchDic.txt`, `PcaGeneralDb*.txt`) or
/// WER (`Report.wer`, `*.wer`) input file and emit forensic artifacts.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    check_cancelled(cancelled)?;

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let (decoded, encoding) = decode_text(&bytes)?;
    check_cancelled(cancelled)?;

    match classify_input(&source_path, &decoded)? {
        InputKind::PcaAppLaunchDic => {
            let parsed = parse_app_launch_dic(&decoded, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("source_artifact".into(), json!("pca_app_launch_dic"));
                attributes.insert("executable_path".into(), json!(rec.executable_path));
                attributes.insert("executable_name".into(), json!(rec.executable_name));
                attributes.insert("line_number".into(), json!(rec.line_number));
                attributes.insert("raw_timestamp".into(), json!(rec.raw_timestamp));
                attributes.insert("encoding".into(), json!(encoding.as_str()));

                sink.artifact(Artifact {
                    artifact_type: "os.program_execution".into(),
                    category: "execution".into(),
                    timestamp: Some(rec.timestamp),
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Windows PCA AppLaunchDic parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(rec.line_number),
                        line_end: Some(rec.line_number),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Windows PCA AppLaunchDic parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::PcaGeneralDb => {
            let parsed = parse_general_db(&decoded, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("source_artifact".into(), json!("pca_general_db"));
                attributes.insert("executable_path".into(), json!(rec.executable_path));
                attributes.insert("executable_name".into(), json!(rec.executable_name));
                insert_opt_str(&mut attributes, "product_name", rec.product_name.as_deref());
                insert_opt_str(&mut attributes, "vendor", rec.vendor.as_deref());
                insert_opt_str(&mut attributes, "file_version", rec.file_version.as_deref());
                insert_opt_str(&mut attributes, "program_id", rec.program_id.as_deref());
                insert_opt_str(&mut attributes, "exit_message", rec.exit_message.as_deref());
                attributes.insert("record_type".into(), json!(rec.record_type));
                attributes.insert("line_number".into(), json!(rec.line_number));
                attributes.insert("raw_timestamp".into(), json!(rec.raw_timestamp));
                attributes.insert("encoding".into(), json!(encoding.as_str()));

                sink.artifact(Artifact {
                    artifact_type: "os.program_execution".into(),
                    category: "execution".into(),
                    timestamp: Some(rec.timestamp),
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Windows PCA GeneralDb parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(rec.line_number),
                        line_end: Some(rec.line_number),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Windows PCA GeneralDb parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                records_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::WerReport => {
            let report = parse_wer_report(&decoded, cancelled)?;
            check_cancelled(cancelled)?;

            let mut attributes = Map::new();
            insert_opt_str(&mut attributes, "event_type", report.event_type.as_deref());
            insert_opt_str(&mut attributes, "report_id", report.report_id.as_deref());
            insert_opt_str(&mut attributes, "version", report.version.as_deref());
            insert_opt_str(
                &mut attributes,
                "event_time_raw",
                report.event_time_raw.as_deref(),
            );
            insert_opt_str(&mut attributes, "app_name", report.app_name.as_deref());
            insert_opt_str(&mut attributes, "ns_app_name", report.ns_app_name.as_deref());
            insert_opt_str(&mut attributes, "app_path", report.app_path.as_deref());
            insert_opt_str(
                &mut attributes,
                "original_filename",
                report.original_filename.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "target_app_id",
                report.target_app_id.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "target_app_ver",
                report.target_app_ver.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "friendly_event_name",
                report.friendly_event_name.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "fault_module",
                report.fault_module.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "exception_code",
                report.exception_code.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "exception_offset",
                report.exception_offset.as_deref(),
            );
            attributes.insert("signatures".into(), serde_json::to_value(&report.signatures)?);
            attributes.insert("loaded_modules".into(), json!(report.loaded_modules));
            attributes.insert(
                "loaded_module_count".into(),
                json!(report.loaded_module_count),
            );
            attributes.insert(
                "loaded_modules_truncated".into(),
                json!(report.loaded_modules_truncated),
            );
            attributes.insert("encoding".into(), json!(encoding.as_str()));
            if let Some(profile) = extract_user_profile(&source_path) {
                attributes.insert("user_profile".into(), json!(profile));
            }

            let line_end = if report.total_lines > 0 {
                Some(report.total_lines)
            } else {
                None
            };

            sink.artifact(Artifact {
                artifact_type: "windows.wer_report".into(),
                category: "execution".into(),
                timestamp: report.timestamp,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline Windows Error Reporting (.wer) parsing".into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256,
                    line_start: line_end.map(|_| 1),
                    line_end,
                },
                sensitivity: "private".into(),
            })?;

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Windows Error Reporting parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: 1,
                warnings: report.warnings,
                bytes_read,
                records_extracted: 1,
                truncated: report.loaded_modules_truncated,
                cancelled: false,
            })
        }
    }
}
