//! Opt-in, bounded offline Windows fast-triage parser for RDP profiles, Voidtools Everything
//! history/config, Internet Shortcuts (.url), and Startup folder scripts.

pub mod everything;
pub mod rdp;
pub mod startup;
pub mod text;
pub mod time;
pub mod url_shortcut;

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
    everything::{parse_everything_history_csv, parse_everything_ini},
    rdp::parse_rdp_profile,
    startup::{STARTUP_EXTENSIONS, analyze_startup_script},
    text::{
        decode_text, extract_user_profile, path_basename, path_extension_lower,
        validate_source_path,
    },
    url_shortcut::parse_internet_shortcut,
};

pub const PLUGIN_ID: &str = "org.martyrdom.windows.fast-triage";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;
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
    #[error("invalid Windows fast-triage parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported Windows fast-triage input: {0}")]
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum InputKind {
    RdpProfile,
    EverythingSearchHistory,
    EverythingRunHistory,
    EverythingIni,
    InternetShortcut,
    StartupScript(String),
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

fn classify_by_path(source_path: &str) -> Option<InputKind> {
    let base_lower = path_basename(source_path).to_ascii_lowercase();
    if base_lower == "search history.csv" {
        return Some(InputKind::EverythingSearchHistory);
    }
    if base_lower == "run history.csv" {
        return Some(InputKind::EverythingRunHistory);
    }
    if base_lower == "everything.ini" {
        return Some(InputKind::EverythingIni);
    }
    if let Some(ext) = path_extension_lower(source_path) {
        if ext == "rdp" {
            return Some(InputKind::RdpProfile);
        }
        if ext == "url" {
            return Some(InputKind::InternetShortcut);
        }
        if STARTUP_EXTENSIONS.contains(&ext.as_str()) {
            return Some(InputKind::StartupScript(ext));
        }
    }
    None
}

fn classify_by_content(text: &str) -> Result<InputKind, PluginError> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("[internetshortcut]") {
        return Ok(InputKind::InternetShortcut);
    }
    if lower.contains("[everything]") {
        return Ok(InputKind::EverythingIni);
    }
    if let Some(first_line) = text.lines().find(|l| !l.trim().is_empty()) {
        let first_lower = first_line.trim().to_ascii_lowercase();
        if first_lower.starts_with("search,search count,") {
            return Ok(InputKind::EverythingSearchHistory);
        }
        if first_lower.starts_with("filename,run count,") {
            return Ok(InputKind::EverythingRunHistory);
        }
        if first_lower.contains(":s:") || first_lower.contains(":i:") {
            return Ok(InputKind::RdpProfile);
        }
    }
    Err(PluginError::Malformed(
        "file is not a supported RDP, Everything, URL shortcut, or Startup script input",
    ))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

/// Parse a staged Windows fast-triage file (`.rdp`, Everything CSV/INI, `.url`, or Startup script).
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
    let path_kind = classify_by_path(&source_path);
    let allow_latin1 = matches!(
        path_kind,
        Some(InputKind::InternetShortcut | InputKind::StartupScript(_) | InputKind::EverythingIni)
    );
    let (decoded, encoding) = decode_text(&bytes, allow_latin1)?;
    check_cancelled(cancelled)?;

    let kind = match path_kind {
        Some(k) => k,
        None => classify_by_content(&decoded)?,
    };

    let user_profile = extract_user_profile(&source_path);

    match kind {
        InputKind::RdpProfile => {
            let rdp = parse_rdp_profile(&decoded)?;
            let mut attributes = Map::new();
            insert_opt_str(&mut attributes, "full_address", rdp.full_address.as_deref());
            insert_opt_str(&mut attributes, "target_host", rdp.target_host.as_deref());
            if let Some(port) = rdp.target_port {
                attributes.insert("target_port".into(), json!(port));
            }
            insert_opt_str(&mut attributes, "username", rdp.username.as_deref());
            insert_opt_str(&mut attributes, "domain", rdp.domain.as_deref());
            insert_opt_str(
                &mut attributes,
                "gateway_hostname",
                rdp.gateway_hostname.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "drive_store_redirect",
                rdp.drive_store_redirect.as_deref(),
            );
            if let Some(v) = rdp.redirect_clipboard {
                attributes.insert("redirect_clipboard".into(), json!(v));
            }
            if let Some(v) = rdp.redirect_smartcards {
                attributes.insert("redirect_smartcards".into(), json!(v));
            }
            insert_opt_str(
                &mut attributes,
                "alternate_shell",
                rdp.alternate_shell.as_deref(),
            );
            if let Some(v) = rdp.authentication_level {
                attributes.insert("authentication_level".into(), json!(v));
            }
            if let Some(v) = rdp.screen_mode_id {
                attributes.insert("screen_mode_id".into(), json!(v));
            }
            attributes.insert("has_signature".into(), json!(rdp.has_signature));
            attributes.insert("settings_count".into(), json!(rdp.settings_count));
            attributes.insert("settings".into(), serde_json::to_value(&rdp.settings)?);
            attributes.insert("encoding".into(), json!(encoding.as_str()));
            insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

            let line_end = (rdp.total_lines > 0).then_some(rdp.total_lines);
            sink.artifact(Artifact {
                artifact_type: "remote.rdp_profile".into(),
                category: "network".into(),
                timestamp: None,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline Windows RDP profile parsing".into(),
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
                "Windows RDP profile parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: 1,
                warnings: rdp.warnings,
                bytes_read,
                records_extracted: 1,
                truncated: rdp.settings_truncated,
                cancelled: false,
            })
        }
        InputKind::EverythingSearchHistory | InputKind::EverythingRunHistory => {
            let is_run = matches!(kind, InputKind::EverythingRunHistory);
            let parsed =
                parse_everything_history_csv(&decoded, is_run, config.max_records, cancelled)?;
            let mut emitted = 0u64;
            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                if is_run {
                    attributes.insert("source_artifact".into(), json!("everything_run_history"));
                    attributes.insert("filename".into(), json!(rec.query_or_filename));
                    attributes.insert("run_count".into(), json!(rec.count));
                    attributes.insert("last_run_filetime".into(), json!(rec.raw_filetime));
                } else {
                    attributes.insert("source_artifact".into(), json!("everything_search_history"));
                    attributes.insert("query".into(), json!(rec.query_or_filename));
                    attributes.insert("search_count".into(), json!(rec.count));
                    attributes.insert("last_search_filetime".into(), json!(rec.raw_filetime));
                }
                attributes.insert("line_number".into(), json!(rec.line_number));
                attributes.insert("encoding".into(), json!(encoding.as_str()));
                insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

                sink.artifact(Artifact {
                    artifact_type: "app.search_history".into(),
                    category: "activity".into(),
                    timestamp: rec.timestamp,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: if is_run {
                            "offline Everything Run History CSV parsing".into()
                        } else {
                            "offline Everything Search History CSV parsing".into()
                        },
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
                "Everything history CSV parsing complete",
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
        InputKind::EverythingIni => {
            let cfg = parse_everything_ini(&decoded)?;
            let mut attributes = Map::new();
            attributes.insert("source_artifact".into(), json!("everything_config"));
            insert_opt_str(
                &mut attributes,
                "exclude_folders",
                cfg.exclude_folders.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "exclude_files",
                cfg.exclude_files.as_deref(),
            );
            if let Some(v) = cfg.exclude_hidden_files_and_folders {
                attributes.insert("exclude_hidden_files_and_folders".into(), json!(v));
            }
            if let Some(v) = cfg.exclude_system_files_and_folders {
                attributes.insert("exclude_system_files_and_folders".into(), json!(v));
            }
            if let Some(v) = cfg.exclude_list_enabled {
                attributes.insert("exclude_list_enabled".into(), json!(v));
            }
            attributes.insert("etp_server_enabled".into(), json!(cfg.etp_server_enabled));
            if let Some(v) = cfg.etp_server_port {
                attributes.insert("etp_server_port".into(), json!(v));
            }
            insert_opt_str(
                &mut attributes,
                "etp_server_username",
                cfg.etp_server_username.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "etp_server_bindings",
                cfg.etp_server_bindings.as_deref(),
            );
            if let Some(v) = cfg.etp_server_allow_file_download {
                attributes.insert("etp_server_allow_file_download".into(), json!(v));
            }
            attributes.insert("http_server_enabled".into(), json!(cfg.http_server_enabled));
            if let Some(v) = cfg.http_server_port {
                attributes.insert("http_server_port".into(), json!(v));
            }
            insert_opt_str(
                &mut attributes,
                "http_server_username",
                cfg.http_server_username.as_deref(),
            );
            insert_opt_str(
                &mut attributes,
                "http_server_bindings",
                cfg.http_server_bindings.as_deref(),
            );
            if let Some(v) = cfg.http_server_allow_file_download {
                attributes.insert("http_server_allow_file_download".into(), json!(v));
            }
            attributes.insert(
                "remote_server_active".into(),
                json!(cfg.etp_server_enabled || cfg.http_server_enabled),
            );
            if let Some(v) = cfg.search_history_enabled {
                attributes.insert("search_history_enabled".into(), json!(v));
            }
            if let Some(v) = cfg.run_history_enabled {
                attributes.insert("run_history_enabled".into(), json!(v));
            }
            insert_opt_str(&mut attributes, "db_location", cfg.db_location.as_deref());
            attributes.insert("total_keys".into(), json!(cfg.total_keys));
            attributes.insert("encoding".into(), json!(encoding.as_str()));
            insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

            let line_end = (cfg.total_lines > 0).then_some(cfg.total_lines);
            sink.artifact(Artifact {
                artifact_type: "app.search_history".into(),
                category: "activity".into(),
                timestamp: None,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline Everything.ini configuration parsing".into(),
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
                "Everything.ini configuration parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                records_extracted: 1,
                truncated: false,
                cancelled: false,
            })
        }
        InputKind::InternetShortcut => {
            let shortcut = parse_internet_shortcut(&decoded)?;
            let mut attributes = Map::new();
            insert_opt_str(&mut attributes, "url", shortcut.url.as_deref());
            insert_opt_str(&mut attributes, "icon_file", shortcut.icon_file.as_deref());
            if let Some(idx) = shortcut.icon_index {
                attributes.insert("icon_index".into(), json!(idx));
            }
            insert_opt_str(
                &mut attributes,
                "working_directory",
                shortcut.working_directory.as_deref(),
            );
            insert_opt_str(&mut attributes, "hot_key", shortcut.hot_key.as_deref());
            insert_opt_str(&mut attributes, "modified", shortcut.modified.as_deref());
            insert_opt_str(&mut attributes, "base_url", shortcut.base_url.as_deref());
            attributes.insert(
                "suspicious_ntlm_trap".into(),
                json!(shortcut.suspicious_ntlm_trap),
            );
            attributes.insert(
                "ntlm_trap_reasons".into(),
                json!(shortcut.ntlm_trap_reasons),
            );
            attributes.insert("encoding".into(), json!(encoding.as_str()));
            insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

            let line_end = (shortcut.total_lines > 0).then_some(shortcut.total_lines);
            sink.artifact(Artifact {
                artifact_type: "windows.internet_shortcut".into(),
                category: "data".into(),
                timestamp: None,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline Windows Internet Shortcut (.url) parsing".into(),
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
                "Windows Internet Shortcut parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                records_extracted: 1,
                truncated: false,
                cancelled: false,
            })
        }
        InputKind::StartupScript(ext) => {
            let analysis = analyze_startup_script(&source_path, &ext, &decoded);
            let mut attributes = Map::new();
            attributes.insert("script_type".into(), json!(analysis.script_type));
            attributes.insert("file_name".into(), json!(path_basename(&source_path)));
            attributes.insert("sha256".into(), json!(sha256));
            attributes.insert("file_size".into(), json!(bytes_read));
            attributes.insert("line_count".into(), json!(analysis.line_count));
            attributes.insert("startup_scope".into(), json!(analysis.startup_scope));
            attributes.insert("preview".into(), json!(analysis.preview));
            attributes.insert(
                "preview_truncated".into(),
                json!(analysis.preview_truncated),
            );
            attributes.insert("commands".into(), json!(analysis.commands));
            attributes.insert(
                "commands_truncated".into(),
                json!(analysis.commands_truncated),
            );
            attributes.insert("urls".into(), json!(analysis.urls));
            attributes.insert("unc_paths".into(), json!(analysis.unc_paths));
            attributes.insert(
                "suspicious_indicators".into(),
                json!(analysis.suspicious_indicators),
            );
            attributes.insert(
                "suspicious".into(),
                json!(!analysis.suspicious_indicators.is_empty()),
            );
            attributes.insert("encoding".into(), json!(encoding.as_str()));
            insert_opt_str(&mut attributes, "user_profile", user_profile.as_deref());

            let line_end = (analysis.line_count > 0).then_some(analysis.line_count);
            let truncated = analysis.preview_truncated || analysis.commands_truncated;

            sink.artifact(Artifact {
                artifact_type: "os.startup_script".into(),
                category: "persistence".into(),
                timestamp: None,
                attributes,
                provenance: Provenance {
                    source: source_path,
                    input_id: input.input_id.clone(),
                    operation: "offline Windows Startup script analysis".into(),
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
                "Windows Startup script analysis complete",
            )?;

            Ok(ParseStats {
                artifacts: 1,
                warnings: 0,
                bytes_read,
                records_extracted: 1,
                truncated,
                cancelled: false,
            })
        }
    }
}
