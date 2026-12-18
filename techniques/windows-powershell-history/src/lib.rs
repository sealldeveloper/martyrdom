//! Opt-in, bounded offline Windows PowerShell PSReadLine history and transcript parser.

pub mod indicators;
pub mod psreadline;
pub mod text;
pub mod transcript;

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
    psreadline::parse_psreadline,
    text::{decode_text, path_basename, validate_source_path},
    transcript::{
        MAX_EMBEDDED_TRANSCRIPT_COMMANDS, has_transcript_banner, parse_transcript,
    },
};

pub const PLUGIN_ID: &str = "org.martyrdom.windows.powershell-history";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = (i64::MAX - 1) as u64;
pub const DEFAULT_MAX_COMMANDS: usize = 50_000;
pub const MAX_COMMANDS_CAP: usize = 50_000;
const MAX_EMBEDDED_COMMAND_CHARS: usize = 4_096;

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
    pub commands_extracted: u64,
    pub truncated: bool,
    pub cancelled: bool,
}

pub trait ArtifactSink {
    fn artifact(&mut self, artifact: Artifact) -> Result<(), PluginError>;
    fn progress(&mut self, completed: u64, total: Option<u64>, message: &str)
    -> Result<(), PluginError>;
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
    pub max_commands: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_commands: DEFAULT_MAX_COMMANDS,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxCommands"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_commands = obj.get("maxCommands").map_or(Ok(DEFAULT_MAX_COMMANDS), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_COMMANDS_CAP as u64)
                .map(|n| n as usize)
                .ok_or(PluginError::InvalidConfig)
        })?;

        Ok(Self {
            max_input_bytes,
            max_commands,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid PowerShell history parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("malformed or unsupported PowerShell history/transcript input: {0}")]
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
    PsReadLine,
    Transcript,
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
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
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
    let normalized_lower = source_path.replace('\\', "/").to_ascii_lowercase();

    if basename_lower.starts_with("powershell_transcript.") {
        return Ok(InputKind::Transcript);
    }
    if has_transcript_banner(text) {
        return Ok(InputKind::Transcript);
    }

    let is_psreadline = basename_lower == "consolehost_history.txt"
        || basename_lower.ends_with("_history.txt")
        || ((normalized_lower.contains("/psreadline/")
            || normalized_lower.starts_with("psreadline/"))
            && basename_lower.ends_with(".txt"));

    if is_psreadline {
        return Ok(InputKind::PsReadLine);
    }

    Err(PluginError::Malformed(
        "file is neither a PowerShell PSReadLine history nor a valid transcript",
    ))
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

fn truncate_summary_command(command: &str) -> String {
    if command.chars().count() <= MAX_EMBEDDED_COMMAND_CHARS {
        return command.to_owned();
    }
    let mut out: String = command.chars().take(MAX_EMBEDDED_COMMAND_CHARS).collect();
    out.push_str("...[truncated]");
    out
}

/// Parse a staged Windows PowerShell PSReadLine history or transcript input and emit artifacts.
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
        InputKind::PsReadLine => {
            let parsed = parse_psreadline(
                &decoded,
                &source_path,
                encoding,
                config.max_commands,
                cancelled,
            )?;
            let mut emitted = 0u64;
            for cmd in &parsed.commands {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("shell".into(), json!("powershell"));
                attributes.insert("source_kind".into(), json!("psreadline"));
                attributes.insert("command".into(), json!(cmd.command));
                attributes.insert("command_length_bytes".into(), json!(cmd.command.len()));
                attributes.insert("line_start".into(), json!(cmd.line_start));
                attributes.insert("line_end".into(), json!(cmd.line_end));
                attributes.insert("multiline".into(), json!(cmd.multiline));
                insert_opt_str(
                    &mut attributes,
                    "user_profile",
                    parsed.user_profile.as_deref(),
                );
                insert_opt_str(&mut attributes, "host_name", parsed.host_name.as_deref());
                attributes.insert("encoding".into(), json!(parsed.encoding.as_str()));
                attributes.insert("indicators".into(), serde_json::to_value(cmd.indicators)?);

                sink.artifact(Artifact {
                    artifact_type: "os.shell_history".into(),
                    category: "execution".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Windows PowerShell PSReadLine history parsing".into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(cmd.line_start),
                        line_end: Some(cmd.line_end),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "PowerShell PSReadLine history parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: emitted,
                warnings: u64::from(parsed.truncated),
                bytes_read,
                commands_extracted: emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::Transcript => {
            let parsed = parse_transcript(
                &decoded,
                &source_path,
                encoding,
                config.max_commands,
                cancelled,
            )?;

            // Build bounded command summary list for os.powershell_transcript.
            let embedded_commands: Vec<Value> = parsed
                .commands
                .iter()
                .take(MAX_EMBEDDED_TRANSCRIPT_COMMANDS)
                .map(|cmd| {
                    let mut entry = Map::new();
                    entry.insert(
                        "command".into(),
                        json!(truncate_summary_command(&cmd.command)),
                    );
                    if let Some(ts) = &cmd.timestamp {
                        entry.insert("timestamp".into(), json!(ts));
                    }
                    if let Some(cwd) = &cmd.working_directory {
                        entry.insert("working_directory".into(), json!(cwd));
                    }
                    entry.insert("line_start".into(), json!(cmd.line_start));
                    entry.insert("line_end".into(), json!(cmd.line_end));
                    entry.insert(
                        "indicators".into(),
                        serde_json::to_value(cmd.indicators).unwrap_or(Value::Null),
                    );
                    Value::Object(entry)
                })
                .collect();

            let commands_truncated =
                parsed.truncated || parsed.commands.len() > MAX_EMBEDDED_TRANSCRIPT_COMMANDS;

            let mut t_attrs = Map::new();
            t_attrs.insert("start_time".into(), json!(parsed.header.start_time));
            t_attrs.insert("start_time_raw".into(), json!(parsed.header.start_time_raw));
            insert_opt_str(&mut t_attrs, "end_time", parsed.end_time.as_deref());
            insert_opt_str(&mut t_attrs, "end_time_raw", parsed.end_time_raw.as_deref());
            t_attrs.insert("transcript_ended".into(), json!(parsed.transcript_ended));
            insert_opt_str(&mut t_attrs, "username", parsed.header.username.as_deref());
            insert_opt_str(
                &mut t_attrs,
                "run_as_user",
                parsed.header.run_as_user.as_deref(),
            );
            insert_opt_str(
                &mut t_attrs,
                "configuration_name",
                parsed.header.configuration_name.as_deref(),
            );
            insert_opt_str(&mut t_attrs, "machine", parsed.header.machine.as_deref());
            insert_opt_str(
                &mut t_attrs,
                "host_application",
                parsed.header.host_application.as_deref(),
            );
            if let Some(pid) = parsed.header.process_id {
                t_attrs.insert("process_id".into(), json!(pid));
            } else if let Some(pid_raw) = &parsed.header.process_id_raw {
                t_attrs.insert("process_id".into(), json!(pid_raw));
            }
            insert_opt_str(
                &mut t_attrs,
                "ps_version",
                parsed.header.ps_version.as_deref(),
            );
            insert_opt_str(
                &mut t_attrs,
                "ps_edition",
                parsed.header.ps_edition.as_deref(),
            );
            insert_opt_str(&mut t_attrs, "os", parsed.header.os.as_deref());
            insert_opt_str(&mut t_attrs, "platform", parsed.header.platform.as_deref());
            insert_opt_str(
                &mut t_attrs,
                "git_commit_id",
                parsed.header.git_commit_id.as_deref(),
            );
            insert_opt_str(
                &mut t_attrs,
                "build_version",
                parsed.header.build_version.as_deref(),
            );
            insert_opt_str(
                &mut t_attrs,
                "ps_compatible_versions",
                parsed.header.ps_compatible_versions.as_deref(),
            );
            insert_opt_str(
                &mut t_attrs,
                "wsman_stack_version",
                parsed.header.wsman_stack_version.as_deref(),
            );
            insert_opt_str(
                &mut t_attrs,
                "serialization_version",
                parsed.header.serialization_version.as_deref(),
            );
            insert_opt_str(
                &mut t_attrs,
                "clr_version",
                parsed.header.clr_version.as_deref(),
            );
            insert_opt_str(
                &mut t_attrs,
                "ps_remoting_protocol_version",
                parsed.header.ps_remoting_protocol_version.as_deref(),
            );
            insert_opt_str(&mut t_attrs, "output_file", parsed.output_file.as_deref());
            insert_opt_str(
                &mut t_attrs,
                "user_profile",
                parsed.user_profile.as_deref(),
            );
            insert_opt_str(&mut t_attrs, "host_name", parsed.host_name.as_deref());
            t_attrs.insert("encoding".into(), json!(parsed.encoding.as_str()));
            t_attrs.insert("command_count".into(), json!(parsed.commands.len()));
            t_attrs.insert("commands".into(), Value::Array(embedded_commands));
            t_attrs.insert("commands_truncated".into(), json!(commands_truncated));
            t_attrs.insert(
                "indicators".into(),
                serde_json::to_value(parsed.aggregate_indicators)?,
            );

            check_cancelled(cancelled)?;
            sink.artifact(Artifact {
                artifact_type: "os.powershell_transcript".into(),
                category: "execution".into(),
                timestamp: Some(parsed.header.start_time.clone()),
                attributes: t_attrs,
                provenance: Provenance {
                    source: source_path.clone(),
                    input_id: input.input_id.clone(),
                    operation: "offline Windows PowerShell transcript parsing".into(),
                    parser: PLUGIN_ID.into(),
                    parser_version: PLUGIN_VERSION.into(),
                    sha256: sha256.clone(),
                    line_start: Some(1),
                    line_end: Some(parsed.total_lines.max(1)),
                },
                sensitivity: "private".into(),
            })?;

            let mut emitted = 1u64;
            let mut commands_emitted = 0u64;
            for cmd in &parsed.commands {
                check_cancelled(cancelled)?;
                let mut attrs = Map::new();
                attrs.insert("shell".into(), json!("powershell"));
                attrs.insert("source_kind".into(), json!("transcript"));
                attrs.insert("command".into(), json!(cmd.command));
                attrs.insert("command_length_bytes".into(), json!(cmd.command.len()));
                attrs.insert("line_start".into(), json!(cmd.line_start));
                attrs.insert("line_end".into(), json!(cmd.line_end));
                attrs.insert("multiline".into(), json!(cmd.line_end > cmd.line_start));
                insert_opt_str(
                    &mut attrs,
                    "working_directory",
                    cmd.working_directory.as_deref(),
                );
                insert_opt_str(&mut attrs, "timestamp_raw", cmd.timestamp_raw.as_deref());
                insert_opt_str(&mut attrs, "user_profile", parsed.user_profile.as_deref());
                insert_opt_str(&mut attrs, "username", parsed.header.username.as_deref());
                insert_opt_str(
                    &mut attrs,
                    "run_as_user",
                    parsed.header.run_as_user.as_deref(),
                );
                insert_opt_str(&mut attrs, "machine", parsed.header.machine.as_deref());
                insert_opt_str(&mut attrs, "host_name", parsed.host_name.as_deref());
                insert_opt_str(
                    &mut attrs,
                    "host_application",
                    parsed.header.host_application.as_deref(),
                );
                if let Some(pid) = parsed.header.process_id {
                    attrs.insert("process_id".into(), json!(pid));
                }
                attrs.insert("encoding".into(), json!(parsed.encoding.as_str()));
                attrs.insert("indicators".into(), serde_json::to_value(cmd.indicators)?);

                sink.artifact(Artifact {
                    artifact_type: "os.shell_history".into(),
                    category: "execution".into(),
                    timestamp: cmd.timestamp.clone(),
                    attributes: attrs,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: "offline Windows PowerShell transcript command extraction"
                            .into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(cmd.line_start),
                        line_end: Some(cmd.line_end),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
                commands_emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "PowerShell transcript parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: emitted,
                warnings: u64::from(parsed.truncated),
                bytes_read,
                commands_extracted: commands_emitted,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
    }
}
