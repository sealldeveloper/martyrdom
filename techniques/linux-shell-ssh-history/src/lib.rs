//! Opt-in, bounded offline Linux shell/REPL history and SSH trust/config parser for Martyrdom.

pub mod history;
pub mod ssh;
pub mod util;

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
    history::{ShellKind, parse_history},
    ssh::{SshFileKind, parse_ssh},
    util::{infer_username, normalize_slashes, path_basename, validate_source_path},
};

pub const PLUGIN_ID: &str = "org.martyrdom.linux.shell-history";
pub const PLUGIN_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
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
    pub max_line_bytes: usize,
}

impl Default for ParserConfig {
    fn default() -> Self {
        Self {
            max_input_bytes: MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
        }
    }
}

impl ParserConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        if value.is_null() {
            return Ok(Self::default());
        }
        let obj = value.as_object().ok_or(PluginError::InvalidConfig)?;
        const ALLOWED: &[&str] = &["maxInputBytes", "maxRecords", "maxLineBytes"];
        if obj.keys().any(|k| !ALLOWED.contains(&k.as_str())) {
            return Err(PluginError::InvalidConfig);
        }

        let max_input_bytes = obj.get("maxInputBytes").map_or(Ok(MAX_INPUT_BYTES), |v| {
            v.as_u64()
                .filter(|n| *n > 0 && *n <= MAX_INPUT_BYTES)
                .ok_or(PluginError::InvalidConfig)
        })?;

        let max_records = obj
            .get("maxRecords")
            .map_or(Ok(DEFAULT_MAX_RECORDS), |v| {
                v.as_u64()
                    .filter(|n| *n > 0 && *n <= HARD_MAX_RECORDS as u64)
                    .map(|n| n as usize)
                    .ok_or(PluginError::InvalidConfig)
            })?;

        let max_line_bytes =
            obj.get("maxLineBytes")
                .map_or(Ok(DEFAULT_MAX_LINE_BYTES), |v| {
                    v.as_u64()
                        .filter(|n| *n > 0 && *n <= HARD_MAX_LINE_BYTES as u64)
                        .map(|n| n as usize)
                        .ok_or(PluginError::InvalidConfig)
                })?;

        Ok(Self {
            max_input_bytes,
            max_records,
            max_line_bytes,
        })
    }
}

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("invalid Linux shell/SSH parser configuration")]
    InvalidConfig,
    #[error("invalid or untrusted source path context")]
    InvalidContext,
    #[error("input exceeds bounded limit or is not a regular file")]
    InputLimit,
    #[error("unsupported or malformed Linux shell/SSH input: {0}")]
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
pub enum InputKind {
    History(ShellKind),
    Ssh(SshFileKind),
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
    if !file.metadata()?.is_file() {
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
    validate_source_path(&fallback)?;
    Ok(fallback)
}

/// Classify a staged input file based on its normalized source path and basename.
pub fn classify_input(source_path: &str) -> Result<InputKind, PluginError> {
    let base = path_basename(source_path);
    let normalized = normalize_slashes(source_path);

    match base {
        ".bash_history" | "bash_history" => Ok(InputKind::History(ShellKind::Bash)),
        ".zsh_history" | "zsh_history" => Ok(InputKind::History(ShellKind::Zsh)),
        "fish_history" => Ok(InputKind::History(ShellKind::Fish)),
        ".python_history" | "python_history" => Ok(InputKind::History(ShellKind::Python)),
        ".psql_history" | "psql_history" => Ok(InputKind::History(ShellKind::Psql)),
        ".mysql_history" | "mysql_history" => Ok(InputKind::History(ShellKind::Mysql)),
        ".sqlite_history" | "sqlite_history" => Ok(InputKind::History(ShellKind::Sqlite)),
        ".lesshst" | "lesshst" => Ok(InputKind::History(ShellKind::Less)),
        ".viminfo" | "viminfo" => Ok(InputKind::History(ShellKind::Vim)),
        "known_hosts" => Ok(InputKind::Ssh(SshFileKind::KnownHosts)),
        "authorized_keys" | "authorized_keys2" => Ok(InputKind::Ssh(SshFileKind::AuthorizedKeys)),
        "ssh_config" => Ok(InputKind::Ssh(SshFileKind::Config)),
        "config"
            if normalized.contains("/.ssh/")
                || normalized.starts_with(".ssh/")
                || normalized.ends_with("/.ssh/config") =>
        {
            Ok(InputKind::Ssh(SshFileKind::Config))
        }
        _ => Err(PluginError::Malformed(
            "file does not match a supported Linux shell/REPL history or SSH trust/config artifact",
        )),
    }
}

fn insert_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    if let Some(v) = value {
        map.insert(key.to_owned(), json!(v));
    }
}

/// Parse a staged Linux shell/REPL history or SSH trust/config file and stream normalized artifacts.
pub fn parse_input(
    input: &InputMessage,
    config: &ParserConfig,
    cancelled: &AtomicBool,
    sink: &mut dyn ArtifactSink,
) -> Result<ParseStats, PluginError> {
    check_cancelled(cancelled)?;
    let source_path = resolve_source_path(input)?;
    let kind = classify_input(&source_path)?;
    let bytes = read_bounded(&input.staged_path, config.max_input_bytes)?;
    let bytes_read = bytes.len() as u64;
    check_cancelled(cancelled)?;

    let sha256 = hex::encode(Sha256::digest(&bytes));
    let username = infer_username(&source_path);
    check_cancelled(cancelled)?;

    match kind {
        InputKind::History(shell_kind) => {
            let parsed = parse_history(
                shell_kind,
                &bytes,
                config.max_records,
                config.max_line_bytes,
                cancelled,
            )?;
            let operation = format!("offline {} history parsing", shell_kind.as_str());
            let mut emitted = 0u64;

            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("shell_type".into(), json!(rec.shell_type));
                insert_opt_str(&mut attributes, "username", username.as_deref());
                insert_opt_str(&mut attributes, "entry_kind", rec.entry_kind);
                attributes.insert("command".into(), json!(rec.command));
                if rec.command_truncated {
                    attributes.insert("command_truncated".into(), json!(true));
                }
                insert_opt_str(&mut attributes, "timestamp", rec.timestamp.as_deref());
                if let Some(elapsed) = rec.elapsed_seconds {
                    attributes.insert("elapsed_seconds".into(), json!(elapsed));
                }
                attributes.insert("entry_index".into(), json!(rec.entry_index));
                attributes.insert("line_number".into(), json!(rec.line_number));
                if !rec.referenced_paths.is_empty() {
                    attributes.insert("referenced_paths".into(), json!(rec.referenced_paths));
                }
                attributes.insert(
                    "has_potential_secret".into(),
                    json!(rec.has_potential_secret),
                );
                if rec.metafied {
                    attributes.insert("metafied".into(), json!(true));
                }

                sink.artifact(Artifact {
                    artifact_type: "linux.shell_history".into(),
                    category: "execution".into(),
                    timestamp: rec.timestamp,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: operation.clone(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(rec.line_start),
                        line_end: Some(rec.line_end),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "Linux shell/REPL history parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
        InputKind::Ssh(ssh_kind) => {
            let parsed = parse_ssh(
                ssh_kind,
                &bytes,
                config.max_records,
                config.max_line_bytes,
                cancelled,
            )?;
            let operation = match ssh_kind {
                SshFileKind::KnownHosts => "offline SSH known_hosts parsing",
                SshFileKind::AuthorizedKeys => "offline SSH authorized_keys parsing",
                SshFileKind::Config => "offline SSH client config parsing",
            };
            let mut emitted = 0u64;

            for rec in parsed.records {
                check_cancelled(cancelled)?;
                let mut attributes = Map::new();
                attributes.insert("record_kind".into(), json!(rec.record_kind));
                insert_opt_str(&mut attributes, "username", username.as_deref());
                if !rec.host_patterns.is_empty() {
                    attributes.insert("host_patterns".into(), json!(rec.host_patterns));
                }
                if let Some(hashed) = rec.is_hashed_host {
                    attributes.insert("is_hashed_host".into(), json!(hashed));
                }
                insert_opt_str(&mut attributes, "marker", rec.marker.as_deref());
                insert_opt_str(&mut attributes, "key_type", rec.key_type.as_deref());
                insert_opt_str(
                    &mut attributes,
                    "key_fingerprint_sha256",
                    rec.key_fingerprint_sha256.as_deref(),
                );
                insert_opt_str(&mut attributes, "comment", rec.comment.as_deref());
                if !rec.key_options.is_empty() {
                    attributes.insert("key_options".into(), json!(rec.key_options));
                }
                insert_opt_str(
                    &mut attributes,
                    "forced_command",
                    rec.forced_command.as_deref(),
                );
                insert_opt_str(
                    &mut attributes,
                    "from_restriction",
                    rec.from_restriction.as_deref(),
                );
                insert_opt_str(&mut attributes, "hostname", rec.hostname.as_deref());
                insert_opt_str(&mut attributes, "ssh_user", rec.ssh_user.as_deref());
                if let Some(port) = rec.port {
                    attributes.insert("port".into(), json!(port));
                }
                if !rec.identity_files.is_empty() {
                    attributes.insert("identity_files".into(), json!(rec.identity_files));
                }
                insert_opt_str(&mut attributes, "proxy_jump", rec.proxy_jump.as_deref());
                insert_opt_str(
                    &mut attributes,
                    "proxy_command",
                    rec.proxy_command.as_deref(),
                );
                if !rec.local_forwards.is_empty() {
                    attributes.insert("local_forwards".into(), json!(rec.local_forwards));
                }
                if !rec.remote_forwards.is_empty() {
                    attributes.insert("remote_forwards".into(), json!(rec.remote_forwards));
                }
                if !rec.dynamic_forwards.is_empty() {
                    attributes.insert("dynamic_forwards".into(), json!(rec.dynamic_forwards));
                }
                if let Some(forward_agent) = rec.forward_agent {
                    attributes.insert("forward_agent".into(), json!(forward_agent));
                }
                if !rec.port_forwards.is_empty() {
                    attributes.insert(
                        "port_forwards".into(),
                        serde_json::to_value(&rec.port_forwards)?,
                    );
                }
                attributes.insert("line_number".into(), json!(rec.line_number));

                sink.artifact(Artifact {
                    artifact_type: "linux.ssh_trust".into(),
                    category: "network".into(),
                    timestamp: None,
                    attributes,
                    provenance: Provenance {
                        source: source_path.clone(),
                        input_id: input.input_id.clone(),
                        operation: operation.into(),
                        parser: PLUGIN_ID.into(),
                        parser_version: PLUGIN_VERSION.into(),
                        sha256: sha256.clone(),
                        line_start: Some(rec.line_start),
                        line_end: Some(rec.line_end),
                    },
                    sensitivity: "private".into(),
                })?;
                emitted += 1;
            }

            sink.progress(
                bytes_read,
                Some(bytes_read),
                "SSH trust/config parsing complete",
            )?;

            Ok(ParseStats {
                artifacts: emitted,
                warnings: parsed.warnings,
                bytes_read,
                truncated: parsed.truncated,
                cancelled: false,
            })
        }
    }
}
